"""Parse Palo Alto Networks PAN-OS security policy (set-format) into `ACE`s.

Why PAN-OS is the next vendor (RH-4): the engine downstream of parsing
(`analyze.py`, `segcheck.py`, `model.ACE`) reasons about ORDERED, first-match
`permit`/`deny` rules over an (proto, src-net, dst-net, src-port, dst-port)
packet space. A PAN-OS *security rulebase* is exactly that shape: one globally
ordered list of rules, evaluated top-to-bottom, first match wins, each with a
terminating action (`allow` -> permit; `deny`/`drop`/`reset-*` -> deny). So the
whole existing analysis (the product's real IP) is reused unchanged — this module
only adds a new *frontend* that emits the same `(List[ACE], notes)` IR.

AWS Security Groups (added later, see parse_awssg.py) are stateful, allow-only
and ORDER-INDEPENDENT. That kills intent-inversion for them — with no deny, no
rule can invert another's intent — but NOT the rest: an allow-only,
order-independent ruleset is exactly equivalent to permits terminated by the
implicit default-deny, so segmentation is exact and least-privilege analysis
(`0.0.0.0/0` on 22/3389/3306) is the most valuable thing to run on one. PAN-OS
was still the right next step at the time: it is the highest enterprise
buyer-pull vendor, Palo Alto is the #1 enterprise
firewall vendor by revenue, and its buyers carry the same PCI/zone
segmentation-audit need that drives Config Studio — the natural lead-magnet pull.

THE SOUNDNESS LINE (the RH-3 lesson, applied to PAN-OS). PAN-OS rules are
ZONE-aware and APPLICATION-aware (layer 7). RuleHawk models the L3/L4 packet
space only, so a rule that constrains its match by a specific `from`/`to` zone,
a specific `application`, `application-default` service, an unresolved
object/group, or a `negate-*` flag is OVER-APPROXIMATED (we model a superset of
the real traffic). Such a rule is marked `imprecise` and SURFACED as a parse
note: it is never used to prove another rule dead (covers() refuses it) and in
segmentation it yields an honest "indeterminate / review manually" instead of a
possibly-wrong verdict. Rules expressed purely in L3/L4 terms (any zones, any
application, concrete addresses + a concrete service) get RuleHawk's full
shadow/segmentation analysis. Nothing is ever silently dropped.

PARTIAL PRECISION (the Junos/objgroup pattern, applied to PAN-OS addresses).
A source/destination list mixing resolved members (address objects, static
groups, literal CIDRs) with unresolvable ones (fqdn, ip-wildcard, dynamic
groups, undefined names) must NOT collapse to "the resolved subset, marked
imprecise": the modeled space would be a SUBSET of the real match, breaking the
over-approximation invariant above (a segmentation PASS could be false). When
the ONLY imprecision source is unresolved src/dst names, the rule is expanded
into EXACT ACEs for the resolved members (they can prove a CRITICAL) plus ONE
trailing opaque any/any imprecise ACE covering the unresolved remainder (it
keeps the remainder INDETERMINATE — never PASS, never a false CRITICAL). Any
other imprecision source (zones, application, negate-*, service) taints every
combo, so the whole rule stays imprecise as before — with the unresolved
dimension widened to ANY (superset), never kept as the resolved subset.

Scope (minimal but correct): the `set`-display form (`set ... rulebase security
rules NAME ...`, fields possibly split across lines), with `set address` /
`set address-group static` / `set service` object resolution. Modeled rule
fields: from, to, source, destination, application, service, action, disabled.
Everything else (zones' effect, L7 application, dynamic groups, service-groups,
fqdn/ip-wildcard addresses, application-default, unknown actions, the XML config
form) is SURFACED as a parse note.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import re
import shlex
from typing import Dict, List, Optional, Tuple

from .model import ACE, ANY_PORTS, _PORTED, PortRange, _IPNet
from .parse import _port_num  # reuse the Cisco/IANA service-name -> port map

_ANY_NET: _IPNet = ipaddress.ip_network("0.0.0.0/0")
_ANY_NET6: _IPNet = ipaddress.ip_network("::/0")
_ANY_BOTH: List[_IPNet] = [_ANY_NET, _ANY_NET6]

# PAN-OS terminating actions -> RuleHawk action. allow => permit; deny/drop and
# the reset-* family (drop + TCP reset) all => deny.
_ACTION = {"allow": "permit", "deny": "deny", "drop": "deny",
           "reset-client": "deny", "reset-server": "deny", "reset-both": "deny"}

# Built-in PAN-OS predefined services with well-known L4 ports. The predefined
# service-http is tcp 80 AND 8080 (both ports, per PAN-OS) — modeling only 80
# would hide an 8080 leak.
_BUILTIN_SERVICES: Dict[str, Tuple[str, List[PortRange], List[PortRange]]] = {
    "service-http": ("tcp", [PortRange(80, 80), PortRange(8080, 8080)], [ANY_PORTS]),
    "service-https": ("tcp", [PortRange(443, 443)], [ANY_PORTS]),
}

# Recognized security-rule field keywords. Value collection for one field stops
# at the next of these, so multi-value fields and many-fields-on-one-line both
# parse, and an unknown field's values are consumed (never misread as a field).
_RULE_FIELDS = frozenset({
    "from", "to", "source", "destination", "source-user", "source-hip",
    "destination-hip", "source-device", "destination-device", "application",
    "service", "category", "action", "disabled", "negate-source",
    "negate-destination", "log-start", "log-end", "log-setting",
    "profile-setting", "description", "tag", "group-tag", "schedule",
    "rule-type", "icmp-unreachable", "hip-profiles", "uuid", "option",
    "qos", "target", "disable-server-response-inspection",
})

# Fields that never change which packets a rule matches or what it does to
# them (logging, labels, ids). Every OTHER field that is not modelled below
# (source-user, HIP, device, URL category, schedule, rule-type, target, a
# security profile on an allow rule, or a field this table does not know) is
# reported in a parse note and keeps the rule out of remove / reorder advice.
_INERT_FIELDS = frozenset({
    "log-start", "log-end", "log-setting", "description", "tag", "group-tag",
    "uuid", "icmp-unreachable", "qos", "option",
    "disable-server-response-inspection",
})
# Modelled (or already surfaced as imprecise) by `_build_rule` itself.
_MODELLED_FIELDS = frozenset({
    "from", "to", "source", "destination", "application", "service", "action",
    "disabled", "negate-source", "negate-destination",
})
# Unmodelled fields whose ANY value matches everything (so `any` is exact).
_ANY_IS_EXACT = frozenset({"source-user", "category", "source-hip",
                           "destination-hip", "source-device",
                           "destination-device", "hip-profiles"})

# Cap the cartesian expansion of one rule so a pathological config can't blow up;
# beyond it we widen every dimension to ANY (a superset) and mark the entry
# imprecise (+ a note) — never truncate to a subset (mirrors the Junos frontend).
_MAX_EXPAND = 256


def detect(text: str) -> bool:
    """Heuristic: does `text` look like a PAN-OS set-format security policy?

    Requires a `set` statement plus the `... security rules` anchor, which a
    Cisco ACL and a Junos firewall filter both lack — so neither is misrouted.
    """
    return bool(
        re.search(r"(?m)^\s*set\b", text)
        and re.search(r"\b(?:rulebase|pre-rulebase|post-rulebase)\s+security\s+rules\b",
                      text)
    )


# --- tokenizer -------------------------------------------------------------

def _tok(line: str) -> List[str]:
    """Tokenize one set-format line; honor double-quoted names with spaces.

    PAN-OS bracket lists are space-separated (`[ A B ]`), so `[`/`]` survive as
    their own tokens. shlex handles the quoting; fall back to a plain split."""
    try:
        return shlex.split(line, comments=False, posix=True)
    except ValueError:
        return line.split()


def _read_fields(toks: List[str]) -> "Dict[str, List[str]]":
    """Parse a `key val | key [ v1 v2 ] | key v1 v2 ...` body into key->values."""
    out: Dict[str, List[str]] = {}
    i, n = 0, len(toks)
    while i < n:
        key = toks[i]
        i += 1
        vals: List[str] = []
        if i < n and toks[i] == "[":
            i += 1
            while i < n and toks[i] != "]":
                vals.append(toks[i])
                i += 1
            i += 1                                   # skip the closing ]
        else:
            while i < n and toks[i] not in _RULE_FIELDS and toks[i] != "[":
                vals.append(toks[i])
                i += 1
        out.setdefault(key, []).extend(vals)
    return out


# --- object definitions ----------------------------------------------------

def _parse_portspec(spec: str, label: str, key: str,
                    notes: List[str]) -> Tuple[List[PortRange], bool]:
    """Parse a PAN-OS port spec (`80`, `80,443`, `8080-8090`, mixed). Returns
    (ranges, imprecise). An unparsable component flips imprecise + a note so an
    all-bad spec can never widen to ANY and silently prove a later rule dead."""
    ranges: List[PortRange] = []
    imprecise = False
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part and not part.startswith("-"):
            lo, hi = part.split("-", 1)
            ln, hn = _port_num(lo), _port_num(hi)
            if ln < 0 or hn < 0:
                imprecise = True
                notes.append(f"unparsed PAN-OS {key} '{part}' in {label} "
                             f"(marked imprecise — verify manually)")
                continue
            ranges.append(PortRange(min(ln, hn), max(ln, hn)))
        else:
            p = _port_num(part)
            if p < 0:
                imprecise = True
                notes.append(f"unparsed PAN-OS {key} '{part}' in {label} "
                             f"(marked imprecise — verify manually)")
                continue
            ranges.append(PortRange(p, p))
    return ranges, imprecise


def _obj_scope(path: str) -> str:
    """The scope of an object from the words between `set` and the object
    keyword: "vsys1" for `vsys vsys1`, "DG" for `device-group DG`, "shared"
    for `shared`, "" for a firewall-global object."""
    w = path.split()
    for i, t in enumerate(w[:-1]):
        if t in ("vsys", "device-group"):
            return w[i + 1]
    return "shared" if "shared" in w else ""


def services_for(scope: str, scoped, builtins, multi: bool, notes: List[str]):
    """The service map a rule in `scope` sees: a definition in its own vsys /
    device-group, else in `shared`, else a firewall-global one. In an export
    with more than one vsys / device-group a name defined only in ANOTHER
    scope is unresolved for the rule (None: imprecise), never borrowed. In a
    single-scope export the one definition stands as before."""
    out = dict(builtins)
    for name, by in scoped.items():
        if scope in by:
            out[name] = by[scope]
        elif "shared" in by:
            out[name] = by["shared"]
        elif "" in by and (scope == "" or not multi):
            out[name] = by[""]
        elif not multi and len(by) == 1:
            out[name] = next(iter(by.values()))
        elif name not in builtins:
            out[name] = None
            note = (f"PAN-OS service '{name}' is not defined in "
                    f"{scope or 'the firewall-global scope'} or shared "
                    f"(defined only in {', '.join(sorted(k or 'global' for k in by))}) "
                    f"— unresolved for rules there (imprecise)")
            if note not in notes:
                notes.append(note)
    return out


def _collect_objects(lines: List[List[str]], notes: List[str]) -> Tuple[
        Dict[str, Optional[Tuple[List[_IPNet], bool]]],
        Dict[str, Optional[List[str]]],
        Dict[str, Optional[Tuple[str, List[PortRange], List[PortRange]]]],
        Dict[str, Dict[str, Tuple[str, List[PortRange], List[PortRange]]]]]:
    """First pass: build address, address-group and service maps (the last
    two: builtin services, and user services per scope).

    Map value `None` means the object is KNOWN but cannot be reduced to an exact
    L3/L4 space (fqdn, ip-wildcard, dynamic group, service-group); referencing it
    marks the rule imprecise rather than guessing.
    """
    addresses: Dict[str, Optional[Tuple[List[_IPNet], bool]]] = {}
    addr_groups: Dict[str, Optional[List[str]]] = {}
    # name -> {scope: parsed definition}
    scoped_services: "Dict[str, Dict[str, Tuple[str, List[PortRange], List[PortRange]]]]" = {}
    services: Dict[str, Optional[Tuple[str, List[PortRange], List[PortRange]]]] = dict(
        _BUILTIN_SERVICES)
    # Repeated `set service NAME protocol P port ...` lines APPEND on the device
    # (a `set` on a list node adds a member); last-wins would model a SUBSET of
    # the ports the service matches (dropping one false-PASSes a must_not_reach on
    # it). Accumulate each service's definition tokens across lines and parse the
    # UNION once, mirroring the address-group member accumulation above.
    service_defs: "Dict[str, Dict[str, List[str]]]" = {}   # name -> scope -> toks
    group_scopes: "Dict[str, Dict[str, List[str]]]" = {}   # name -> scope -> members
    # name -> (first scope, first definition), to spot a name defined with
    # different values in more than one vsys / device-group.
    addr_scope: "Dict[str, Tuple[str, tuple]]" = {}
    conflicted: "set" = set()

    for toks in lines:
        if not toks or toks[0] != "set":
            continue
        # `set [vsys X | device-group Y] address NAME ...` — anchor on the keyword.
        if "address" in toks:
            k = toks.index("address")
            if k + 2 < len(toks):
                name, kind = toks[k + 1], toks[k + 2]
                rest = toks[k + 3:]
                scope = " ".join(toks[1:k])
                defn = (kind, tuple(rest))
                prev = addr_scope.setdefault(name, (scope, defn))
                if prev[0] != scope and prev[1] != defn:
                    # The same name with different values in two vsys /
                    # device-groups: objects are per scope, which RuleHawk
                    # does not model, so neither value may stand in for the
                    # other. Unresolved: referencing rules stay imprecise.
                    if name not in conflicted:
                        notes.append(f"PAN-OS address '{name}' is defined "
                                     f"differently in more than one vsys / "
                                     f"device-group — per-scope objects are "
                                     f"not modelled (referencing rule imprecise)")
                    addresses[name] = None
                    conflicted.add(name)
                    continue
                if name in conflicted:
                    continue
                if kind == "ip-netmask" and rest:
                    try:
                        # ip_network() on a bare address yields the host route
                        # (/32 for v4, /128 for v6) — never widen v6 to a /32.
                        addresses[name] = ([ipaddress.ip_network(
                            rest[0], strict=False)], False)
                    except ValueError:
                        addresses[name] = None
                        notes.append(f"unparsed PAN-OS address '{name}' "
                                     f"ip-netmask '{rest[0]}' (referencing rule imprecise)")
                elif kind == "ip-range" and rest and "-" in rest[0]:
                    lo, hi = rest[0].split("-", 1)
                    try:
                        nets = list(ipaddress.summarize_address_range(
                            ipaddress.ip_address(lo.strip()),
                            ipaddress.ip_address(hi.strip())))
                        addresses[name] = (nets, False)   # exact CIDR cover
                    except (ValueError, TypeError):
                        addresses[name] = None
                        notes.append(f"unparsed PAN-OS address '{name}' "
                                     f"ip-range '{rest[0]}' (referencing rule imprecise)")
                elif kind in ("fqdn", "ip-wildcard"):
                    addresses[name] = None
                    notes.append(f"unmodeled PAN-OS address '{name}' ({kind}) — "
                                 f"no fixed L3 space; referencing rule marked imprecise")
                continue
        if "address-group" in toks:
            k = toks.index("address-group")
            if k + 2 < len(toks):
                name = toks[k + 1]
                if toks[k + 2] == "static":
                    # Repeated `set address-group G static ...` lines APPEND
                    # (exports commonly emit one member per line); overwriting
                    # would model a subset of the group. A group already marked
                    # unresolvable (None) stays unresolvable (superset).
                    members = [t for t in toks[k + 3:] if t not in ("[", "]")]
                    group_scopes.setdefault(name, {}).setdefault(
                        " ".join(toks[1:k]), []).extend(members)
                    prev = addr_groups.get(name)
                    if isinstance(prev, list):
                        prev.extend(members)
                    elif name not in addr_groups:
                        addr_groups[name] = members
                else:                                  # dynamic
                    addr_groups[name] = None
                    notes.append(f"unmodeled PAN-OS dynamic address-group "
                                 f"'{name}' — referencing rule marked imprecise")
            continue
        if "service" in toks:
            k = toks.index("service")
            if k + 2 < len(toks) and toks[k + 2] == "protocol":
                name = toks[k + 1]
                # Concatenate this line's `protocol ... port ...` segment onto any
                # prior lines for the same service; _parse_service_def then unions
                # every `port` spec (and keeps a single protocol per service).
                service_defs.setdefault(name, {}).setdefault(
                    " ".join(toks[1:k]), []).extend(toks[k + 2:])
            continue
        if "service-group" in toks:
            k = toks.index("service-group")
            if k + 1 < len(toks):
                notes.append(f"unmodeled PAN-OS service-group '{toks[k + 1]}' — "
                             f"referencing rule marked imprecise")
            continue

    # Parse each service's accumulated definition once per scope (union of
    # all its port members across that scope's lines). Which definition a rule
    # sees is decided per rule scope in `services_for` (own vsys, then
    # `shared`); `services` here keeps only the builtins.
    for name, by_scope in service_defs.items():
        scoped_services[name] = {
            _obj_scope(sc): _parse_service_def(toks, name, notes)
            for sc, toks in by_scope.items()}
    for name, by_scope in group_scopes.items():
        if (len({tuple(sorted(v)) for v in by_scope.values()}) > 1
                and isinstance(addr_groups.get(name), list)):
            addr_groups[name] = None
            notes.append(f"PAN-OS address-group '{name}' is defined "
                         f"differently in more than one vsys / device-group — "
                         f"per-scope objects are not modelled (referencing "
                         f"rule imprecise)")
    return addresses, addr_groups, services, scoped_services


def _parse_service_def(toks: List[str], name: str, notes: List[str]
                       ) -> Tuple[str, List[PortRange], List[PortRange]]:
    """Parse `protocol <tcp|udp|...> [port SPEC] [source-port SPEC]`."""
    proto = "ip"
    dports: List[PortRange] = []
    sports: List[PortRange] = []
    i, n = 0, len(toks)
    while i < n:
        t = toks[i]
        if t == "protocol" and i + 1 < n:
            proto = toks[i + 1].lower()
            i += 2
        elif t == "port" and i + 1 < n:
            rs, _ = _parse_portspec(toks[i + 1], f"service {name}", "port", notes)
            dports += rs
            i += 2
        elif t == "source-port" and i + 1 < n:
            rs, _ = _parse_portspec(toks[i + 1], f"service {name}", "source-port", notes)
            sports += rs
            i += 2
        else:
            i += 1
    return proto, (dports or [ANY_PORTS]), (sports or [ANY_PORTS])


# --- address resolution ----------------------------------------------------

def _resolve_name(name: str,
                  addresses: Dict[str, Optional[Tuple[List[_IPNet], bool]]],
                  addr_groups: Dict[str, Optional[List[str]]],
                  seen: frozenset, label: str, dim: str,
                  notes: List[str]) -> Tuple[List[_IPNet], bool, bool]:
    """Resolve one source/destination token to (nets, imprecise, has_unresolved).

    Objects and static groups (unioned, recursively) resolve exactly; anything
    unresolved over-approximates and flips imprecise — surfaced, never dropped.

    *has_unresolved* is True ONLY when the value (or a group member) could not
    be reduced to concrete nets — fqdn/ip-wildcard/dynamic-group/undefined name/
    circular group. The caller uses it to apply the partial-precision pattern
    (exact ACEs for resolved members + one opaque ACE for the unresolved
    remainder), mirroring parse_junos._addrs."""
    if name in seen:
        notes.append(f"circular PAN-OS address-group '{name}' in {label} {dim} "
                     f"(marked imprecise)")
        return [], True, True
    if name in addresses:
        e = addresses[name]
        if e is None:
            return [], True, True                  # known-but-inexact (note already emitted)
        return list(e[0]), e[1], False
    if name in addr_groups:
        members = addr_groups[name]
        if members is None:
            return [], True, True                  # dynamic group (note already emitted)
        nets: List[_IPNet] = []
        imp = False
        unres = False
        for m in members:
            ns, e, u = _resolve_name(m, addresses, addr_groups, seen | {name},
                                     label, dim, notes)
            nets += ns
            imp |= e
            unres |= u
        return nets, imp, unres
    try:
        # ip_network() on a bare address yields the host route (/32 for v4,
        # /128 for v6) — never widen a bare v6 literal to a /32.
        return [ipaddress.ip_network(name, strict=False)], False, False
    except ValueError:
        notes.append(f"unresolved PAN-OS address object/value '{name}' in "
                     f"{label} {dim} (marked imprecise — verify manually)")
        return [], True, True


def _resolve_addrs(vals: List[str],
                   addresses: Dict[str, Optional[Tuple[List[_IPNet], bool]]],
                   addr_groups: Dict[str, Optional[List[str]]],
                   label: str, dim: str,
                   notes: List[str]) -> Tuple[List[_IPNet], bool, bool]:
    """Resolve a source/destination value list to (nets, imprecise, has_unresolved).

    Returns the RAW resolved nets (possibly empty when everything was
    unresolved); the caller widens an empty list to ANY. Keeping the raw list
    lets `_build_rule` distinguish "some members resolved" (partial precision
    applies) from "nothing resolved" (any-net fallback, fully imprecise)."""
    nets: List[_IPNet] = []
    imprecise = False
    has_unresolved = False
    for v in vals:
        if v == "any":
            # PAN-OS `any` is every address, IPv4 and IPv6.
            nets += _ANY_BOTH
            continue
        ns, imp, unres = _resolve_name(v, addresses, addr_groups, frozenset(),
                                       label, dim, notes)
        nets += ns
        imprecise |= imp
        has_unresolved |= unres
    return nets, imprecise, has_unresolved


# --- service resolution ----------------------------------------------------

def _resolve_service(vals: List[str],
                     services: Dict[str, Optional[Tuple[str, List[PortRange], List[PortRange]]]],
                     label: str,
                     notes: List[str]) -> Tuple[List[Tuple[str, PortRange, PortRange]], bool]:
    """Resolve the `service` field to a list of (proto, src_port, dst_port)
    combos to expand the rule over, plus an imprecise flag."""
    combos: List[Tuple[str, PortRange, PortRange]] = []
    imprecise = False
    if not vals:
        vals = ["any"]
    for v in vals:
        if v == "any":
            combos.append(("ip", ANY_PORTS, ANY_PORTS))
        elif v == "application-default":
            # Ports come from the matched L7 app's defaults — unknown to us.
            imprecise = True
            combos.append(("ip", ANY_PORTS, ANY_PORTS))
            notes.append(f"PAN-OS 'service application-default' in {label} — "
                         f"L7-derived ports not modeled (marked imprecise)")
        elif v in services and services[v] is not None:
            proto, dports, sports = services[v]
            if proto not in _PORTED and any(not p.is_any() for p in dports + sports):
                # covers()/segcheck ignore ports on a non-port-carrying protocol,
                # so the ACE would claim an exact all-ports space: widen + flag.
                imprecise = True
                combos.append((proto, ANY_PORTS, ANY_PORTS))
                notes.append(f"PAN-OS service '{v}' puts ports on non-port-carrying "
                             f"protocol '{proto}' in {label} — ports widened to ANY "
                             f"(marked imprecise — verify manually)")
            else:
                for sp in sports:
                    for dp in dports:
                        combos.append((proto, sp, dp))
        else:
            imprecise = True
            combos.append(("ip", ANY_PORTS, ANY_PORTS))
            notes.append(f"unresolved PAN-OS service '{v}' in {label} "
                         f"(marked imprecise — verify manually)")
    return combos, imprecise


# --- rule assembly ---------------------------------------------------------

def _raw(name: str, action: str, proto: str, s: _IPNet, d: _IPNet,
         sp: PortRange, dp: PortRange) -> str:
    parts = [f"rule {name}:", action, proto, str(s), "->", str(d)]
    if not sp.is_any():
        parts.append(f"sport {sp}")
    if not dp.is_any():
        parts.append(f"dport {dp}")
    return " ".join(parts)


def _pairs(srcs: List[_IPNet], dsts: List[_IPNet]) -> List[Tuple[_IPNet, _IPNet]]:
    """(src, dst) pairs a rule matches: only pairs of one address family
    (no packet has an IPv4 source and an IPv6 destination), so `any` (both
    families) takes the family of the other side. A rule whose sides share
    no family keeps its pairs as written: it matches no packet either way."""
    same = [(s, d) for s in srcs for d in dsts if s.version == d.version]
    return same or [(s, d) for s in srcs for d in dsts]


def _build_rule(name: str, fields: "Dict[str, List[str]]", seq: int,
                addresses, addr_groups, services,
                entries: List[ACE], notes: List[str], line: int = 0,
                acl: str = "security") -> int:
    label = f"{acl}/{name}"

    # Scalar fields set on several lines follow `set` semantics: last wins.
    if fields.get("disabled", []) and fields["disabled"][-1].lower() == "yes":
        notes.append(f"PAN-OS rule {label} is disabled — skipped (not enforced)")
        return seq

    act_vals = fields.get("action", [])
    action = _ACTION.get(act_vals[-1].lower()) if act_vals else None
    if action is None:
        # A rule whose action is missing (a partial export) or unknown is
        # still a rule on the device: keep an opaque stand-in in its place,
        # one per address family, so no search reads past it as if it were
        # absent (IPv4 or IPv6).
        notes.append(f"PAN-OS rule {label} has "
                     + (f"unmodeled action '{act_vals[-1]}'" if act_vals
                        else "no action")
                     + " — kept as an unreadable rule (indeterminate)")
        for net in (_ANY_NET, _ANY_NET6):
            seq += 1
            entries.append(ACE(seq=seq, action="deny", proto="ip", src=net,
                               dst=net, imprecise=True,
                               raw=f"rule {name}: action unreadable", acl=acl,
                               line=line, unmodelled="action"))
        return seq

    imprecise = False
    # Match fields read but not modelled: they keep the rule out of remove /
    # reorder advice (ACE.unmodelled), and those that narrow the match also
    # make it imprecise, so it never decides a policy search.
    unmodelled: List[str] = []
    for fk, fvals in fields.items():
        if fk in _MODELLED_FIELDS or fk in _INERT_FIELDS:
            continue
        last = fvals[-1].lower() if fvals else ""
        if fk in _ANY_IS_EXACT and all(v.lower() == "any" for v in fvals):
            continue
        if fk == "rule-type" and last == "universal":
            continue
        if fk == "profile-setting":
            if action == "deny":
                continue           # a security profile only inspects allowed traffic
            unmodelled.append(fk)  # inspects (may block) allowed traffic; no narrowing
            continue
        unmodelled.append(fk)
        imprecise = True

    # Zones: a specific from/to constrains the match in a dimension we don't
    # model -> over-approximation -> imprecise (the RH-3 line). `any` is exact.
    for zk in ("from", "to"):
        zvals = fields.get(zk, [])
        if zvals and any(z != "any" for z in zvals):
            imprecise = True
            unmodelled.append(f"{zk} zone")
            notes.append(f"PAN-OS '{zk}' zone {[z for z in zvals if z != 'any']} "
                         f"in {label} not modeled (L3/L4 over-approximation — "
                         f"marked imprecise, used conservatively)")

    # Layer-7 application match is a narrowing we can't represent.
    app_vals = fields.get("application", [])
    if app_vals and any(a != "any" for a in app_vals):
        imprecise = True
        unmodelled.append("application")
        notes.append(f"PAN-OS application {[a for a in app_vals if a != 'any']} "
                     f"in {label} not modeled (L7 match — marked imprecise)")

    negate_src = negate_dst = False
    for nk in ("negate-source", "negate-destination"):
        if fields.get(nk, []) and fields[nk][-1].lower() == "yes":
            imprecise = True
            unmodelled.append(nk)
            if nk == "negate-source":
                negate_src = True
            else:
                negate_dst = True
            notes.append(f"PAN-OS '{nk}' in {label} — rule matches the COMPLEMENT "
                         f"of the listed set; widened to any (marked imprecise)")

    srcs, imp_s, unres_s = _resolve_addrs(fields.get("source", ["any"]) or ["any"],
                                          addresses, addr_groups, label, "source", notes)
    dsts, imp_d, unres_d = _resolve_addrs(fields.get("destination", ["any"]) or ["any"],
                                          addresses, addr_groups, label, "destination", notes)

    # negate-source/destination: the rule matches the COMPLEMENT of the listed
    # set, so the listed nets are NOT a superset of the real match — keeping
    # them would UNDER-approximate and segcheck could skip the permit for a
    # probe outside the listed set (a false PASS). Widen the negated dimension
    # to ANY (ANY ⊇ complement restores the over-approximation invariant);
    # imprecise=True (set above) already blocks any false CRITICAL/deadness
    # proof. Mirrors parse_iptables, which leaves src/dst at ANY on `! -s/-d`.
    if negate_src:
        srcs, imp_s, unres_s = list(_ANY_BOTH), False, False
    if negate_dst:
        dsts, imp_d, unres_d = list(_ANY_BOTH), False, False
    combos, imp_v = _resolve_service(fields.get("service", []), services, label, notes)
    if "application-default" in fields.get("service", []):
        unmodelled.append("service application-default")
    if unmodelled:
        notes.append(f"PAN-OS rule {label}: not assessed for removal or "
                     f"reordering: {', '.join(unmodelled)} not modelled")
    um = ", ".join(unmodelled)

    # Imprecision from ANY source other than unresolved src/dst names (zones,
    # application, negate-*, service, an over-approximated address entry) taints
    # every expanded combo, so partial precision is blocked — mirrors
    # parse_junos._Match.other_imprecise.
    other_imprecise = (imprecise or imp_v
                       or (imp_s and not unres_s) or (imp_d and not unres_d))
    imprecise = imprecise or imp_s or imp_d or imp_v

    has_resolved_src, has_resolved_dst = bool(srcs), bool(dsts)
    if not srcs:                                   # all unresolved -> widen to ANY
        srcs = list(_ANY_BOTH)
    if not dsts:
        dsts = list(_ANY_BOTH)

    cap_exceeded = False
    pairs = _pairs(srcs, dsts)
    if len(pairs) * len(combos) > _MAX_EXPAND:
        # Truncating to the first value per dimension would model a SUBSET
        # (dropped members become invisible holes): widen everything instead.
        notes.append(f"PAN-OS rule {label} expands to >{_MAX_EXPAND} ACEs; widened "
                     f"to a single any/any ACE (superset) and marked imprecise "
                     f"— verify manually")
        srcs, dsts = list(_ANY_BOTH), list(_ANY_BOTH)
        pairs = _pairs(srcs, dsts)
        combos = [("ip", ANY_PORTS, ANY_PORTS)]
        imprecise = True
        cap_exceeded = True

    # --- Partial-precision path (the parse_junos._parse_term pattern) ----------
    # When ≥1 source/destination value was unresolvable AND no other imprecision
    # source is present, emit EXACT ACEs for the resolved member combos PLUS one
    # opaque (any/any, imprecise=True) ACE for the unresolved remainder.
    #
    # Soundness contract (mirrors parse_junos / parse.py _resolve_nets_partial):
    #   (1) Resolved-member ACEs carry imprecise=False — their match space is
    #       EXACT and can prove a CRITICAL verdict.
    #   (2) Unresolved members can only EXPAND the rule's real match, never
    #       shrink it, so a CRITICAL proven from the resolved subset is correct.
    #   (3) The trailing opaque ACE keeps the unresolved portion INDETERMINATE —
    #       it can never produce a false PASS (it is never skipped as a
    #       candidate) nor a false CRITICAL (imprecise ⇒ no witness).
    #   (4) All-unresolved in a dimension: partial emission is blocked — the
    #       any-net fallback over-approximates and could invent a false CRITICAL.
    _do_partial = (
        (unres_s or unres_d)                       # at least one unresolved name
        and not other_imprecise                    # no other approximation source
        and not cap_exceeded                       # _MAX_EXPAND cap not hit
        and (not unres_s or has_resolved_src)      # partial src: resolved srcs exist
        and (not unres_d or has_resolved_dst)      # partial dst: resolved dsts exist
    )
    if _do_partial:
        n_precise = 0
        for proto, sp, dp in combos:
            ported = proto in _PORTED
            for s, d in pairs:
                seq += 1
                n_precise += 1
                entries.append(ACE(
                    seq=seq, action=action, proto=proto, src=s, dst=d,
                    src_port=sp if ported else ANY_PORTS,
                    dst_port=dp if ported else ANY_PORTS, icmp_type=None,
                    stateful=False, imprecise=False,
                    raw=_raw(name, action, proto, s, d,
                             sp if ported else ANY_PORTS,
                             dp if ported else ANY_PORTS),
                    acl=acl, line=line, unmodelled=um))
        # Trailing opaque ACEs cover the unresolved-name remainder, one per
        # address family (an unresolved name may be IPv4 or IPv6).
        for net in _ANY_BOTH:
            seq += 1
            entries.append(ACE(
                seq=seq, action=action, proto="ip",
                src=net, dst=net, imprecise=True,
                raw=f"rule {name}: {action} ip any -> any (unresolved address remainder)",
                acl=acl, line=line, unmodelled=um))
        notes.append(
            f"PAN-OS rule {label}: partially resolved address references — "
            f"{n_precise} exact ACE(s) + opaque ACEs for unresolved names"
        )
        return seq

    # Normal (non-partial) path. A dimension that contains unresolved names but
    # could not take the partial path (another imprecision source, the expansion
    # cap, or nothing resolved) is widened to ANY: keeping only the resolved
    # subset would UNDER-approximate the rule's real match (the unresolved
    # members add unknown space) and segcheck could skip the permit entirely —
    # a false PASS. ANY ⊇ real match restores the over-approximation invariant;
    # the rule is imprecise here, so ANY can never prove a violation or deadness.
    if unres_s:
        srcs = list(_ANY_BOTH)
    if unres_d:
        dsts = list(_ANY_BOTH)
    if unres_s or unres_d:
        pairs = _pairs(srcs, dsts)
    for proto, sp, dp in combos:
        ported = proto in _PORTED
        for s, d in pairs:
            seq += 1
            entries.append(ACE(
                seq=seq, action=action, proto=proto, src=s, dst=d,
                src_port=sp if ported else ANY_PORTS,
                dst_port=dp if ported else ANY_PORTS, icmp_type=None,
                stateful=False, imprecise=imprecise,
                raw=_raw(name, action, proto, s, d,
                         sp if ported else ANY_PORTS, dp if ported else ANY_PORTS),
                acl=acl, line=line, unmodelled=um))
    return seq


def _rule_anchor(toks: List[str]) -> int:
    """Index of `rules` in a `... rulebase security rules NAME ...` line, else -1."""
    for k in range(1, len(toks) - 1):
        if (toks[k] == "rules" and toks[k - 1] == "security"
                and toks[k - 2] in ("rulebase", "pre-rulebase", "post-rulebase")):
            return k
    return -1


# PAN-OS evaluates security rules pre-rulebase -> device-local rulebase ->
# post-rulebase (Panorama pushes pre/post around the firewall's own rules).
# `_PHASE_RANK` orders emitted ACEs by this real evaluation order; textual order
# is preserved WITHIN a phase.
_PHASE_OF = {"pre-rulebase": "pre", "rulebase": "main", "post-rulebase": "post"}
_PHASE_RANK = {"pre": 0, "main": 1, "post": 2}


def _rule_path(toks: List[str]) -> "Tuple[int, str, str]":
    """(anchor, phase, scope) for a security-rule line, else (-1, "", "").

    anchor = index of `rules`; phase in {pre, main, post} from the rulebase
    keyword; scope = the `vsys <name>` / `device-group <name>` the rulebase
    belongs to ("" for a firewall-global rulebase). Each scope is an INDEPENDENT
    first-match context (its own ACL), so same-named rules in different vsys /
    device-groups must never merge; phase only orders rules WITHIN one scope."""
    k = _rule_anchor(toks)
    if k < 0:
        return -1, "", ""
    phase = _PHASE_OF.get(toks[k - 2], "main")
    scope = ""
    # The path between `set` and the rulebase keyword (toks[k-2]) may carry a
    # `vsys <name>` or `device-group <name>` scope segment.
    j = 1
    while j + 1 < k - 2:
        if toks[j] in ("vsys", "device-group"):
            scope = toks[j + 1]
            break
        j += 1
    return k, phase, scope


def parse_panos(text: str) -> Tuple[List[ACE], List[str]]:
    """Parse a PAN-OS set-format security policy; return (entries, notes).

    Same contract as `parse.parse_acls`, so `analyze`/`check_segmentation`
    consume the result unchanged. Rules are grouped by their `vsys`/`device-group`
    scope (each an INDEPENDENT first-match context, emitted as its own `acl`) and,
    within a scope, ordered pre-rulebase -> local rulebase -> post-rulebase (the
    real PAN-OS evaluation order), preserving textual order within a phase.
    """
    numbered = [(i, _tok(ln)) for i, ln in enumerate(text.splitlines(), 1)
                if ln.strip()]
    lines = [toks for _, toks in numbered]
    notes: List[str] = []
    entries: List[ACE] = []

    addresses, addr_groups, services, scoped = _collect_objects(lines, notes)

    # Second pass: accumulate each rule's fields (split across lines) keyed by
    # (scope, phase, name) so same-named rules in different vsys / device-groups
    # or different rulebase phases never merge. We remember the source line of
    # each rule for the CI gate's diff annotations — preferring the line that
    # carries `action` (the rule's decisive line), else first appearance.
    Key = Tuple[str, str, str]                        # (scope, phase, name)
    order: List[Key] = []
    rules: "Dict[Key, Dict[str, List[str]]]" = {}
    rule_lines: Dict[Key, int] = {}
    for lineno, toks in numbered:
        if not toks or toks[0] != "set":
            continue
        k, phase, scope = _rule_path(toks)
        if k < 0 or k + 1 >= len(toks):
            continue
        name = toks[k + 1]
        key: Key = (scope, phase, name)
        if key not in rules:
            rules[key] = {}
            order.append(key)
        fields_here = _read_fields(toks[k + 2:])
        for fk, vals in fields_here.items():
            rules[key].setdefault(fk, []).extend(vals)
        if "action" in fields_here or key not in rule_lines:
            rule_lines[key] = lineno

    # Emit ordered per scope. Each scope is an independent first-match context
    # (its own `acl`, so segcheck searches it in isolation); WITHIN a scope rules
    # run pre-rulebase -> local rulebase -> post-rulebase, textual order kept
    # within a phase (stable sort). seq is 1-based per scope.
    scope_order: List[str] = []
    by_scope: "Dict[str, List[Key]]" = {}
    for key in order:
        scope = key[0]
        if scope not in by_scope:
            by_scope[scope] = []
            scope_order.append(scope)
        by_scope[scope].append(key)

    # Scopes in the export (rule scopes and object scopes, `shared` and the
    # firewall-global scope aside): more than one => per-scope services.
    seen_scopes = {s for s in scope_order if s} | {
        s for by in scoped.values() for s in by if s not in ("", "shared")}
    multi = len(seen_scopes) > 1
    for scope in scope_order:
        acl = "security" if not scope else f"security/{scope}"
        seq = 0
        svc = services_for(scope, scoped, services, multi, notes)
        for key in sorted(by_scope[scope], key=lambda kk: _PHASE_RANK[kk[1]]):
            seq = _build_rule(key[2], rules[key], seq, addresses, addr_groups,
                              svc, entries, notes, rule_lines.get(key, 0), acl)

    # Traffic no rule matches gets intrazone-default (allow) or
    # interzone-default (deny), which depend on zones RuleHawk does not model.
    entries = [dataclasses.replace(a, default_known=False) for a in entries]
    if not entries and re.search(r"<\s*(?:rulebase|security|entry)\b", text):
        notes.append("PAN-OS XML config detected but not yet supported — export "
                     "the set-format (`set cli config-output-format set`) to audit it.")
    return entries, notes
