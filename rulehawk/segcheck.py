"""Segmentation-intent checking — the audit-evidence / compliance value.

Declare zones (named CIDR sets) and `must_not_reach` assertions, e.g. "CORP must
not reach PCI on tcp/445,3389". For each assertion we search the forbidden
packet space EXACTLY under first-match semantics: walking each ACL in order,
an exact deny SUBTRACTS its slice of the space and the search continues on the
remainder, so an earlier deny that blocks only part of the space (one host, one
port range, one source-port band, one ICMP type) can never hide a permit that
leaks the rest — and a deny that blocks all of it produces no false alarm. A
violation is reported with a CONCRETE WITNESS packet the ACL provably permits
(port included, even for portless assertions); any imprecise (over-approximated)
rule the search touches yields an honest "indeterminate / review manually"
instead of a possibly-wrong verdict.

A wildcard assertion (`proto: "ip"`) is probed per concrete protocol: a
tcp-only deny must not be allowed to "block" the udp/icmp part of the space.
ICMP-typed rules keep their type as a search dimension: a `deny icmp echo`
does not block an `echo-reply` witness.

Policy errors (unknown/omitted zone name, bad CIDR, bad port) FAIL CLOSED: they
emit a high-severity `segmentation-error` finding and the affected assertion is
never given a PASS — a typo'd zone must not certify isolation over an empty
search space.

Policy (JSON):
  {"zones": {"PCI": ["10.10.0.0/16"], "CORP": ["10.20.0.0/16"]},
   "must_not_reach": [{"src": "CORP", "dst": "PCI", "proto": "tcp",
                       "ports": [445, 3389]}]}
"""

from __future__ import annotations

import ipaddress
from typing import Dict, List, Optional

from . import allclear
from .analyze import STOPGAP_MESSAGE, Finding, stopgap_reasons
from .model import (ACE, ANY_PORTS, _ICMP_PROTOS, _IPNet, _PORTED,
                    _WILDCARD_PROTO, PortRange)
from .binding import bind_states, has_ingress_list, pieces, table_of
from .parse import _PROTO_NUM

# Protocols an assertion may name. Derived from what the engine can actually
# reason about — the wildcards, the ported and ICMP families, and every protocol
# the Cisco frontend normalizes a IANA number to — so adding protocol support in
# one place cannot leave this validator behind. Anything else is a policy typo
# and fails closed (see the proto check in check_segmentation).
_KNOWN_PROTO = (frozenset(_WILDCARD_PROTO) | frozenset(_PORTED)
                | frozenset(_ICMP_PROTOS) | frozenset(_PROTO_NUM.values()))

# Rule-visit budget per (assertion x zone-pair x port x probe x ACL) search.
# Exhaustion returns an INDETERMINATE (fail-closed), never a PASS. Sized for
# the expensive direction — PROVING a PASS on a large ACL of partial denies
# subdivides the space (~rules x pieces x rules visits; a 400-deny wall needs
# ~1.3M); a violation exits early and never approaches it. Each visit is a few
# integer compares, so the worst case stays low single-digit seconds.
_MAX_VISITS = 5_000_000

# The search space is a 5-rectangle: (src-net, dst-net, src-ports, dst-ports,
# icmp-type). The icmp-type dimension is symbolic: ("eq", t) = exactly type t,
# ("any", excluded) = every type NOT in `excluded`.
_IT_ANY = ("any", frozenset())


def _net(s: str) -> _IPNet:
    return ipaddress.ip_network(s, strict=False)


def _intersect(a: _IPNet, b: _IPNet) -> Optional[_IPNet]:
    if a.version != b.version:
        return None
    if a.subnet_of(b):
        return a
    if b.subnet_of(a):
        return b
    return None


def _net_minus(a: _IPNet, cover: _IPNet) -> List[_IPNet]:
    """The subnets of `a` outside `cover` — exact: two IP networks are always
    nested or disjoint."""
    if a.version != cover.version:
        return [a]
    if a.subnet_of(cover):
        return []
    if cover.subnet_of(a):
        return list(a.address_exclude(cover))
    return [a]


def _pr_intersect(a: PortRange, b: PortRange) -> Optional[PortRange]:
    lo, hi = max(a.lo, b.lo), min(a.hi, b.hi)
    return PortRange(lo, hi) if lo <= hi else None


def _pr_minus(a: PortRange, cover: PortRange) -> List[PortRange]:
    out = []
    if a.lo < cover.lo:
        out.append(PortRange(a.lo, min(a.hi, cover.lo - 1)))
    if a.hi > cover.hi:
        out.append(PortRange(max(a.lo, cover.hi + 1), a.hi))
    return out


def _it_intersect(it, rule_t: Optional[str]):
    """The part of icmp-type space `it` a rule with icmp_type `rule_t` matches."""
    if rule_t is None:
        return it
    tag, v = it
    if tag == "eq":
        return it if v == rule_t else None
    return None if rule_t in v else ("eq", rule_t)


def _it_minus(it, rule_t: Optional[str]):
    """The part of `it` the rule does NOT match."""
    if rule_t is None:
        return []
    tag, v = it
    if tag == "eq":
        return [] if v == rule_t else [it]
    return [it] if rule_t in v else [("any", v | {rule_t})]


def _proto_matches(rule_proto: str, probe: str) -> bool:
    # The "ip" probe stands for a protocol NO specific rule names (e.g. gre in a
    # tcp/udp ruleset) — only wildcard rules can match it. A concrete probe is
    # matched by the same protocol or a wildcard rule.
    if probe in _WILDCARD_PROTO:
        return rule_proto in _WILDCARD_PROTO
    return rule_proto in _WILDCARD_PROTO or rule_proto == probe


def _witness_host(net: _IPNet) -> str:
    return str(next(iter(net.hosts()), net.network_address))


def _witness_port(dpr: PortRange) -> int:
    """A concrete, preferably ordinary representative of the leaking port range
    (0 reads as degenerate to auditors — avoid it when the range allows)."""
    return dpr.lo if dpr.lo > 0 else min(1, dpr.hi)


# Concrete ICMP types tried, in order, when the permitted region is "every type
# except some" — the witness must name one the region really contains.
_WITNESS_ICMP_TYPES = ("echo", "echo-reply", "unreachable", "time-exceeded",
                       "parameter-problem", "redirect", "source-quench",
                       "timestamp-request", "timestamp-reply",
                       "router-advertisement", "router-solicitation")


def _witness_str(sub, probe: str, port: Optional[int]) -> str:
    """The witness packet for a PROVED region `sub` = (src-net, dst-net,
    src-ports, dst-ports, icmp-type), as `src[:sport] -> dst[:dport] (proto
    [icmp-type])`. Every field the region constrains is named: a witness that
    leaves out a constrained source port or ICMP type describes packets the
    rule does NOT match (replayed on a real device they are dropped — found by
    the kernel differential oracle). Unconstrained fields stay implicit, so the
    common form `10.20.0.1 -> 10.10.0.1:445 (tcp)` is unchanged."""
    swit, dwit = _witness_host(sub[0]), _witness_host(sub[1])
    if port is None and probe in _PORTED:
        port = _witness_port(sub[3])
    ssfx = ""
    if probe in _PORTED and not sub[2].is_any():
        ssfx = f":{_witness_port(sub[2])}"
    dsfx = f":{port}" if port is not None else ""
    label = probe
    if probe in _ICMP_PROTOS:
        tag, v = sub[4]
        if tag == "eq":
            label = f"{probe} {v}"
        elif v:
            pick = next((t for t in _WITNESS_ICMP_TYPES if t not in v), None)
            label = f"{probe} {pick}" if pick else f"{probe} (type not in {sorted(v)})"
    return f"{swit}{ssfx} -> {dwit}{dsfx} ({label})"


class _Budget:
    __slots__ = ("left",)

    def __init__(self, n: int) -> None:
        self.left = n

    def spend(self) -> bool:
        self.left -= 1
        return self.left >= 0


def _rect_minus(rect, r: ACE, typed: bool):
    """`rect` minus rule r's match space — the standard disjoint orthotope
    decomposition (peel one dimension at a time). All intersections are known
    non-empty when this is called."""
    snet, dnet, spr, dpr, it = rect
    pieces = []
    for part in _net_minus(snet, r.src):
        pieces.append((part, dnet, spr, dpr, it))
    s_in = _intersect(snet, r.src)
    for part in _net_minus(dnet, r.dst):
        pieces.append((s_in, part, spr, dpr, it))
    d_in = _intersect(dnet, r.dst)
    for part in _pr_minus(spr, r.src_port):
        pieces.append((s_in, d_in, part, dpr, it))
    sp_in = _pr_intersect(spr, r.src_port)
    for part in _pr_minus(dpr, r.dst_port):
        pieces.append((s_in, d_in, sp_in, part, it))
    if typed:
        dp_in = _pr_intersect(dpr, r.dst_port)
        for part in _it_minus(it, r.icmp_type):
            pieces.append((s_in, d_in, sp_in, dp_in, part))
    return pieces


def _search(aces: List[ACE], i0: int, probe: str, rect0, budget: _Budget,
            want: str = "permit"):
    """First-match search over aces[i0:] for a packet in `rect0` whose verdict
    is `want` ("permit" or "deny").

    want="permit" (isolation): find any PERMITTED packet — a leak. A deny
    subtracts its slice and the remainder continues; if the whole rectangle
    falls to the implicit default-deny, there is no leak -> None.
    want="deny" (connectivity): find any DENIED packet — a HOLE in a required
    flow. A permit subtracts its slice; a rectangle that reaches the end of the
    ACL uncovered by any permit falls to the implicit default-deny and IS a
    hole (returned with rule=None). This makes must_reach an EXHAUSTIVE proof
    over the whole flow space, not a single-witness sample: a permit covering
    only PART of the source/destination zone leaves the rest as a reported hole.

    Either way an imprecise rule intersecting the rectangle fails closed
    (indeterminate). Iterative DFS over (rule-index, rectangle) with a worklist
    (not recursion) so a long wall of partial rules cannot hit the recursion
    limit."""
    typed = probe in _ICMP_PROTOS
    passes = "deny" if want == "permit" else "permit"   # the action that subtracts
    stack = [(i0, rect0)]
    while stack:
        i, rect = stack.pop()
        fell_through = True
        while i < len(aces):
            if not budget.spend():
                return ("indeterminate", rect, None)   # too complex -> fail closed
            r = aces[i]
            i += 1
            if r.stateful:
                continue    # matches only return traffic; can't open a new flow
            if not _proto_matches(r.proto, probe):
                continue
            si, di = _intersect(rect[0], r.src), _intersect(rect[1], r.dst)
            if si is None or di is None:
                continue
            if r.imprecise:
                # Fail closed BEFORE the port/type intersection: an imprecise
                # ACE's port range may be the under-approximated part (e.g.
                # `eq www <unknown-service>` keeps the known port exact and
                # flags imprecise for the unknown one), so "its ports don't
                # overlap the probe" proves nothing.
                return ("indeterminate",
                        (si, di, rect[2], rect[3], rect[4]), r)
            spi, dpi = _pr_intersect(rect[2], r.src_port), _pr_intersect(rect[3], r.dst_port)
            if spi is None or dpi is None:
                continue
            iti = _it_intersect(rect[4], r.icmp_type) if typed else rect[4]
            if iti is None:
                continue
            sub = (si, di, spi, dpi, iti)
            if r.action == want:
                return (want, sub, r)
            # r is the passing action: it decides its slice the safe way, so
            # subtract that slice and continue searching the remainder pieces.
            pieces = _rect_minus(rect, r, typed)
            if not pieces:
                fell_through = False
                break                     # rect fully decided by r
            rect = pieces[0]
            for piece in reversed(pieces[1:]):
                stack.append((i, piece))
        else:
            fell_through = True           # ran off the end of the ACL
        if fell_through and want == "deny":
            # This rectangle reached the end of the list uncovered by any
            # permit: a genuine hole in the required flow when the list's
            # fall-through is a known deny; when it is not known (PAN-OS zone
            # defaults, an iptables chain with no policy) it is undecided.
            if aces and not aces[0].default_known:
                return ("indeterminate", rect, _DEFAULT)
            return ("deny", rect, None)
    return None


# `_search` puts this in the rule slot of an indeterminate result when the
# list's fall-through action is unknown.
_DEFAULT = "default"
_WHY_DEFAULT = ("a packet no rule matches gets a default action this file "
                "does not state (PAN-OS intrazone/interzone defaults, or an "
                "iptables chain with no policy)")


def _family_ok(aces: List[ACE], net: _IPNet) -> bool:
    """Does the list carry any rule of `net`'s address family? A list with
    none says nothing about that family: an IPv4 interface ACL does not filter
    IPv6. ASA 9.x and PAN-OS `any` covers both and is read as both, so a
    list with such a rule carries rules of both families."""
    return any(a.src.version == net.version for a in aces)


def _slices(aces: List[ACE], probe: str, rect0, budget: _Budget,
            ticks: bool = False):
    """Every slice of `rect0` one first-match pass over `aces` decides, as
    (kind, sub, rule): kind "permit" | "deny" (rule None: the list's known
    default deny) | "indeterminate" (an imprecise rule, the list's unknown
    default (_DEFAULT), or the search budget (None)). With `ticks`, also
    ("tick", None, None) after every unit of budget spent, so a caller can
    interleave several searches fairly."""
    typed = probe in _ICMP_PROTOS
    stack = [(0, rect0)]
    while stack:
        i, rect = stack.pop()
        decided = False
        while i < len(aces):
            if not budget.spend():
                yield ("indeterminate", rect, None)
                decided = True
                break
            if ticks:
                yield ("tick", None, None)
            r = aces[i]
            i += 1
            if r.stateful or not _proto_matches(r.proto, probe):
                continue
            si, di = _intersect(rect[0], r.src), _intersect(rect[1], r.dst)
            if si is None or di is None:
                continue
            if r.imprecise:
                # Its ports may be the under-approximated part: the whole
                # address overlap is undecided; outside it, search on.
                yield ("indeterminate", (si, di, rect[2], rect[3], rect[4]), r)
                rest = ([(p, rect[1], rect[2], rect[3], rect[4])
                         for p in _net_minus(rect[0], r.src)]
                        + [(si, p, rect[2], rect[3], rect[4])
                           for p in _net_minus(rect[1], r.dst)])
            else:
                spi = _pr_intersect(rect[2], r.src_port)
                dpi = _pr_intersect(rect[3], r.dst_port)
                if spi is None or dpi is None:
                    continue
                iti = _it_intersect(rect[4], r.icmp_type) if typed else rect[4]
                if iti is None:
                    continue
                yield (r.action, (si, di, spi, dpi, iti), r)
                rest = _rect_minus(rect, r, typed)
            if not rest:
                decided = True
                break
            rect = rest[0]
            for piece in reversed(rest[1:]):
                stack.append((i, piece))
        if not decided:
            if aces and not aces[0].default_known:
                yield ("indeterminate", rect, _DEFAULT)
            else:
                yield ("deny", rect, None)


def _compose(chains, probe: str, rect):
    """A packet in `rect` that every chain permits: (hit, indet). hit is
    (sub, rule) with the first chain's permitting rule, or None; indet is the
    first undecided slice (sub, rule, chain name) met on the way, or None.

    Every slice a chain permits starts a search of the next chain at once,
    and all open searches advance in turn, one unit of the shared budget at
    a time: a cheap witness is never hidden behind an expensive search of
    another slice. A search the budget stops yields an undecided slice
    (rule None), never a silent miss."""
    from collections import deque
    budget = _Budget(_MAX_VISITS)
    indet = None
    queue = deque([(0, _slices(chains[0][1], probe, rect, budget, True), None)])
    while queue:
        k, gen, rule0 = queue.popleft()
        nxt = next(gen, None)
        if nxt is None:
            continue
        queue.append((k, gen, rule0))
        kind, sub, rule = nxt
        if kind in ("tick", "deny"):
            continue
        if kind == "indeterminate":
            if indet is None:
                indet = (sub, rule, chains[k][0])
            continue
        if k + 1 == len(chains):
            return (sub, rule0 or rule), indet
        queue.append((k + 1, _slices(chains[k + 1][1], probe, sub, budget, True),
                      rule0 or rule))
    return None, indet


def _path_chains(by_acl: Dict[str, List[ACE]], ingress, egress, version: int):
    """(definite, maybe): the first-match chains [(name, aces)] a packet from
    `ingress` to `egress` (interfaces, None when not placed) passes, split by
    whether they are known to be on its path. An ASA global list is consulted
    after the ingress interface's own list and before its implicit deny, so it
    is appended to that list (or stands alone when the interface has none)."""
    definite, maybe, glob, in_lists = [], [], [], False
    for name, acl_aces in by_acl.items():
        applied = acl_aces[0].applied
        in_lists = in_lists or has_ingress_list(applied, version)
        # A list bound both `in` and `out` (ASA, IOS) filters the packet once
        # per binding that applies: each direction is its own chain.
        for st, d, is_glob in bind_states(applied, ingress, egress, version):
            if is_glob and all(n != name for n, _ in glob):
                glob.append((name, acl_aces))
            if st == "applies":
                definite.append((name, acl_aces, d))
            elif st == "maybe":
                maybe.append((name, acl_aces, d))
    if not glob:
        return ([(n, a) for n, a, _ in definite], [(n, a) for n, a, _ in maybe])
    gname = "+".join(n for n, _ in glob)
    gaces = [a for _, ga in glob for a in ga]

    def with_glob(n, a):
        return (f"{n}+{gname}", list(a) + gaces)
    d_in = [(n, a) for n, a, d in definite if d == "in"]
    d_rest = [(n, a) for n, a, d in definite if d != "in"]
    m_in = [(n, a) for n, a, d in maybe if d == "in"]
    m_rest = [(n, a) for n, a, d in maybe if d != "in"]
    if d_in:
        return [with_glob(n, a) for n, a in d_in] + d_rest, m_rest
    if ingress is not None or not in_lists:
        # Placed ingress with no list of its own, or no interface lists at
        # all: the global list decides alone.
        return [(gname, gaces)] + d_rest, m_in + m_rest
    # Ingress not placed: the packet meets some interface list (or none)
    # before the global one; which one is not known.
    return d_rest, [with_glob(n, a) for n, a in m_in] + [(gname, gaces)] + m_rest


def _bound(by_acl: Dict[str, List[ACE]]) -> bool:
    return any(a[0].applied is not None for a in by_acl.values())


def _file_table(by_acl: Dict[str, List[ACE]]):
    for acl_aces in by_acl.values():
        if acl_aces[0].applied is not None:
            return table_of(acl_aces[0].applied)
    return None


def _policy_error(rule_id: str, msg: str, fix: str) -> Finding:
    return Finding(rule_id, "segmentation-error", "high", msg, "", fix=fix)


def _coerce_ports(raw) -> Optional[List[Optional[int]]]:
    """[445, "3389"] -> [445, 3389]; absent (None) or empty list -> [None]
    (= any port); anything unusable -> None (caller emits a segmentation-error).

    A SCALAR `0` (or `"0"`) is the literal port 0, NOT "no ports" — `if not raw`
    would misread it as absent and search the whole port space, reporting a
    witness OUTSIDE the asserted port-0 flow."""
    if raw is None or (isinstance(raw, (list, tuple)) and not raw):
        return [None]
    if not isinstance(raw, (list, tuple)):
        raw = [raw]
    out: List[Optional[int]] = []
    for p in raw:
        try:
            pi = int(p)
        except (TypeError, ValueError):
            return None
        if not 0 <= pi <= 65535:
            return None
        out.append(pi)
    return out


def policy_shape_errors(policy) -> List[str]:
    """Shape errors that make a policy file invalid input (exit 2 at every entry
    point), as plain messages; [] when the shape is usable. Values that are
    well-typed but wrong (an undefined zone name, a bad CIDR) are not shape
    errors: check_segmentation reports those as `segmentation-error`."""
    if not isinstance(policy, dict):
        return ["the policy must be a JSON object with 'zones' and "
                "'must_not_reach' / 'must_reach'"]
    errs: List[str] = []
    zones = policy.get("zones")
    if zones is not None and not isinstance(zones, dict):
        errs.append("'zones' must be an object of name -> [CIDR, ...]")
    for d in ("must_not_reach", "must_reach"):
        entries = policy.get(d)
        if entries is None:
            continue
        if not isinstance(entries, list):
            errs.append(f"'{d}' must be a list of assertion objects")
            continue
        for n, a in enumerate(entries, 1):
            if not isinstance(a, dict):
                continue           # reported per assertion by check_segmentation
            for key in ("src", "dst"):
                if key in a and not isinstance(a[key], str):
                    errs.append(f"{d}[{n}].{key} must be a zone name (a string), "
                                f"got {a[key]!r}")
            if "proto" in a and a["proto"] is not None \
                    and not isinstance(a["proto"], str):
                errs.append(f"{d}[{n}].proto must be a string, got {a['proto']!r}")
    return errs


def check_segmentation(aces: List[ACE], policy: dict) -> List[Finding]:
    findings: List[Finding] = []
    if not isinstance(policy, dict):
        return [_policy_error(
            "policy",
            "CANNOT EVALUATE: policy must be a JSON object with 'zones' and "
            "'must_not_reach'. No assertion was checked — no isolation is proven.",
            "fix the segmentation policy file")]
    # Entry points reject a malformed shape as invalid input (exit 2) before
    # calling here; a direct caller still gets an error, never a traceback.
    shape = [e for e in policy_shape_errors(policy) if not e.startswith("'zones'")]
    if shape:
        return [_policy_error(
            "policy", "CANNOT EVALUATE: invalid policy: " + "; ".join(shape)
            + ". No assertion was checked.", "fix the segmentation policy file")]

    # Inter-zone (transit) segmentation is decided ONLY by ACEs that govern
    # forwarded traffic — iptables INPUT/OUTPUT are host in/out hooks that never
    # see a transit packet and are flagged transit=False by the frontend (all
    # other vendors leave transit=True). Each ACL is an INDEPENDENT first-match
    # context (its own interface + direction): one ACL's catch-all deny must
    # never shadow a permit in a DIFFERENT ACL, so every context is searched on
    # its own and a violation in any one of them is a real leak.
    aces = [a for a in aces if a.transit]
    by_acl: Dict[str, List[ACE]] = {}
    for a in aces:
        by_acl.setdefault(a.acl, []).append(a)

    zones: Dict[str, List[_IPNet]] = {}
    bad_zones = set()
    zdef = policy.get("zones") or {}
    if not isinstance(zdef, dict):
        findings.append(_policy_error(
            "policy", "SEGMENTATION POLICY ERROR: 'zones' must be an object of "
            "name -> [CIDR, ...] — fail-closed: no assertion gets a PASS until "
            "the policy is fixed.", "fix the segmentation policy file"))
        zdef = {}
    for name, cidrs in zdef.items():
        if not isinstance(cidrs, (list, tuple)):
            cidrs = [cidrs]
        nets = []
        for c in cidrs:
            try:
                nets.append(_net(str(c)))
            except ValueError:
                findings.append(_policy_error(
                    "policy",
                    f"SEGMENTATION POLICY ERROR: zone '{name}': invalid CIDR "
                    f"'{c}' — fail-closed: assertions over this zone get no "
                    f"PASS until the policy is fixed.",
                    "fix the segmentation policy file"))
                bad_zones.add(name)
        zones[name] = nets

    # Both assertion directions share the SAME exact search; only the labeling
    # flips. must_not_reach: a permitted packet is a VIOLATION and "all denied"
    # is the PASS. must_reach (deployment/vendor connectivity prechecks, e.g.
    # "hosts must reach the proxy egress ranges"): a permitted packet is the
    # connectivity PROOF and "all denied" means the flow is BROKEN at the
    # filter layer. Indeterminate fails closed in both: it never upgrades to a
    # PASS and never to a connectivity OK.
    for direction, rel in (("must_not_reach", "must not reach"),
                           ("must_reach", "must reach")):
        for assertion in (policy.get(direction) or []):
            if not isinstance(assertion, dict):
                findings.append(_policy_error(
                    "policy", f"SEGMENTATION POLICY ERROR: {direction} entry is "
                    f"not an object: {assertion!r} — this assertion was NOT "
                    f"checked.", "fix the segmentation policy file"))
                continue
            sname, dname = assertion.get("src"), assertion.get("dst")
            proto = str(assertion.get("proto") or "ip").lower()
            if proto == "any":
                proto = "ip"
            arrow = "!->" if direction == "must_not_reach" else "->"
            label = f"{sname}{arrow}{dname}" + (f"/{proto}" if proto != "ip" else "")
            # Fail closed on an assertion that names a zone we can't resolve. A
            # null (omitted key) or misspelled/undefined src/dst would make the
            # witness search iterate over an EMPTY zone and silently emit a
            # confident verdict for a check that never ran.
            _defined = sorted(zones.keys())
            _unknown = [role for role, nm in (("src", sname), ("dst", dname))
                        if nm is None or nm not in zones]
            if _unknown:
                _detail = "; ".join(
                    (f"missing {role} zone" if (sname if role == "src" else dname) is None
                     else f"unknown {role} zone "
                          f"'{sname if role == 'src' else dname}'")
                    for role in _unknown)
                findings.append(_policy_error(
                    label,
                    f"CANNOT EVALUATE ({sname} {rel} {dname}): {_detail}. "
                    f"Defined zones: {', '.join(_defined) or '(none)'}. "
                    f"This assertion was NOT checked — nothing is proven.",
                    ("define the named zone(s) in policy 'zones', or fix the "
                     "typo so src/dst reference existing zones")))
                continue
            # Fail closed on a protocol we cannot resolve. This is the same
            # vacuous-confidence hole as an unknown zone, one field over: a
            # typo'd proto ("tpc") matches no specific-protocol rule, so the
            # isolation search finds no leak and reports
            #   PASS: CORP cannot reach PCI on tpc
            # — a policy typo certified as proven isolation. must_reach inverts
            # it into a phantom CONNECTIVITY BROKEN. Neither assertion ran.
            if proto not in _KNOWN_PROTO:
                findings.append(_policy_error(
                    label,
                    f"CANNOT EVALUATE ({sname} {rel} {dname}): unknown protocol "
                    f"'{proto}'. This assertion was NOT checked — nothing is "
                    f"proven. Known protocols: {', '.join(sorted(_KNOWN_PROTO))}.",
                    "use a known protocol name (or 'ip' for any protocol)"))
                continue
            ports = _coerce_ports(assertion.get("ports"))
            if ports is None:
                findings.append(_policy_error(
                    label,
                    f"SEGMENTATION POLICY ERROR: assertion {sname}->{dname}: "
                    f"'ports' must be integers in 0-65535 "
                    f"(got {assertion.get('ports')!r}) — this assertion was NOT "
                    f"checked.", "fix the segmentation policy file"))
                continue
            if not zones[sname] or not zones[dname]:
                # A defined-but-EMPTY zone would make the search space empty and
                # both directions vacuously confident — fail closed instead.
                empty = [z for z in (sname, dname) if not zones[z]]
                msg = (f"CANNOT EVALUATE ({sname} {rel} {dname}): zone "
                       f"{' and '.join(empty)} has no (valid) CIDRs. This "
                       f"assertion was NOT checked.")
                if any(z in bad_zones for z in empty):
                    findings.append(_policy_error(
                        label, msg, "give the zone at least one CIDR"))
                else:
                    # An empty zone leaves no packet to search: neither a
                    # violation nor a pass, so UNKNOWN (never vacuous).
                    findings.append(Finding(
                        label, ("connectivity-indeterminate"
                                if direction == "must_reach"
                                else "segmentation-indeterminate"),
                        "medium", msg, "", fix="give the zone at least one CIDR"))
                continue

            # Portless assertions cover EVERY port, so say "on tcp" (any port),
            # not the abstract "on tcp/[None]".
            scope = ""
            if proto != "ip":
                scope = f" on {proto}" + ("" if ports == [None] else f"/{ports}")

            if direction == "must_reach":
                if sname in bad_zones or dname in bad_zones:
                    findings.append(_policy_error(
                        label,
                        f"SEGMENTATION POLICY ERROR: assertion {sname}->"
                        f"{dname}: zone definition has invalid CIDR(s), the "
                        f"assertion cannot be certified.",
                        "fix the segmentation policy file"))
                    continue
                res = _prove_reach(aces, by_acl, zones[sname], zones[dname],
                                   proto, ports)
                kind, info = res
                if kind == "ok":
                    # Fail-closed stopgap: a must_reach the rule search finds
                    # open is reported UNKNOWN, never as proven connectivity.
                    # An UNKNOWN carries no witness and no claim that the
                    # flow is permitted.
                    findings.append(Finding(
                        label, allclear.emit(allclear.REACH_OK), "info",
                        f"UNKNOWN ({sname} must reach {dname}{scope}): the "
                        f"rule search found no drop of this flow, but "
                        f"connectivity is not certified: {STOPGAP_MESSAGE}.",
                        "",
                        verdict=allclear.emit(allclear.PASS), reasons=stopgap_reasons()))
                elif kind == "indeterminate":
                    rule, acl_name, why = info
                    if why:
                        findings.append(Finding(
                            label if rule is None else f"{rule.acl}:{rule.seq}",
                            "connectivity-indeterminate", "medium",
                            f"Cannot prove {sname} is able to reach {dname}, nor "
                            f"that it is cut off — {why}; review manually.",
                            "" if rule is None else rule.raw,
                            fix="check where this flow is filtered on the device"))
                    elif rule is not None:
                        findings.append(Finding(
                            f"{rule.acl}:{rule.seq}",
                            "connectivity-indeterminate", "medium",
                            f"Cannot prove {sname} is able to reach {dname} — "
                            f"rule {rule.seq} uses an unmodeled form "
                            f"(e.g. neq, a complex mask, or a field named in "
                            f"the parse notes); review manually.",
                            rule.raw,
                            fix="rewrite the rule with explicit ports/masks",
                            line=rule.line))
                    else:
                        findings.append(Finding(
                            acl_name, "connectivity-indeterminate", "medium",
                            f"Cannot prove {sname} is able to reach {dname} — "
                            f"the {acl_name} ruleset is too complex to search "
                            f"exhaustively; review manually.",
                            "", fix="simplify the ruleset or split the assertion"))
                else:   # broken
                    hsrc, hdst, hport, hprobe = info
                    psfx = f":{hport}" if hport is not None else ""
                    findings.append(Finding(
                        label, "connectivity-broken", "high",
                        f"CONNECTIVITY BROKEN ({sname} must reach {dname}"
                        f"{scope}): no ruleset permits {hsrc} -> {hdst}"
                        f"{psfx} ({hprobe}) — this part of the deployment "
                        f"flow is dropped at the filter layer.",
                        "",
                        fix=f"permit {hsrc} -> {hdst}{psfx} in the ruleset "
                            f"governing this path",
                        claim={"direction": direction, "src": sname,
                               "dst": dname, "proto": proto,
                               "ports": assertion.get("ports")}))
                continue

            permit_hit, indet = _probe_space(aces, by_acl, zones[sname],
                                             zones[dname], proto, ports)

            if permit_hit:
                sub, rule, probe, port = permit_hit[:4]
                fix_nets = permit_hit[4] if len(permit_hit) > 4 else sub[:2]
                # The witness must be a REAL packet, concrete in every
                # dimension the proved sub-rectangle constrains (dst port for a
                # portless ported assertion, source port, ICMP type).
                wit = _witness_str(sub, probe, port)
                _line_part = f" (line {rule.line})" if rule.line else ""
                # Paste-ready fix: the actual intersecting CIDRs
                # (engine-proven, sub ⊆ zone ∩ rule), scoped to the ASSERTED
                # ports — a portless assertion forbids EVERY port, so the
                # deny must be portless too.
                _port_part = f" port {port}" if port is not None else ""
                findings.append(Finding(
                    f"{rule.acl}:{rule.seq}", "segmentation-violation",
                    "critical",
                    f"SEGMENTATION VIOLATION ({sname} must not reach "
                    f"{dname}): the ACL PERMITS {wit} via rule {rule.seq}.",
                    rule.raw,
                    fix=(f"deny {fix_nets[0]} -> {fix_nets[1]}{_port_part} "
                         f"before rule {rule.seq}{_line_part}"),
                    witness=wit,
                    line=rule.line,
                    claim={"direction": direction, "src": sname, "dst": dname,
                           "proto": proto, "ports": assertion.get("ports")}))
                continue
            if indet:
                sub, rule, acl_name, why = indet
                if why:
                    findings.append(Finding(
                        label, "segmentation-indeterminate", "medium",
                        f"Cannot prove {sname} is isolated from {dname}, nor "
                        f"that it is not — {why}; review manually.", "",
                        fix="check where this flow is filtered on the device"))
                elif rule is not None:
                    findings.append(Finding(
                        f"{rule.acl}:{rule.seq}",
                        "segmentation-indeterminate", "medium",
                        f"Cannot prove {sname} is isolated from {dname} — "
                        f"rule {rule.seq} uses an unmodeled form "
                        f"(e.g. neq, a complex mask, or a field named in "
                        f"the parse notes); review manually.",
                        rule.raw,
                        fix="rewrite the rule with explicit ports/masks",
                        line=rule.line))
                else:
                    findings.append(Finding(
                        acl_name, "segmentation-indeterminate", "medium",
                        f"Cannot prove {sname} is isolated from {dname} — the "
                        f"{acl_name} ruleset is too complex to search "
                        f"exhaustively; review manually.",
                        "", fix="simplify the ruleset or split the assertion"))
                continue
            if sname in bad_zones or dname in bad_zones:
                # Part of the zone definition was dropped as invalid — a
                # verdict over the remaining subnets would be a false one.
                findings.append(_policy_error(
                    label,
                    f"SEGMENTATION POLICY ERROR: assertion {sname}->{dname}: "
                    f"zone definition has invalid CIDR(s), the assertion "
                    f"cannot be certified.",
                    "fix the segmentation policy file"))
                continue
            # Fail-closed stopgap: no permitted witness was found, but that
            # is reported UNKNOWN, never as proven isolation.
            findings.append(Finding(
                label, allclear.emit(allclear.SEG_OK), "info",
                f"UNKNOWN ({sname} must not reach {dname}{scope}): no parsed "
                f"rule permits a witness flow, but isolation is not "
                f"certified: {STOPGAP_MESSAGE}.", "",
                fix="", verdict=allclear.emit(allclear.PASS), reasons=stopgap_reasons()))
    return findings


def _probe_space(aces: List[ACE], by_acl: Dict[str, List[ACE]],
                 sa_nets: List[_IPNet], db_nets: List[_IPNet],
                 proto: str, ports: List[Optional[int]]):
    """Search every (zone-net pair x port x probe proto x ACL context) for a
    permitted packet in the asserted flow space. Returns (permit_hit, indet):
    permit_hit = (sub_rect, rule, probe, port) for the first provably
    permitted packet, indet = (sub_rect, rule_or_None, acl_name) for the first
    undecidable slice. Shared by both assertion directions — a permit is the
    must_not_reach VIOLATION and the must_reach PROOF.

    A wildcard assertion is checked per concrete protocol — a tcp-only deny
    does not block the udp/icmp space — plus the "ip" probe for protocols only
    wildcard rules match. The "ip" probe goes FIRST: when a `permit ip` rule
    decides the boundary, the strongest witness is the any-protocol one. A
    port-constrained wildcard assertion is about ported protocols."""
    if proto not in _WILDCARD_PROTO:
        probes = [proto]
    else:
        probes = ["ip"] + sorted({a.proto for a in aces
                                  if a.proto not in _WILDCARD_PROTO})
        if ports != [None]:
            probes = [p for p in probes if p in _PORTED] or ["tcp", "udp"]

    indet = None
    bound = _bound(by_acl)
    table = _file_table(by_acl)
    for sa in sa_nets:
        for db in db_nets:
            if sa.version != db.version:
                continue          # no packet has an IPv4 source and IPv6 destination
            for port in ports:
                for probe in probes:
                    dpr = (PortRange(port, port)
                           if port is not None and probe in _PORTED
                           else ANY_PORTS)
                    if not bound:
                        # A bare ruleset: each list is its own context.
                        rect = (sa, db, ANY_PORTS, dpr, _IT_ANY)
                        for acl_name, acl_aces in by_acl.items():
                            res = _search(acl_aces, 0, probe, rect,
                                          _Budget(_MAX_VISITS))
                            if res is None:
                                continue
                            kind, sub, rule = res
                            if kind == "permit":
                                return (sub, rule, probe, port), indet
                            if indet is None:
                                indet = _indet(sub, rule, acl_name)
                        continue
                    hit, ind = _probe_bound(by_acl, table, sa, db, dpr, probe, port)
                    if hit:
                        return hit, indet
                    indet = indet or ind
    return None, indet


def _probe_bound(by_acl, table, sa, db, dpr, probe, port):
    """Isolation search where bindings are known: per placed piece of the
    source and destination, a leak is definite only when at least one list
    known to be on the path permits the packet and every list that is or
    may be on it permits the same packet. (hit, indet) as _probe_space."""
    indet = None
    for sp, ing in pieces(sa, table):
        for dp, egr in pieces(db, table):
            definite, maybe = _path_chains(by_acl, ing, egr, sa.version)
            rect = (sp, dp, ANY_PORTS, dpr, _IT_ANY)
            if not definite:
                if maybe and indet is None:
                    hit, ind = _compose(maybe, probe, rect)
                    if hit:
                        names = ", ".join(n for n, _ in maybe)
                        indet = (hit[0], None, maybe[0][0], (
                            f"list {names} permits "
                            f"{_witness_str(hit[0], probe, port)}, but the file "
                            f"does not show that it filters this packet's path"))
                    elif ind:
                        indet = _indet(*ind)
                continue
            hit, ind = _compose(definite + maybe, probe, rect)
            if hit:
                # The witness is from the placed piece; the suggested deny
                # covers what the permitting rule opens across the zones.
                rule = hit[1]
                fix = (_intersect(sa, rule.src) or hit[0][0],
                       _intersect(db, rule.dst) or hit[0][1])
                return (hit[0], rule, probe, port, fix), indet
            if maybe and indet is None:
                hd, _ = _compose(definite, probe, rect)
                if hd:
                    names = ", ".join(n for n, _ in maybe)
                    indet = (hd[0], None, definite[0][0], (
                        f"{_witness_str(hd[0], probe, port)} is permitted by "
                        f"the lists on its path, but {names}, which may filter "
                        f"the same path, does not permit it"))
            if ind and indet is None:
                indet = _indet(*ind)
    return None, indet


def _indet(sub, rule, acl_name):
    """(sub, rule_or_None, acl_name, why_or_None) for an undecided slice."""
    if rule == _DEFAULT:
        return (sub, None, acl_name, f"in list {acl_name}, {_WHY_DEFAULT}")
    return (sub, rule, acl_name, None)


def _reach_probes(aces: List[ACE], proto: str, ports: List[Optional[int]]):
    """Concrete probe protocols for a must_reach assertion. Unlike the isolation
    direction, a wildcard (`ip`) connectivity requirement is a claim about the
    any-protocol space, so the single "ip" probe is exactly right — enumerating
    concrete protocols would demand each be independently reachable, which is
    stricter than the assertion. A specific proto probes itself."""
    if proto in _WILDCARD_PROTO:
        return ["ip"]
    return [proto]


def _prove_reach(aces: List[ACE], by_acl: Dict[str, List[ACE]],
                 sa_nets: List[_IPNet], db_nets: List[_IPNet],
                 proto: str, ports: List[Optional[int]]):
    """EXHAUSTIVELY prove a must_reach flow. Returns:
      ("ok",            (rule, witness-string))
      ("indeterminate", (rule_or_None, acl_name, why_or_None))
      ("broken",        (hole_src, hole_dst, hole_port, probe))

    A bare ruleset (no binding information): connectivity-ok requires that
    some context permits the ENTIRE flow space (every src-subnet x dst-subnet
    x port) with no denied hole; preference ok > indeterminate > broken, as
    each list is its own context. A file with bindings: the lists that may be
    on the path compose, so a hole in a list known to apply (binding.py) is a
    definite break, a hole in one that only may apply is undecided, and the
    flow is open only if every such list permits all of it.

    Never broken without a list that decides the hole: no transit list at all,
    no list bound where it governs the flow, zones with no address family in
    common, or a list with no rule of the flow's family are all undecided."""
    probes = _reach_probes(aces, proto, ports)
    combos = [(sa, db, port, probe) for sa in sa_nets for db in db_nets
              for port in ports for probe in probes]
    pairs = [c for c in combos if c[0].version == c[1].version]
    if not pairs:
        return ("indeterminate", (None, "policy", "the two zones have no "
                                  "address family in common, so no packet "
                                  "matches this flow"))
    if not by_acl:
        return ("indeterminate", (None, "config", "no rule that filters "
                                  "forwarded traffic was read from this file"))
    bound = any(a[0].applied is not None for a in by_acl.values())
    best_indet = None       # (rule_or_None, acl_name, why)
    first_hole = None       # (src, dst, port, probe)
    witness = None          # from any clean combo, for the ok message

    def search(acl_name, acl_aces, sa, db, port, probe):
        """None (all permitted) | ("hole", info) | ("indet", info)."""
        nonlocal witness
        dpr = (PortRange(port, port)
               if port is not None and probe in _PORTED else ANY_PORTS)
        rect = (sa, db, ANY_PORTS, dpr, _IT_ANY)
        res = _search(acl_aces, 0, probe, rect, _Budget(_MAX_VISITS), want="deny")
        if res is None:
            if witness is None:
                p = _search(acl_aces, 0, probe, rect, _Budget(_MAX_VISITS))
                if p and p[0] == "permit":
                    witness = (p[2], _witness_str(p[1], probe, port))
            return None
        kind, sub, rule = res
        if kind == "indeterminate":
            return ("indet", _indet(sub, rule, acl_name)[1:])
        if not _family_ok(acl_aces, sa):
            return ("indet", (None, acl_name, (
                f"list {acl_name} has no IPv{sa.version} rule, and how it "
                f"treats IPv{sa.version} traffic is not modelled")))
        return ("hole", (_witness_host(sub[0]), _witness_host(sub[1]), port, probe))

    if not bound:
        for acl_name, acl_aces in by_acl.items():
            ctx_hole = ctx_indet = None
            for sa, db, port, probe in pairs:
                r = search(acl_name, acl_aces, sa, db, port, probe)
                if r is None:
                    continue
                if r[0] == "indet":
                    ctx_indet = ctx_indet or r[1]
                    continue
                ctx_hole = r[1]
                break
            if ctx_hole is None and ctx_indet is None and witness is not None:
                return ("ok", witness)
            best_indet = best_indet or ctx_indet
            first_hole = first_hole or ctx_hole
        if best_indet is not None or first_hole is None:
            return ("indeterminate", best_indet or (None, "config", (
                "no list in this file decides this flow")))
        return ("broken", first_hole)

    table = _file_table(by_acl)
    for sa, db, port, probe in pairs:
        for sp, ing in pieces(sa, table):
            for dp, egr in pieces(db, table):
                definite, maybe = _path_chains(by_acl, ing, egr, sa.version)
                if not definite and not maybe:
                    best_indet = best_indet or (None, "config", (
                        f"no list in this file is bound where it filters "
                        f"{_witness_host(sp)} -> {_witness_host(dp)}"))
                    continue
                for acl_name, acl_aces in definite:
                    r = search(acl_name, acl_aces, sp, dp, port, probe)
                    if r is None:
                        continue
                    if r[0] == "hole":
                        first_hole = first_hole or r[1]
                    else:
                        best_indet = best_indet or r[1]
                for acl_name, acl_aces in maybe:
                    r = search(acl_name, acl_aces, sp, dp, port, probe)
                    if r is None:
                        continue
                    if r[0] == "hole":
                        best_indet = best_indet or (None, acl_name, (
                            f"list {acl_name} drops part of the flow but may "
                            f"not be on its path"))
                    else:
                        best_indet = best_indet or r[1]
                if not definite:
                    best_indet = best_indet or (None, maybe[0][0], (
                        f"no list is known to filter {_witness_host(sp)} -> "
                        f"{_witness_host(dp)}, so whether it passes is not "
                        f"decided by this file"))
    if first_hole is not None:
        return ("broken", first_hole)
    if best_indet is not None:
        return ("indeterminate", best_indet)
    if witness is not None:
        return ("ok", witness)
    return ("indeterminate", (None, "config", "no list in this file decides "
                              "this flow"))
