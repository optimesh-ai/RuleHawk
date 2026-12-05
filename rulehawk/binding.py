"""Where a filter list applies: interface bindings read from the config text.

A policy finding is a statement about one packet. It is only definite when
the list that decides it filters that packet on the device: bound to an
interface, in the direction the packet crosses it, as a packet filter (not as
a vty `access-class`, an SNMP or NAT selector, or a route-map match). This
module reads those facts for the Cisco-style (IOS, ASA, NX-OS, EOS) and Junos
frontends and records them on every ACE (`ACE.applied`); segcheck then asks
`path_state` whether a list applies to a given source and destination.

A file with no interface, binding or role statement at all (a bare ruleset)
is left alone (`applied` None): the user audits the list as the filter of the
path, as before. Any other file is read as a whole configuration: a list
bound nowhere, or only in a non-filter role, filters no forwarded packet.

Placement uses only the file's own connected subnets. A packet whose source
lies in exactly one interface's subnet enters there; whose destination lies
in exactly one, leaves there. A binding that this contradicts does not apply;
one it confirms applies; anything else (no address, a routed zone) "maybe"
applies, which segcheck treats as "could be on the path" in both directions.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, Optional, Set, Tuple

_Bind = Tuple[str, str, str]            # (interface, direction, family)
# family: "4" or "6" when the binding statement filters one address family
# only (IOS `ip access-group` / `ipv6 traffic-filter`, Junos `family inet` /
# `family inet6`), "" when it filters both (an ASA unified access-group) or
# the reader cannot tell.

_ROLE_RE = [
    # (regex on a stripped line, role) — the list name is group 1.
    (re.compile(r"(?i)^(?:ipv6\s+)?access-class\s+(\S+)"), "vty access-class"),
    (re.compile(r"(?i)^ip\s+nat\b.*\blist\s+(\S+)"), "NAT"),
    (re.compile(r"(?i)^distribute-list\s+(\S+)"), "routing"),
    (re.compile(r"(?i)^ntp\s+access-group\s+\S+\s+(\S+)"), "NTP"),
    (re.compile(r"(?i)^ip\s+http\s+access-class\s+(\S+)"), "HTTP server"),
    (re.compile(r"(?i)^match\s+address\s+(\S+)"), "crypto map"),
    (re.compile(r"(?i)^capture\s+\S+.*\baccess-list\s+(\S+)"), "capture"),
]
_IF_ACG = re.compile(
    r"(?i)^(ip|ipv4|ipv6)\s+(?:port\s+)?(?:access-group|traffic-filter)\s+(\S+)"
    r"\s+(in|out|ingress|egress)\b")
_ASA_ACG = re.compile(r"(?i)^access-group\s+(\S+)\s+(?:(in|out)\s+interface\s+(\S+)|"
                      r"(global))")
_MATCH = re.compile(r"(?i)^match\s+(?:ip\s+address|access-group\s+name|access-list)"
                    r"\s+(.+)$")
_REF_WORDS = {"access-list", "access-group", "access-class", "list", "address",
              "traffic-filter", "filter", "acl", "access"}


def _net(a: str, m: Optional[str] = None):
    try:
        if m is not None:
            return ipaddress.ip_interface(f"{a}/{m}").network
        return ipaddress.ip_interface(a).network
    except ValueError:
        return None


def ios_bindings(text: str, names: Set[str]):
    """(binds, roles, ifaces) for a Cisco-style config, or None for a bare
    ruleset. binds: list -> [(iface, dir)]; roles: list -> {role}; ifaces:
    iface -> [net]. ASA access-groups name the `nameif`, which maps to its
    interface's addresses."""
    binds: Dict[str, List[_Bind]] = {}
    roles: Dict[str, Set[str]] = {}
    ifaces: Dict[str, list] = {}
    alias: Dict[str, str] = {}
    seen = False
    block = ""                       # the current top-level block header
    cur_if = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        top = raw[:1] not in (" ", "\t")
        if top:
            block = line.lower()
            cur_if = None
            m = re.match(r"(?i)^interface\s+(\S+)", line)
            if m:
                cur_if = m.group(1)
                ifaces.setdefault(cur_if, [])
                seen = True
                continue
        low = line.lower()
        if low.startswith(("access-list ", "ip access-list ", "ipv6 access-list ",
                           "ipv4 access-list ")) or (not top and block.startswith(
                               ("ip access-list", "ipv6 access-list",
                                "ipv4 access-list", "object"))):
            continue                 # a list definition or its entries
        if cur_if is not None and not top:
            m = re.match(r"(?i)^ip\s+address\s+(\S+)(?:\s+(\d+\.\d+\.\d+\.\d+))?", line)
            if m:
                n = _net(m.group(1), m.group(2))
                if n is not None:
                    ifaces[cur_if].append(n)
                continue
            m = re.match(r"(?i)^ipv6\s+address\s+(\S+/\d+)", line)
            if m:
                n = _net(m.group(1))
                if n is not None:
                    ifaces[cur_if].append(n)
                continue
            m = re.match(r"(?i)^nameif\s+(\S+)", line)
            if m:
                alias[m.group(1)] = cur_if
                continue
            m = _IF_ACG.match(line)
            if m:
                d = {"ingress": "in", "egress": "out"}.get(m.group(3).lower(),
                                                           m.group(3).lower())
                fam = "6" if m.group(1).lower() == "ipv6" else "4"
                binds.setdefault(m.group(2), []).append((cur_if, d, fam))
                seen = True
                continue
        m = _ASA_ACG.match(line)
        if m:
            d = "global" if m.group(4) else m.group(2).lower()
            binds.setdefault(m.group(1), []).append((m.group(3) or "*", d, ""))
            seen = True
            continue
        m = _MATCH.match(line)
        if m:
            role = None
            if block.startswith("route-map"):
                role = "route-map"
            elif block.startswith("class-map") and " inspect " not in f" {block} ":
                role = "class-map"
            for nm in m.group(1).split():
                if nm in names:
                    seen = True
                    if role:
                        roles.setdefault(nm, set()).add(role)
                    else:            # VACL, inspect class: a filter we cannot place
                        binds.setdefault(nm, []).append(("?", "any", ""))
            continue
        hit = False
        for rx, role in _ROLE_RE:
            m = rx.match(line)
            if m and m.group(1) in names:
                roles.setdefault(m.group(1), set()).add(role)
                seen = hit = True
                break
        if hit:
            continue
        toks = line.split()
        if toks and toks[0].lower() == "snmp-server":
            for t in toks[1:]:
                if t in names:
                    roles.setdefault(t, set()).add("SNMP")
                    seen = True
            continue
        # Any other reference to a list: somewhere it may filter traffic.
        for k in range(1, len(toks)):
            if toks[k] in names and toks[k - 1].lower() in _REF_WORDS:
                binds.setdefault(toks[k], []).append(("?", "any", ""))
                seen = True
    if not seen:
        return None
    for nm, bl in binds.items():
        binds[nm] = [(alias.get(i, i), d, f) for i, d, f in bl]
    return binds, roles, ifaces


def _junos_flat(text: str):
    """Every Junos statement as one flat token list (brace or set form)."""
    from .parse_junos import _tokenize
    if re.search(r"(?m)^\s*set\s", text):
        for ln in text.splitlines():
            t = ln.split()
            if t[:1] == ["set"]:
                yield [x for x in t[1:] if x not in ("[", "]")]
        return
    stack: List[List[str]] = []
    cur: List[str] = []
    for t in _tokenize(text):
        if t == "{":
            stack.append(cur)
            cur = []
        elif t == "}":
            if stack:
                stack.pop()
            cur = []
        elif t == ";":
            yield [x for hdr in stack for x in hdr] + [x for x in cur
                                                       if x not in ("[", "]")]
            cur = []
        else:
            cur.append(t)


def junos_bindings(text: str, names: Set[str]):
    """(binds, roles, ifaces) for a Junos config, or None when it carries no
    `interfaces` statement. A filter on lo0 guards the routing engine, not
    forwarded traffic; any other reference outside `firewall` is a place the
    filter may apply that this reader does not place ("any")."""
    binds: Dict[str, List[_Bind]] = {}
    roles: Dict[str, Set[str]] = {}
    ifaces: Dict[str, list] = {}
    seen = False
    for flat in _junos_flat(text):
        if flat[:1] == ["logical-systems"] and len(flat) > 2:
            flat = flat[2:]
        if "inactive:" in flat:
            # The statement (or a block above it) is deactivated: it is not
            # in force on the device, so it binds and addresses nothing.
            if flat[:1] == ["interfaces"]:
                seen = True
            continue
        if flat[:1] == ["interfaces"] and len(flat) >= 3:
            seen = True
            ifn, rest = flat[1], flat[2:]
            unit = "0"
            if rest[:1] == ["unit"] and len(rest) >= 2:
                unit, rest = rest[1], rest[2:]
            if rest[:1] != ["family"] or len(rest) < 3:
                continue
            fam = {"inet": "4", "inet6": "6"}.get(rest[1], "")
            key, rest = f"{ifn}.{unit}", rest[2:]
            ifaces.setdefault(key, [])
            if rest[0] == "address" and len(rest) >= 2:
                n = _net(rest[1])
                if n is not None:
                    ifaces[key].append(n)
            elif rest[0] == "filter" and len(rest) >= 3:
                # An input-list / output-list reads its filters one after
                # another (an accept or discard in one ends it), so no one
                # filter of it decides alone: each may apply ("any").
                d = {"input": "in", "output": "out", "input-list": "any",
                     "output-list": "any"}.get(rest[1])
                for nm in rest[2:]:
                    if nm not in names or d is None:
                        continue
                    if ifn.startswith("lo"):
                        roles.setdefault(nm, set()).add("routing-engine (lo0)")
                    else:
                        binds.setdefault(nm, []).append((key, d, fam))
            continue
        if flat[:1] in (["firewall"], ["policy-options"]):
            continue
        if flat[:1] == ["apply-groups"]:
            seen = True
            for nm in names:          # inherited config may bind any filter
                binds.setdefault(nm, []).append(("?", "any", ""))
            continue
        for t in flat:
            if t in names:
                binds.setdefault(t, []).append(("?", "any", ""))
    return (binds, roles, ifaces) if seen else None


def apply(aces, info, notes: List[str]):
    """Record `info` (from ios_bindings / junos_bindings) on every ACE and add
    one note per list that filters no forwarded packet in this file."""
    import dataclasses
    if info is None:
        return aces
    binds, roles, ifaces = info
    table = tuple((k, tuple(v)) for k, v in sorted(ifaces.items()))
    out, said = [], set()
    for a in aces:
        b = tuple(dict.fromkeys(binds.get(a.acl, [])))
        if not b and a.acl not in said:
            said.add(a.acl)
            why = (f"used only as {', '.join(sorted(roles[a.acl]))}"
                   if a.acl in roles else "not bound to any interface")
            notes.append(f"list {a.acl} filters no forwarded traffic in this "
                         f"config ({why}): audited for hygiene, not used for "
                         f"policy checks")
        out.append(dataclasses.replace(a, applied=(b, table)))
    return out


def _where(net, table) -> Optional[str]:
    """The one interface whose subnet holds `net`, else None."""
    hits = [name for name, nets in table
            if any(n.version == net.version and net.subnet_of(n) for n in nets)]
    return hits[0] if len(hits) == 1 else None


def pieces(net, table) -> List[Tuple[object, Optional[str]]]:
    """Split `net` by the file's connected subnets: [(piece, interface or
    None)]. A piece inside exactly one interface subnet is placed there; the
    rest of `net` (routed address space, or subnets that overlap each other)
    is unplaced (None)."""
    if table is None:
        return [(net, None)]
    cands = []
    for _, nets in table:
        for n in nets:
            if n.version == net.version and n.overlaps(net):
                c = net if net.subnet_of(n) else n
                if c not in cands:
                    cands.append(c)
    placed, loose = [], []
    for c in cands:
        if any(o is not c and o.overlaps(c) for o in cands):
            loose.append(c)
        else:
            placed.append((c, _where(c, table)))
    rest = [net]
    for c in cands:
        nxt = []
        for r in rest:
            if r.subnet_of(c):
                continue
            if c.subnet_of(r):
                nxt.extend(r.address_exclude(c))
            else:
                nxt.append(r)
        rest = nxt
    unplaced = list(ipaddress.collapse_addresses(loose)) + rest
    return placed + [(u, None) for u in unplaced]


def table_of(applied):
    """The interface table recorded with a list's bindings (None if bare)."""
    return None if applied is None else applied[1]


def bind_state(applied, ingress: Optional[str], egress: Optional[str],
               version: int) -> Tuple[str, str, bool]:
    """(state, direction, is_global) for a list with `applied`, on a packet of
    IP `version` that enters on `ingress` and leaves on `egress` (None: not
    placed by the file). state "applies" | "maybe" | "no"; direction "in" |
    "out" | "any" of the binding behind that state. A binding of the other
    address family does not filter the packet. An ASA `global` binding is
    reported apart (is_global): it is consulted after the ingress interface's
    own list, before its implicit deny."""
    if applied is None:
        return "applies", "any", False
    binds, table = applied
    best, bdir, glob = "no", "any", False
    # A packet the file does not place still crosses one of its interfaces:
    # a list bound in one direction on EVERY interface the file shows filters
    # it in that direction.
    names = {n for n, _ in table} | {i for i, d, _ in binds
                                     if i not in ("?", "*") and d in ("in", "out")}
    for d in ("in", "out"):
        if (ingress if d == "in" else egress) is None and names and names <= {
                i for i, dd, fam in binds
                if dd == d and (not fam or fam == str(version))}:
            return "applies", d, any(dd == "global" for _, dd, _ in binds)
    for iface, d, fam in binds:
        if fam and fam != str(version):
            continue
        if d == "global":
            glob = True
            continue
        if d == "any":
            if best == "no":
                best, bdir = "maybe", "any"
            continue
        here, there = (ingress, egress) if d == "in" else (egress, ingress)
        if here is not None:
            if here == iface:
                return "applies", d, glob
            continue
        if there is not None and there == iface:
            continue                  # bound on the far end, other direction
        if best == "no":
            best, bdir = "maybe", d
    return best, bdir, glob


def bind_states(applied, ingress: Optional[str], egress: Optional[str],
                version: int) -> List[Tuple[str, str, bool]]:
    """bind_state per direction: a list bound both `in` (on one interface)
    and `out` (on another) can filter the same packet twice, and an `out`
    miss is a deny even when the `in` pass hands the packet to a global
    list. One (state, direction, is_global) per direction the list is bound
    in; a list bound in one direction only gives bind_state's one answer."""
    if applied is None:
        return [bind_state(applied, ingress, egress, version)]
    binds, table = applied
    dirs = {d for _, d, _ in binds if d in ("in", "out")}
    if len(dirs) < 2:
        return [bind_state(applied, ingress, egress, version)]
    out = []
    for want in ("in", "out"):
        sub = [b for b in binds if b[1] == want or b[1] not in ("in", "out")]
        st = bind_state((sub, table), ingress, egress, version)
        if st[0] != "no" and st not in out:
            out.append(st)
    return out or [bind_state(applied, ingress, egress, version)]


def has_ingress_list(applied, version: int) -> bool:
    """Does the list carry an interface `in` binding of this family?"""
    return applied is not None and any(
        d == "in" and (not fam or fam == str(version))
        for _, d, fam in applied[0])


def path_state(applied, src, dst) -> str:
    """"applies" | "maybe" | "no": does a list with `applied` filter packets
    from `src` to `dst`? None (bare ruleset) applies, as before."""
    if applied is None:
        return "applies"
    table = applied[1]
    st, _, glob = bind_state(applied, _where(src, table), _where(dst, table),
                             src.version)
    return "applies" if glob else st
