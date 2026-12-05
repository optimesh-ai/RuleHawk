"""Rule-space analysis: the product's core value.

Per ACL (entries in match order):
  * SHADOWED / DEAD       — a rule an earlier EXACT rule fully covers, so it can
                            never match. Split by intent:
       - intent-inversion-permit-dead (earlier deny kills a later permit) ->
         silent CONNECTIVITY loss (high).
       - intent-inversion-deny-dead   (earlier permit kills a later deny)  ->
         silent SECURITY hole (critical).
       - redundant                    (same action) -> safe to delete (low).
  * OVERLY-PERMISSIVE     — permit ip any any (critical) and broad any (high).
  * DANGEROUS-EXPOSURE    — a permit exposing a sensitive service to `any` src.
  * SOURCE-PORT-TRUST     — a permit gated ONLY by the attacker-controlled
                            SOURCE port (e.g. `permit tcp any eq 53 any`): the
                            pre-`established` return-traffic anti-pattern.
Only EXACT earlier rules can prove a later rule dead (see model.covers): an
`imprecise` (neq / bad mask) or `stateful` (established) rule never covers,
so we never recommend deleting a load-bearing rule.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Dict, List, Optional, Tuple

from .allclear import STOPGAP_MESSAGE  # the one copy of the reason text
from .model import (ACE, _PORTED, _WILDCARD_PROTO, _compatible_coverer, covered_dimensions,
                    covers, _union_covers)

# Max compatible earlier rules considered when testing cumulative coverage. Beyond
# this we under-report (stay fast/sound) rather than risk slowdown — documented.
_UNION_K = 64

_SEV_WEIGHT = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}


def _line_sfx(line: int) -> str:
    """Return ' (line N)' when line is non-zero, else empty string.

    Used to annotate fix strings with source-file line numbers so a network
    engineer can jump directly to the offending rule.  Never emits '(line 0)'
    — line=0 means unknown, not line zero.
    """
    return f" (line {line})" if line else ""

# Sensitive services that should not be reachable from `any`. SSH is separated:
# bastion/management SSH-from-any is common, so it's MEDIUM, not HIGH like telnet.
_DANGEROUS_PORTS = {
    21: "ftp", 23: "telnet", 135: "msrpc", 137: "netbios", 138: "netbios",
    139: "netbios", 445: "smb", 512: "rexec", 513: "rlogin", 514: "rsh",
    1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp", 5432: "postgres",
    5601: "kibana", 5900: "vnc", 5985: "winrm", 5986: "winrm-https",
    6379: "redis", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
    2049: "nfs", 2375: "docker", 2379: "etcd", 389: "ldap",
}
_SSH_PORT = 22  # reported at MEDIUM

# --------------------------------------------------------------------------- #
# Fail-closed stopgap (0.4.1). RuleHawk could print PASS on configurations it
# could not fully read or model, so until the full fail-closed release proves a
# pass, no surface emits PASS or VERIFIED: every would-be pass is UNKNOWN with
# this reason. FAIL is unchanged. Exit codes: 1 FAIL, 2 parse failure or
# invalid input, 3 UNKNOWN; 0 only for the advisory `--fail-on none`.
# --------------------------------------------------------------------------- #
STOPGAP_CODE = "fail-closed-stopgap"
# The assertion findings that replace `segmentation-ok` / `connectivity-ok`.
UNKNOWN_KINDS = ("segmentation-unknown", "connectivity-unknown")


def stopgap_reasons() -> List[dict]:
    """The machine-readable reason every UNKNOWN carries (a fresh list)."""
    return [{"code": STOPGAP_CODE, "message": STOPGAP_MESSAGE}]


@dataclasses.dataclass
class Finding:
    rule_id: str
    kind: str
    severity: str
    message: str
    rule: str
    cited: str = ""
    fix: str = ""
    witness: str = ""   # segmentation: the concrete packet, e.g. "10.20.0.1 -> 10.10.0.1:445 (tcp)"
    line: int = 0       # 1-based source-file line of the offending rule (0 = unknown).
    # Policy-assertion identity, set by segcheck for must_not_reach/must_reach
    # findings: {"direction","src","dst","proto","ports"}. Carrying it makes risk
    # acceptance EXACT — an exception is matched against the assertion the
    # finding actually came from, never by re-parsing its English message.
    claim: Optional[dict] = None
    # Set by riskaccept when an in-force exception covers this finding. The
    # finding is NOT removed and NOT downgraded; the gate simply stops counting
    # it as a violation, and every report shows who accepted it and until when.
    accepted: Optional[dict] = None
    # Policy-assertion verdict, set only on the stopgap's UNKNOWN findings
    # (UNKNOWN_KINDS): "UNKNOWN", with reasons [{"code", "message"}]. None on
    # every other finding.
    verdict: Optional[str] = None
    reasons: Optional[List[dict]] = None


def _id(a: ACE) -> str:
    return f"{a.acl}:{a.seq}"


def _minimize(target, spanners, attr) -> List[ACE]:
    """Greedily drop coverers whose removal still leaves `target` covered, so the
    citation is the smallest provably-sufficient set (explainability)."""
    result = list(spanners)
    for a in list(result):
        trial = [x for x in result if x is not a]
        if trial and _union_covers(target, [getattr(x, attr) for x in trial]):
            result = trial
    return result


def _union_shadow(b: ACE, earlier: List[ACE]) -> Optional[Tuple[str, str, List[ACE]]]:
    """If b's IP space is fully covered by the UNION of compatible earlier exact
    rules, return (kind, severity, cited_rules). Else None.

    Sound (never over-claims) and conservative: only single-dimension unions —
    coverers that each span all of b.dst whose srcs union to b.src (Case A), or
    the symmetric Case B. Reached only when no SINGLE rule already covers b, so a
    genuine union needs >=2 rules."""
    if b.imprecise and b.proto in _PORTED and not (
            b.src_port.is_any() and b.dst_port.is_any()):
        # Mirrors covers(): an imprecise b with CONSTRAINED ports may be
        # under-approximated in the port dimension (partial-precision `eq
        # known <unknown-service>`), so its modeled ports must not anchor a
        # dead-rule proof.
        return None
    coverers = [a for a in earlier if _compatible_coverer(a, b)]
    if len(coverers) < 2:
        return None
    if len(coverers) > _UNION_K:                       # keep the broadest
        coverers = sorted(coverers,
                          key=lambda a: a.src.num_addresses + a.dst.num_addresses,
                          reverse=True)[:_UNION_K]
    dims = [(a, covered_dimensions(a, b)) for a in coverers]
    dst_spanners = [a for a, (cs, cd) in dims if cd]   # each spans all of b.dst
    src_spanners = [a for a, (cs, cd) in dims if cs]   # each spans all of b.src

    chosen = None
    if len(dst_spanners) >= 2 and _union_covers(b.src, [a.src for a in dst_spanners]):
        chosen = _minimize(b.src, dst_spanners, "src")
    elif len(src_spanners) >= 2 and _union_covers(b.dst, [a.dst for a in src_spanners]):
        chosen = _minimize(b.dst, src_spanners, "dst")
    if not chosen or len(chosen) < 2:
        return None

    if {a.action for a in chosen} == {b.action}:
        return ("union-redundant", "low", chosen)
    if b.action == "deny":
        return ("union-shadowed-deny-dead", "critical", chosen)
    return ("union-shadowed-permit-dead", "high", chosen)


# Message key: kind, plus "+mixed" when the covering union mixes permits AND
# denies. A mixed union still proves the rule dead, but only PART of its traffic
# gets the opposite action — the message must not claim ALL of it does.
_UNION_MSG = {
    "union-shadowed-deny-dead": (
        "This deny NEVER takes effect — earlier rules {seqs} cumulatively "
        "already allow the same traffic. The traffic you meant to block is ALLOWED.",
        "make the deny match only traffic not already permitted, or move it above rules {seqs}"),
    "union-shadowed-deny-dead+mixed": (
        "This deny NEVER takes effect — earlier rules {seqs} cumulatively "
        "match all of its traffic first. The part matched by the earlier "
        "permit(s) is ALLOWED despite this deny.",
        "make the deny match only traffic not already permitted, or move it above rules {seqs}"),
    "union-shadowed-permit-dead": (
        "This permit NEVER takes effect — earlier rules {seqs} cumulatively "
        "already drop the same traffic. Likely a silent connectivity loss.",
        "move rule {seq} above rules {seqs}, or narrow them"),
    "union-shadowed-permit-dead+mixed": (
        "This permit NEVER takes effect — earlier rules {seqs} cumulatively "
        "match all of its traffic first. The part matched by the earlier "
        "deny(s) is silently DROPPED.",
        "move rule {seq} above rules {seqs}, or narrow them"),
    "union-redundant": (
        "Rule is redundant — its traffic is already fully handled by earlier "
        "rules {seqs}; safe to remove.",
        "remove rule {seq}"),
}


def _nets_overlap(a: ACE, b: ACE) -> bool:
    """True iff a's and b's address spaces intersect (both dimensions)."""
    return (a.src.version == b.src.version and a.dst.version == b.dst.version
            and a.src.overlaps(b.src) and a.dst.overlaps(b.dst))


# A native rule a frontend expanded into several ACEs (a PAN-OS address
# list, an ASA object-group, an iptables multiport match, a Junos term with
# a port list) carries its name in the ACE text ("rule NAME: ...", "term
# NAME: ..."); otherwise every ACE from one source line is one native rule.
# An AWS security-group entry is revoked one (protocol, ports, CIDR) at a
# time, so each of its ACEs is its own rule (minified JSON puts all on line 1).
_NATIVE_NAME = re.compile(r"^(rule|term) (.+?): ")
_AWS_RAW = re.compile(r"^sg-\S+ (?:ingress|egress) ")


def _native_key(a: ACE) -> tuple:
    """The native rule a user would edit to act on advice about ACE `a`."""
    m = _NATIVE_NAME.match(a.raw)
    if m:
        return ("name", m.group(1), m.group(2))
    if a.line and not _AWS_RAW.match(a.raw):
        return ("line", a.line)
    return ("seq", a.seq)


_PARTIAL_MSG = {
    "intent-inversion-permit-dead": (
        "Part of this permit NEVER takes effect — an earlier deny already "
        "drops that part of its traffic; the rest of the rule still decides "
        "traffic. Possibly shadowed in part; not safe to move or remove "
        "without review."),
    "intent-inversion-deny-dead": (
        "Part of this deny NEVER takes effect — an earlier permit already "
        "allows that part of the traffic you meant to block; the rest of the "
        "rule still decides traffic. Possibly shadowed in part; not safe to "
        "move or remove without review."),
}


# Search budget (slices visited) for one advice proof; out of budget, no
# advice.
_PROOF_BUDGET = 200_000

# Kinds whose fix moves the rule; the rest remove it.
_MOVE_KINDS = ("intent-inversion-permit-dead", "intent-inversion-deny-dead",
               "union-shadowed-deny-dead", "union-shadowed-permit-dead")


def _equivalent(orig: List[ACE], edited: List[ACE], group: List[ACE],
                budget) -> bool:
    """Do `orig` and `edited` decide every packet the same way? Only packets
    the native rule `group` matches can differ between a list and the same
    list with that rule removed or moved, so the check walks the group's own
    match space (each address family it has) with the engine's first-match
    evaluator (segcheck._slices) and compares, slice by slice, the action of
    the original list with the action of the edited one. An undecidable
    slice (an over-approximated rule meeting it, or the budget running out)
    fails the proof."""
    from .model import _ICMP_PROTOS
    from .segcheck import (_IT_ANY, _intersect, _it_intersect, _pr_intersect,
                           _proto_matches, _rect_minus)

    def kinds(acl, probe, rect0):
        """(action, slice) for every slice of rect0 one first-match pass over
        `acl` decides; action "default" past the last rule; None (and stop)
        on an over-approximated rule or an exhausted budget."""
        typed = probe in _ICMP_PROTOS
        stack = [(0, rect0)]
        while stack:
            i, rect = stack.pop()
            while True:
                if i == len(acl):
                    yield "default", rect
                    break
                if not budget.spend():
                    yield None, rect
                    return
                r = acl[i]
                i += 1
                if not _proto_matches(r.proto, probe):
                    continue
                si, di = _intersect(rect[0], r.src), _intersect(rect[1], r.dst)
                if si is None or di is None:
                    continue
                if r.imprecise:
                    yield None, rect
                    return
                spi = _pr_intersect(rect[2], r.src_port)
                dpi = _pr_intersect(rect[3], r.dst_port)
                if spi is None or dpi is None:
                    continue
                iti = _it_intersect(rect[4], r.icmp_type) if typed else rect[4]
                if iti is None:
                    continue
                yield r.action, (si, di, spi, dpi, iti)
                rest = _rect_minus(rect, r, typed)
                if not rest:
                    break
                rect = rest[0]
                for piece in reversed(rest[1:]):
                    stack.append((i, piece))

    named = sorted({a.proto for a in orig if a.proto not in _WILDCARD_PROTO})
    for g in group:
        probes = [g.proto] if g.proto not in _WILDCARD_PROTO else ["ip"] + named
        for probe in probes:
            it = _IT_ANY
            if probe in _ICMP_PROTOS and g.icmp_type:
                it = _it_intersect(_IT_ANY, g.icmp_type)
                if it is None:
                    continue
            rect = (g.src, g.dst, g.src_port, g.dst_port, it)
            for k0, sub in kinds(orig, probe, rect):
                if k0 is None:
                    return False
                for k1, _ in kinds(edited, probe, sub):
                    if k1 != k0:
                        return False
    return budget.left >= 0


def _proven(f: Finding, group: List[ACE], cited: List[ACE],
            aces: List[ACE]) -> bool:
    """Is the advice in `f` about the native rule `group` proven? Remove
    advice: the list without the rule is equivalent to the list. Move advice:
    the list with the rule moved above the first rule it cites is. Never when
    a rule meeting the group's space carries a field the evaluator does not
    model (unmodelled, `established`, a partial conntrack state)."""
    from .segcheck import _Budget
    ids = {id(g) for g in group}
    for a in aces:
        if a.unmodelled and any(_nets_overlap(a, g) for g in group):
            return False
        # A connection-state match is read as matching every state: exact
        # enough for the rule under review (its real space is a subset), not
        # for any other rule that meets it.
        if (id(a) not in ids and (a.stateful or a.state_limited)
                and any(_nets_overlap(a, g) for g in group)):
            return False
    rest = [a for a in aces if id(a) not in ids]
    if f.kind in _MOVE_KINDS:
        if not cited:
            return False
        at = min(rest.index(c) for c in cited if c in rest)
        edited = rest[:at] + list(group) + rest[at:]
    else:
        edited = rest
    return _equivalent(aces, edited, group, _Budget(_PROOF_BUDGET))


def _whole_rule_only(cands: "List[Tuple[ACE, Finding, List[ACE]]]",
                     aces: List[ACE]) -> List[Finding]:
    """Keep remove / reorder advice only for a native rule that never decides
    a packet: every ACE expanded from it is matched first by earlier ACEs of
    OTHER native rules. Removing such a rule leaves every packet's outcome
    unchanged. A rule only partly shadowed keeps a security-relevant finding
    without the advice; a partly redundant rule gets none."""
    dead: Dict[tuple, int] = {}
    for b, _, _ in cands:
        dead[_native_key(b)] = dead.get(_native_key(b), 0) + 1
    size: Dict[tuple, int] = {}
    for a in aces:
        size[_native_key(a)] = size.get(_native_key(a), 0) + 1
    groups: Dict[tuple, List[ACE]] = {}
    for a in aces:
        groups.setdefault(_native_key(a), []).append(a)
    proof: Dict[tuple, bool] = {}
    out: List[Finding] = []
    said: set = set()
    for b, f, cited in cands:
        k = _native_key(b)
        # One finding per native rule and kind for the two address-family
        # halves of an `any` rule.
        if _v6_twin(b, groups[k]) and (k, f.kind) in said:
            continue
        said.add((k, f.kind))
        if dead[k] == size[k]:
            # Every ACE of the rule is shadowed. The rule is dead only if the
            # list without it is equivalent (the proof step).
            if k not in proof:
                proof[k] = _proven(Finding("", "redundant", "", "", ""),
                                   groups[k], [], aces)
            if proof[k]:
                if f.kind not in _MOVE_KINDS:
                    out.append(f)
                    continue
                if _proven(f, groups[k], cited, aces):
                    out.append(f)
                    continue
                # Dead, but moving it would change what happens to the
                # traffic it was written for: keep the finding, drop the
                # move advice.
                out.append(dataclasses.replace(f, fix=""))
                continue
        base = f.kind.replace("union-shadowed", "intent-inversion")
        if base in _PARTIAL_MSG:
            out.append(dataclasses.replace(f, kind=base,
                                           message=_PARTIAL_MSG[base], fix=""))
    return out


def _v6_twin(b: ACE, before: List[ACE]) -> bool:
    """Is `b` the IPv6 half of a native rule whose `any` (ASA unified, PAN-OS)
    also gave an IPv4 entry with the same protocol, ports and any-ness?"""
    if b.src.version != 6:
        return False
    kb = _native_key(b)
    return any(a.src.version == 4 and _native_key(a) == kb
               and (a.raw == b.raw or (a.src_any == b.src_any
                                       and a.dst_any == b.dst_any))
               and a.proto == b.proto and a.src_port == b.src_port
               and a.dst_port == b.dst_port and a.action == b.action
               for a in before)


def _analyze_one_acl(aces: List[ACE]) -> List[Finding]:
    findings: List[Finding] = []
    cands: List[Tuple[ACE, Finding, List[ACE]]] = []   # dead-rule findings
    unmodelled = [a for a in aces if a.unmodelled]
    for i, b in enumerate(aces):
        # Shadowing: the first EXACT earlier rule whose space covers b kills b.
        # A rule with a match field the frontend does not model takes part in
        # no remove / reorder advice, as the covered rule or the covering one:
        # the advice would rest on a field RuleHawk did not read. Only ACEs of
        # OTHER native rules count as coverers (removing the native rule
        # removes its own ACEs too).
        kb = _native_key(b)
        earlier = [a for a in aces[:i] if _native_key(a) != kb]
        shadowed = bool(b.unmodelled) or any(
            a.seq < b.seq and _nets_overlap(a, b) for a in unmodelled)
        for a in ([] if shadowed else earlier):
            if not covers(a, b):       # covers() already excludes imprecise/stateful a
                continue
            if a.action == b.action:
                findings.append(Finding(
                    _id(b), "redundant", "low",
                    f"Rule is redundant — fully covered by an earlier "
                    f"{a.action} (rule {a.seq}); safe to remove.",
                    b.raw, a.raw,
                    fix=f"remove rule {b.seq}{_line_sfx(b.line)}",
                    line=b.line))
            elif b.action == "permit":
                findings.append(Finding(
                    _id(b), "intent-inversion-permit-dead", "high",
                    f"This permit NEVER takes effect — an earlier deny "
                    f"(rule {a.seq}) already drops the same traffic. "
                    f"Likely a silent connectivity loss.",
                    b.raw, a.raw,
                    fix=(f"move rule {b.seq}{_line_sfx(b.line)} above "
                         f"rule {a.seq}{_line_sfx(a.line)}, "
                         f"or narrow rule {a.seq}"),
                    line=b.line))
            else:
                findings.append(Finding(
                    _id(b), "intent-inversion-deny-dead", "critical",
                    f"This deny NEVER takes effect — an earlier permit "
                    f"(rule {a.seq}) already allows the same traffic. The "
                    f"traffic you meant to block is ALLOWED.",
                    b.raw, a.raw,
                    fix=(f"move rule {b.seq}{_line_sfx(b.line)} above "
                         f"rule {a.seq}{_line_sfx(a.line)}"),
                    line=b.line))
            cands.append((b, findings.pop(), [a]))
            shadowed = True
            break

        # No single rule covers b — is it dead under the UNION of earlier rules?
        if not shadowed:
            u = _union_shadow(b, earlier)
            if u:
                kind, sev, chosen = u
                seqs = ", ".join(str(a.seq) for a in sorted(chosen, key=lambda x: x.seq))
                # A mixed union (permits AND denies) must not over-claim what
                # happens to the traffic — pick the "+mixed" message variant.
                mixed = len({a.action for a in chosen}) > 1
                msg, fix_tmpl = _UNION_MSG[kind + "+mixed" if mixed else kind]
                # Annotate the covered rule's seq reference with its file line when
                # known — the {seq} placeholder in the template refers to b.
                seq_with_line = f"{b.seq}{_line_sfx(b.line)}"
                fix_str = fix_tmpl.format(seqs=seqs, seq=seq_with_line)
                cands.append((b, Finding(
                    _id(b), kind, sev,
                    msg.format(seqs=seqs, seq=b.seq), b.raw,
                    cited=f"rules {seqs} (cumulative)",
                    fix=fix_str,
                    line=b.line), chosen))

        if b.action != "permit" or b.stateful:
            # `established` permits are return-traffic — not an over-permission.
            continue
        if _v6_twin(b, aces[:i]):
            # The IPv6 half of an ASA / PAN-OS `any` rule: its hygiene
            # findings are the IPv4 half's, reported once.
            continue
        # Only a rule whose space is EXACT can be called over-permissive — an
        # over-approximated (imprecise) address must never drive an any/any verdict.
        if b.src_any and b.dst_any and not b.imprecise:
            if b.proto in _WILDCARD_PROTO:
                findings.append(Finding(
                    _id(b), "permit-any-any", "critical",
                    f"permit {b.proto} any any — allows ALL traffic; defeats the ACL.",
                    b.raw, fix="replace with least-privilege permits + a default deny",
                    line=b.line))
            elif b.src_port.is_any() and b.dst_port.is_any():
                # Port-scoped any/any rules (e.g. `permit tcp any any eq 443`)
                # are NOT "all <proto> between any hosts" — the risky ones are
                # already covered by the dangerous-exposure/ssh-exposure checks.
                findings.append(Finding(
                    _id(b), "broad-any-any", "high",
                    f"permit {b.proto} any any — very broad; allows all {b.proto} "
                    f"between any hosts.", b.raw,
                    fix="scope the source and/or destination",
                    line=b.line))
        # Dangerous services exposed to any source (skip imprecise port spaces).
        if b.src_any and b.proto in ("tcp", "udp") and not b.imprecise:
            hits = sorted({name for port, name in _DANGEROUS_PORTS.items()
                           if b.dst_port.contains(port)})
            if b.dst_port.contains(_SSH_PORT):
                findings.append(Finding(
                    _id(b), "ssh-exposure", "medium",
                    "SSH (port 22) is permitted from ANY source — fine for a "
                    "bastion, risky otherwise; confirm it's intended.",
                    b.raw, fix="restrict the source for SSH if not a jump host",
                    line=b.line))
            if hits:
                findings.append(Finding(
                    _id(b), "dangerous-exposure", "high",
                    f"Sensitive service(s) permitted from ANY source: "
                    f"{', '.join(hits)}.", b.raw,
                    fix="restrict the source, or remove if unused",
                    line=b.line))
        # Source-port-only trust: `permit tcp any eq 53 any` admits traffic to
        # EVERY destination port on the strength of a port the ATTACKER sets —
        # the classic pre-`established` return-traffic anti-pattern. Genuine
        # `established` return permits were exempted above (stateful continue),
        # and an imprecise (over-approximated) space is never judged.
        if (b.proto in ("tcp", "udp") and not b.imprecise
                and not b.src_port.is_any() and b.dst_port.is_any()):
            findings.append(Finding(
                _id(b), "source-port-trust", "high",
                f"permit relies only on the SOURCE port ({b.src_port}) — "
                f"source ports are attacker-controlled; this admits {b.proto} "
                f"traffic to every destination port.",
                b.raw,
                fix=(f"match the destination port instead, or add "
                     f"`established` if this is return traffic"
                     f"{_line_sfx(b.line)}"),
                line=b.line))
    # Dead-rule findings come first per rule in the old order; keep that order.
    # Each rule's dead-rule finding goes before its other findings, as before.
    order = {_id(a): i for i, a in enumerate(aces)}
    dead = _whole_rule_only(cands, aces)
    out: List[Finding] = []
    j = 0
    for f in findings:
        while j < len(dead) and order[dead[j].rule_id] <= order[f.rule_id]:
            out.append(dead[j])
            j += 1
        out.append(f)
    out.extend(dead[j:])
    return out


def analyze(aces: List[ACE]) -> List[Finding]:
    by_acl: Dict[str, List[ACE]] = {}
    for a in aces:
        by_acl.setdefault(a.acl, []).append(a)
    out: List[Finding] = []
    for acl_aces in by_acl.values():
        out.extend(_analyze_one_acl(sorted(acl_aces, key=lambda x: x.seq)))
    return out


def score(findings: List[Finding]) -> int:
    """0 (worst) .. 100 (clean)."""
    return max(0, 100 - sum(_SEV_WEIGHT.get(f.severity, 0) for f in findings))
