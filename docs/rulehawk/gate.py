"""RuleHawk CI gate — audit many firewall/ACL configs and gate a pull request.

This is the engine behind the RuleHawk GitHub Action. It is a thin, fast,
*deterministic* orchestration layer over the existing analysis IP — it parses
each config with the right vendor frontend, runs the same `analyze` +
`check_segmentation` the CLI runs, then renders the findings in the three forms a
PR gate needs:

  * SARIF 2.1.0          — uploaded to GitHub code scanning so every finding is
                           annotated on the EXACT changed line in the PR diff
                           (this is why the parsers now carry `ACE.line`).
  * a Step Summary       — a markdown report (score, severity table, the witness
                           packets, a per-file breakdown) shown on the run page.
  * a sticky PR comment  — the same report posted once per PR and updated in
                           place, so reviewers see the verdict without leaving
                           the conversation.

and computes a single exit code from a `--fail-on` severity threshold, so the
check goes red exactly when the team decides it should.

DESIGN PRINCIPLES (inherited from the engine):
  * Sound, never noisy. An assertion the search finds no witness for is
    `segmentation-unknown` (info): it never annotates a line, but the run's
    verdict is UNKNOWN (exit 3), never a pass — the 0.4.1 fail-closed stopgap.
    `segmentation-indeterminate` (we could not PROVE isolation) is surfaced
    honestly at MEDIUM, not hidden.
  * Never a false bill of health. A file that parses to ZERO rules is reported
    as `no_rules_parsed` (status, not a 100/100 score) — the same guarantee the
    CLI gives, generalized across a whole repo.
  * Your config never leaves the runner. Everything runs in-process; the gate
    emits findings and counts, never ships config text anywhere.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import allclear, dialects, exitcodes
from .analyze import (STOPGAP_CODE, STOPGAP_MESSAGE, UNKNOWN_KINDS, Finding,
                      analyze, score, stopgap_reasons)
from .boundary import markdown_lines as boundary_markdown, triggers
from .evidence import Subject, build_evidence, to_evidence_markdown
from .model import InvalidInput, strip_pager
from .parse import parse_acls
from .parse_iptables import detect as detect_iptables, parse_iptables
from .parse_junos import detect as detect_junos, parse_junos
from .parse_panos import detect as detect_panos, parse_panos
from .parse_nxos import detect as detect_nxos, parse_nxos
from .parse_awssg import detect as detect_awssg, parse_awssg
from .parse_eos import detect as detect_eos, parse_eos
from .riskaccept import apply_to_findings, evaluate, finalize
from .segcheck import check_segmentation, policy_shape_errors

# Policy-assertion findings that disprove an assertion (a FAIL under
# `--fail-on none`, which enforces nothing).
_ASSERTION_FAIL_KINDS = ("segmentation-violation", "connectivity-broken")

# Severity ordering shared by the threshold logic, SARIF level mapping, and the
# report sort. Higher = worse.
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SEV_ORDER = ("critical", "high", "medium", "low", "info")

# Severity -> SARIF result level. Code scanning shows `error` as a failing
# annotation, `warning`/`note` as advisory. `info` findings (segmentation-ok)
# are never emitted to SARIF at all (see _sarif).
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}

# GitHub code-scanning sorts/filters by this numeric CVSS-like band (a documented
# SARIF property GitHub reads). Keeps criticals at the top of the Security tab.
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.0",
                      "low": "2.0", "info": "0.0"}

_REPO_URL = "https://github.com/optimesh-ai/RuleHawk"

# Per-kind help text for the SARIF rule catalog + summary glossary. The severity
# lives on each Finding; this is the stable, human explanation of the rule class.
_KIND_HELP: Dict[str, str] = {
    "intent-inversion-deny-dead":
        "A deny that never fires because an earlier permit already allows the "
        "same traffic — a silent SECURITY hole: the traffic you meant to block "
        "is allowed.",
    "intent-inversion-permit-dead":
        "A permit that never fires because an earlier deny already drops the "
        "same traffic — a silent CONNECTIVITY loss.",
    "union-shadowed-deny-dead":
        "A deny made unreachable by the cumulative union of earlier permits — "
        "the traffic you meant to block is allowed.",
    "union-shadowed-permit-dead":
        "A permit made unreachable by the cumulative union of earlier denies — "
        "a silent connectivity loss.",
    "redundant":
        "A rule fully covered by an earlier same-action rule — it never "
        "decides a packet (an observation; no edit is advised).",
    "union-redundant":
        "A rule whose traffic is already fully handled by earlier rules — it "
        "never decides a packet (an observation; no edit is advised).",
    "permit-any-any":
        "`permit ip any any` — allows ALL traffic and defeats the ACL.",
    "broad-any-any":
        "A very broad `permit <proto> any any` between any hosts.",
    "dangerous-exposure":
        "A sensitive service (telnet/SMB/RDP/DB/...) permitted from ANY source.",
    "ssh-exposure":
        "SSH permitted from ANY source — fine for a bastion, risky otherwise.",
    "source-port-trust":
        "A permit that matches only the SOURCE port (e.g. `permit tcp any eq "
        "53 any`) — source ports are attacker-controlled, so the rule admits "
        "traffic to every destination port. Match the destination port, or "
        "add `established` if it is return traffic.",
    "segmentation-violation":
        "A declared zone isolation (must_not_reach) is broken: the config "
        "permits a concrete witness packet across the forbidden boundary.",
    "segmentation-indeterminate":
        "Isolation could not be PROVEN — a rule uses an unmodeled form "
        "(neq / complex mask / unresolved group). Review manually.",
    "segmentation-unknown":
        "No parsed rule permits a witness flow for a declared zone isolation, "
        f"but it is not certified: {STOPGAP_MESSAGE}. Verdict UNKNOWN (exit 3).",
    "segmentation-error":
        "The segmentation policy itself is invalid (unknown zone, bad CIDR or "
        "port) — fail-closed: the affected assertion gets no PASS until fixed.",
    "connectivity-unknown":
        "The parsed rules permit a declared must_reach flow (a witness packet "
        f"is shown), but connectivity is not certified: {STOPGAP_MESSAGE}. "
        "Verdict UNKNOWN (exit 3).",
    "connectivity-broken":
        "A declared must_reach deployment flow (e.g. hosts -> proxy/vendor "
        "egress ranges) is permitted by NO parsed ruleset — the traffic will "
        "be dropped at the filter layer.",
    "connectivity-indeterminate":
        "The must_reach flow could not be proven open OR closed — a rule on "
        "the path uses an unmodeled form. Review manually.",
}


@dataclass
class FileResult:
    """The audit of one config file."""
    path: str                       # path as given (used in SARIF/locations)
    vendor: str                     # ios-asa | junos | panos | iptables | nxos | eos | aws-sg
    status: str                     # ok | no_rules_parsed | error
    n_rules: int
    findings: List[Finding] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    line_by_id: Dict[Tuple[str, int], int] = field(default_factory=dict)
    error: str = ""
    # Carried for the evidence artifact: `raw` is the exact bytes read (so the
    # recorded digest is re-hashable), `aces` lets each policy assertion be
    # re-checked per file to attribute a failure to the config that caused it.
    raw: bytes = b""
    aces: List = field(default_factory=list)

    def to_subject(self) -> Subject:
        return Subject(source=self.path, raw=self.raw, vendor=self.vendor,
                       aces=self.aces, findings=self.findings,
                       notes=self.notes, error=self.error)

    @property
    def score(self) -> Optional[int]:
        # No parsed rules => not "clean", just nothing analyzed (mirrors report).
        return score(self.findings) if self.n_rules else None

    def line_of(self, f: Finding) -> int:
        """Best-effort 1-based source line for a finding's rule.

        Lookup order:
          1. line_by_id[(acl, seq)]  — preferred; built from ACE.line at parse time.
          2. Finding.line             — direct fallback when line_by_id misses or
                                       returns 0 (parser did not record a line) or
                                       the rule_id is a zone-pair label rather than
                                       an acl:seq (e.g. segmentation-unknown).
          3. 1                        — hard minimum; SARIF requires startLine >= 1.

        Info findings (segmentation-unknown) carry zone-pair rule_ids and are excluded
        from SARIF by real_findings, so their fallback is safe."""
        acl_seq = _split_rule_id(f.rule_id)
        if acl_seq is not None and acl_seq in self.line_by_id:
            ln = self.line_by_id[acl_seq]
            if ln > 0:
                return ln
        if f.line > 0:
            return f.line
        return 1


def _split_rule_id(rule_id: str) -> Optional[Tuple[str, int]]:
    """`acl:seq` -> (acl, seq); None for non-rule ids (zone labels like
    `CORP!->PCI`). ACL names never contain a colon, so rsplit is safe."""
    if ":" not in rule_id:
        return None
    acl, _, seq = rule_id.rpartition(":")
    if not seq.isdigit():
        return None
    return acl, int(seq)


# --------------------------------------------------------------------------- #
# vendor selection + per-file audit
# --------------------------------------------------------------------------- #
_VENDORS = {
    "ios": "ios-asa", "asa": "ios-asa", "ios-asa": "ios-asa", "cisco": "ios-asa",
    "junos": "junos", "juniper": "junos",
    "panos": "panos", "paloalto": "panos", "palo-alto": "panos",
    "iptables": "iptables", "netfilter": "iptables",
    "nxos": "nxos", "nx-os": "nxos", "nexus": "nxos",
    "eos": "eos", "arista": "eos",
    "aws": "aws-sg", "aws-sg": "aws-sg", "awssg": "aws-sg",
    "securitygroups": "aws-sg", "security-groups": "aws-sg",
}


def _pick_parser(text: str, vendor: str):
    """Return (vendor_label, parse_fn) for `text`, honoring a forced vendor or
    auto-detecting (same precedence as the CLI)."""
    if vendor and vendor != "auto":
        v = _VENDORS.get(vendor.lower())
        if v == "junos":
            return "junos", parse_junos
        if v == "panos":
            return "panos", parse_panos
        if v == "iptables":
            return "iptables", parse_iptables
        if v == "nxos":
            return "nxos", parse_nxos
        if v == "eos":
            return "eos", parse_eos
        if v == "aws-sg":
            return "aws-sg", parse_awssg
        return "ios-asa", parse_acls
    detected = _detect_signature(text)
    if detected is None:
        return "ios-asa", parse_acls     # the fallback, not a detection
    return _pick_parser(text, detected)


def _detect_signature(text: str) -> Optional[str]:
    """The vendor whose detector fires on `text` (same precedence as the CLI),
    or None. Cisco IOS/ASA has no detector: it is the fallback parser."""
    if detect_junos(text):
        return "junos"
    if detect_panos(text):
        return "panos"
    if detect_iptables(text):
        return "iptables"
    if detect_awssg(text):
        return "aws-sg"
    if detect_nxos(text):
        return "nxos"
    if detect_eos(text):
        return "eos"
    return None


def detect_vendor(text: str) -> Optional[str]:
    """The vendor `text` is recognised as, or None: a detector fires, or the
    IOS/ASA fallback parser finds at least one rule."""
    v = _detect_signature(text)
    if v is None and parse_acls(text)[0]:
        v = "ios-asa"
    return v


# Formats people commonly try that RuleHawk does not parse, named so the
# "not analysed" reason says so instead of a generic "unrecognised".
_UNSUPPORTED = [
    ("FortiGate (FortiOS)", re.compile(r"^\s*config firewall (policy|address)", re.M)),
    ("nftables", re.compile(r"^\s*table (inet|ip6?|arp|bridge|netdev) \S+\s*\{", re.M)),
    ("Check Point", re.compile(r"\bcheckpoint\b|\bmgmt_cli\b", re.I)),
    ("Cisco IOS XR", re.compile(r"^\s*ipv[46] access-list \S+\s*$", re.M)),
    ("AWS Network ACLs", re.compile(r'"NetworkAcls"\s*:')),
]


def no_rules_reason(fr: "FileResult", vendor: str = "auto") -> str:
    """Why a file parsed to zero rules, in words a user can act on."""
    text = fr.raw.decode("utf-8", errors="replace")
    if not text.strip():
        return "the file is empty"
    auto = detect_vendor(text)
    if vendor and vendor != "auto":
        msg = f"vendor was forced to {fr.vendor} and that parser found no rules"
        if auto and auto != fr.vendor:
            msg += f"; this file looks like {auto}: retry with vendor auto"
        return msg
    if auto is None:
        for name, sig in _UNSUPPORTED:
            if sig.search(text):
                return (f"this looks like {name}, which RuleHawk does not "
                        "read yet (no supported firewall vendor recognised)")
        return ("no supported firewall vendor recognised and no Cisco IOS/ASA "
                "ACL lines found: not a supported format, or not a config")
    return f"recognised as {auto}, but no rules were found in it"


def audit_file(path: str, policy: Optional[dict], vendor: str = "auto",
               ledger=None) -> FileResult:
    """Parse + analyze (+ segment-check) one config file."""
    # Read BYTES so the evidence digest is of the file an auditor can re-hash.
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as e:
        return FileResult(path, "?", "error", 0, error=str(e))
    text = strip_pager(raw.decode("utf-8", errors="replace"))
    vlabel, parse_fn = _pick_parser(text, vendor)
    try:
        aces, notes = parse_fn(text)
    except Exception as e:  # noqa: BLE001 — invalid input fails closed (exit 2)
        why = (str(e) if isinstance(e, InvalidInput) else
               f"the parser could not read this input ({type(e).__name__}: {e})")
        return FileResult(path, vlabel, "error", 0, error=f"invalid input: {why}",
                          raw=raw)
    findings = analyze(aces)
    if policy:
        seg = check_segmentation(aces, policy)
        if ledger is not None:
            # Risk acceptance is scoped per config, so an exception written for
            # one device cannot silently cover the whole estate.
            seg = apply_to_findings(seg, ledger, path)
        findings += seg
    line_by_id = {(a.acl, a.seq): a.line for a in aces}
    status = "ok" if aces else "no_rules_parsed"
    return FileResult(path, vlabel, status, len(aces), findings, notes,
                      line_by_id, raw=raw, aces=aces)


# --------------------------------------------------------------------------- #
# aggregation
# --------------------------------------------------------------------------- #
@dataclass
class GateResult:
    files: List[FileResult]
    fail_on: str
    ledger: object = None      # riskaccept.Ledger for this run (set by run_gate)
    vendor: str = "auto"       # the vendor the run forced, or auto
    policy: object = None      # the run's policy (read only by the shadow block)

    @property
    def real_findings(self) -> List[Tuple[FileResult, Finding]]:
        """(file, finding) pairs, excluding info findings (segmentation-unknown)."""
        out: List[Tuple[FileResult, Finding]] = []
        for fr in self.files:
            for f in fr.findings:
                if f.severity != "info":
                    out.append((fr, f))
        return out

    def counts(self) -> Dict[str, int]:
        c = {k: 0 for k in _SEV_ORDER}
        for _, f in self.real_findings:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    @property
    def total_rules(self) -> int:
        return sum(fr.n_rules for fr in self.files)

    @property
    def worst(self) -> str:
        """Highest severity present among real findings, or 'none'."""
        sev = "none"
        rank = -1
        for _, f in self.real_findings:
            r = _SEV_RANK.get(f.severity, 0)   # defensive: unknown severity -> 0
            if r > rank:
                rank, sev = r, f.severity
        return sev

    @property
    def violations(self) -> List[Tuple[FileResult, Finding]]:
        """Findings at or above the fail threshold — what makes the gate red."""
        thr = _SEV_RANK.get(self.fail_on, 99) if self.fail_on != "none" else 99
        if self.fail_on == "none":
            return []
        return [(fr, f) for fr, f in self.real_findings
                if _SEV_RANK.get(f.severity, 0) >= thr and f.accepted is None]

    @property
    def parse_failures(self) -> List[FileResult]:
        """Files that produced ZERO rules or could not be read. These FAIL CLOSED:
        `check_segmentation([], policy)` would otherwise return an all-PASS (info)
        verdict and a garbled config could masquerade as a clean bill of health —
        the one thing the engine refuses to do. Exit 2, independent of --fail-on,
        advisory `--fail-on none` included."""
        return [fr for fr in self.files
                if fr.status in ("error", "no_rules_parsed")]

    @property
    def invalid_inputs(self) -> List[FileResult]:
        """Files that could not be read, are malformed, or parsed to zero
        rules (an empty export, or a glob that matched an unrelated file).
        These stop the gate with exit 2 in EVERY mode, advisory included: an
        advisory step must not go green on input RuleHawk could not read."""
        return self.parse_failures

    def exit_code(self) -> int:
        """2 a file could not be read, is malformed or parsed to zero rules
        (every mode) · 1 finding at/above threshold · 3 UNKNOWN:
        nothing at the threshold, but the run is not certified (fail-closed
        stopgap pending soundness review). Never 0 for an enforced run, which
        would read as a PASS. `--fail-on none` is advisory: it exits 0 unless
        an input is unreadable, malformed or has no rules, and its verdict still says UNKNOWN or FAIL."""
        if self.invalid_inputs:
            return exitcodes.INVALID
        if self.fail_on == "none":
            return exitcodes.ADVISORY
        if self.parse_failures:
            return exitcodes.INVALID
        # Nothing at the threshold is the would-be PASS: exit 3 (UNKNOWN)
        # until allclear certifies it.
        return exitcodes.FAIL if self.violations else allclear.exit_code()

    @property
    def enforced(self) -> bool:
        """False under `--fail-on none`: the verdict is reported, not enforced."""
        return self.fail_on != "none"

    @property
    def verdict(self) -> str:
        """FAIL | UNKNOWN — never PASS (fail-closed stopgap). Enforced, it follows
        the exit code (1/2 FAIL, 3 UNKNOWN). Under `--fail-on none` it is the
        real verdict: FAIL for a file that parsed to zero rules or an unaccepted
        policy violation, otherwise UNKNOWN."""
        if self.enforced:
            return "UNKNOWN" if self.exit_code() == 3 else "FAIL"
        if self.parse_failures or any(
                f.kind in _ASSERTION_FAIL_KINDS and f.accepted is None
                for _, f in self.real_findings):
            return "FAIL"
        return "UNKNOWN"

    @property
    def reasons(self) -> List[dict]:
        """Why the verdict is UNKNOWN ([] on FAIL)."""
        return stopgap_reasons() if self.verdict == "UNKNOWN" else []

    @property
    def undecided(self) -> List[Tuple[FileResult, Finding]]:
        """Policy assertions reported UNKNOWN (the stopgap's would-be passes)."""
        return [(fr, f) for fr in self.files for f in fr.findings
                if f.kind in UNKNOWN_KINDS]

    @property
    def passed(self) -> bool:
        """Never true in 0.4.1: the fail-closed stopgap emits no PASS, under
        `--fail-on none` too."""
        return allclear.passed()

    @property
    def score(self) -> Optional[int]:
        """Lowest per-file score across files that had rules (the gate is only as
        clean as its worst file); None if nothing parsed anywhere."""
        scored = [fr.score for fr in self.files if fr.score is not None]
        return min(scored) if scored else None


def run_gate(paths: List[str], policy: Optional[dict], fail_on: str = "high",
             vendor: str = "auto", as_of=None) -> GateResult:
    """Audit every path. One exception ledger is shared across the whole run, so
    `unused` is judged against the ENTIRE fleet — an exception that matches on
    device 400 is in use, even though it matched nothing on device 1."""
    ledger = evaluate(policy, as_of)
    files = [audit_file(p, policy, vendor, ledger) for p in paths]
    finalize(ledger)
    gate = GateResult(files, fail_on, vendor=vendor or "auto")
    gate.ledger = ledger
    gate.policy = policy
    # Exceptions that did NOT apply are reported against the policy itself.
    # An INVALID one is high severity: it looks like protection and gives none.
    if files and ledger.entries:
        files[0].findings = list(files[0].findings) + ledger.problems
    return gate


# --------------------------------------------------------------------------- #
# file discovery
# --------------------------------------------------------------------------- #
def discover(patterns: List[str]) -> Tuple[List[str], List[str]]:
    """Expand each pattern to a sorted, de-duplicated list of existing files.

    A pattern may be a literal file (kept as-is), a glob (recursive `**`
    supported), or a DIRECTORY (walked recursively for all files — so a natural
    `configs: firewall` works, not only `firewall/**/*`).

    Returns (files, unmatched_patterns). A pattern that matches NOTHING is a
    gate-level error, never silently dropped: a typo'd `configs:` entry would
    otherwise mean that firewall is simply never audited — green check, zero
    coverage."""
    seen: Dict[str, None] = {}
    unmatched: List[str] = []
    for pat in patterns:
        if os.path.isfile(pat):
            seen.setdefault(pat, None)
            continue
        if os.path.isdir(pat):
            hits = [m for m in sorted(glob.glob(os.path.join(pat, "**", "*"),
                                                recursive=True))
                    if os.path.isfile(m)]
        else:
            hits = [m for m in sorted(glob.glob(pat, recursive=True))
                    if os.path.isfile(m)]
        if not hits:
            unmatched.append(pat)
        for m in hits:
            seen.setdefault(m, None)
    return list(seen), unmatched


# --------------------------------------------------------------------------- #
# SARIF 2.1.0
# --------------------------------------------------------------------------- #
def _sarif_uri(path: str) -> str:
    """A repo-relative, forward-slash URI for SARIF artifactLocation.

    Relative to $GITHUB_WORKSPACE (the checkout root) when set — the Action may
    run with a `working-directory:` below the root, and a CWD-relative URI would
    then point at a nonexistent repo path, silently detaching every annotation.
    A file OUTSIDE the workspace keeps its absolute path (an escaping `../` URI
    is unmappable either way; absolute is at least unambiguous)."""
    ap = os.path.abspath(path)
    root = os.environ.get("GITHUB_WORKSPACE") or os.getcwd()
    try:
        rel = os.path.relpath(ap, root)
    except ValueError:                      # different drive (Windows)
        rel = None
    if rel is None or rel == ".." or rel.startswith(".." + os.sep):
        return ap.replace(os.sep, "/")
    return rel.replace(os.sep, "/")


def _fingerprint(uri: str, f: Finding) -> str:
    """A CONTENT-based stable id for GitHub alert matching. Keyed on what the
    finding IS (file, ACL, kind, normalized rule text, witness) — never on the
    match-order `seq`, which shifts whenever an unrelated rule is inserted above
    and would close-and-reopen every downstream alert on each PR. The witness
    keeps two different boundary breaches on the SAME rule distinct."""
    acl_seq = _split_rule_id(f.rule_id)
    acl = acl_seq[0] if acl_seq else f.rule_id
    rule_text = " ".join(f.rule.split())
    body = "|".join((uri, acl, f.kind, rule_text, f.witness))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:32]


UNCERTIFIED_RULE = "rulehawk/uncertified"
_UNCERTIFIED_TEXT = (
    f"Reason: {STOPGAP_MESSAGE}. A run with nothing "
    "flagged is UNKNOWN, not a clean result. "
    "This note is not a finding in the file; the exit code (3) is what blocks.")


def to_sarif(gate: GateResult, version: Optional[str] = None) -> str:
    """Render findings as SARIF 2.1.0 for `github/codeql-action/upload-sarif`.

    Info findings (segmentation-unknown) are omitted — they are not
    annotations, and SARIF never carries a pass result. Every other finding becomes one result located on its exact
    source line, so GitHub renders it inline on the PR diff. Every uncertified
    file (every file, in this release) adds one `rulehawk/uncertified` note."""
    if version is None:
        from . import __version__ as version
    rules: List[dict] = []
    rule_index: Dict[str, int] = {}
    results: List[dict] = []
    fp_seen: Dict[str, int] = {}    # occurrence salt: two IDENTICAL rules that are
    for fr, f in gate.real_findings:    # both e.g. `redundant` stay distinct alerts
        if f.kind not in rule_index:
            rule_index[f.kind] = len(rules)
            rules.append({
                "id": f.kind,
                "name": "".join(w.capitalize() for w in f.kind.split("-")),
                "shortDescription": {"text": _KIND_HELP.get(f.kind, f.kind)},
                "fullDescription": {"text": _KIND_HELP.get(f.kind, f.kind)},
                "helpUri": f"{_REPO_URL}#what-it-finds",
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(f.severity, "note")},
                "properties": {
                    "security-severity": _SECURITY_SEVERITY.get(f.severity, "0.0"),
                    "tags": ["firewall", "segmentation", "network-security"],
                },
            })
        msg = f.message
        if f.witness:
            msg += f"\nWitness packet: {f.witness}"
        if f.cited:
            msg += f"\nCause: {f.cited}"
        if f.fix:
            msg += f"\nFix: {f.fix}"
        line = fr.line_of(f)
        fp = _fingerprint(_sarif_uri(fr.path), f)
        n = fp_seen.get(fp, 0)
        fp_seen[fp] = n + 1
        if n:
            fp = f"{fp}:{n}"
        results.append({
            "ruleId": f.kind,
            "ruleIndex": rule_index[f.kind],
            "level": _SARIF_LEVEL.get(f.severity, "note"),
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(fr.path)},
                    "region": {"startLine": line},
                },
            }],
            "partialFingerprints": {
                # Content-based (see _fingerprint): keyed on file/ACL/kind/rule
                # text/witness — never the match-order seq, which shifts on any
                # insertion above and would churn every downstream alert. The
                # witness keeps distinct boundary breaches via the SAME rule as
                # separate alerts (rule_id+kind alone would collapse them).
                "ruleHawk/v2": fp,
            },
        })
    # Fail-closed: a file that parsed to zero rules (or could not be read) must
    # surface in code scanning, never masquerade as clean. One file-level error.
    for fr in gate.parse_failures:
        if "RH-PARSE-000" not in rule_index:
            rule_index["RH-PARSE-000"] = len(rules)
            rules.append({
                "id": "RH-PARSE-000",
                "name": "NoRulesParsed",
                "shortDescription": {"text": "No firewall rules parsed from this file."},
                "fullDescription": {"text": "RuleHawk could not extract any rules "
                                    "from this file — it is NOT a clean bill of "
                                    "health. Check the vendor/format, or force "
                                    "--vendor."},
                "helpUri": f"{_REPO_URL}#vendors",
                "defaultConfiguration": {"level": "error"},
                "properties": {"security-severity": "7.0",
                               "tags": ["firewall", "parse"]},
            })
        detail = (f"could not read file: {fr.error}" if fr.status == "error"
                  else "no rules parsed (failing closed — not a clean bill of health)")
        results.append({
            "ruleId": "RH-PARSE-000",
            "ruleIndex": rule_index["RH-PARSE-000"],
            "level": "error",
            "message": {"text": f"RuleHawk parsed zero rules from "
                                f"{_sarif_uri(fr.path)} — {detail}."},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(fr.path)},
                    "region": {"startLine": 1},
                },
            }],
            "partialFingerprints": {
                "ruleHawk/v2": f"{_sarif_uri(fr.path)}:parse-failure",
            },
        })
    # An empty SARIF run reads as an all-clear in code scanning. No file is
    # certified in this release (allclear), so every file gets one note saying
    # so (design v2 section 3.1, review v4 delta R4-L2). Level `note`, so a repo
    # that blocks on warnings is not newly blocked: blocking stays with exit 3.
    # The fingerprint is the rule id and the file path, never a line, so the
    # alert does not churn between runs. One note per distinct URI: a file
    # given twice (a.cfg and ./a.cfg) is one file.
    seen = set()
    for fr in gate.files:
        if allclear.certified():
            continue
        uri = _sarif_uri(fr.path)
        if uri in seen:
            continue
        seen.add(uri)
        if UNCERTIFIED_RULE not in rule_index:
            rule_index[UNCERTIFIED_RULE] = len(rules)
            rules.append({
                "id": UNCERTIFIED_RULE,
                "name": "Uncertified",
                "shortDescription": {"text": "RuleHawk did not certify this file."},
                "fullDescription": {"text": _UNCERTIFIED_TEXT},
                "helpUri": f"{_REPO_URL}/blob/main/docs/github-action.md#exit-codes--verdict",
                "defaultConfiguration": {"level": "note"},
                "properties": {"tags": ["firewall", "certification"]},
            })
        results.append({
            "ruleId": UNCERTIFIED_RULE,
            "ruleIndex": rule_index[UNCERTIFIED_RULE],
            "level": "note",
            "message": {"text": f"{uri} is not certified. {_UNCERTIFIED_TEXT}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                },
            }],
            "partialFingerprints": {"ruleHawk/v2": f"{UNCERTIFIED_RULE}:{uri}"},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "RuleHawk",
                "informationUri": _REPO_URL,
                "version": version,
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


# --------------------------------------------------------------------------- #
# JSON (machine aggregate)
# --------------------------------------------------------------------------- #
def to_json(gate: GateResult) -> str:
    d = {
        "passed": gate.passed,
        # FAIL | UNKNOWN, never PASS (fail-closed stopgap). Under fail-on none
        # the real verdict, with enforced false and exit_code 0.
        "verdict": gate.verdict,
        "enforced": gate.enforced,
        "reasons": gate.reasons,
        "exit_code": gate.exit_code(),
        "fail_on": gate.fail_on,
        "worst_severity": gate.worst,
        "score": gate.score,
        "files_audited": len(gate.files),
        "rules_analyzed": gate.total_rules,
        "findings_by_severity": gate.counts(),
        "violations": len(gate.violations),
        "undecided_assertions": len(gate.undecided),
        "parse_failures": [fr.path for fr in gate.parse_failures],
        "files": [{
            "path": fr.path,
            "vendor": fr.vendor,
            "status": fr.status,
            "rules_analyzed": fr.n_rules,
            "score": fr.score,
            "error": fr.error,
            "findings": [{
                "rule_id": f.rule_id, "kind": f.kind, "severity": f.severity,
                "line": fr.line_of(f), "message": f.message, "rule": f.rule,
                "cited": f.cited, "fix": f.fix, "witness": f.witness,
                "verdict": f.verdict, "reasons": list(f.reasons or []),
            } for f in _sorted(fr.findings)],
            "parse_notes": fr.notes,
        } for fr in gate.files],
    }
    if dialects.shadow_on():
        # #42 slice 3: the boundary result per file, only under
        # RULEHAWK_SHADOW=1; without it the JSON is unchanged.
        # The vendor value read through the gate's aliases, as _pick_parser
        # reads it (`ios`, `cisco`, `juniper`...; review of #49, F2).
        asked = gate.vendor if gate.vendor == "auto" else \
            _VENDORS.get(gate.vendor.lower(), gate.vendor)
        for entry, fr in zip(d["files"], gate.files):
            entry["shadow"] = dialects.shadow_block(
                fr.raw or b"", asked, gate.policy,
                dialects.legacy_reasons(fr.findings, fr.notes))
    return json.dumps(d, indent=2)


# --------------------------------------------------------------------------- #
# Markdown report (Step Summary + PR comment share this body)
# --------------------------------------------------------------------------- #
_COMMENT_MARKER = "<!-- rulehawk-gate -->"   # sticky-comment find/replace anchor
FOOTER = (f"<sub>RuleHawk runs entirely inside your runner — your config never "
          f"leaves your infrastructure. · [docs]({_REPO_URL})</sub>")

# Brand voice: flat, no decorative emoji (matches the de-vibed Carbon web UI).
# A single ✅/❌ for the binary verdict is kept — it mirrors report.to_text and is
# the universal CI convention. Severities are plain text labels.
_SEV_BADGE = {"critical": "**CRITICAL**", "high": "**HIGH**", "medium": "**MEDIUM**",
              "low": "**LOW**", "info": "**INFO**"}


def _sorted(findings: List[Finding]) -> List[Finding]:
    # Numeric-aware: `EDGE:10` must sort after `EDGE:2`, not before it.
    def key(f: Finding):
        acl_seq = _split_rule_id(f.rule_id)
        acl, seq = acl_seq if acl_seq else (f.rule_id, 0)
        return (-_SEV_RANK.get(f.severity, 0), acl, seq)
    return sorted(findings, key=key)


def to_markdown(gate: GateResult, *, title: str = "RuleHawk firewall gate") -> str:
    """A self-contained markdown report used verbatim as the Step Summary and the
    PR comment body (the comment prepends a hidden marker for sticky updates)."""
    counts = gate.counts()
    pf = gate.parse_failures
    if gate.invalid_inputs and not gate.enforced:
        verdict = (f"**FAIL (fail-closed)** — {len(gate.invalid_inputs)} "
                   f"file(s) could not be read, are malformed or parsed to "
                   f"zero rules. The gate exits 2 in every mode, advisory "
                   f"included.")
    elif not gate.enforced:
        # Same headline form as the 0.5.0 gate, so `rulehawk combine` reads it.
        verdict = (f"**{gate.verdict} (not enforced)** — advisory mode: not a "
                   f"pass. `fail-on: none` never "
                   f"blocks, so this check exits 0, but the verdict is "
                   f"{gate.verdict}"
                   + (f" (`{STOPGAP_CODE}`: {STOPGAP_MESSAGE})."
                      if gate.verdict == "UNKNOWN" else "."))
    elif gate.exit_code() == 3:
        verdict = (f"**UNKNOWN** — no finding at or above `{gate.fail_on}`, but "
                   f"this run is not certified (`{STOPGAP_CODE}`: "
                   f"{STOPGAP_MESSAGE}). Exit 3 fails the check.")
    elif pf and not gate.violations:
        verdict = (f"**FAIL (fail-closed)** — {len(pf)} file(s) parsed to zero "
                   f"rules. That is not a clean bill of health; the gate blocks "
                   f"rather than assume isolation it could not verify.")
    else:
        extra = (f" plus {len(pf)} unparseable file(s)" if pf else "")
        verdict = (f"**FAIL** — {len(gate.violations)} finding(s) at or above "
                   f"`{gate.fail_on}`{extra} block this change.")
    icon = "❌"          # fail-closed stopgap: no verdict is a pass
    sc = gate.score
    lines: List[str] = []
    lines.append(f"## {icon} {title}")
    lines.append("")
    lines.append(verdict)
    lines.append("")
    lines.append("<sub>Rule-layer audit: routing, NAT and topology are not "
                 "evaluated.</sub>")
    lines.append("")
    # Headline metrics row.
    score_txt = f"{sc}/100" if sc is not None else "—"
    lines.append(f"| Score | Files | Rules | Critical | High | Medium | Low |")
    lines.append(f"|---|---|---|---|---|---|---|")
    lines.append(f"| {score_txt} | {len(gate.files)} | {gate.total_rules} | "
                 f"{counts['critical']} | {counts['high']} | {counts['medium']} | "
                 f"{counts['low']} |")
    lines.append("")

    # Segmentation witnesses get their own callout — the headline value.
    seg = [(fr, f) for fr, f in gate.real_findings
           if f.kind == "segmentation-violation"]
    if seg:
        lines.append("### Segmentation violations")
        lines.append("")
        lines.append("A declared zone boundary is breached. Each row is a concrete "
                     "packet the config **permits** that it must not:")
        lines.append("")
        lines.append("| Witness packet | Where | Fix |")
        lines.append("|---|---|---|")
        for fr, f in seg:
            loc = f"`{_sarif_uri(fr.path)}:{fr.line_of(f)}`"
            lines.append(f"| `{f.witness}` | {loc} | {f.fix} |")
        lines.append("")
    # A finding only a forwarding model can answer gets one "next step" line;
    # everything else stays quiet (see boundary.py for what triggers it).
    handoff = boundary_markdown(f for fr in gate.files for f in fr.findings)
    if handoff:
        lines += handoff
        lines.append("")

    # Per-file breakdown.
    for fr in gate.files:
        real = [f for f in fr.findings if f.severity != "info"]
        ok = [f for f in fr.findings if f.kind == "segmentation-unknown"]
        conn_ok = [f for f in fr.findings if f.kind == "connectivity-unknown"]
        if fr.status == "error":
            lines.append(f"<details><summary>❌ <code>{_sarif_uri(fr.path)}</code> "
                         f"— ERROR, could not read: {fr.error}</summary></details>")
            lines.append("")
            continue
        if fr.status == "no_rules_parsed":
            lines.append(f"<details><summary>❌ <code>{_sarif_uri(fr.path)}</code> "
                         f"— <b>no rules parsed</b> (not a clean bill of health; check "
                         f"the vendor/format)</summary>")
            lines += _notes_block(fr.notes)
            lines.append("</details>")
            lines.append("")
            continue
        head_icon = "❌" if any(f.severity in ("critical", "high") for f in real) else "·"
        fscore = f"{fr.score}/100" if fr.score is not None else "—"
        summ = (f"{head_icon} <code>{_sarif_uri(fr.path)}</code> "
                f"<sub>({fr.vendor}, {fr.n_rules} rules, score {fscore}, "
                f"{len(real)} finding(s))</sub>")
        lines.append(f"<details><summary>{summ}</summary>")
        lines.append("")
        if not real:
            lines.append(f"No hygiene/segmentation findings; verdict UNKNOWN "
                         f"(`{STOPGAP_CODE}`: {STOPGAP_MESSAGE}).")
        for f in _sorted(real):
            lines.append(f"- {_SEV_BADGE.get(f.severity, f.severity)} "
                         f"**{f.kind}** "
                         f"(`{_sarif_uri(fr.path)}:{fr.line_of(f)}`)  ")
            lines.append(f"  `{f.rule}`  ")
            lines.append(f"  {f.message}  ")
            if f.witness:
                lines.append(f"  witness: `{f.witness}`  ")
            if f.cited:
                lines.append(f"  cause: {f.cited}  ")
            if f.fix:
                lines.append(f"  fix: _{f.fix}_  ")
        if ok:
            lines.append("")
            lines.append(f"Segmentation UNKNOWN (`{STOPGAP_CODE}`: "
                         f"{STOPGAP_MESSAGE}): "
                         + ", ".join(f"`{f.rule_id.replace('!->', ' → ')}`" for f in ok))
        if conn_ok:
            lines.append("")
            lines.append(f"Connectivity UNKNOWN (must_reach; `{STOPGAP_CODE}`: "
                         f"{STOPGAP_MESSAGE}): "
                         + ", ".join(f"`{f.witness}`" for f in conn_ok))
        if fr.notes:
            lines += _notes_block(fr.notes)
        lines.append("</details>")
        lines.append("")

    lines.append("")
    lines.append(FOOTER)
    return "\n".join(lines)


def _notes_block(notes: List[str], cap: int = 25) -> List[str]:
    if not notes:
        return []
    out = ["", f"<i>Parse notes ({len(notes)}):</i>", ""]
    for n in notes[:cap]:
        out.append(f"- {n}")
    if len(notes) > cap:
        out.append(f"- …and {len(notes) - cap} more (see `--json`).")
    return out


def comment_body(gate: GateResult) -> str:
    return f"{_COMMENT_MARKER}\n{to_markdown(gate)}"


# --------------------------------------------------------------------------- #
# result record — one per gate run, combined into one PR comment by
# `rulehawk combine` (rulehawk/combine.py)
# --------------------------------------------------------------------------- #
RESULT_SCHEMA = "rulehawk.result/v1"


def _run_identity() -> Tuple[str, int]:
    """The CI job and run attempt this gate ran in (empty / 1 outside CI)."""
    try:
        attempt = int(os.environ.get("GITHUB_RUN_ATTEMPT") or 1)
    except ValueError:
        attempt = 1
    return os.environ.get("GITHUB_JOB", ""), attempt


def to_result(gate: GateResult, label: str) -> str:
    """The machine record `rulehawk combine` reads: the verdict, the numbers
    behind it, and the full markdown report for the PR comment."""
    job, attempt = _run_identity()
    return json.dumps({
        "schema": RESULT_SCHEMA,
        "label": label,
        "job": job,
        "attempt": attempt,
        "passed": gate.passed,
        "exit_code": gate.exit_code(),
        "fail_on": gate.fail_on,
        "worst": gate.worst,
        "violations": len(gate.violations),
        "parse_failures": len(gate.parse_failures),
        "verdict": gate.verdict,
        "enforced": gate.enforced,
        "markdown": to_markdown(gate),
    }, indent=2)


def _failed_result(label: str, fail_on: str, reason: str) -> str:
    """A record for a gate that stopped before auditing anything (bad input,
    no files matched): it FAILS closed, like the exit code."""
    job, attempt = _run_identity()
    md = (f"## ❌ RuleHawk firewall gate\n\n**FAIL (fail-closed)** — the gate "
          f"stopped before auditing: {reason}\n\n{FOOTER}")
    return json.dumps({
        "schema": RESULT_SCHEMA, "label": label, "job": job, "attempt": attempt,
        "passed": False, "exit_code": 2, "verdict": "FAIL",
        "enforced": True, "fail_on": fail_on, "worst": "none",
        "violations": 0, "parse_failures": 0, "markdown": md,
    }, indent=2)


def _write_atomic(path: str, content: str) -> None:
    """Write via a temp file + rename, so a reader never sees half a record."""
    if path == "-":
        print(content)
        return
    tmp = f"{path}.tmp-{os.getpid()}"
    _write(tmp, content)
    os.replace(tmp, path)


# --------------------------------------------------------------------------- #
# console (CI log) renderer — concise, greppable
# --------------------------------------------------------------------------- #
def to_console(gate: GateResult) -> str:
    counts = gate.counts()
    sc = gate.score
    out: List[str] = []
    out.append("=" * 68)
    out.append(" RuleHawk CI gate")
    out.append("=" * 68)
    for fr in gate.files:
        if fr.status == "error":
            out.append(f"  [ERROR] {fr.path}: {fr.error}")
            continue
        if fr.status == "no_rules_parsed":
            out.append(f"  [WARN ] {fr.path}: no rules parsed, not audited "
                       f"({no_rules_reason(fr, gate.vendor)})")
            continue
        real = [f for f in fr.findings if f.severity != "info"]
        tag = "FAIL" if any(f.severity in ("critical", "high") for f in real) else (
            "WARN" if real else "UNKNOWN")
        out.append(f"  [{tag:5}] {fr.path}  ({fr.vendor}, {fr.n_rules} rules, "
                   f"score {fr.score}, {len(real)} findings)")
        for f in _sorted(real):
            out.append(f"            {f.severity.upper():8} {f.kind} "
                       f"@ {os.path.basename(fr.path)}:{fr.line_of(f)}")
            if f.witness:
                out.append(f"                     witness: {f.witness}")
    out.append("-" * 68)
    score_txt = f"{sc}/100" if sc is not None else "n/a"
    out.append(f"  score {score_txt}   "
               + "  ".join(f"{k}:{counts[k]}" for k in ("critical", "high",
                                                        "medium", "low")))
    if gate.invalid_inputs and not gate.enforced:
        out.append(f"  VERDICT: FAIL (exit 2, fail-closed) — "
                   f"{len(gate.invalid_inputs)} file(s) could not be read, "
                   f"are malformed or parsed to zero rules (exit 2 in every "
                   f"mode)")
    elif not gate.enforced:
        out.append(f"  VERDICT: {gate.verdict} (not enforced: --fail-on none, "
                   f"exit 0; advisory mode: not a pass)"
                   + (f" — {STOPGAP_CODE}: {STOPGAP_MESSAGE}"
                      if gate.verdict == "UNKNOWN" else ""))
    elif gate.exit_code() == 3:
        out.append(f"  VERDICT: UNKNOWN (exit 3) — nothing at or above "
                   f"{gate.fail_on}; {STOPGAP_CODE}: {STOPGAP_MESSAGE}")
    elif gate.exit_code() == 2:
        n = len(gate.parse_failures)
        out.append(f"  VERDICT: FAIL (exit 2, fail-closed) — {n} file(s) parsed "
                   f"to zero rules; cannot certify isolation")
    else:
        out.append(f"  VERDICT: FAIL — {len(gate.violations)} finding(s) "
                   f">= {gate.fail_on} (threshold --fail-on {gate.fail_on})")
    out.append("  SCOPE  : rule layer only; routing, NAT and topology not "
               "evaluated")
    if triggers(f for fr in gate.files for f in fr.findings):
        out.append("  NEXT   : delivery and change impact need a forwarding "
                   "model (e.g. Batfish)")
    out.append("=" * 68)
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# CLI:  rulehawk gate [files/globs...] [options]
# --------------------------------------------------------------------------- #
_USAGE = """rulehawk gate — audit firewall/ACL configs and gate a pull request

usage:
  rulehawk gate <file-or-glob>... [options]

options:
  --policy PATH        segmentation policy JSON (zones + must_not_reach)
  --fail-on LEVEL      fail the gate at this severity or worse:
                       critical | high | medium | low | none   (default: high)
  --vendor V           force a vendor for every file:
                       auto | ios | junos | panos | iptables | nxos | eos | aws-sg
                       (default: auto)
  --sarif PATH         write a SARIF 2.1.0 report (for code scanning)
  --summary PATH       write the markdown report ('-' for stdout); defaults to
                       $GITHUB_STEP_SUMMARY when that env var is set
  --comment PATH       write the sticky PR-comment markdown body
  --result PATH        write this run's result record, for `rulehawk combine`
  --label TEXT         name this check in a combined comment (default: the
                       file patterns and the policy)
  --json PATH          write the machine aggregate ('-' for stdout)
  --evidence PATH      write the compliance-evidence artifact ('-' for stdout):
                       provenance + policy attestations (FAILED /
                       INDETERMINATE) + control references, across every
                       config audited
  --evidence-md PATH   the same artifact as a readable markdown document
  -q, --quiet          suppress the console report
  -h, --help           show this help

""" + exitcodes.help_section("gate")


def _take(argv: List[str], flag: str) -> Optional[str]:
    """Pop `--flag VALUE` from argv; return VALUE or None."""
    if flag in argv:
        k = argv.index(flag)
        if k + 1 >= len(argv):
            print(f"rulehawk gate: {flag} requires a value", file=sys.stderr)
            raise SystemExit(2)
        val = argv[k + 1]
        del argv[k:k + 2]
        return val
    return None


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or "-h" in argv or "--help" in argv:
        print(_USAGE)
        return exitcodes.HELP if argv else exitcodes.INVALID
    quiet = False
    for q in ("-q", "--quiet"):
        if q in argv:
            quiet = True
            argv.remove(q)
    policy_path = _take(argv, "--policy")
    fail_on = (_take(argv, "--fail-on") or "high").lower()
    vendor = (_take(argv, "--vendor") or "auto").lower()
    sarif_path = _take(argv, "--sarif")
    summary_path = _take(argv, "--summary")
    comment_path = _take(argv, "--comment")
    json_path = _take(argv, "--json")
    evidence_path = _take(argv, "--evidence")
    evidence_md_path = _take(argv, "--evidence-md")
    result_path = _take(argv, "--result")
    label = _take(argv, "--label")

    def _label() -> str:
        if label:
            return label
        pats = " ".join(a for a in argv if not a.startswith("-"))
        return pats + (f" · {policy_path}" if policy_path else "")

    def stop(reason: str) -> int:
        """Usage/input error: exit 2 (fail-closed), and when a result record
        was asked for, record the failure so a combined comment cannot read
        this check as missing or passed."""
        print(f"rulehawk gate: {reason}", file=sys.stderr)
        if result_path:
            try:
                _write_atomic(result_path, _failed_result(_label(), fail_on, reason))
            except OSError as e:
                print(f"rulehawk gate: cannot write output: {e}", file=sys.stderr)
        return 2

    if fail_on not in ("critical", "high", "medium", "low", "none"):
        return stop(f"bad --fail-on {fail_on!r}")
    if vendor != "auto" and vendor not in _VENDORS:
        return stop(f"unknown --vendor {vendor!r} "
                    "(choose: auto | ios | junos | panos | iptables | nxos | eos | aws-sg)")

    # Anything still flag-shaped is an unknown option. Silently dropping it made
    # `--fail-onn low` run at the default threshold with `low` as a (dead) file
    # pattern — the user's intent ignored twice over.
    unknown = [a for a in argv if a.startswith("-") and a != "-"]
    if unknown:
        print(_USAGE, file=sys.stderr)
        return stop(f"unknown option(s): {' '.join(unknown)}")

    patterns = [a for a in argv if not a.startswith("-")]
    if not patterns:
        return stop("no config files/globs given")
    paths, unmatched = discover(patterns)
    if unmatched:
        # Fail closed: a pattern matching nothing means a config that is never
        # audited. Do not run a partial gate and call it green.
        return stop(f"no files matched pattern(s): {', '.join(unmatched)}")
    if not paths:
        return stop(f"no files matched {patterns}")

    policy: Optional[dict] = None
    policy_raw: Optional[bytes] = None
    if policy_path:
        try:
            with open(policy_path, "rb") as _pf:
                policy_raw = _pf.read()
            policy = json.loads(policy_raw.decode("utf-8"))
        except (OSError, ValueError) as e:
            return stop(f"cannot read policy {policy_path!r}: {e}")
        shape = policy_shape_errors(policy)
        if shape:
            return stop(f"invalid policy {policy_path!r}: " + "; ".join(shape))

    gate = run_gate(paths, policy, fail_on, vendor)

    # When a machine artifact is written to stdout ('-'), the human console
    # report must NOT interleave with it (that corrupts the JSON/markdown a
    # pipe consumes). Route the console to stderr in that case.
    stdout_machine = "-" in (json_path, summary_path, sarif_path, comment_path,
                             result_path)
    if not quiet:
        print(to_console(gate), file=(sys.stderr if stdout_machine else sys.stdout))

    try:
        if sarif_path:
            _write(sarif_path, to_sarif(gate))
        if json_path:
            _emit(json_path, to_json(gate))
        if evidence_path or evidence_md_path:
            art = build_evidence([fr.to_subject() for fr in gate.files],
                                 policy=policy, policy_source=policy_path or "",
                                 policy_raw=policy_raw, generator="ci")
            if evidence_path:
                _emit(evidence_path, json.dumps(art, indent=2))
            if evidence_md_path:
                _emit(evidence_md_path, to_evidence_markdown(art))
        # Step summary: explicit path, else GitHub's env file when present.
        summary_target = summary_path or os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_target:
            _emit(summary_target, to_markdown(gate), append=(summary_path is None))
        if comment_path:
            _write(comment_path, comment_body(gate))
        if result_path:
            _write_atomic(result_path, to_result(gate, _label()))
    except OSError as e:
        # An unwritable output path must read as an infra/usage error (2), not
        # as "findings blocked this change" (1) or a traceback.
        print(f"rulehawk gate: cannot write output: {e}", file=sys.stderr)
        return 2

    return gate.exit_code()


def _write(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content if content.endswith("\n") else content + "\n")


def _emit(path: str, content: str, append: bool = False) -> None:
    if path == "-":
        print(content)
        return
    with open(path, "a" if append else "w", encoding="utf-8") as fh:
        fh.write(content if content.endswith("\n") else content + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
