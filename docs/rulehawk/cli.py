"""RuleHawk CLI:  rulehawk <config-file> [--json] [--junos] [--panos] [--iptables]

Day-1 value: point it at a firewall/ACL config file (Cisco IOS extended ACL,
Cisco ASA, NX-OS, Arista EOS, Juniper Junos firewall filter, Palo Alto PAN-OS
security policy, or Linux iptables/ip6tables filter rules) and get a ranked
hygiene report in seconds. The vendor is auto-detected; force Junos with
--junos, PAN-OS with --panos, or iptables with --iptables. Reads stdin if no file.

Subcommand:  rulehawk gate <file-or-glob>... [--policy P] [--fail-on LEVEL] ...
audits many configs at once and emits SARIF + a PR-comment + a step summary for
the GitHub Action gate (see rulehawk/gate.py). `rulehawk gate --help` for detail.

Optional PATH-GROUNDING: with `--policy P --hh-snapshot DIR --hh-from DEVICE`,
each segmentation-violation witness is routed through Hammerhead's forwarding
model (`hammerhead reachability`) so violations on infeasible routing paths are
suppressed to informational while confirmed leaks are stamped path-confirmed.
Soundness: only a deterministic, NAT-free "not delivered" verdict ever downgrades
a finding — NAT/error/unknown-device fail closed and keep it. See pathground.py.
"""

from __future__ import annotations

import json
import os
import sys

from .analyze import analyze, score
from .evidence import Subject, build_evidence, to_evidence_markdown
from .model import InvalidInput, strip_pager
from .parse import parse_acls
from .parse_awssg import detect as detect_awssg, parse_awssg
from .parse_eos import detect as detect_eos, parse_eos
from .parse_iptables import detect as detect_iptables, parse_iptables
from .parse_junos import detect as detect_junos, parse_junos
from .parse_nxos import detect as detect_nxos, parse_nxos
from .parse_panos import detect as detect_panos, parse_panos
from .pathground import HammerheadReachOracle, path_ground
from . import dialects, exitcodes
from .report import exit_code, to_json, to_text
from .riskaccept import apply_to_findings, evaluate, finalize
from .segcheck import check_segmentation, policy_shape_errors


_USAGE = """rulehawk — firewall/ACL hygiene auditor (single-file report)

usage:
  rulehawk <config-file> [options]         audit ONE config file (exactly one)
  rulehawk - [options]                     read the config from stdin
  cat config | rulehawk [options]          piped stdin also works
  rulehawk gate <file-or-glob>... [...]    multi-file CI gate (`rulehawk gate --help`)
  rulehawk combine <results>... [...]      one PR comment for several gate runs
  rulehawk mcp                             the MCP server over stdio (same as
                                           `rulehawk-mcp`; needs the mcp extra)

options:
  --json               emit the machine-readable JSON report instead of text
  --evidence           emit the compliance-evidence artifact (JSON): provenance,
                       policy attestations (FAILED / INDETERMINATE), control
                       references
  --evidence-md        the same artifact as a readable markdown document
  --junos              force the Juniper Junos parser (skip auto-detection)
  --panos              force the Palo Alto PAN-OS parser (skip auto-detection)
  --iptables           force the Linux iptables parser (skip auto-detection)
  --policy PATH        segmentation policy JSON (zones + must_not_reach)
  --hh-snapshot DIR    Hammerhead snapshot dir for path-grounding (needs --hh-from
                       and a Hammerhead install)
  --hh-from DEVICE     source device for path-grounding (needs --hh-snapshot)
  --hh-ingress NAME    interface of --hh-from the probes are received on, passed
                       as `hammerhead traceroute --ingress` (a Cisco ASA decides
                       traffic by it; without it such probes stay INDETERMINATE)
  -h, --help           show this help

Vendor is auto-detected: Cisco IOS/ASA, Cisco NX-OS, Arista EOS, Juniper Junos,
Palo Alto PAN-OS, Linux iptables/ip6tables, AWS Security Groups
(`aws ec2 describe-security-groups` JSON).

Single-file mode takes exactly one config file. To audit several at once (e.g.
a shell glob like `rulehawk configs/*.txt`), use `rulehawk gate <files...>` —
passing extra files here is an error (exit 2), never a partial audit.

Scope: the rule layer only. RuleHawk does not evaluate routing, NAT or
topology, so it cannot tell you what a change breaks on your network.

""" + exitcodes.help_section("file")


def _take_opt(argv: list[str], name: str) -> str | None:
    """Pop `--name VALUE` from argv in place; return VALUE, or None if absent.
    Returns the sentinel '' when the flag is present but missing its value so the
    caller can emit a usage error."""
    if name not in argv:
        return None
    k = argv.index(name)
    if k + 1 >= len(argv):
        return ""  # present-but-empty -> caller reports the usage error
    val = argv[k + 1]
    del argv[k:k + 2]
    return val


def _parse(text: str, force_junos: bool, force_panos: bool,
           force_iptables: bool):
    """(aces, notes, vendor) for `text`: auto-detect, or the forced parser."""
    forced = force_junos or force_panos or force_iptables
    if force_junos or (not forced and detect_junos(text)):
        aces, notes = parse_junos(text)
        vendor = "junos"
    elif force_panos or (not forced and detect_panos(text)):
        aces, notes = parse_panos(text)
        vendor = "panos"
    elif force_iptables or (not forced and detect_iptables(text)):
        aces, notes = parse_iptables(text)
        vendor = "iptables"
    elif not forced and detect_awssg(text):
        aces, notes = parse_awssg(text)
        vendor = "aws-sg"
    elif not forced and detect_nxos(text):
        aces, notes = parse_nxos(text)
        vendor = "nxos"
    elif not forced and detect_eos(text):
        aces, notes = parse_eos(text)
        vendor = "eos"
    else:
        aces, notes = parse_acls(text)
        vendor = "ios-asa"
    return aces, notes, vendor


def _reason(e: Exception) -> str:
    if isinstance(e, InvalidInput):
        return str(e)
    return f"the parser could not read this input ({type(e).__name__}: {e})"


def _invalid_input(msg: str, as_json: bool) -> int:
    """Invalid input: a diagnostic and exit 2 (never a finding, never exit 1)."""
    print(f"rulehawk: {msg}", file=sys.stderr)
    if as_json:
        print(json.dumps({"status": "invalid_input", "verdict": "FAIL",
                          "error": msg, "rules_analyzed": 0, "findings": [],
                          "parse_notes": []}, indent=2))
    return exitcodes.INVALID


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Subcommand: `rulehawk gate ...` runs the multi-file CI gate (SARIF, PR
    # comment, severity threshold). Everything else is the single-file report.
    if argv and argv[0] == "combine":
        from .combine import main as combine_main
        return combine_main(argv[1:])
    if argv and argv[0] == "gate":
        from .gate import main as gate_main
        return gate_main(argv[1:])
    if argv and argv[0] == "mcp":
        from .mcp_server import main as mcp_main
        return mcp_main(argv[1:])
    # Help first: `rulehawk --help` / `-h` must print usage and exit 0, never
    # be mistaken for a config-file path (mirrors gate.py's pattern).
    if "-h" in argv or "--help" in argv:
        print(_USAGE)
        return exitcodes.HELP
    as_json = "--json" in argv
    as_evidence_md = "--evidence-md" in argv
    as_evidence = "--evidence" in argv or as_evidence_md
    force_junos = "--junos" in argv
    force_panos = "--panos" in argv
    force_iptables = "--iptables" in argv
    argv = [a for a in argv
            if a not in ("--json", "--evidence", "--evidence-md", "--junos",
                         "--panos", "--iptables")]
    hh_snapshot = _take_opt(argv, "--hh-snapshot")
    hh_from = _take_opt(argv, "--hh-from")
    hh_ingress = _take_opt(argv, "--hh-ingress")
    if hh_snapshot == "" or hh_from == "":
        print("rulehawk: --hh-snapshot and --hh-from each require a value",
              file=sys.stderr)
        return 2
    if hh_ingress == "":
        print("rulehawk: --hh-ingress requires an interface name", file=sys.stderr)
        return 2
    if bool(hh_snapshot) != bool(hh_from):
        print("rulehawk: path-grounding needs BOTH --hh-snapshot and --hh-from",
              file=sys.stderr)
        return 2
    if hh_ingress and not hh_snapshot:
        print("rulehawk: --hh-ingress needs --hh-snapshot and --hh-from",
              file=sys.stderr)
        return 2
    policy_path = None
    if "--policy" in argv:
        k = argv.index("--policy")
        if k + 1 >= len(argv):
            print("rulehawk: --policy requires a file", file=sys.stderr)
            return 2
        policy_path = argv[k + 1]
        del argv[k:k + 2]
    # Anything left that looks like a flag is an unknown option (bare "-" means
    # stdin). Reject it explicitly instead of trying to open() it as a file —
    # a typo like --jsn must say "unknown option", not "cannot read file".
    for a in argv:
        if a.startswith("-") and a != "-":
            print(f"rulehawk: unknown option {a!r} (see `rulehawk --help`)",
                  file=sys.stderr)
            return 2
    # Exactly one positional: silently auditing only argv[0] of a shell glob
    # (`rulehawk configs/*.txt`) would hand the user a verdict for one file
    # while they believe all were audited — the false bill of health this tool
    # exists to prevent. Fail closed with bad-usage (exit 2) and point at the
    # multi-file gate instead.
    if len(argv) > 1:
        print(f"rulehawk: got {len(argv)} config files; single-file mode "
              "audits exactly one — use `rulehawk gate <files...>` for "
              "multi-file audits", file=sys.stderr)
        return 2
    # Bare `rulehawk` on an interactive terminal would silently block on
    # sys.stdin.read(); print usage instead. Piped/redirected stdin still works.
    if not argv and sys.stdin.isatty():
        print(_USAGE, file=sys.stderr)
        return 2
    if argv and argv[0] != "-":
        try:
            # Read BYTES: the evidence artifact records the digest of exactly
            # what was audited, so an auditor can re-hash the file and get the
            # same value. Hashing a decoded copy would not survive that check.
            with open(argv[0], "rb") as _fh:
                raw = _fh.read()
        except OSError as e:
            if os.path.isdir(argv[0]):
                print(f"rulehawk: {argv[0]!r} is a directory. To audit every "
                      f"config in it, run:  rulehawk gate {argv[0]}",
                      file=sys.stderr)
            else:
                print(f"rulehawk: cannot read {argv[0]!r}: {e}", file=sys.stderr)
            return 2
        text = strip_pager(raw.decode("utf-8", "replace"))
        source = argv[0]
    else:
        # Read stdin as bytes and decode leniently: a non-UTF-8 config (a
        # latin-1 export, a stray BOM/binary) must degrade like the file path
        # does (errors="replace"), never crash with an uncaught
        # UnicodeDecodeError and exit 1 (the "finding found" code).
        try:
            raw = sys.stdin.buffer.read()
        except (AttributeError, OSError):
            raw = sys.stdin.read().encode("utf-8", "replace")
        text = strip_pager(raw.decode("utf-8", "replace"))  # no file, or explicit "-"
        source = "<stdin>"

    # Auto-detect vendor (same precedence order as gate.py _pick_parser).
    # "ios-asa" is the fallback: no positive signal was found.
    try:
        aces, notes, vendor = _parse(text, force_junos, force_panos,
                                     force_iptables)
    except Exception as e:  # noqa: BLE001 — any parser failure is invalid input
        return _invalid_input(f"cannot audit {source!r}: {_reason(e)}",
                              as_json and not as_evidence)
    findings = analyze(aces)
    policy = None
    policy_raw = None
    if policy_path:
        try:
            with open(policy_path, "rb") as _pf:
                policy_raw = _pf.read()
            policy = json.loads(policy_raw.decode("utf-8"))
        except (OSError, ValueError) as e:
            print(f"rulehawk: cannot read policy {policy_path!r}: {e}", file=sys.stderr)
            return 2
        shape = policy_shape_errors(policy)
        if shape:
            return _invalid_input(f"invalid policy {policy_path!r}: "
                                  + "; ".join(shape), as_json and not as_evidence)
        seg = check_segmentation(aces, policy)
        _ledger = evaluate(policy)
        seg = apply_to_findings(seg, _ledger, source)
        finalize(_ledger)
        seg = list(seg) + _ledger.problems
        if hh_snapshot and hh_from:
            oracle = (HammerheadReachOracle(hh_snapshot, hh_from, ingress=hh_ingress)
                      if hh_ingress else HammerheadReachOracle(hh_snapshot, hh_from))
            seg = path_ground(seg, oracle)
        findings += seg
    n_rules = len(aces)
    if as_evidence:
        art = build_evidence(
            [Subject(source=source, raw=raw, vendor=vendor, aces=aces,
                     findings=findings, notes=notes)],
            policy=policy, policy_source=policy_path or "",
            policy_raw=policy_raw)
        print(to_evidence_markdown(art) if as_evidence_md
              else json.dumps(art, indent=2))
    elif as_json:
        shadow = None
        if dialects.shadow_on():
            asked = ("junos" if force_junos else "panos" if force_panos
                     else "iptables" if force_iptables else "auto")
            shadow = dialects.shadow_block(raw, asked, policy,
                                           dialects.legacy_reasons(findings, notes))
        print(to_json(findings, notes, n_rules, vendor, shadow=shadow))
    else:
        print(to_text(findings, notes, n_rules, vendor))
    # Distinct exit codes: 1 finding at critical/high · 2 parse failure · 3
    # UNKNOWN (fail-closed stopgap: never 0, which would read as a PASS).
    # Exit 2 (fail-closed) when NOTHING was parsed: absence of findings must NOT
    # imply a clean audit when the input was never read as a firewall config.
    # An ACCEPTED finding is reported but does not fail the run — that is what a
    # time-boxed, attributed risk acceptance is for. It goes red again the day
    # the acceptance expires, by itself. See report.exit_code.
    return exit_code(findings, n_rules)


if __name__ == "__main__":
    raise SystemExit(main())
