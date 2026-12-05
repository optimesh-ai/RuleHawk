"""Outside review, 2026-12: removal advice from unmodelled fields, malformed
input, and the advisory-mode / glob documentation.

Each case is a synthetic config (RFC 5737 / RFC 3849 addresses only) under
tests/fixtures/outside_review/. One test per case.

- pan-remove: rule 1 denies `source-user known-user`, rule 2 denies everyone,
  rule 3 allows. RuleHawk dropped the source-user match and told the user rule
  2 was "safe to remove"; removing it admits unknown users through rule 3.
  A rule with a match field RuleHawk does not model gets a parse note and no
  remove / reorder advice, on either side of the comparison.
- pan-type / pan-intrazone: an `intrazone` rule cannot match traffic between
  two zones; the rule type is not modelled, so it is never a witness.
- aws-invalid / aws-partial: a non-integer FromPort crashed (ICMP) or was
  widened to ANY and proved a TCP/443 violation (TCP). Both are invalid input:
  a structured diagnostic and exit 2, never a traceback or exit 1.
- invalid-policy: `"src": ["SRC"]` crashed with exit 1. Invalid policy shapes
  are a diagnostic and exit 2.
"""

from __future__ import annotations

import json
import os
import re
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

from rulehawk import cli, gate  # noqa: E402

_FX = os.path.join(_ROOT, "tests", "fixtures", "outside_review")
_ADVICE_KINDS = ("redundant", "union-redundant", "intent-inversion-permit-dead",
                 "intent-inversion-deny-dead", "union-shadowed-permit-dead",
                 "union-shadowed-deny-dead")


def _fx(name: str) -> str:
    return os.path.join(_FX, name)


def _run_json(capsys, *argv):
    rc = cli.main(list(argv) + ["--json"])
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


# --------------------------------------------------------------------------- #
# Finding 1: no remove / reorder advice from a rule with an unmodelled field.
# --------------------------------------------------------------------------- #
def test_pan_remove_gives_no_removal_or_reorder_advice(capsys):
    rc, out, err = _run_json(capsys, _fx("pan-remove.cfg"))
    d = json.loads(out)
    kinds = [f["kind"] for f in d["findings"]]
    assert not set(kinds) & set(_ADVICE_KINDS), kinds
    assert "safe to remove" not in out
    assert "remove rule" not in out
    notes = " ".join(d["parse_notes"])
    assert "source-user" in notes and "not modelled" in notes
    assert rc == 3


def test_rule_with_unmodelled_field_is_not_reported_covered(tmp_path, capsys):
    # The covered side: an exact earlier deny covers a later deny that carries
    # a schedule. No remove advice for the later rule either.
    p = tmp_path / "sched.set"
    p.write_text(
        "set rulebase security rules ALL from any\n"
        "set rulebase security rules ALL to any\n"
        "set rulebase security rules ALL source 192.0.2.10\n"
        "set rulebase security rules ALL destination 198.51.100.20\n"
        "set rulebase security rules ALL application any\n"
        "set rulebase security rules ALL service any\n"
        "set rulebase security rules ALL action deny\n"
        "set rulebase security rules NIGHT from any\n"
        "set rulebase security rules NIGHT to any\n"
        "set rulebase security rules NIGHT source 192.0.2.10\n"
        "set rulebase security rules NIGHT destination 198.51.100.20\n"
        "set rulebase security rules NIGHT application any\n"
        "set rulebase security rules NIGHT service any\n"
        "set rulebase security rules NIGHT schedule NIGHTS\n"
        "set rulebase security rules NIGHT action deny\n")
    rc, out, _ = _run_json(capsys, str(p))
    d = json.loads(out)
    assert not {f["kind"] for f in d["findings"]} & set(_ADVICE_KINDS)
    assert any("schedule" in n and "not modelled" in n for n in d["parse_notes"])


@pytest.mark.parametrize("case", ["pan-type", "pan-intrazone"])
def test_pan_intrazone_rule_is_not_a_cross_zone_witness(case, capsys):
    rc, out, _ = _run_json(capsys, _fx(f"{case}.cfg"), "--policy",
                           _fx("policy-iso.json"))
    d = json.loads(out)
    assert "segmentation-violation" not in [f["kind"] for f in d["findings"]]
    assert any("rule-type" in n for n in d["parse_notes"])
    assert rc == 3


# --------------------------------------------------------------------------- #
# Finding 2: malformed input is a diagnostic and exit 2.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("case", ["aws-invalid.json", "aws-partial.json"])
def test_aws_non_integer_port_is_invalid_input(case, capsys):
    rc, out, err = _run_json(capsys, _fx(case), "--policy", _fx("policy-iso.json"))
    assert rc == 2
    assert "Traceback" not in err
    d = json.loads(out)
    assert d["status"] == "invalid_input"
    assert "FromPort" in d["error"]
    assert d["findings"] == []


def test_aws_inverted_port_range_is_not_a_witness(tmp_path, capsys):
    doc = {"SecurityGroups": [{"GroupId": "sg-0123456789abcdef0", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 445, "ToPort": 440,
         "IpRanges": [{"CidrIp": "192.0.2.10/32"}]}], "IpPermissionsEgress": []}]}
    p = tmp_path / "sg.json"
    p.write_text(json.dumps(doc))
    rc, out, _ = _run_json(capsys, str(p), "--policy", _fx("policy-iso.json"))
    d = json.loads(out)
    assert "segmentation-violation" not in [f["kind"] for f in d["findings"]]
    assert rc == 3


def test_invalid_policy_shape_is_exit_2(capsys):
    rc, out, err = _run_json(capsys, _fx("invalid-policy.cfg"), "--policy",
                             _fx("policy-bad.json"))
    assert rc == 2
    assert "Traceback" not in err
    assert "src" in err and "must be a zone name" in err


def test_policy_direction_not_a_list_is_exit_2(tmp_path, capsys):
    p = tmp_path / "p.json"
    p.write_text(json.dumps({"zones": {"A": ["192.0.2.0/24"]}, "must_not_reach": 5}))
    rc, out, err = _run_json(capsys, _fx("invalid-policy.cfg"), "--policy", str(p))
    assert rc == 2
    assert "must_not_reach" in err


def test_gate_invalid_aws_value_is_exit_2_with_verdict(tmp_path, capsys):
    res = tmp_path / "res.json"
    out_json = tmp_path / "out.json"
    rc = gate.main([_fx("aws-invalid.json"), "--policy", _fx("policy-iso.json"),
                    "--json", str(out_json), "--result", str(res), "-q"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "Traceback" not in err
    d = json.loads(out_json.read_text())
    assert d["verdict"] == "FAIL"


def test_gate_invalid_policy_shape_is_exit_2(tmp_path, capsys):
    res = tmp_path / "res.json"
    rc = gate.main([_fx("invalid-policy.cfg"), "--policy", _fx("policy-bad.json"),
                    "--result", str(res), "-q"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "Traceback" not in err and "must be a zone name" in err
    rec = json.loads(res.read_text())
    assert rec["verdict"] == "FAIL"
    assert rec["passed"] is False and rec["exit_code"] == 2


# --------------------------------------------------------------------------- #
# Findings 4, 7, 10: globs, advisory mode, quickstart.
# --------------------------------------------------------------------------- #
_DOCS = ["README.md", "docs/github-action.md", "docs/quickstart.md", "docs/policy.md"]


@pytest.mark.parametrize("doc", _DOCS)
def test_doc_recursive_globs_are_quoted(doc):
    text = open(os.path.join(_ROOT, doc), encoding="utf-8").read()
    bad = []
    for line in text.splitlines():
        # A recursive glob in a command or a `configs:` value: `x/**/*.txt`.
        for m in re.finditer(r"""(?<!['"\w/.-])[\w.-]*/\*\*/[\w.*-]+""", line):
            bad.append(line.strip())
    assert not bad, bad


def test_fail_on_none_is_documented_for_unknown_fail_and_zero_rules():
    text = open(os.path.join(_ROOT, "docs", "github-action.md"), encoding="utf-8").read()
    start = text.index("### Advisory mode")
    nxt = re.search(r"\n##", text[start + 3:])
    sec = text[start:start + 3 + nxt.start()] if nxt else text[start:]
    for word in ("UNKNOWN", "FAIL", "zero rules", "hygiene", "exit 0",
                 "not a pass"):
        assert word in sec, word


@pytest.mark.parametrize("cfg,verdict", [
    ("clean", "UNKNOWN"), ("hygiene-critical", "UNKNOWN"),
    ("policy-violation", "FAIL")])
def test_gate_fail_on_none_exits_0_and_says_not_a_pass(cfg, verdict, tmp_path, capsys):
    text = {"clean": "ip access-list extended E\n deny ip any any\n",
            "hygiene-critical": "ip access-list extended E\n permit ip any any\n",
            "policy-violation": "ip access-list extended E\n permit ip any any\n",
            }[cfg]
    p = tmp_path / f"{cfg}.txt"
    p.write_text(text)
    summ = tmp_path / "summary.md"
    extra = ["--policy", _fx("policy-iso.json")] if cfg == "policy-violation" else []
    rc = gate.main([str(p), "--fail-on", "none", "--summary", str(summ), "-q"] + extra)
    capsys.readouterr()
    assert rc == 0
    md = summ.read_text()
    assert f"**{verdict} (not enforced)**" in md
    assert "advisory mode: not a pass" in md


def test_gate_fail_on_none_zero_rules_exits_2_and_summary_says_fail(tmp_path, capsys):
    # The zero-rules row of the test above, now exit 2 (round 3): the
    # summary still says plainly that this is no pass.
    p = tmp_path / "zero-rules.txt"
    p.write_text("! no rules\n")
    summ = tmp_path / "summary.md"
    rc = gate.main([str(p), "--fail-on", "none", "--summary", str(summ), "-q"])
    capsys.readouterr()
    assert rc == 2
    md = summ.read_text()
    assert "FAIL" in md, md
    assert "PASS" not in md.replace("not a pass", ""), md


def test_action_job_summary_says_not_a_pass(tmp_path, monkeypatch, capsys):
    # The composite Action's job summary is the gate's GITHUB_STEP_SUMMARY
    # write (its Enforce step text is pinned by test_exitcodes_allclear).
    p = tmp_path / "c.txt"
    p.write_text("ip access-list extended E\n deny ip any any\n")
    summ = tmp_path / "step_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summ))
    assert gate.main([str(p), "--fail-on", "none", "-q"]) == 0
    capsys.readouterr()
    assert "advisory mode: not a pass" in summ.read_text()


def test_quickstart_activates_before_bare_rulehawk():
    text = open(os.path.join(_ROOT, "docs", "quickstart.md"), encoding="utf-8").read()
    # A command line in a code block, or a command in the "Run" table column.
    first_bare = re.search(r"(?m)^rulehawk(?:-mcp)? |\| `rulehawk(?:-mcp)? ", text)
    act = text.find("source ~/.venvs/rulehawk/bin/activate")
    assert first_bare is not None
    assert 0 <= act < first_bare.start()
