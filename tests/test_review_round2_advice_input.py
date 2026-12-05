"""Outside review round 2, 2026-12: removal / reorder advice on one native
rule, malformed input in advisory mode, and the unreadable PAN-OS action in
IPv6.

Each case is a synthetic config (RFC 5737 / RFC 3849 addresses only) under
tests/fixtures/outside_review/, taken from the review. One test per case.

- adv-pan-expanded: PAN-OS rule TWO denies `[ .10 .11 ]`. Rule ONE already
  denies .10, so only the .10 part of TWO is shadowed; .11 is still denied by
  TWO alone. RuleHawk said "remove rule 2 (line 18)". after-adv-pan-expanded
  is that edit: .11 then reaches 198.51.100.20:443 through REST.
- adv-asa-expanded: the same shape with an ASA object-group.
- clean-ipt-multiport: an iptables `-m multiport --dports 443,80` DROP whose
  443 half is shadowed; removing the rule opens port 80.
- clean-junos-ports: a Junos term with `destination-port [ 443 80 ]` whose 443
  half is shadowed; removing the term opens port 80.
  Advice is given only when the whole native rule never decides a packet, so
  removing it leaves every packet's outcome unchanged.
- aws-invalid under `--fail-on none`: the advisory gate recorded FAIL but
  exited 0, so the Action step went green on malformed input. Malformed input
  exits 2 in every mode; an early stop records verdict FAIL.
- limit-pan-v6-block / clean-pan-partial-v6: a PAN-OS rule with no action is
  kept as an unreadable rule, but only for IPv4; an IPv6 permit behind it was
  read as deciding the flow.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

from rulehawk import cli, gate  # noqa: E402
from rulehawk.parse_panos import parse_panos  # noqa: E402

_FX = os.path.join(_ROOT, "tests", "fixtures", "outside_review")


def _fx(name: str) -> str:
    return os.path.join(_FX, name)


def _run(capsys, *argv):
    rc = cli.main(list(argv) + ["--json"])
    cap = capsys.readouterr()
    return rc, json.loads(cap.out)


def _advice(findings, line=None):
    """Findings that tell the user to remove or move a rule (at `line`)."""
    out = []
    for f in findings:
        fix = (f.get("fix") or "").lower()
        if ("remove rule" in fix or "move rule" in fix
                or "safe to remove" in f["message"].lower()):
            if line is None or f.get("line") == line:
                out.append(f)
    return out


# --------------------------------------------------------------------------- #
# Item 1: advice only when removing the whole native rule changes nothing.
# (case, policy, native-rule line the review was told to remove, after-file,
#  the packet the edit lets through)
# --------------------------------------------------------------------------- #
_PARTIAL = [
    ("adv-pan-expanded.cfg", "policy-other.json", 18,
     "after-adv-pan-expanded.cfg", "192.0.2.11 -> 198.51.100.20:443"),
    ("adv-asa-expanded.cfg", "policy-other.json", 14,
     "after-adv-asa-expanded.cfg", "192.0.2.11 -> 198.51.100.20:443"),
    ("clean-ipt-multiport.cfg", "policy-http.json", 6,
     "after-clean-ipt-multiport.cfg", "192.0.2.10 -> 198.51.100.20:80"),
]


@pytest.mark.parametrize("case,policy,line,after,leak", _PARTIAL,
                         ids=[c[0] for c in _PARTIAL])
def test_no_removal_advice_for_a_partly_shadowed_native_rule(
        case, policy, line, after, leak, capsys):
    rc, d = _run(capsys, _fx(case), "--policy", _fx(policy))
    assert not _advice(d["findings"], line), _advice(d["findings"], line)
    assert not any(f["kind"] in ("redundant", "union-redundant")
                   and f.get("line") == line for f in d["findings"])


@pytest.mark.parametrize("case,policy,line,after,leak", _PARTIAL,
                         ids=[c[2 + 1] for c in _PARTIAL])
def test_after_edit_file_shows_the_removal_opens_traffic(
        case, policy, line, after, leak, capsys):
    # The counterexample: the file with that native rule deleted lets the
    # packet through. This pins why the advice above must not be given.
    rc, d = _run(capsys, _fx(after), "--policy", _fx(policy))
    viol = [f for f in d["findings"] if f["kind"] == "segmentation-violation"]
    assert rc == 1 and viol, d["findings"]
    assert any(leak in f["witness"] for f in viol), [f["witness"] for f in viol]


def test_no_removal_advice_for_a_partly_shadowed_junos_term(capsys):
    rc, d = _run(capsys, _fx("clean-junos-ports.cfg"),
                 "--policy", _fx("policy-http.json"))
    # Term "pair" matches [443 80]; only its 443 part is shadowed by "one".
    pair = [f for f in d["findings"] if "term pair" in (f.get("rule") or "")]
    assert not _advice(pair), _advice(pair)
    assert not any(f["kind"] in ("redundant", "union-redundant") for f in pair)


def test_removal_advice_kept_when_the_whole_native_rule_is_shadowed(capsys, tmp_path):
    # Control: both object-group members are already denied by earlier rules,
    # so the group ACE never decides a packet. The finding stays, without
    # advice (No remove / move / reorder advice in this release line (outside review round 3, fail-closed form)).
    cfg = tmp_path / "asa-whole.cfg"
    cfg.write_text(
        "object-group network PAIR\n"
        " network-object host 192.0.2.10\n"
        " network-object host 192.0.2.11\n"
        "access-list EDGE extended deny tcp host 192.0.2.10 host 198.51.100.20 eq 443\n"
        "access-list EDGE extended deny tcp host 192.0.2.11 host 198.51.100.20 eq 443\n"
        "access-list EDGE extended deny tcp object-group PAIR host 198.51.100.20 eq 443\n"
        "access-list EDGE extended permit tcp 192.0.2.0 255.255.255.0 host 198.51.100.20 eq 443\n")
    rc, d = _run(capsys, str(cfg))
    red = [f for f in d["findings"] if f.get("line") == 6]
    assert red and all(f["kind"] == "redundant" for f in red), d["findings"]
    assert not _advice(d["findings"]), d["findings"]


# --------------------------------------------------------------------------- #
# Item 2: malformed input fails the step in every mode, advisory included.
# --------------------------------------------------------------------------- #
def test_advisory_gate_on_malformed_input_is_exit_2_with_verdict(tmp_path, capsys):
    res = tmp_path / "res.json"
    out_json = tmp_path / "out.json"
    rc = gate.main([_fx("aws-invalid.json"), "--policy", _fx("policy-iso.json"),
                    "--fail-on", "none", "--json", str(out_json),
                    "--result", str(res), "-q"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "Traceback" not in err
    assert json.loads(out_json.read_text())["verdict"] == "FAIL"
    rec = json.loads(res.read_text())
    assert rec["verdict"] == "FAIL" and rec["exit_code"] == 2


def test_early_stop_record_carries_verdict_fail(tmp_path, capsys):
    # A gate that stops before auditing (bad policy shape) writes a record the
    # Action reads its `verdict` output from: it must say FAIL, in every mode.
    for mode in ("high", "none"):
        res = tmp_path / f"res-{mode}.json"
        rc = gate.main([_fx("invalid-policy.cfg"), "--policy", _fx("policy-bad.json"),
                        "--fail-on", mode, "--result", str(res), "-q"])
        capsys.readouterr()
        rec = json.loads(res.read_text())
        assert rc == 2, mode
        assert rec["verdict"] == "FAIL" and rec["passed"] is False, mode
        assert rec["exit_code"] == 2, mode


# --------------------------------------------------------------------------- #
# Item 7 (parser part) / item 5: an unreadable PAN-OS action blocks both
# address families.
# --------------------------------------------------------------------------- #
def test_unknown_pan_action_is_opaque_in_ipv4_and_ipv6():
    cfg = ("set rulebase security rules r from any to any source any "
           "destination any application any service any action frobnicate\n")
    aces, _ = parse_panos(cfg)
    fams = {(a.src.version, a.dst.version) for a in aces}
    assert fams == {(4, 4), (6, 6)}, fams
    assert all(a.imprecise and a.unmodelled == "action" for a in aces)


@pytest.mark.parametrize("case,policy", [
    ("limit-pan-v6-block.cfg", "policy-v6iso.json"),
    ("clean-pan-partial-v6.cfg", "policy-v6reach.json")])
def test_ipv6_permit_behind_unreadable_pan_action_is_not_definite(case, policy, capsys):
    rc, d = _run(capsys, _fx(case), "--policy", _fx(policy))
    assert rc == 3, d["findings"]
    assert not any(f["kind"] in ("segmentation-violation", "connectivity-broken")
                   for f in d["findings"]), d["findings"]
    assert not any(f.get("witness") for f in d["findings"]
                   if f["kind"].startswith("segmentation")), d["findings"]


def test_combine_reads_an_advisory_malformed_record_as_fail(tmp_path, capsys):
    # The combined PR comment must show FAIL for that check, not an
    # "inconsistent" UNKNOWN, and block like any other exit 2.
    from rulehawk import combine
    res = tmp_path / "res.json"
    rc = gate.main([_fx("aws-invalid.json"), "--policy", _fx("policy-iso.json"),
                    "--fail-on", "none", "--result", str(res), "-q"])
    capsys.readouterr()
    assert rc == 2
    checks = combine.collect([str(res)])
    assert [c.verdict for c in checks] == ["FAIL"], [c.detail for c in checks]


def test_same_object_name_in_two_vsys_gives_no_removal_advice(capsys):
    # TARGET is .10 in vsys1 and .11 in vsys2. Rule LOCAL (vsys1) denies the
    # vsys1 TARGET (.10), so it cannot shadow LIVE's deny of .11; deleting
    # LIVE admits .11 through REST. A name defined in more than one scope is
    # not resolved from the other scope's value.
    rc, d = _run(capsys, _fx("clean-pan-vsys.cfg"), "--policy", _fx("policy-other.json"))
    assert not _advice(d["findings"], 16), _advice(d["findings"], 16)
    assert not any(f["kind"] == "redundant" for f in d["findings"]), d["findings"]


def test_aws_each_cidr_permission_is_its_own_native_rule(capsys, tmp_path):
    # AWS revokes one (protocol, port range, CIDR) at a time, so a duplicate
    # permission is still redundant, even in single-line (minified) JSON
    # where every entry sits on line 1.
    sg = {"SecurityGroups": [{"GroupId": "sg-0123456789abcdef0", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
         "IpRanges": [{"CidrIp": "192.0.2.0/24"}]},
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
         "IpRanges": [{"CidrIp": "192.0.2.0/24"}]}], "IpPermissionsEgress": []}]}
    p = tmp_path / "sg.json"
    p.write_text(json.dumps(sg))
    rc, d = _run(capsys, str(p))
    assert [f["kind"] for f in d["findings"]].count("redundant") == 1, d["findings"]
