"""Outside review round 3, 2026-12: proof before removal / reorder advice,
ASA unified `any`, per-vsys PAN-OS services, Junos `replace:`, and an
advisory run over zero rules.

Each case is a synthetic config (RFC 5737 / RFC 3849 addresses only) under
tests/fixtures/outside_review/. One test per case.

- clean-asa-v6-shadow: IPv4-only deny (`any4`), then an otherwise identical
  unified `deny tcp any any eq 443`, then `permit tcp any6 any6 eq 443`. On
  ASA 9.x `any` is both families, so the unified deny is not a duplicate:
  deleting it (after-clean-asa-v6-shadow) opens IPv6. No removal advice, and
  no IPv6 leak from the original.
- adv-asa-family: unified `permit ... any any` first: a later IPv6 deny
  cannot make an IPv6 outage. clean-asa-v6-open: unified deny first blocks
  the IPv6 flow.
- r3-pan-vsys-service: service WEB is tcp/443 in vsys2 and tcp/80 in vsys1.
  Rule LOCAL (vsys1, WEB = tcp/80) cannot cover LIVE's tcp/443 deny;
  deleting LIVE (after-r3-pan-vsys-service) lets 192.0.2.10 through REST.
- Advice needs a proof: the list without the rule (or with it moved) is
  equivalent over the rule's packet space; when the proof cannot run, no
  advice.
- r3-empty-export: a glob that matches only an export with no rules exits 2
  with a FAIL record under `--fail-on none` too.
- k18 (Junos `replace:`): the stale term is not read as in force.
"""


from __future__ import annotations

import json
import os
import re
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

import importlib  # noqa: E402

from rulehawk import cli, gate  # noqa: E402

# The package exports the analyze() function under the module's name.
analyze = importlib.import_module("rulehawk.analyze")

_FX = os.path.join(_ROOT, "tests", "fixtures", "outside_review")
_DEFINITE = ("segmentation-violation", "connectivity-broken")


def _fx(name):
    return os.path.join(_FX, name)


def _run(capsys, cfg, policy=None, mode="--json"):
    argv = [_fx(cfg)]
    if policy:
        argv += ["--policy", _fx(f"policy-{policy}.json")]
    rc = cli.main(argv + [mode])
    return rc, json.loads(capsys.readouterr().out)


def _viol(d):
    return [f for f in d["findings"] if f["kind"] == "segmentation-violation"]


def _advice(d, line=None):
    out = []
    for f in d["findings"]:
        fix = (f.get("fix") or "").lower()
        if ("remove rule" in fix or "move rule" in fix or "move it above" in fix
                or "safe to remove" in f["message"].lower()):
            if line is None or f.get("line") == line:
                out.append(f)
    return out


# --------------------------------------------------------------------------- #
# Item 1a + 2 (review test 1): ASA unified `any` is both address families.
# --------------------------------------------------------------------------- #
def test_unified_any_deny_is_not_a_duplicate_of_the_any4_deny(capsys):
    rc, d = _run(capsys, "clean-asa-v6-shadow.cfg", "v6iso")
    assert not _advice(d, 13), _advice(d, 13)
    assert not _viol(d), d["findings"]


def test_deleting_the_unified_deny_opens_ipv6(capsys):
    rc, d = _run(capsys, "after-clean-asa-v6-shadow.cfg", "v6iso")
    v = _viol(d)
    assert rc == 1 and v, d["findings"]
    assert v[0]["witness"].startswith("2001:db8:1::10 -> 2001:db8:2::20:443")


def test_unified_any_permit_first_gives_no_ipv6_outage(capsys):
    rc, d = _run(capsys, "adv-asa-family.cfg", "v6reach")
    kinds = [f["kind"] for f in d["findings"]]
    assert "connectivity-broken" not in kinds, d["findings"]
    # The later any6 deny never takes effect (a real finding, exit 1).
    assert "intent-inversion-deny-dead" in kinds, kinds
    rc, art = _run(capsys, "adv-asa-family.cfg", "v6reach", "--evidence")
    st = [a["status"] for a in art["attestations"]]
    assert st and "FAILED" not in st, st


def test_unified_any_deny_first_blocks_ipv6_reach(capsys):
    # clean-asa-v6-open: `deny tcp any any eq 443` then `permit tcp any6 any6
    # eq 443`. The unified deny drops the IPv6 flow first.
    rc, d = _run(capsys, "clean-asa-v6-open.cfg", "v6reach")
    assert not any(f.get("witness") for f in d["findings"]), d["findings"]
    assert not any("entire flow space" in f["message"].lower() for f in d["findings"])
    kinds = [f["kind"] for f in d["findings"]]
    # A definite IPv6 outage: the unified deny is on the path (exit 1).
    assert rc == 1 and "connectivity-broken" in kinds, d["findings"]
    rc, art = _run(capsys, "clean-asa-v6-open.cfg", "v6reach", "--evidence")
    assert "FAILED" in [a["status"] for a in art["attestations"]], art["attestations"]


# --------------------------------------------------------------------------- #
# Item 1b: PAN-OS service objects are per vsys, like address objects.
# --------------------------------------------------------------------------- #
def test_service_defined_in_two_vsys_gives_no_removal_advice(capsys):
    rc, d = _run(capsys, "r3-pan-vsys-service.cfg", "iso")
    assert not _advice(d), _advice(d)
    assert not any(f["kind"] in ("redundant", "union-redundant") for f in d["findings"])


def test_deleting_the_vsys_service_deny_is_never_clean(capsys):
    # With LIVE deleted, 192.0.2.10 -> .20:443 passes on the device. WEB is
    # ambiguous (two vsys), so RuleHawk may not know LOCAL's ports: FAIL or
    # UNKNOWN, never a clean answer.
    rc, d = _run(capsys, "after-r3-pan-vsys-service.cfg", "iso")
    kinds = [f["kind"] for f in d["findings"]]
    assert "segmentation-violation" in kinds or "segmentation-indeterminate" in kinds, kinds


def test_deleting_the_deny_with_one_service_definition_opens_the_flow(capsys):
    # The same edit with WEB defined only in vsys1 (tcp/80): a leak.
    rc, d = _run(capsys, "after-r3-pan-vsys-service-one.cfg", "iso")
    v = _viol(d)
    assert rc == 1 and v, d["findings"]
    assert v[0]["witness"].startswith("192.0.2.10 -> 198.51.100.20:443")


# --------------------------------------------------------------------------- #
# Item 1: the proof step. Advice only when the list without the rule (or with
# the rule moved) is equivalent; when the proof cannot run, no advice.
# --------------------------------------------------------------------------- #
_WHOLE = ("access-list EDGE extended deny tcp host 192.0.2.10 host 198.51.100.20 eq 443\n"
          "access-list EDGE extended deny tcp host 192.0.2.10 host 198.51.100.20 eq 443\n"
          "access-list EDGE extended permit tcp 192.0.2.0 255.255.255.0 host 198.51.100.20 eq 443\n")


def test_redundant_finding_kept_when_proven(tmp_path, capsys):
    # The proven-dead duplicate is still reported, as an observation only
    # (No remove / move / reorder advice in this release line (outside review round 3, fail-closed form)).
    p = tmp_path / "whole.cfg"
    p.write_text(_WHOLE)
    rc = cli.main([str(p), "--json"])
    d = json.loads(capsys.readouterr().out)
    assert [f["kind"] for f in d["findings"] if f.get("line") == 2] == ["redundant"], d["findings"]
    assert not _advice(d), d["findings"]


def test_no_removal_advice_when_the_proof_cannot_run(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(analyze, "_PROOF_BUDGET", 1, raising=False)
    p = tmp_path / "whole.cfg"
    p.write_text(_WHOLE)
    rc = cli.main([str(p), "--json"])
    d = json.loads(capsys.readouterr().out)
    assert not _advice(d), d["findings"]


def test_no_move_advice_when_moving_changes_traffic(tmp_path, capsys):
    # Rule 2 never takes effect (rule 1 permits 192.0.2.10 first). Moving
    # rule 2 above rule 1 would change what happens to 192.0.2.10, so the
    # finding stays but the "move" fix is not given.
    p = tmp_path / "inv.cfg"
    p.write_text(
        "ip access-list extended EDGE\n"
        " permit tcp 192.0.2.0 0.0.0.255 host 198.51.100.20 eq 443\n"
        " deny tcp host 192.0.2.10 host 198.51.100.20 eq 443\n")
    rc = cli.main([str(p), "--json"])
    d = json.loads(capsys.readouterr().out)
    kinds = [f["kind"] for f in d["findings"]]
    assert "intent-inversion-deny-dead" in kinds, kinds
    assert not _advice(d), _advice(d)


# --------------------------------------------------------------------------- #
# Item 4 (review test 3): advisory gate, glob matching only an empty export.
# --------------------------------------------------------------------------- #
def test_advisory_gate_on_a_glob_of_an_empty_export_is_exit_2(tmp_path, capsys):
    d = tmp_path / "exports"
    d.mkdir()
    (d / "edge.cfg").write_text(open(_fx("r3-empty-export.cfg")).read())
    res = tmp_path / "res.json"
    summ = tmp_path / "summary.md"
    rc = gate.main([str(d / "*.cfg"), "--policy", _fx("policy-iso.json"),
                    "--fail-on", "none", "--result", str(res),
                    "--summary", str(summ), "-q"])
    capsys.readouterr()
    assert rc == 2
    rec = json.loads(res.read_text())
    assert rec["verdict"] == "FAIL" and rec["exit_code"] == 2
    md = summ.read_text()
    assert "FAIL" in md and "PASS" not in md.replace("not a pass", ""), md


# --------------------------------------------------------------------------- #
# Item 5: Junos `replace:`.
# --------------------------------------------------------------------------- #
def test_junos_replace_tag_the_stale_term_is_not_in_force():
    # k18: `replace: filter F { term a { then accept; } }` makes F the single
    # accept-all term on the device; the earlier `term d` discard is a stale
    # copy. It must not be read as an exact rule in force (it would shadow
    # the accept and could justify removing a term), and no remove / move
    # advice may rest on either copy.
    from rulehawk.parse_junos import parse_junos
    path = os.path.join(_ROOT, "tests", "fixtures", "fail_closed", "variants",
                        "design", "cfg3", "k18_junos_replace_tag_subtree_save.conf")
    aces, notes = parse_junos(open(path).read())
    stale = [a for a in aces if a.raw.startswith("term d:")]
    live = [a for a in aces if a.raw.startswith("term a:") and a.src.prefixlen == 0]
    assert stale, aces                    # the stale term is kept, as unreadable
    assert live and all(not a.imprecise for a in live), aces
    assert all(a.imprecise and a.unmodelled for a in stale), stale
    f = analyze.analyze(aces)
    assert not [x for x in f if "remove" in x.fix.lower() or "move" in x.fix.lower()], f
