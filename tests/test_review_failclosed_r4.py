"""Outside review round 3 follow-up (fail-closed form), 2026-12.

- No remove / move / reorder advice at all in this release line. A dead or
  shadowed rule is still named, as an observation (no `fix`, no "safe to
  remove"), with the line of the rule that shadows it.
- PAN-OS services resolve only from the referencing rule's own vsys or
  `shared`. In an export with more than one vsys, a name defined only in
  another vsys is unresolved for the rule (indeterminate, no witness). A name
  defined in two vsys resolves for each rule from its own vsys.
- ASA object-group services: the address family is chosen per expanded
  protocol (ICMP is IPv4 only, ICMPv6 IPv6 only), for `any`, `any4`, `any6`.

Synthetic configs (RFC 5737 / RFC 3849) under tests/fixtures/outside_review/.
"""

from __future__ import annotations

import json
import os
import re
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

from rulehawk import cli  # noqa: E402
from rulehawk.analyze import analyze  # noqa: E402
from rulehawk.parse import parse_acls  # noqa: E402

_FX = os.path.join(_ROOT, "tests", "fixtures", "outside_review")
_ADVICE = re.compile(r"(?i)\b(remove|delete|move|reorder)\b")


def _fx(name):
    return os.path.join(_FX, name)


def _run(capsys, path, policy=None, mode="--json"):
    argv = [path]
    if policy:
        argv += ["--policy", _fx(f"policy-{policy}.json")]
    rc = cli.main(argv + ([mode] if mode else []))
    out = capsys.readouterr().out
    return rc, (json.loads(out) if mode else out)


def _no_advice(findings):
    bad = [f for f in findings
           if _ADVICE.search(f.get("fix") or "")
           or "safe to remove" in f["message"].lower()]
    assert not bad, bad


# --------------------------------------------------------------------------- #
# (A) No remove / move / reorder advice anywhere.
# --------------------------------------------------------------------------- #
_DUP = ("ip access-list extended EDGE\n"
        " deny tcp host 192.0.2.10 host 198.51.100.20 eq 443\n"
        " deny tcp host 192.0.2.10 host 198.51.100.20 eq 443\n"
        " permit tcp 192.0.2.0 0.0.0.255 host 198.51.100.20 eq 443\n")
_INV = ("ip access-list extended EDGE\n"
        " permit tcp 192.0.2.0 0.0.0.255 host 198.51.100.20 eq 443\n"
        " deny tcp host 192.0.2.10 host 198.51.100.20 eq 443\n"
        " deny tcp host 192.0.2.11 host 198.51.100.20 eq 22\n"
        " permit tcp host 192.0.2.11 host 198.51.100.20 eq 22\n"
        " permit tcp host 192.0.2.10 host 198.51.100.20 eq 443\n")


@pytest.mark.parametrize("text", [_DUP, _INV], ids=["redundant", "inversions"])
def test_dead_rules_are_named_without_advice(text, tmp_path, capsys):
    p = tmp_path / "e.cfg"
    p.write_text(text)
    rc, d = _run(capsys, str(p))
    kinds = [f["kind"] for f in d["findings"]]
    assert any(k in kinds for k in ("redundant", "intent-inversion-deny-dead",
                                    "intent-inversion-permit-dead")), kinds
    _no_advice(d["findings"])


def test_redundant_observation_names_both_lines(tmp_path, capsys):
    p = tmp_path / "e.cfg"
    p.write_text(_DUP)
    rc, d = _run(capsys, str(p))
    red = [f for f in d["findings"] if f["kind"] == "redundant"]
    assert red and red[0]["line"] == 3, d["findings"]
    assert "rule 1, line 2" in red[0]["message"], red[0]
    assert red[0].get("fix", "") == ""


def test_text_report_has_no_cleanup_plan(tmp_path, capsys):
    p = tmp_path / "e.cfg"
    p.write_text(_DUP)
    rc, out = _run(capsys, str(p), mode=None)
    assert "redundant" in out, out
    assert "safe to remove" not in out.lower()
    assert "cleanup plan" not in out.lower()
    assert not re.search(r"(?im)^\s*fix\s*:.*\b(remove|move)\b", out), out


def test_sample_has_no_advice(capsys):
    rc, d = _run(capsys, os.path.join(_ROOT, "samples", "ios_acl.txt"))
    _no_advice(d["findings"])


def test_union_shadow_has_no_advice():
    aces, _ = parse_acls(
        "ip access-list extended E\n"
        " deny tcp 192.0.2.0 0.0.0.127 any eq 443\n"
        " deny tcp 192.0.2.128 0.0.0.127 any eq 443\n"
        " deny tcp 192.0.2.0 0.0.0.255 any eq 443\n"
        " permit tcp 192.0.2.0 0.0.0.127 any eq 80\n"
        " permit tcp 192.0.2.128 0.0.0.127 any eq 80\n"
        " deny tcp 192.0.2.0 0.0.0.255 any eq 80\n")
    fs = analyze(aces)
    assert {f.kind for f in fs} & {"union-redundant", "union-shadowed-deny-dead"}, fs
    for f in fs:
        assert not _ADVICE.search(f.fix or ""), f
        assert "safe to remove" not in f.message.lower(), f


def test_docs_show_no_move_or_remove_advice():
    for rel in ("README.md", os.path.join("docs", "quickstart.md")):
        text = open(os.path.join(_ROOT, rel), encoding="utf-8").read()
        assert not re.search(r"(?im)^\s*fix\s*:\s*(move|remove)\b", text), rel
        assert "safe-to-delete" not in text and "safe to remove" not in text, rel


# --------------------------------------------------------------------------- #
# (B) PAN-OS service scope.
# --------------------------------------------------------------------------- #
def test_service_from_another_vsys_is_unresolved(capsys):
    rc, d = _run(capsys, _fx("r4-pan-svc-other-vsys.cfg"), "iso")
    assert not any(f.get("witness") for f in d["findings"]), d["findings"]
    kinds = [f["kind"] for f in d["findings"]]
    assert "segmentation-violation" not in kinds, kinds
    assert "segmentation-indeterminate" in kinds, kinds


def test_shared_service_resolves_for_every_vsys(capsys):
    rc, d = _run(capsys, _fx("r4-pan-svc-shared.cfg"), "iso")
    v = [f for f in d["findings"] if f["kind"] == "segmentation-violation"]
    assert rc == 1 and v, d["findings"]
    assert v[0]["witness"].startswith("192.0.2.10 -> 198.51.100.20:443")


def test_service_in_two_vsys_resolves_from_the_rules_own_vsys(capsys):
    # Review finding 2: in vsys1 WEB is tcp/80, so LOCAL does not cover
    # 443 and REST lets 192.0.2.10 -> 198.51.100.20:443 through.
    rc, d = _run(capsys, _fx("after-r3-pan-vsys-service.cfg"), "iso")
    v = [f for f in d["findings"] if f["kind"] == "segmentation-violation"]
    assert rc == 1 and v, d["findings"]
    assert v[0]["witness"].startswith("192.0.2.10 -> 198.51.100.20:443")


# --------------------------------------------------------------------------- #
# (C) ASA: families per expanded service protocol.
# --------------------------------------------------------------------------- #
def test_asa_service_group_families_per_protocol():
    aces, _ = parse_acls(open(_fx("r4-asa-svc-mix.cfg")).read())
    got = {}
    for a in aces:
        got.setdefault(a.acl, set()).add((a.proto, a.src.version, a.dst.version))
    assert got["EDGE"] == {("tcp", 4, 4), ("udp", 4, 4), ("icmp", 4, 4),
                           ("tcp", 6, 6), ("udp", 6, 6)}, got["EDGE"]
    assert got["EDGE4"] == {("tcp", 4, 4), ("udp", 4, 4), ("icmp", 4, 4)}, got["EDGE4"]
    assert got["EDGE6"] == {("tcp", 6, 6), ("udp", 6, 6)}, got["EDGE6"]
