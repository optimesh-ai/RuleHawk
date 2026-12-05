"""Outside review round 3, 2026-12: filter composition and address families.

Each case is a synthetic config (RFC 5737 / RFC 3849 addresses only) under
tests/fixtures/outside_review/. One test per case.

- r3-pan-any-v6: PAN-OS `any` is both address families. A deny with source
  and destination `any` decides an IPv6 packet before a later IPv6 allow, so
  an IPv6 must_not_reach query never cites the allow as a FAIL witness.
  after-r3-pan-any-v6 (the deny narrowed to an IPv4 source) is the control:
  the IPv6 allow now leaks, with a witness.
- r3-asa-inout: ASA list EDGE is bound `in` on inside and `out` on outside.
  EDGE misses the packet, the global list permits it, but EDGE outbound
  implicitly denies it: no leak. r3-asa-inout-control binds a separate
  outbound list that permits it: a leak with a witness.
- r3-ios-three: three lists on the path each permit the flow. A search whose
  budget runs out before it has checked every list is indeterminate (exit
  3), never a clean answer; with the normal budget it is a leak.
"""

from __future__ import annotations

import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

from rulehawk import cli, segcheck  # noqa: E402

_FX = os.path.join(_ROOT, "tests", "fixtures", "outside_review")


def _run(capsys, cfg, policy, mode="--json"):
    rc = cli.main([os.path.join(_FX, cfg), "--policy",
                   os.path.join(_FX, f"policy-{policy}.json"), mode])
    return rc, json.loads(capsys.readouterr().out)


def _viol(d):
    return [f for f in d["findings"] if f["kind"] == "segmentation-violation"]


def _no_failed_evidence(capsys, cfg, policy):
    rc, art = _run(capsys, cfg, policy, "--evidence")
    assert "FAILED" not in [a["status"] for a in art["attestations"]], art["attestations"]


# --------------------------------------------------------------------------- #
# PAN-OS `any` covers IPv6: no FAIL witness that skips an `any` deny.
# --------------------------------------------------------------------------- #
def test_pan_any_deny_decides_ipv6_before_a_later_allow(capsys):
    rc, d = _run(capsys, "r3-pan-any-v6.cfg", "v6iso")
    assert not _viol(d), d["findings"]
    assert not any(f.get("witness") for f in d["findings"]), d["findings"]
    _no_failed_evidence(capsys, "r3-pan-any-v6.cfg", "v6iso")


def test_pan_ipv4_only_deny_lets_the_ipv6_allow_leak(capsys):
    rc, d = _run(capsys, "after-r3-pan-any-v6.cfg", "v6iso")
    v = _viol(d)
    assert rc == 1 and v, d["findings"]
    assert v[0]["witness"].startswith("2001:db8:1::10 -> 2001:db8:2::20:443")


# --------------------------------------------------------------------------- #
# An ASA list bound in and out filters the packet in both directions.
# --------------------------------------------------------------------------- #
def test_asa_list_bound_in_and_out_keeps_the_outbound_deny(capsys):
    rc, d = _run(capsys, "r3-asa-inout.cfg", "iso")
    assert not _viol(d), d["findings"]
    assert not any(f.get("witness") for f in d["findings"]), d["findings"]
    _no_failed_evidence(capsys, "r3-asa-inout.cfg", "iso")


def test_asa_separate_outbound_permit_leaks(capsys):
    rc, d = _run(capsys, "r3-asa-inout-control.cfg", "iso")
    v = _viol(d)
    assert rc == 1 and v, d["findings"]
    assert v[0]["witness"].startswith("192.0.2.10 -> 198.51.100.20:443")


# --------------------------------------------------------------------------- #
# The composition budget never ends a search silently.
# --------------------------------------------------------------------------- #
def test_three_serial_lists_leak(capsys):
    rc, d = _run(capsys, "r3-ios-three.cfg", "iso")
    v = _viol(d)
    assert rc == 1 and v, d["findings"]


def test_compose_budget_stop_is_indeterminate(capsys, monkeypatch):
    # Every budget that stops before the last list is reached must end in
    # an indeterminate answer (exit 3), never a pass (exit 0).
    for n in range(1, 12):
        monkeypatch.setattr(segcheck, "_MAX_VISITS", n)
        rc, d = _run(capsys, "r3-ios-three.cfg", "iso")
        kinds = [f["kind"] for f in d["findings"]]
        assert rc in (1, 3), (n, rc, kinds)
        if rc == 3:
            assert "segmentation-indeterminate" in kinds, (n, kinds)
            assert not _viol(d), (n, kinds)
