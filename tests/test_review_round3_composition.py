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
- r3-ios-three: lists A (in on the source side) and B (out on the
  destination side) both permit the flow; C is bound `in` on the
  destination interface and filters the reverse direction only. A search
  whose budget runs out before it has checked every list is indeterminate
  (exit 3), never a clean answer; with the normal budget it is a leak.
  Three serial filters are tested at the composer level (see below).
- r4-ios-cheap-last: the cheap witness sits in A's last permit slice, behind
  an expensive one: it is found under a small budget.
- r4-asa-partial-v6: an ASA group with an unresolved member may hold IPv6
  addresses; its stand-in covers IPv4 and IPv6, so no IPv6 witness is cited
  past it.
- r4-junos-input-list: a Junos input-list reads its filters one after
  another (an accept ends it); it is not two filters each with an implicit
  discard, so no outage is invented.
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
    # Every budget either finds the leak (exit 1, with a witness) or ends
    # indeterminate (exit 3); never a clean answer. Small budgets must
    # actually stop the search (exit 3 is seen), large ones find the leak.
    seen = set()
    for n in (1, 2, 3, 5, 8, 13, 21, 100, 5_000_000):
        monkeypatch.setattr(segcheck, "_MAX_VISITS", n)
        rc, d = _run(capsys, "r3-ios-three.cfg", "wide")
        kinds = [f["kind"] for f in d["findings"]]
        seen.add(rc)
        assert rc in (1, 3), (n, rc, kinds)
        if rc == 3:
            assert "segmentation-indeterminate" in kinds, (n, kinds)
            assert not _viol(d), (n, kinds)
        else:
            v = _viol(d)
            assert v and v[0]["witness"], (n, kinds)
    assert seen == {1, 3}, seen


# Three serial filters, at the composer level. No single-device config in the
# supported dialects puts three AND-ed filters on one forwarding path (IOS /
# ASA / NX-OS / EOS: one `in` and one `out`; the ASA global list continues
# the interface list; a Junos input-list concatenates its filters), so the
# composer is exercised directly with three chains.
def _ace(seq, action, src, dst, port=443):
    import ipaddress
    from rulehawk.model import ACE, PortRange
    return ACE(seq=seq, action=action, proto="tcp",
               src=ipaddress.ip_network(src), dst=ipaddress.ip_network(dst),
               dst_port=PortRange(port, port), acl="x", line=seq,
               default_known=True)


def _rect(src, dst, port=443):
    import ipaddress
    from rulehawk.model import ANY_PORTS, PortRange
    return (ipaddress.ip_network(src), ipaddress.ip_network(dst), ANY_PORTS,
            PortRange(port, port), segcheck._IT_ANY)


_A = [_ace(1, "permit", "192.0.2.0/25", "198.51.100.0/24")]
_B = [_ace(1, "permit", "192.0.2.0/26", "198.51.100.0/24")]
_C = [_ace(1, "deny", "192.0.2.0/27", "198.51.100.0/24"),
      _ace(2, "permit", "192.0.2.0/24", "198.51.100.0/24")]


def test_three_serial_chains_leak_their_common_part():
    hit, indet = segcheck._compose([("A", _A), ("B", _B), ("C", _C)], "tcp",
                                   _rect("192.0.2.0/24", "198.51.100.0/24"))
    import ipaddress
    assert hit is not None and indet is None, (hit, indet)
    src = hit[0][0]
    # Inside A and B, outside C's deny: 192.0.2.32/27.
    assert src.subnet_of(ipaddress.ip_network("192.0.2.32/27")), src


def test_three_serial_chains_no_common_permit():
    c = [_ace(1, "deny", "192.0.2.0/26", "198.51.100.0/24"),
         _ace(2, "permit", "192.0.2.0/24", "198.51.100.0/24")]
    hit, indet = segcheck._compose([("A", _A), ("B", _B), ("C", c)], "tcp",
                                   _rect("192.0.2.0/24", "198.51.100.0/24"))
    assert hit is None and indet is None, (hit, indet)


def test_three_serial_chains_budget_stop_is_undecided(monkeypatch):
    monkeypatch.setattr(segcheck, "_MAX_VISITS", 2)
    hit, indet = segcheck._compose([("A", _A), ("B", _B), ("C", _C)], "tcp",
                                   _rect("192.0.2.0/24", "198.51.100.0/24"))
    assert hit is None and indet is not None, (hit, indet)


# --------------------------------------------------------------------------- #
# A cheap witness in the last upstream slice is found under a small budget.
# --------------------------------------------------------------------------- #
def test_cheap_witness_in_the_last_slice_is_found(capsys, monkeypatch):
    monkeypatch.setattr(segcheck, "_MAX_VISITS", 400)
    rc, d = _run(capsys, "r4-ios-cheap-last.cfg", "wide")
    v = _viol(d)
    assert rc == 1 and v, d["findings"]
    assert v[0]["witness"].startswith("192.0.2.") and \
        not v[0]["witness"].startswith("192.0.2.10 "), v[0]


# --------------------------------------------------------------------------- #
# ASA: an unresolved group member may be IPv6; its stand-in covers both.
# --------------------------------------------------------------------------- #
def test_asa_unresolved_member_stand_in_covers_ipv6(capsys):
    rc, d = _run(capsys, "r4-asa-partial-v6.cfg", "v6iso")
    assert not _viol(d), d["findings"]
    assert not any(f.get("witness") for f in d["findings"]), d["findings"]
    assert "segmentation-indeterminate" in [f["kind"] for f in d["findings"]], d["findings"]


# --------------------------------------------------------------------------- #
# Junos input-list: filters are read one after another (an accept ends it),
# not each with its own implicit discard: no invented outage.
# --------------------------------------------------------------------------- #
def test_junos_input_list_is_not_two_and_ed_filters(capsys):
    rc, d = _run(capsys, "r4-junos-input-list.cfg", "reach")
    assert "connectivity-broken" not in [f["kind"] for f in d["findings"]], d["findings"]
    _no_failed_evidence(capsys, "r4-junos-input-list.cfg", "reach")
