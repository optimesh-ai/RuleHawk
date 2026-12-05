"""Outside review, 2026-12: a definite policy finding needs its prerequisites.

A `segmentation-violation`, `connectivity-broken` or FAILED evidence entry is
only emitted from a filter that is known to apply to the queried packet, with
no parse note on the evaluated path, a known default action, the right address
family and a non-empty rule set. Otherwise the answer is UNKNOWN (exit 3, or
exit 2 when nothing was read). One test per case; every config is synthetic
(RFC 5737 / RFC 3849) under tests/fixtures/outside_review/.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

from rulehawk import cli  # noqa: E402

_FX = os.path.join(_ROOT, "tests", "fixtures", "outside_review")
_DEFINITE = ("segmentation-violation", "connectivity-broken")


def _run(capsys, cfg, policy, *extra):
    rc = cli.main([os.path.join(_FX, cfg), "--policy",
                   os.path.join(_FX, f"policy-{policy}.json")] + list(extra))
    return rc, capsys.readouterr().out


def _kinds(out):
    return [f["kind"] for f in json.loads(out)["findings"]]


# The filter that permits (or drops) the packet is not one that governs it:
# unbound, bound on the other interface or in the other direction, or used in
# a non-filter role (vty, SNMP, NAT, route-map), or a case-distinct name.
@pytest.mark.parametrize("cfg,policy", [
    ("ios-unbound.cfg", "iso"),
    ("ios-wrong-direction.cfg", "iso"),
    ("ios-wrong-interface.cfg", "iso"),
    ("ios-vty.cfg", "iso"),
    ("ios-route-map.cfg", "iso"),
    ("ios-nat.cfg", "iso"),
    ("ios-snmp.cfg", "iso"),
    ("ios-case.cfg", "iso"),
    ("role-vty.cfg", "iso"),
    ("role-nat.cfg", "iso"),
    ("role-route-map.cfg", "iso"),
    ("eos-unbound.cfg", "iso"),
    ("nx-unbound.cfg", "iso"),
    ("junos-wrong-direction.cfg", "reach"),
    ("ios-role-only.cfg", "reach"),
])
def test_no_definite_finding_from_a_filter_that_does_not_govern(cfg, policy, capsys):
    rc, out = _run(capsys, cfg, policy, "--json")
    kinds = _kinds(out)
    assert not set(kinds) & set(_DEFINITE), kinds
    assert rc == 3


def test_applied_ingress_deny_is_the_answer_not_an_unbound_permit(capsys):
    # The converse of ios-unbound under must_reach: the bound BLOCK drops the
    # flow, so the outage is definite and cites BLOCK, not the unbound EDGE.
    rc, out = _run(capsys, "ios-unbound.cfg", "reach", "--json")
    d = json.loads(out)
    assert "ENTIRE flow space is permitted" not in out
    assert _kinds(out) == ["connectivity-broken"]
    assert rc == 1


def test_evidence_does_not_record_failed_from_an_unbound_list(capsys):
    rc, out = _run(capsys, "ios-unbound.cfg", "iso", "--evidence")
    art = json.loads(out)
    assert [a["status"] for a in art["attestations"]] != ["FAILED"]
    assert art["result"]["attestations_failed"] == 0
    assert rc == 3


# Vendor defaults, address family, masks and parse notes on the path.
@pytest.mark.parametrize("cfg,policy", [
    ("ios-wild-flat.cfg", "iso"),           # IOS wildcard 255.255.255.0
    ("pan-default.cfg", "reach"),           # PAN-OS intrazone-default allow
    ("ipt-default-reach.cfg", "reach"),     # FORWARD policy not in the fragment
    ("ipt-host-only.cfg", "reach"),         # INPUT only; no transit chain
    ("asa-dualstack.cfg", "v6reach"),       # ASA 9.x `any` covers IPv6
    ("pan-ipv6-any.cfg", "v6reach"),        # PAN-OS `any` covers IPv6
    ("mixed-zone-families.cfg", "mixed"),   # IPv4 src, IPv6 dst: no packet
    ("pan-truncated.cfg", "iso"),           # earlier rule has no action
    ("ipt-truncated.cfg", "iso"),           # save table without COMMIT
    ("ios-typo.cfg", "iso"),                # unreadable line in the list
])
def test_no_definite_finding_without_its_prerequisites(cfg, policy, capsys):
    rc, out = _run(capsys, cfg, policy, "--json")
    kinds = _kinds(out)
    assert not set(kinds) & set(_DEFINITE), kinds
    # Exit 3, except pan-ipv6-any: its one independent hygiene finding (rule 1,
    # `permit-any-any`) keeps exit 1. Nothing else at high or critical.
    blocking = [(f["rule_id"], f["kind"]) for f in json.loads(out)["findings"]
                if f["severity"] in ("critical", "high")]
    if cfg == "pan-ipv6-any.cfg":
        assert blocking == [("security:1", "permit-any-any")], blocking
        assert rc == 1
    else:
        assert blocking == [], blocking
        assert rc == 3


def test_zero_rules_exit_2_without_an_invented_outage(capsys):
    rc, out = _run(capsys, "empty.cfg", "reach", "--json")
    assert "connectivity-broken" not in _kinds(out)
    assert rc == 2


def test_ios_typo_line_gets_a_parse_note(capsys):
    rc, out = _run(capsys, "ios-typo.cfg", "iso", "--json")
    assert any("denyy" in n for n in json.loads(out)["parse_notes"])


# Controls the review found right must stay definite.
@pytest.mark.parametrize("cfg,policy,kind", [
    ("ios-implicit.cfg", "reach", "connectivity-broken"),
    ("eos-named.cfg", "iso", "segmentation-violation"),
    ("junos-set.cfg", "iso", "segmentation-violation"),
    ("junos-inactive.cfg", "reach", "connectivity-broken"),
])
def test_governing_filter_still_gives_a_definite_answer(cfg, policy, kind, capsys):
    rc, out = _run(capsys, cfg, policy, "--json")
    assert kind in _kinds(out)
    assert rc == 1


def test_hosted_page_loads_the_binding_module():
    # segcheck imports binding at load time; the hosted page fetches only the
    # modules it lists.
    for rel in ("docs/worker.js", "docs/index.html"):
        text = open(os.path.join(_ROOT, rel), encoding="utf-8").read()
        assert '"binding"' in text, rel
