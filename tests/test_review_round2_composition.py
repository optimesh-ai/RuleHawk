"""Outside review round 2, 2026-12: lists that compose along a path, vendor
precedence, IOS wildcard extremes, and definite answers only with their
prerequisites.

Each case is a synthetic config (RFC 5737 / RFC 3849 addresses only) under
tests/fixtures/outside_review/, taken from the review. One test per case.

Lost true violations (each must FAIL again with a witness):
- true-ios-cross: an ingress list permits the lower source half, an egress
  list the lower destination half; 192.0.2.10 -> 198.51.100.20:443 passes
  both. The search must find a packet both permit, not require one list to
  permit everything the other does.
- true-ios-dual: an IPv6-only list bound with `ipv6 traffic-filter` does not
  filter an IPv4 packet.
- asa-named-short: a named ASA entry without the optional `extended` keyword
  uses a netmask, not an IOS wildcard.

Invented outages (never connectivity-broken):
- defaults-asa-global: an ASA interface permit decides before a global deny.
- defaults-asa-fallthrough: an ASA interface miss continues to a global
  permit before the implicit deny.
- mask-{std,ext}-allones: IOS wildcard 255.255.255.255 matches every
  address; mask-{std,ext}-allzero: `0.0.0.0 0.0.0.0` matches only 0.0.0.0.

Definite answers without prerequisites (never a witness or FAILED evidence):
- adv-junos-inactive-binding: the interface filter binding is inactive.
- adv-ios-maybe / clean-ios-unknown-ingress: the source enters on an
  interface the file does not place.
- adv-aws-half-port: a TCP permission with no ToPort is malformed (exit 2).
- asa-nested-partial: the cited entry has an unresolved group member.
- empty-zone: a zone with no CIDR leaves nothing to search: UNKNOWN (3).
- clean-asa-v6-open: an UNKNOWN result carries no witness and never says the
  entire flow space is permitted.
"""

from __future__ import annotations

import ipaddress
import json
import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

from rulehawk import cli  # noqa: E402

_FX = os.path.join(_ROOT, "tests", "fixtures", "outside_review")
_DEFINITE = ("segmentation-violation", "connectivity-broken")


def _run(capsys, cfg, policy, mode="--json"):
    rc = cli.main([os.path.join(_FX, cfg), "--policy",
                   os.path.join(_FX, f"policy-{policy}.json"), mode])
    return rc, json.loads(capsys.readouterr().out)


def _viol(d):
    return [f for f in d["findings"] if f["kind"] == "segmentation-violation"]


def _wit_hosts(w):
    # "192.0.2.10 -> 198.51.100.20:443 (tcp)"
    src, rest = w.split(" -> ", 1)
    dst = rest.split(":", 1)[0].split(" ", 1)[0]
    return ipaddress.ip_address(src), ipaddress.ip_address(dst)


def _no_failed_evidence(capsys, cfg, policy):
    rc, art = _run(capsys, cfg, policy, "--evidence")
    assert "FAILED" not in [a["status"] for a in art["attestations"]], art["attestations"]


# --------------------------------------------------------------------------- #
# Item 3: lost true violations.
# --------------------------------------------------------------------------- #
def test_two_ios_filters_that_overlap_still_leak(capsys):
    rc, d = _run(capsys, "true-ios-cross.cfg", "wide")
    v = _viol(d)
    assert rc == 1 and v, d["findings"]
    s, t = _wit_hosts(v[0]["witness"])
    assert s in ipaddress.ip_network("192.0.2.0/25")
    assert t in ipaddress.ip_network("198.51.100.0/25")
    assert ":443" in v[0]["witness"]


def test_ipv6_only_list_does_not_filter_an_ipv4_packet(capsys):
    rc, d = _run(capsys, "true-ios-dual.cfg", "iso")
    v = _viol(d)
    assert rc == 1 and v, d["findings"]
    assert v[0]["witness"].startswith("192.0.2.10 -> 198.51.100.20:443")


def test_named_asa_entry_without_extended_uses_a_netmask(capsys):
    rc, d = _run(capsys, "asa-named-short.cfg", "iso")
    v = _viol(d)
    assert rc == 1 and v, d["findings"]
    assert v[0]["witness"].startswith("192.0.2.10 -> 198.51.100.20:443")


@pytest.mark.parametrize("cfg", ["true-ios.cfg", "true-asa.cfg", "true-eos.cfg",
                                 "true-nx.cfg", "true-junos.cfg", "true-pan.cfg",
                                 "true-ipt.cfg", "true-aws.json",
                                 "asa-named-long.cfg"])
def test_bound_single_filter_violation_kept(cfg, capsys):
    rc, d = _run(capsys, cfg, "iso")
    v = _viol(d)
    assert rc == 1 and v, d["findings"]
    assert ":443" in v[0]["witness"]


# --------------------------------------------------------------------------- #
# Item 4: invented outages.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("cfg", ["defaults-asa-global.cfg",
                                 "defaults-asa-fallthrough.cfg"])
def test_asa_interface_and_global_rules_in_order(cfg, capsys):
    rc, d = _run(capsys, cfg, "reach")
    kinds = [f["kind"] for f in d["findings"]]
    assert "connectivity-broken" not in kinds, d["findings"]
    assert rc == 3
    _no_failed_evidence(capsys, cfg, "reach")


@pytest.mark.parametrize("cfg", ["mask-std-allones.cfg", "mask-ext-allones.cfg"])
def test_ios_wildcard_all_ones_matches_every_source(cfg, capsys):
    rc, d = _run(capsys, cfg, "reach")
    assert "connectivity-broken" not in [f["kind"] for f in d["findings"]], d["findings"]
    # The standard list now reads `permit any`: its permit-any-any hygiene
    # finding is real and keeps exit 1; nothing else blocks.
    blocking = [f["kind"] for f in d["findings"] if f["severity"] in ("critical", "high")]
    assert blocking == (["permit-any-any"] if "std" in cfg else []), blocking
    assert rc == (1 if blocking else 3)
    _no_failed_evidence(capsys, cfg, "reach")


@pytest.mark.parametrize("cfg", ["mask-std-allzero.cfg", "mask-ext-allzero.cfg"])
def test_ios_wildcard_all_zero_matches_only_zero(cfg, capsys):
    rc, d = _run(capsys, cfg, "iso")
    assert not _viol(d), d["findings"]
    assert not any(f.get("witness") for f in d["findings"])
    assert rc == 3
    _no_failed_evidence(capsys, cfg, "iso")


@pytest.mark.parametrize("cfg", ["mask-std-wild.cfg", "mask-ext-wild.cfg",
                                 "mask-std-host.cfg", "mask-ext-host.cfg",
                                 "mask-std-hostzero.cfg", "mask-ext-hostzero.cfg"])
def test_ios_ordinary_wildcards_still_match(cfg, capsys):
    rc, d = _run(capsys, cfg, "iso")
    assert rc == 1 and _viol(d), d["findings"]


# --------------------------------------------------------------------------- #
# Item 5: no witness or FAILED evidence without the prerequisites.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("cfg,policy", [
    ("adv-junos-inactive-binding.cfg", "reach"),
    ("adv-ios-maybe.cfg", "iso"),
    ("clean-ios-unknown-ingress.cfg", "reach"),
    ("asa-nested-partial.cfg", "iso"),
])
def test_no_definite_answer_without_its_prerequisites(cfg, policy, capsys):
    rc, d = _run(capsys, cfg, policy)
    assert not [f for f in d["findings"] if f["kind"] in _DEFINITE], d["findings"]
    assert not any(f.get("witness") for f in d["findings"]), d["findings"]
    assert rc == 3
    _no_failed_evidence(capsys, cfg, policy)


def test_aws_tcp_permission_without_toport_is_invalid_input(capsys):
    rc = cli.main([os.path.join(_FX, "adv-aws-half-port.json"), "--policy",
                   os.path.join(_FX, "policy-iso.json"), "--json"])
    cap = capsys.readouterr()
    assert rc == 2
    assert "Traceback" not in cap.err
    assert json.loads(cap.out)["status"] == "invalid_input"


def test_empty_zone_is_unknown_not_fail(capsys):
    rc, d = _run(capsys, "empty-zone.cfg", "empty-zone")
    assert rc == 3, d["findings"]
    assert not [f for f in d["findings"] if f["severity"] in ("critical", "high")]
    _no_failed_evidence(capsys, "empty-zone.cfg", "empty-zone")


@pytest.mark.parametrize("cfg,policy", [
    ("clean-asa-v6-open.cfg", "v6reach"),
    ("true-ios.cfg", "reach"),
])
def test_unknown_reach_result_has_no_witness_or_full_permit_claim(cfg, policy, capsys):
    rc, d = _run(capsys, cfg, policy)
    for f in d["findings"]:
        if f.get("verdict") == "UNKNOWN" or f["kind"].endswith("-unknown"):
            assert not f.get("witness"), f
            assert "entire flow space" not in f["message"].lower(), f


# --------------------------------------------------------------------------- #
# Item 6: the hub routers' CORP -> DMZ:443 break is real. CORP (10.20.0.0/16)
# includes the connected 10.20.0.0/24 whose ingress list denies the flow, so a
# host there is a counterexample to the /16-wide must_reach. DMZ -> PCI stays
# UNKNOWN: DMZ's ingress is not placed by the file.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("hub", [f"hub-r{i}.cfg" for i in range(1, 6)])
def test_hub_corp_to_dmz_break_is_reported(hub, tmp_path, capsys):
    sys.path.insert(0, os.path.join(_ROOT, "tests"))
    from stopgap_fail_baseline import MUST_REACH_POLICY
    pol = tmp_path / "must_reach.json"
    pol.write_text(json.dumps(MUST_REACH_POLICY))
    cfg = os.path.join(_ROOT, "scripts", "corpus", "ten_router_acl", hub)
    rc = cli.main([cfg, "--policy", str(pol), "--json"])
    d = json.loads(capsys.readouterr().out)
    broken = [f for f in d["findings"] if f["kind"] == "connectivity-broken"]
    assert any("CORP must reach DMZ" in f["message"] for f in broken), d["findings"]
    s, t = _wit_hosts(broken[0]["message"].split("permits ", 1)[1])
    assert s in ipaddress.ip_network("10.20.0.0/24")
    assert t in ipaddress.ip_network("203.0.113.0/24")
    assert not any("DMZ must reach PCI" in f["message"] for f in broken)
    assert rc == 1


def test_asa_nested_group_on_the_only_bound_interface_still_leaks(capsys):
    # Control: `access-group EDGE in interface inside` and no other interface
    # in the file: the list filters every packet the file can see, and the
    # nested group resolves fully, so the violation stays definite.
    rc, d = _run(capsys, "asa-nested.cfg", "iso")
    assert rc == 1 and _viol(d), d["findings"]
