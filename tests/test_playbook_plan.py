"""The External baseline playbook's stage planner (step 13a): pure, deterministic, capped.
The driver (runs through the worker) is in test_playbook_driver.py."""

import pytest

from quiver.core.scope import ScopeKind
from quiver.worker.registry import default_registry
from quiver.worker.tracks.external.playbook import (
    PLAYBOOK_SETTINGS,
    STAGES,
    Include,
    OpenPort,
    Snapshot,
    next_stage,
    plan_stage,
)

DEFAULTS = PLAYBOOK_SETTINGS.effective({})
REG = default_registry()


def inc(kind: str, value: str) -> Include:
    return Include(ScopeKind(kind), value)


EMPTY = Snapshot()


def plan(stage, includes=(), snapshot=EMPTY, **settings):
    return plan_stage(stage, list(includes), snapshot, {**DEFAULTS, **settings})


def jobs(p):
    return [(j.tool, j.params) for j in p.jobs]


def assert_buildable(p):
    """Every planned job is one the tool accepts (enqueue would build its argv)."""
    for j in p.jobs:
        spec = REG.get(j.tool)
        params = spec.settings.with_defaults(j.params, spec.settings.effective({}))
        spec.argv_for(params)
        spec.stdin_for(params)


def test_stage_order():
    assert STAGES == ("recon", "resolve", "scan", "probe", "web")
    assert next_stage(None) == "recon"
    assert next_stage("probe") == "web"
    assert next_stage("web") is None
    with pytest.raises(ValueError):
        plan("exploit")


def test_defaults_are_nuclei_on_content_discovery_off():
    assert DEFAULTS["nuclei"] is True
    assert DEFAULTS["content_discovery"] is False


def test_recon_enumerates_wildcard_bases_only():
    p = plan(
        "recon",
        [
            inc("wildcard", "*.example.com"),
            inc("hostname", "www.example.org"),
            inc("ip", "203.0.113.5"),
            inc("url", "https://app.partner.com:443/portal"),
        ],
    )
    assert jobs(p) == [
        ("subdomain_enum", {"domain": "example.com"}),
        ("cert_transparency", {"domain": "example.com"}),
    ]
    assert_buildable(p)
    assert plan("recon", [inc("hostname", "www.example.org")]).jobs == []


def test_resolve_names_from_scope_and_graph_sorted_and_capped():
    snap = Snapshot(domains=("b.example.com", "a.example.com", "www.example.org"))
    p = plan(
        "resolve", [inc("hostname", "www.example.org"), inc("hostname", "z.example.org")], snap
    )
    assert jobs(p) == [
        (
            "dns_resolve",
            {"hosts": ["a.example.com", "b.example.com", "www.example.org", "z.example.org"]},
        )
    ]
    assert_buildable(p)
    capped = plan("resolve", [], snap, max_names=2)
    assert jobs(capped) == [("dns_resolve", {"hosts": ["a.example.com", "b.example.com"]})]
    assert capped.notes["names_not_resolved"] == 1


def test_resolve_chunks_of_a_thousand():
    snap = Snapshot(domains=tuple(f"h{i:04d}.example.com" for i in range(2500)))
    p = plan("resolve", [], snap, max_names=5000)
    assert [len(j.params["hosts"]) for j in p.jobs] == [1000, 1000, 500]
    assert_buildable(p)


def test_scan_one_name_per_address_set():
    snap = Snapshot(
        resolved={
            "www.example.com": ("203.0.113.10",),
            "cdn.example.com": ("203.0.113.10",),
            "api.example.com": ("203.0.113.10",),
            "mail.example.com": ("203.0.113.20", "203.0.113.21"),
            "mx.example.com": ("203.0.113.21", "203.0.113.20"),
            "solo.example.com": ("203.0.113.30",),
        }
    )
    p = plan("scan", [], snap)
    assert jobs(p) == [
        (
            "port_scan",
            {"targets": ["api.example.com", "mail.example.com", "solo.example.com"]},
        )
    ]
    assert p.notes["address_sets"] == 3
    assert_buildable(p)


def test_scan_ip_entries_cover_their_names():
    snap = Snapshot(
        resolved={"www.example.com": ("203.0.113.10",), "other.example.com": ("198.51.100.7",)}
    )
    p = plan("scan", [inc("cidr", "203.0.113.0/24"), inc("ip", "192.0.2.1")], snap)
    assert jobs(p) == [
        ("port_scan", {"targets": ["192.0.2.1", "203.0.113.0/24"]}),
        ("port_scan", {"targets": ["other.example.com"]}),
    ]
    assert p.notes["address_sets_covered_by_ip_entries"] == 1
    assert_buildable(p)


def test_scan_splits_large_networks_and_caps_them():
    p = plan("scan", [inc("cidr", "10.0.0.0/20")])  # 4 pieces of /22, 4096 addresses: one job
    assert jobs(p) == [
        (
            "port_scan",
            {"targets": ["10.0.0.0/22", "10.0.4.0/22", "10.0.8.0/22", "10.0.12.0/22"]},
        )
    ]
    assert_buildable(p)
    big = plan("scan", [inc("cidr", "10.0.0.0/8")], max_scan_networks=10)
    assert sum(len(j.params["targets"]) for j in big.jobs) == 10
    assert big.notes["networks_partly_scanned"] == 1
    assert all(sum(1 for _ in j.params["targets"]) <= 4 for j in big.jobs)
    assert_buildable(big)


def test_scan_overlapping_entries_once_and_ipv6_apart():
    p = plan(
        "scan",
        [inc("cidr", "203.0.113.0/24"), inc("ip", "203.0.113.9"), inc("cidr", "2001:db8::/120")],
    )
    assert jobs(p) == [
        ("port_scan", {"targets": ["203.0.113.0/24"]}),
        ("port_scan", {"targets": ["2001:db8::/120"], "ipv6": True}),
    ]
    assert_buildable(p)


def test_scan_name_chunks_of_twenty():
    snap = Snapshot(resolved={f"h{i:02d}.example.com": (f"203.0.113.{i}",) for i in range(45)})
    p = plan("scan", [], snap)
    assert [len(j.params["targets"]) for j in p.jobs] == [20, 20, 5]
    capped = plan("scan", [], snap, max_scan_groups=3)
    assert jobs(capped) == [
        ("port_scan", {"targets": ["h00.example.com", "h01.example.com", "h02.example.com"]})
    ]
    assert capped.notes["address_sets_not_scanned"] == 42


PORTS = {
    "203.0.113.10": (OpenPort(80, False), OpenPort(443, True), OpenPort(8080, False)),
    "203.0.113.20": (OpenPort(22, False), OpenPort(9443, True)),
}


def test_probe_each_name_and_in_scope_address_on_its_open_ports():
    snap = Snapshot(
        resolved={"www.example.com": ("203.0.113.10",), "cdn.example.com": ("203.0.113.10",)},
        open_ports=PORTS,
        in_scope_addresses=frozenset({"203.0.113.20"}),
    )
    p = plan("probe", [], snap)
    assert jobs(p) == [
        ("http_probe", {"host": "203.0.113.20", "ports": [22, 9443]}),
        ("tls_scan", {"host": "203.0.113.20", "ports": [9443]}),
        ("http_probe", {"host": "cdn.example.com", "ports": [80, 443, 8080]}),
        ("tls_scan", {"host": "cdn.example.com", "ports": [443]}),
        ("http_probe", {"host": "www.example.com", "ports": [80, 443, 8080]}),
        ("tls_scan", {"host": "www.example.com", "ports": [443]}),
    ]
    assert_buildable(p)


def test_probe_skips_out_of_scope_addresses_and_names_without_open_ports():
    snap = Snapshot(
        resolved={"quiet.example.com": ("198.51.100.1",)},
        open_ports=PORTS,  # neither address is in scope by itself
    )
    assert plan("probe", [], snap).jobs == []


def test_probe_caps_hosts_and_ports():
    many = tuple(OpenPort(p, False) for p in range(8000, 8030))
    snap = Snapshot(
        resolved={f"h{i}.example.com": ("203.0.113.10",) for i in range(5)},
        open_ports={"203.0.113.10": many},
    )
    p = plan("probe", [], snap, max_web_hosts=2)
    probes = [j for j in p.jobs if j.tool == "http_probe"]
    assert [j.params["host"] for j in probes] == ["h0.example.com", "h1.example.com"]
    assert probes[0].params["ports"] == list(range(8000, 8020))
    assert p.notes["hosts_not_probed"] == 3
    assert p.notes["ports_not_probed"] == {"h0.example.com": 10, "h1.example.com": 10}
    assert_buildable(p)


ROOTS = ("https://www.example.com:443/", "http://203.0.113.10:80/")


def test_web_nuclei_on_every_root_by_default():
    p = plan("web", [inc("url", "https://app.partner.com:443/portal")], Snapshot(web_roots=ROOTS))
    assert jobs(p) == [
        ("nuclei_scan", {"url": "http://203.0.113.10:80/", "profile": "discovery"}),
        ("nuclei_scan", {"url": "https://www.example.com:443/", "profile": "discovery"}),
    ]
    assert_buildable(p)


def test_web_content_discovery_when_enabled_includes_url_entries():
    p = plan(
        "web",
        [
            inc("url", "https://app.partner.com:443/portal"),
            inc("url", "https://x.example.com:443/"),
        ],
        Snapshot(web_roots=ROOTS[:1]),
        nuclei=False,
        content_discovery=True,
    )
    assert jobs(p) == [
        ("content_discovery", {"url": "https://www.example.com:443/"}),
        ("content_discovery", {"url": "https://app.partner.com:443/portal/"}),
        ("content_discovery", {"url": "https://x.example.com:443/"}),
    ]
    assert_buildable(p)


def test_web_caps_roots():
    roots = tuple(f"https://h{i}.example.com:443/" for i in range(5))
    p = plan("web", [], Snapshot(web_roots=roots), max_web_roots=2)
    assert [j.params["url"] for j in p.jobs] == list(roots[:2])
    assert p.notes["web_roots_not_scanned"] == 3


def test_planning_is_deterministic_whatever_the_input_order():
    snap = Snapshot(
        domains=("b.example.com", "a.example.com"),
        resolved={"b.example.com": ("203.0.113.2",), "a.example.com": ("203.0.113.1",)},
    )
    reordered = Snapshot(
        domains=("a.example.com", "b.example.com"),
        resolved={"a.example.com": ("203.0.113.1",), "b.example.com": ("203.0.113.2",)},
    )
    includes = [inc("wildcard", "*.b.com"), inc("wildcard", "*.a.com")]
    for stage in STAGES:
        assert jobs(plan(stage, includes, snap)) == jobs(plan(stage, includes[::-1], reordered))


def test_settings_schema():
    with pytest.raises(ValueError):
        PLAYBOOK_SETTINGS.validate({"max_names": 0})
    with pytest.raises(ValueError):
        PLAYBOOK_SETTINGS.validate({"nuclei": "yes"})
    with pytest.raises(ValueError):
        PLAYBOOK_SETTINGS.validate({"exploit": True})
    assert PLAYBOOK_SETTINGS.validate({"content_discovery": True}) == {"content_discovery": True}
