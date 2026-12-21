"""Coverage (step 13b): an item may become missing only when the same check that saw it ran
again (same tool, same spec, same subject). Pure functions."""

import pytest

from quiver.worker.tracks.external.coverage import (
    Check,
    Coverage,
    JobInfo,
    area,
    check_for,
)

PINS = {"www.example.com": ["203.0.113.10"]}
SVC80 = "service:203.0.113.10:80/tcp"


def scan(**params):
    return JobInfo("port_scan", {"targets": ["www.example.com"], "top_ports": 100, **params}, PINS)


def probe(host="www.example.com", ports=(80, 443)):
    return JobInfo("http_probe", {"host": host, "ports": list(ports)})


def test_port_scan_checks_bound_addresses_with_its_port_spec():
    check = check_for(scan(), "service", SVC80)
    assert check == Check("port_scan", "--top-ports 100", "203.0.113.10")
    assert check_for(scan(), "host", "host:203.0.113.10") == check
    assert check_for(scan(), "rel:exposes", "host:203.0.113.10", SVC80) == check
    assert Coverage([scan()]).covers(check)
    # A narrower (or just different) scan says nothing about that port.
    assert not Coverage([scan(top_ports=10)]).covers(check)
    assert not Coverage(
        [JobInfo("port_scan", {"targets": ["203.0.113.10"], "ports": [80]})]
    ).covers(check)
    # An address the job was not bound to is not covered.
    other = JobInfo("port_scan", {"targets": ["203.0.113.11"], "top_ports": 100})
    assert not Coverage([other]).covers(check)
    assert check_for(other, "service", SVC80) is None


def test_port_scan_networks_cover_their_addresses():
    net = JobInfo("port_scan", {"targets": ["203.0.113.0/24"], "top_ports": 100})
    assert Coverage([net]).covers(Check("port_scan", "--top-ports 100", "203.0.113.200"))
    assert not Coverage([net]).covers(Check("port_scan", "--top-ports 100", "198.51.100.1"))
    v6 = JobInfo("port_scan", {"targets": ["2001:db8::/120"], "top_ports": 100, "ipv6": True})
    assert area(v6)[0] == "--top-ports 100 -6"


def test_unpinned_names_cover_nothing():
    job = JobInfo("port_scan", {"targets": ["www.example.com"], "top_ports": 100}, {})
    assert check_for(job, "service", SVC80) is None


def test_http_probe_checks_roots_on_its_host_and_ports():
    root = "web_endpoint:https://www.example.com:443/"
    check = check_for(probe(), "web_endpoint", root)
    assert check == Check("http_probe", "", "www.example.com", 443)
    assert Coverage([probe()]).covers(check)
    assert not Coverage([probe(ports=[80])]).covers(check)  # that port was not probed
    assert not Coverage([probe(host="api.example.com")]).covers(check)
    assert check_for(probe(), "web_endpoint", "web_endpoint:https://www.example.com:443/a") is None
    serves = check_for(probe(), "rel:serves", "service:203.0.113.10:443/tcp", root)
    assert serves == check
    assert check_for(probe(), "service", SVC80) is None  # not authoritative for services


def test_tls_scan_checks_presents_on_bound_addresses_and_ports():
    job = JobInfo("tls_scan", {"host": "www.example.com", "ports": [443]}, PINS)
    cert = "certificate:" + "a" * 64
    check = check_for(job, "rel:presents", "service:203.0.113.10:443/tcp", cert)
    assert check == Check("tls_scan", "", "203.0.113.10", 443)
    assert check_for(job, "rel:presents", "service:203.0.113.10:8443/tcp", cert) is None
    assert check_for(job, "certificate", cert) is None  # certificates never go missing
    assert Coverage([job]).covers(check)


def test_dns_resolve_checks_the_names_it_asked_about():
    job = JobInfo("dns_resolve", {"hosts": ["www.example.com", "api.example.com"]})
    link = ("domain:www.example.com", "host:203.0.113.10")
    check = check_for(job, "rel:resolves_to", *link)
    assert check == Check("dns_resolve", "", "www.example.com")
    other = JobInfo("dns_resolve", {"hosts": ["api.example.com"]})
    assert not Coverage([other]).covers(check)
    assert check_for(job, "domain", "domain:www.example.com") is None  # names never go missing


def test_content_discovery_checks_endpoints_below_its_base():
    job = JobInfo("content_discovery", {"url": "https://www.example.com/app/"})
    found = "web_endpoint:https://www.example.com:443/app/admin"
    check = check_for(job, "web_endpoint", found)
    assert check == Check("content_discovery", "", "https://www.example.com:443/app/")
    assert check_for(job, "web_endpoint", "web_endpoint:https://www.example.com:443/other") is None
    assert check_for(job, "web_endpoint", "web_endpoint:https://www.example.com:443/app/") is None
    deeper = JobInfo("content_discovery", {"url": "https://www.example.com/app/admin/"})
    assert not Coverage([deeper]).covers(check)


def test_nuclei_checks_findings_with_its_profile():
    job = JobInfo("nuclei_scan", {"url": "https://www.example.com/", "profile": "discovery"})
    entity = "web_endpoint:https://www.example.com:443/.git/config"
    check = check_for(job, "finding", entity)
    assert check == Check("nuclei_scan", "discovery", "https://www.example.com:443/")
    intrusive = JobInfo("nuclei_scan", {"url": "https://www.example.com/", "profile": "intrusive"})
    assert not Coverage([intrusive]).covers(check)
    assert check_for(job, "web_endpoint", entity) is None


@pytest.mark.parametrize("tool", ["subdomain_enum", "cert_transparency", "run_command"])
def test_other_tools_are_authoritative_for_nothing(tool):
    job = JobInfo(tool, {"domain": "example.com"})
    assert area(job) is None
    assert check_for(job, "domain", "domain:www.example.com") is None
    coverage = Coverage([job])
    assert not coverage.covers(Check(tool, "", "www.example.com"))


def test_unparseable_params_cover_nothing():
    assert area(JobInfo("http_probe", {"host": "not a host"})) is None
    assert area(JobInfo("nuclei_scan", {"url": "https://x.example.com/", "profile": "x"})) is None
    assert check_for(probe(), "web_endpoint", "garbage") is None
