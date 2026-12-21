"""The External baseline playbook (Blueprint §8): a fixed sequence of tool runs, no LLM.

Each run goes through the stages in order. A stage's jobs are planned from the settings-page
scope and from what the graph holds at that moment (mostly what this run has seen so far), and
the next stage starts only when every job of the run is decided and parsed (the driver,
`quiver.worker.playbook`). Planning is a pure function of its inputs and sorts everything, so
two runs over the same target submit the same jobs, and caps always cut the same items: the
run-to-run diff then reflects the target, not the playbook.

1. recon    subdomain_enum + cert_transparency for every include wildcard's base
2. resolve  dns_resolve every include hostname and every in-scope domain in the graph
3. scan     port_scan include IPs/networks and one name per distinct address set
4. probe    http_probe + tls_scan per in-scope name and in-scope address with open ports
5. web      nuclei_scan (discovery) / content_discovery per web root answered this run

The playbook only chooses what to submit. Every job still goes through the policy gate, and
nothing here widens scope: targets come from include entries or from in-scope entities.
Graph attributes are target-controlled; they choose ports and URLs within scope, never scope.
"""

import ipaddress
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from quiver.core.policy.settings import SettingKind, SettingMode, SettingSpec, ToolSettings
from quiver.core.scope import ScopeKind
from quiver.worker.tracks.external.tools import (
    MAX_NETWORK_ADDRESSES,
    MAX_PROBE_PORTS,
    MAX_RESOLVE_HOSTS,
    MAX_SCAN_ADDRESSES,
    MAX_SCAN_HOSTNAMES,
    MAX_SCAN_TARGETS,
)

STAGES = ("recon", "resolve", "scan", "probe", "web")
TLS_PORTS = frozenset({443, 8443})


def _bool(name: str, default: bool, help: str) -> SettingSpec:
    return SettingSpec(name, SettingMode.DEFAULT, SettingKind.BOOL, default=default, help=help)


def _cap(name: str, default: int, maximum: int, help: str) -> SettingSpec:
    return SettingSpec(
        name,
        SettingMode.DEFAULT,
        SettingKind.INT,
        default=default,
        minimum=1,
        maximum=maximum,
        help=help,
    )


PLAYBOOK_SETTINGS = ToolSettings(
    {
        "nuclei": _bool(
            "nuclei", True, "Run nuclei's discovery profile on every web root found in a run."
        ),
        "content_discovery": _bool(
            "content_discovery",
            False,
            "Run content discovery (ffuf) on every web root and every URL scope entry. "
            "Recursion follows the content_discovery tool settings.",
        ),
        "max_names": _cap(
            "max_names", 1000, 10_000, "Most hostnames resolved per run (sorted; the rest wait)."
        ),
        "max_scan_groups": _cap(
            "max_scan_groups",
            256,
            1000,
            "Most distinct address sets of names port-scanned per run (one name each).",
        ),
        "max_scan_networks": _cap(
            "max_scan_networks",
            64,
            1024,
            "Most /22 (IPv6 /118) pieces of include networks port-scanned per run.",
        ),
        "max_web_hosts": _cap(
            "max_web_hosts", 200, 1000, "Most hosts (names or addresses) HTTP/TLS-probed per run."
        ),
        "max_web_roots": _cap(
            "max_web_roots", 100, 500, "Most web roots given nuclei / content discovery per run."
        ),
    }
)


# --- inputs ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Include:
    """An include scope entry (normalized, as stored)."""

    kind: ScopeKind
    value: str


@dataclass(frozen=True)
class OpenPort:
    port: int
    tls: bool  # nmap saw TLS (tunnel ssl, an https/ssl service) or a usual TLS port


@dataclass(frozen=True)
class Snapshot:
    """What the graph holds that the playbook plans from. The driver loads it."""

    # In-scope domain names known to the engagement (any run).
    domains: tuple[str, ...] = ()
    # In-scope names -> IPv4 addresses they resolved to in this run.
    resolved: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    # Address -> open TCP ports seen in this run, and whether the address itself is in scope.
    open_ports: Mapping[str, tuple[OpenPort, ...]] = field(default_factory=dict)
    in_scope_addresses: frozenset[str] = frozenset()
    # In-scope root URLs (scheme://host:port/) http_probe answered in this run.
    web_roots: tuple[str, ...] = ()


@dataclass(frozen=True)
class PlannedJob:
    tool: str
    params: dict[str, Any]


@dataclass
class StagePlan:
    stage: str
    jobs: list[PlannedJob] = field(default_factory=list)
    notes: dict[str, Any] = field(default_factory=dict)


def plan_stage(
    stage: str,
    includes: Sequence[Include],
    snapshot: Snapshot,
    settings: Mapping[str, Any],
) -> StagePlan:
    """The jobs one stage submits. `settings` are effective playbook settings."""
    planners = {
        "recon": _recon,
        "resolve": _resolve,
        "scan": _scan,
        "probe": _probe,
        "web": _web,
    }
    if stage not in planners:
        raise ValueError(f"unknown stage {stage!r}")
    plan = StagePlan(stage)
    planners[stage](
        plan, sorted(set(includes), key=lambda i: (i.kind, i.value)), snapshot, settings
    )
    return plan


def next_stage(stage: str | None) -> str | None:
    if stage is None:
        return STAGES[0]
    i = STAGES.index(stage)
    return STAGES[i + 1] if i + 1 < len(STAGES) else None


# --- stages ---------------------------------------------------------------------------------


def _recon(plan: StagePlan, includes, snapshot, settings) -> None:
    for inc in includes:
        if inc.kind is ScopeKind.WILDCARD:
            base = inc.value.removeprefix("*.")
            plan.jobs.append(PlannedJob("subdomain_enum", {"domain": base}))
            plan.jobs.append(PlannedJob("cert_transparency", {"domain": base}))


def _resolve(plan: StagePlan, includes, snapshot: Snapshot, settings) -> None:
    names = {inc.value for inc in includes if inc.kind is ScopeKind.HOSTNAME}
    names.update(snapshot.domains)
    ordered = sorted(names)
    limit = settings["max_names"]
    if len(ordered) > limit:
        plan.notes["names_not_resolved"] = len(ordered) - limit
        ordered = ordered[:limit]
    for i in range(0, len(ordered), MAX_RESOLVE_HOSTS):
        plan.jobs.append(PlannedJob("dns_resolve", {"hosts": ordered[i : i + MAX_RESOLVE_HOSTS]}))


def _networks(includes) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    return [
        ipaddress.ip_network(inc.value)
        for inc in includes
        if inc.kind in (ScopeKind.IP, ScopeKind.CIDR)
    ]


def _pieces(net):
    """A network cut (lazily) into pieces nmap's per-target limit accepts (/22, /118)."""
    if net.num_addresses <= MAX_NETWORK_ADDRESSES:
        return iter([net])
    prefix = net.max_prefixlen - (MAX_NETWORK_ADDRESSES.bit_length() - 1)
    return net.subnets(new_prefix=prefix)


def _scan(plan: StagePlan, includes, snapshot: Snapshot, settings) -> None:
    networks = _networks(includes)
    v4 = [n for n in networks if n.version == 4]
    v6 = [n for n in networks if n.version == 6]

    # One name per distinct IPv4 address set; sets an include IP/CIDR already covers are
    # scanned through that entry.
    groups: dict[tuple[str, ...], list[str]] = {}
    for name, addresses in snapshot.resolved.items():
        key = tuple(sorted(set(addresses), key=ipaddress.ip_address))
        if key:
            groups.setdefault(key, []).append(name)
    representatives = []
    covered = 0
    for addresses, names in sorted(groups.items()):
        if all(any(ipaddress.ip_address(a) in n for n in v4) for a in addresses):
            covered += 1
            continue
        representatives.append(min(names))
    representatives.sort()
    limit = settings["max_scan_groups"]
    if len(representatives) > limit:
        plan.notes["address_sets_not_scanned"] = len(representatives) - limit
        representatives = representatives[:limit]
    if covered:
        plan.notes["address_sets_covered_by_ip_entries"] = covered
    plan.notes["names_resolved"] = len(snapshot.resolved)
    plan.notes["address_sets"] = len(groups)

    # Networks larger than one nmap target are cut into /22 (/118) pieces, in address order,
    # at most `max_scan_networks` pieces per run (a /8 alone has 16,384).
    budget = settings["max_scan_networks"]
    left_out = 0
    for ipv6, nets in ((False, v4), (True, v6)):
        pieces: list[str] = []
        for net in ipaddress.collapse_addresses(nets):  # overlaps scanned once
            for piece in _pieces(net):
                if budget == 0:
                    left_out += 1
                    break  # the rest of this network (and every later one) is left out
                pieces.append(str(piece))
                budget -= 1
        _chunk_scan(plan, pieces, [], ipv6=ipv6)
    if left_out:
        plan.notes["networks_partly_scanned"] = left_out
    _chunk_scan(plan, [], representatives, ipv6=False)


def _chunk_scan(plan: StagePlan, networks: list[str], names: list[str], *, ipv6: bool) -> None:
    batch: list[str] = []
    addresses = hostnames = 0

    def flush() -> None:
        nonlocal batch, addresses, hostnames
        if batch:
            params: dict[str, Any] = {"targets": batch}
            if ipv6:
                params["ipv6"] = True
            plan.jobs.append(PlannedJob("port_scan", params))
        batch, addresses, hostnames = [], 0, 0

    for net in networks:
        size = ipaddress.ip_network(net).num_addresses
        if len(batch) >= MAX_SCAN_TARGETS or addresses + size > MAX_SCAN_ADDRESSES:
            flush()
        batch.append(net.removesuffix("/32").removesuffix("/128"))
        addresses += size
    flush()
    for name in names:
        if len(batch) >= MAX_SCAN_TARGETS or hostnames >= MAX_SCAN_HOSTNAMES:
            flush()
        batch.append(name)
        hostnames += 1
    flush()


def _probe(plan: StagePlan, includes, snapshot: Snapshot, settings) -> None:
    hosts: dict[str, list[OpenPort]] = {}
    for name, addresses in snapshot.resolved.items():
        ports = {p.port: p for a in addresses for p in snapshot.open_ports.get(a, ())}
        if ports:
            hosts[name] = list(ports.values())
    for address, ports in snapshot.open_ports.items():
        in_scope = address in snapshot.in_scope_addresses
        if in_scope and ports and ipaddress.ip_address(address).version == 4:
            hosts[address] = list(ports)
    ordered = sorted(hosts)
    limit = settings["max_web_hosts"]
    if len(ordered) > limit:
        plan.notes["hosts_not_probed"] = len(ordered) - limit
        ordered = ordered[:limit]
    for host in ordered:
        ports = sorted({p.port for p in hosts[host]})
        if len(ports) > MAX_PROBE_PORTS:
            plan.notes.setdefault("ports_not_probed", {})[host] = len(ports) - MAX_PROBE_PORTS
            ports = ports[:MAX_PROBE_PORTS]
        plan.jobs.append(PlannedJob("http_probe", {"host": host, "ports": ports}))
        tls = sorted({p.port for p in hosts[host] if p.tls or p.port in TLS_PORTS})
        if tls:
            plan.jobs.append(PlannedJob("tls_scan", {"host": host, "ports": tls[:MAX_PROBE_PORTS]}))


def _web(plan: StagePlan, includes, snapshot: Snapshot, settings) -> None:
    roots = sorted(set(snapshot.web_roots))
    limit = settings["max_web_roots"]
    if len(roots) > limit:
        plan.notes["web_roots_not_scanned"] = len(roots) - limit
        roots = roots[:limit]
    for root in roots:
        if settings["nuclei"]:
            plan.jobs.append(PlannedJob("nuclei_scan", {"url": root, "profile": "discovery"}))
        if settings["content_discovery"]:
            plan.jobs.append(PlannedJob("content_discovery", {"url": root}))
    if settings["content_discovery"]:
        bases = set()
        for inc in includes:
            if inc.kind is ScopeKind.URL:
                parts = urlsplit(inc.value)
                path = parts.path if parts.path.endswith("/") else parts.path + "/"
                base = f"{parts.scheme}://{parts.netloc}{path}"
                if base not in roots:
                    bases.add(base)
        for base in sorted(bases):
            plan.jobs.append(PlannedJob("content_discovery", {"url": base}))
