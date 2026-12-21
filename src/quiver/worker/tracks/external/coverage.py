"""What a run checked, for reconciliation (Blueprint §8). Pure functions.

An item (entity, relationship, or finding) becomes *missing* only when **the same check** that
saw it ran again in a completed run and did not see it: the same tool, with the same
specification (port list, nuclei profile), on the same subject (address, host and port, name,
URL), in a job that succeeded and was parsed. Anything else leaves it as it was: a narrower
scan, a failed job, or a tool that is not authoritative for that kind of item says nothing
about whether it is gone.

Authoritative tools (anything not listed never becomes missing, e.g. domains from passive
recon, certificates, `names`, `on_domain`):

| tool              | spec               | items                                               |
|-------------------|--------------------|-----------------------------------------------------|
| port_scan         | ports / top-N, v6  | host, service, exposes (address bound to the job)   |
| http_probe        | -                  | web roots and `serves` to a root (host:port probed) |
| tls_scan          | -                  | presents (service address bound, port probed)       |
| dns_resolve       | -                  | resolves_to (name asked about)                      |
| content_discovery | -                  | web endpoints below the job's base URL              |
| nuclei_scan       | profile            | findings on endpoints under the job's root URL      |

Subjects come from identity keys (`quiver.core.graph.keys`), never from reported attributes.
"""

import ipaddress
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from quiver.worker.tracks.external import tools
from quiver.worker.tracks.external.parsers.common import NO_RESOLUTIONS, BoundInput, Resolutions

FINDING = "finding"


@dataclass(frozen=True)
class Check:
    """One check: `tool` with `spec` looked at `subject` (and `port`, when it probes ports)."""

    tool: str
    spec: str
    subject: str
    port: int | None = None


@dataclass(frozen=True)
class Area:
    """What one job looked at: addresses in `networks` or exact `names`, on `ports` (None: the
    spec already says which ports)."""

    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    names: frozenset[str] = frozenset()
    ports: frozenset[int] | None = None

    def contains(self, subject: str, port: int | None = None) -> bool:
        if self.ports is not None and port not in self.ports:
            return False
        if subject in self.names:
            return True
        try:
            address = ipaddress.ip_address(subject)
        except ValueError:
            return False
        return any(address in net for net in self.networks)


@dataclass(frozen=True)
class JobInfo:
    """The parts of a job coverage needs."""

    tool: str
    params: Mapping[str, Any]
    resolutions: Resolutions = field(default_factory=lambda: NO_RESOLUTIONS)


def area(job: JobInfo) -> tuple[str, Area] | None:
    """The job's spec and what it looked at, or None for a tool that is not authoritative for
    anything (or parameters that no longer parse)."""
    try:
        return _area(job)
    except (ValueError, TypeError, KeyError):
        return None


def _area(job: JobInfo) -> tuple[str, Area] | None:
    params = job.params
    if job.tool == "port_scan":
        spec = " ".join(tools._port_args(params))
        if params.get("ipv6"):
            spec += " -6"
        bound = BoundInput(tools.PORT_SCAN, params, job.resolutions)
        return spec, Area(networks=tuple(bound.networks))
    if job.tool == "http_probe":
        host, _ = tools._probe_host(params)
        return "", Area(names=frozenset({host}), ports=_ports(params, tools.WEB_PORTS))
    if job.tool == "tls_scan":
        bound = BoundInput(tools.TLS_SCAN, params, job.resolutions)
        return "", Area(networks=tuple(bound.networks), ports=_ports(params, [443]))
    if job.tool == "dns_resolve":
        return "", Area(names=frozenset(tools._hosts(params)))
    if job.tool == "content_discovery":
        return "", Area(names=frozenset({tools._base_url(params)[0]}))
    if job.tool == "nuclei_scan":
        profile = params.get("profile", "discovery")
        if profile not in tools.PROFILES:
            return None
        return str(profile), Area(names=frozenset({tools._root_url(params)[0]}))
    return None


def _ports(params: Mapping[str, Any], default: list[int]) -> frozenset[int]:
    return frozenset(int(p) for p in tools._probe_ports(params, default).split(","))


def subject(tool: str, kind: str, key: str, other: str | None = None, *, params=None):
    """The (subject, port) `tool` would have checked for an item, or None if the tool is not
    authoritative for it. `kind` is an entity type, `rel:<type>` (key = source, other =
    target), or `finding` (key = the finding's entity key)."""
    try:
        return _subject(tool, kind, key, other, params or {})
    except (ValueError, TypeError, KeyError):
        return None


def _subject(tool, kind, key, other, params):
    if tool == "port_scan":
        if kind == "host":
            return _value(key, "host"), None
        if kind == "service":
            return _service(key)[0], None
        if kind == "rel:exposes":
            return _value(key, "host"), None
    elif tool == "http_probe":
        url = _url(key) if kind == "web_endpoint" else _url(other) if kind == "rel:serves" else None
        if url is not None and _is_root(url):
            parts = urlsplit(url)
            return parts.hostname, parts.port
    elif tool == "tls_scan":
        if kind == "rel:presents":
            return _service(key)
    elif tool == "dns_resolve":
        if kind == "rel:resolves_to":
            return _value(key, "domain"), None
    elif tool == "content_discovery":
        if kind == "web_endpoint":
            base = tools._base_url(params)[0]
            url = _url(key)
            if url.startswith(base) and url != base:
                return base, None
    elif tool == "nuclei_scan" and kind == FINDING:
        url = _url(key)
        return url[: url.index("/", url.index("://") + 3) + 1], None
    return None


def check_for(job: JobInfo, kind: str, key: str, other: str | None = None) -> Check | None:
    """The check `job` made for an item it reported, or None when it says nothing about
    whether the item is gone (tool not authoritative, item outside what the job covered)."""
    found = area(job)
    if found is None:
        return None
    spec, covered = found
    where = subject(job.tool, kind, key, other, params=job.params)
    if where is None or where[0] is None or not covered.contains(*where):
        return None
    return Check(job.tool, spec, where[0], where[1])


class Coverage:
    """Every check a run made: its succeeded, parsed jobs."""

    def __init__(self, jobs=()):
        self._areas: dict[tuple[str, str], list[Area]] = defaultdict(list)
        for job in jobs:
            self.add(job)

    def add(self, job: JobInfo) -> None:
        found = area(job)
        if found is not None:
            spec, covered = found
            self._areas[(job.tool, spec)].append(covered)

    def covers(self, check: Check) -> bool:
        return any(
            a.contains(check.subject, check.port)
            for a in self._areas.get((check.tool, check.spec), ())
        )

    def covers_any(self, checks) -> bool:
        return any(self.covers(c) for c in checks)


def _value(key: str, prefix: str) -> str:
    kind, _, value = key.partition(":")
    if kind != prefix or not value:
        raise ValueError(f"not a {prefix} key: {key}")
    return value


def _service(key: str) -> tuple[str, int]:
    rest = _value(key, "service")  # <ip>:<port>/<protocol>
    address, _, port_proto = rest.rpartition(":")
    port, _, protocol = port_proto.partition("/")
    if protocol != "tcp":
        raise ValueError("only TCP services are checked")
    return str(ipaddress.ip_address(address)), int(port)


def _url(key: str | None) -> str:
    if key is None:
        raise ValueError("no key")
    return _value(key, "web_endpoint")


def _is_root(url: str) -> bool:
    return urlsplit(url).path == "/"
