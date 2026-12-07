"""CIDR shape checks and trust membership."""

from __future__ import annotations

import ipaddress
import re
import typing

from forwarded_ip_check.findings import Usage

_PREFIX = re.compile(r"0|[1-9][0-9]{0,2}")
_SHORT = re.compile(r"(?i)^::ffff:(\d{1,3}(?:\.\d{1,3}){3})/(\d+)$")
_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)
_V6 = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("::ffff:10.0.0.0/104"),
    ipaddress.ip_network("::ffff:172.16.0.0/108"),
    ipaddress.ip_network("::ffff:192.168.0.0/112"),
    ipaddress.ip_network("::ffff:127.0.0.0/104"),
    ipaddress.ip_network("::ffff:169.254.0.0/112"),
)
_MAX_CIDRS = 32

Network = typing.Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
Address = typing.Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class CidrResult(typing.NamedTuple):
    code: str | None
    severity: str
    means: str | None
    network: Network | None


def _bad() -> CidrResult:
    return CidrResult("cidr-bad", "error", None, None)


def _is_private(network: Network) -> bool:
    blocks: tuple[Network, ...] = _V4 if network.version == 4 else _V6
    for block in blocks:
        if network.version == block.version and network.subnet_of(block):
            return True
    return False


def classify(text: str) -> CidrResult:
    if text.count("/") != 1:
        return _bad()
    addr, prefix = text.split("/", 1)
    if addr == "" or _PREFIX.fullmatch(prefix) is None:
        return _bad()
    try:
        loose = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return _bad()
    short = _SHORT.fullmatch(text)
    if short is not None and int(short.group(2)) < 96:
        return CidrResult("ipv4-mapped-short-prefix", "error", str(loose), loose)
    try:
        ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        if "host bits" in str(exc):
            return CidrResult("cidr-host-bits", "error", None, None)
        return _bad()
    if loose.prefixlen == 0:
        return CidrResult("trust-all", "error", None, loose)
    high = (int(loose.network_address) >> 127) & 1
    if loose.version == 6 and loose.prefixlen < 96 and high == 0:
        return CidrResult("zero-leading-bits-v6", "error", None, loose)
    if _is_private(loose):
        return CidrResult(None, "error", None, loose)
    return CidrResult("public-trusted", "warning", None, loose)


def parse_trusted(text: str) -> list[Network]:
    if text != "" and text.strip() == "":
        raise Usage()
    if text == "":
        return []
    parts = [part.strip(" ") for part in text.split(",")]
    if len(parts) > _MAX_CIDRS:
        raise Usage()
    networks: list[Network] = []
    for part in parts:
        if part == "":
            raise Usage()
        result = classify(part)
        if result.code in ("cidr-bad", "cidr-host-bits") or result.network is None:
            raise Usage()
        networks.append(result.network)
    return networks


def canonical_peer(text: str) -> str:
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise Usage()
    mapped = addr.ipv4_mapped if isinstance(addr, ipaddress.IPv6Address) else None
    if mapped is not None:
        return str(mapped)
    if isinstance(addr, ipaddress.IPv6Address):
        return addr.compressed
    return str(addr)


def address_in_network(addr: Address, network: Network) -> bool:
    if addr.version == network.version and addr in network:
        return True
    if isinstance(addr, ipaddress.IPv4Address) and network.version == 6:
        mapped = ipaddress.IPv6Address("::ffff:" + str(addr))
        return mapped in network
    if isinstance(addr, ipaddress.IPv6Address) and network.version == 4:
        mapped_v4 = addr.ipv4_mapped
        if mapped_v4 is None:
            return False
        return mapped_v4 in network
    return False


def in_any(addr_text: str, networks: list[Network]) -> bool:
    addr = ipaddress.ip_address(addr_text)
    for network in networks:
        if address_in_network(addr, network):
            return True
    return False
