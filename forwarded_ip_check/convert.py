"""X-Forwarded-For entries and the §7.4 conversion."""

from __future__ import annotations

import ipaddress
import re
import typing

from forwarded_ip_check.findings import Unreadable
from forwarded_ip_check.grammar import ipv4_text_ok, ipv6_inner_ok, port_text_ok

_MAX_ENTRIES = 32


class XffEntry(typing.NamedTuple):
    index: int
    kind: str
    text: str | None
    rendered: str | None


def _render(text: str, port: str | None, ipv6: bool) -> str:
    if ipv6 and port is not None:
        return 'for="[' + text + ']:' + port + '"'
    if ipv6:
        return 'for="[' + text + ']"'
    if port is not None:
        return 'for="' + text + ":" + port + '"'
    return "for=" + text


def _bare_ipv6(item: str) -> tuple[str, bool] | None:
    if "%" in item or ":" not in item:
        return None
    try:
        addr = ipaddress.IPv6Address(item)
    except ValueError:
        return None
    mapped = addr.ipv4_mapped
    if mapped is not None:
        return (str(mapped), False)
    return (addr.compressed, True)


def _good(item: str) -> tuple[str, str | None, bool] | None:
    if item.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::(.*))?", item)
        if match is None:
            return None
        inner = match.group(1)
        port = match.group(2)
        if not ipv6_inner_ok(inner):
            return None
        if port is not None and not port_text_ok(port):
            return None
        addr = ipaddress.IPv6Address(inner)
        mapped = addr.ipv4_mapped
        if mapped is not None:
            return (str(mapped), port, False)
        return (addr.compressed, port, True)
    if item.count(":") == 1:
        left, right = item.split(":", 1)
        if ipv4_text_ok(left) and port_text_ok(right):
            return (left, right, False)
    if ipv4_text_ok(item):
        return (item, None, False)
    bare = _bare_ipv6(item)
    if bare is None:
        return None
    text, ipv6 = bare
    return (text, None, ipv6)


def parse_xff(text: str) -> tuple[XffEntry, ...]:
    pending: list[str] = []
    for part in text.split(","):
        item = part.strip(" ")
        if item == "":
            continue
        pending.append(item)
    if len(pending) > _MAX_ENTRIES:
        raise Unreadable()
    entries: list[XffEntry] = []
    for index, item in enumerate(pending, start=1):
        parsed = _good(item)
        if parsed is None:
            entries.append(XffEntry(index, "bad", None, None))
            continue
        text, port, ipv6 = parsed
        entries.append(XffEntry(index, "ip", text, _render(text, port, ipv6)))
    return tuple(entries)


def forwarded_list(entries: tuple[XffEntry, ...]) -> str:
    parts: list[str] = []
    for entry in entries:
        if entry.rendered is None:
            continue
        parts.append(entry.rendered)
    return ", ".join(parts)
