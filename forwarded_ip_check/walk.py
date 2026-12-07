"""Right-to-left client selection."""

from __future__ import annotations

import typing

from forwarded_ip_check.convert import XffEntry
from forwarded_ip_check.findings import Finding
from forwarded_ip_check.grammar import Element
from forwarded_ip_check.trust import Network, in_any

_STOPS = frozenset({"client-hidden", "chain-gap", "trusted-to-end"})


class _Item(typing.NamedTuple):
    index: int
    kind: str
    text: str | None
    stop_code: str | None


def _from_element(element: Element) -> _Item:
    if element.kind == "unusable":
        code = element.codes[0] if element.codes else "bad-token"
        return _Item(element.index, "unusable", None, code)
    if element.kind == "missing":
        return _Item(element.index, "missing", None, "chain-gap")
    if element.kind == "hidden":
        return _Item(element.index, "hidden", element.text, "client-hidden")
    return _Item(element.index, "ip", element.text, None)


def _from_xff(entry: XffEntry) -> _Item:
    if entry.kind != "ip":
        return _Item(entry.index, "bad", None, "xff-bad-entry")
    return _Item(entry.index, "ip", entry.text, None)


def _walk(items: list[_Item], networks: list[Network]) -> tuple[str | None, tuple[str, int] | None]:
    if not items:
        return None, ("chain-gap", 0)
    for item in reversed(items):
        if item.kind == "ip":
            if item.text is not None and in_any(item.text, networks):
                continue
            if item.text is None:
                return None, ("chain-gap", item.index)
            return item.text, None
        if item.stop_code is None:
            return None, ("chain-gap", item.index)
        return None, (item.stop_code, item.index)
    return None, ("trusted-to-end", 0)


def _leftmost(items: list[_Item], has_header: bool, client: str | None) -> str | None:
    if not has_header:
        return client
    if not items:
        return None
    first = items[0]
    if first.kind in ("ip", "hidden") and first.text is not None:
        return first.text
    return None


def _add(items: list[Finding], seen: set[tuple[str, int]], code: str, element: int) -> None:
    key = (code, element)
    if key in seen:
        return
    seen.add(key)
    items.append(Finding(code, element, "error"))


def select_rows(
    peer: str,
    networks: list[Network],
    elements: tuple[Element, ...],
    xff: tuple[XffEntry, ...],
    has_forwarded: bool,
    has_xff: bool,
) -> tuple[str | None, str | None, list[Finding]]:
    forwarded_items = [_from_element(element) for element in elements]
    xff_items = [_from_xff(entry) for entry in xff]
    trusted = in_any(peer, networks)
    disagree = False
    if not trusted:
        client: str | None = peer
        stop: tuple[str, int] | None = None
        if has_forwarded:
            left = _leftmost(forwarded_items, True, client)
        elif has_xff:
            left = _leftmost(xff_items, True, client)
        else:
            left = client
    elif has_forwarded:
        client, stop = _walk(forwarded_items, networks)
        if has_xff:
            other, _ignored = _walk(xff_items, networks)
            if other != client:
                disagree = True
        left = _leftmost(forwarded_items, True, client)
    elif has_xff:
        client, stop = _walk(xff_items, networks)
        left = _leftmost(xff_items, True, client)
    else:
        client, stop = None, ("chain-gap", 0)
        left = client
    rows: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for element in elements:
        for code in element.codes:
            _add(rows, seen, code, element.index)
    for entry in xff:
        if entry.kind != "ip":
            _add(rows, seen, "xff-bad-entry", entry.index)
    if trusted and stop is not None and stop[0] in _STOPS:
        _add(rows, seen, stop[0], stop[1])
    if not trusted and (has_forwarded or has_xff):
        _add(rows, seen, "untrusted-peer-headers-ignored", 0)
    if disagree:
        _add(rows, seen, "forwarded-xff-disagree", 0)
    if left != client:
        _add(rows, seen, "leftmost-differs", 0)
    return client, left, rows
