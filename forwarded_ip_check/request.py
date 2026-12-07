"""Read one saved request file."""

from __future__ import annotations

import typing

from forwarded_ip_check.findings import Unreadable

_KNOWN = frozenset(
    {"peer", "trusted", "forwarded", "x-forwarded-for", "x-forwarded-by"}
)
_SINGLE = frozenset({"peer", "trusted", "x-forwarded-by"})
_HEADER = frozenset({"forwarded", "x-forwarded-for"})
_MAX_BYTES = 65536
_MAX_VALUE = 2048
_MAX_HEADER_LINES = 32


class Request(typing.NamedTuple):
    forwarded: tuple[str, ...]
    x_forwarded_for: tuple[str, ...]
    x_by_present: bool


def _allowed_char(ch: str) -> bool:
    if ch == "\t" or ch == "\n":
        return True
    code = ord(ch)
    return 32 <= code <= 126


def parse_request(text: str) -> Request:
    if len(text) > _MAX_BYTES:
        raise Unreadable()
    for ch in text:
        if not _allowed_char(ch):
            raise Unreadable()
    forwarded: list[str] = []
    xff: list[str] = []
    x_by_present = False
    seen_single: set[str] = set()
    header_lines = 0
    for line in text.split("\n"):
        if line == "":
            continue
        if ":" not in line:
            raise Unreadable()
        key, value = line.split(":", 1)
        if value.startswith(" "):
            value = value[1:]
        if len(value) > _MAX_VALUE:
            raise Unreadable()
        if key not in _KNOWN:
            raise Unreadable()
        if key in _SINGLE:
            if key in seen_single:
                raise Unreadable()
            seen_single.add(key)
        if key in _HEADER:
            header_lines += 1
            if header_lines > _MAX_HEADER_LINES:
                raise Unreadable()
        if key == "forwarded":
            forwarded.append(value)
        elif key == "x-forwarded-for":
            xff.append(value)
        elif key == "x-forwarded-by":
            x_by_present = True
    return Request(tuple(forwarded), tuple(xff), x_by_present)


def default_opener(path: str) -> str:
    with open(path, "rb") as handle:
        data = handle.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise OSError("file is too large")
    for byte in data:
        if byte not in (9, 10) and not (32 <= byte <= 126):
            raise Unreadable()
    return data.decode("ascii")
