"""Forwarded header grammar."""

from __future__ import annotations

import ipaddress
import re
import typing

from forwarded_ip_check.findings import Unreadable

_TCHARS = frozenset(
    "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)
_CODE_ORDER = (
    "bad-token",
    "node-needs-quotes",
    "duplicate-param",
    "bad-node",
    "bad-proto",
)
_MAX_ELEMENTS = 32
_MAX_PAIRS = 16
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+\-.]*")


class Element(typing.NamedTuple):
    index: int
    codes: tuple[str, ...]
    text: str | None
    kind: str


def _is_token(text: str, limit: int) -> bool:
    if text == "" or len(text) > limit:
        return False
    for ch in text:
        if ch not in _TCHARS:
            return False
    return True


def port_text_ok(text: str) -> bool:
    if re.fullmatch(r"0|[1-9][0-9]{0,4}", text) is None:
        return False
    return int(text) <= 65535


def ipv4_text_ok(text: str) -> bool:
    parts = text.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if re.fullmatch(r"0|[1-9][0-9]{0,2}", part) is None:
            return False
        if int(part) > 255:
            return False
    return True


def ipv6_inner_ok(inner: str) -> bool:
    if len(inner) < 2 or len(inner) > 45:
        return False
    if re.fullmatch(r"[0-9A-Fa-f:.]+", inner) is None:
        return False
    dots = inner.count(".")
    if dots not in (0, 3):
        return False
    if dots == 3:
        if ":" not in inner:
            return False
        head, tail = inner.rsplit(":", 1)
        if "." in head or not ipv4_text_ok(tail):
            return False
    try:
        ipaddress.IPv6Address(inner)
    except ValueError:
        return False
    return True


def canonical_node(text: str) -> tuple[str, str] | None:
    if text.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::(.*))?", text)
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
            return ("ip", str(mapped))
        return ("ip", addr.compressed)
    unknown = re.fullmatch(r"(?i)unknown(?::(.*))?", text)
    if unknown is not None:
        port = unknown.group(1)
        if port is None:
            return ("hidden", "unknown")
        if port_text_ok(port):
            return ("hidden", "unknown")
        return None
    if text.startswith("_"):
        name, sep, port = text.partition(":")
        if re.fullmatch(r"_[A-Za-z0-9._-]{1,63}", name) is None:
            return None
        if sep == "":
            return ("hidden", name)
        if port_text_ok(port) or re.fullmatch(r"_[A-Za-z0-9._-]{1,63}", port):
            return ("hidden", name)
        return None
    name, sep, port = text.partition(":")
    if ipv4_text_ok(name) and (sep == "" or port_text_ok(port)):
        return ("ip", name)
    return None


def _split_outside_quotes(text: str, sep: str) -> list[str] | None:
    parts: list[str] = []
    buf: list[str] = []
    index = 0
    in_quote = False
    while index < len(text):
        ch = text[index]
        if in_quote:
            buf.append(ch)
            if ch == "\\":
                if index + 1 >= len(text):
                    return None
                buf.append(text[index + 1])
                index += 2
                continue
            if ch == '"':
                in_quote = False
            index += 1
            continue
        if ch == '"':
            in_quote = True
            buf.append(ch)
            index += 1
            continue
        if ch == sep:
            parts.append("".join(buf))
            buf = []
            index += 1
            continue
        buf.append(ch)
        index += 1
    if in_quote:
        return None
    parts.append("".join(buf))
    return parts


def _decode_quoted(raw: str) -> str | None:
    if len(raw) < 2 or not raw.startswith('"') or not raw.endswith('"'):
        return None
    inner = raw[1:-1]
    out: list[str] = []
    index = 0
    while index < len(inner):
        ch = inner[index]
        if ch == "\\":
            if index + 1 >= len(inner):
                return None
            nxt = inner[index + 1]
            code = ord(nxt)
            if code < 32 or code > 126:
                return None
            out.append(nxt)
            index += 2
            continue
        if ch == '"':
            return None
        code = ord(ch)
        if code < 32 or code > 126:
            return None
        out.append(ch)
        index += 1
    if len(out) > 256:
        return None
    return "".join(out)


class _Pair(typing.NamedTuple):
    name: str
    status: str
    decoded: str


def _parse_pair(raw: str) -> _Pair:
    if "\t" in raw or "=" not in raw:
        return _Pair("", "bad-token", "")
    name, value = raw.split("=", 1)
    if not _is_token(name, 64):
        return _Pair("", "bad-token", "")
    low = name.lower()
    if value.startswith('"'):
        decoded = _decode_quoted(value)
        if decoded is None:
            return _Pair(low, "bad-token", "")
        return _Pair(low, "ok", decoded)
    if low in ("for", "by") and (":" in value or value.startswith("[")):
        return _Pair(low, "node-needs-quotes", value)
    if not _is_token(value, 64):
        return _Pair(low, "bad-token", "")
    return _Pair(low, "ok", value)


def _one_element(raw: str) -> Element | None:
    parts = _split_outside_quotes(raw, ";")
    if parts is None:
        return Element(0, ("bad-token",), None, "unusable")
    cleaned = [part.strip(" ") for part in parts if part.strip(" ") != ""]
    if not cleaned:
        return None
    codes: set[str] = set()
    if len(cleaned) > _MAX_PAIRS:
        codes.add("bad-token")
    seen: set[str] = set()
    for_node: tuple[str, str] | None = None
    has_for = False
    for item in cleaned:
        pair = _parse_pair(item)
        if pair.status == "bad-token":
            codes.add("bad-token")
            continue
        if pair.name in seen:
            codes.add("duplicate-param")
        else:
            seen.add(pair.name)
        if pair.status == "node-needs-quotes":
            codes.add("node-needs-quotes")
            if pair.name == "for":
                has_for = True
            continue
        if pair.name in ("for", "by"):
            node = canonical_node(pair.decoded)
            if node is None:
                codes.add("bad-node")
            elif pair.name == "for" and for_node is None:
                for_node = node
                has_for = True
            continue
        if pair.name == "proto":
            if _SCHEME.fullmatch(pair.decoded) is None:
                codes.add("bad-proto")
    ordered = tuple(code for code in _CODE_ORDER if code in codes)
    if ordered:
        return Element(0, ordered, None, "unusable")
    if not has_for or for_node is None:
        return Element(0, (), None, "missing")
    kind, text = for_node
    if kind == "ip":
        return Element(0, (), text, "ip")
    return Element(0, (), text, "hidden")


def parse_forwarded(text: str) -> tuple[Element, ...]:
    pieces = _split_outside_quotes(text, ",")
    if pieces is None:
        return (Element(1, ("bad-token",), None, "unusable"),)
    pending: list[Element] = []
    for piece in pieces:
        trimmed = piece.strip(" ")
        if trimmed == "":
            continue
        element = _one_element(trimmed)
        if element is None:
            continue
        pending.append(element)
    if len(pending) > _MAX_ELEMENTS:
        raise Unreadable()
    built: list[Element] = []
    for index, element in enumerate(pending, start=1):
        built.append(Element(index, element.codes, element.text, element.kind))
    return tuple(built)
