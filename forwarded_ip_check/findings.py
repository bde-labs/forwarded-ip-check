"""Finding rows, JSON, and the two exit-2 errors."""

from __future__ import annotations

import json
import typing


class Finding(typing.NamedTuple):
    code: str
    element: int
    severity: str


class Usage(Exception):
    """The command line is unusable."""


class Unreadable(Exception):
    """The request file is unusable."""


def exit_code(items: list[Finding]) -> int:
    for item in items:
        if item.severity == "error":
            return 1
    return 0


def dump_json(payload: dict[str, object]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"


def finding_payload(items: list[Finding]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for item in items:
        rows.append(
            {"code": item.code, "element": item.element, "severity": item.severity}
        )
    return rows


def finding_line(code: str, element: int, severity: str, label: str) -> str:
    if element == 0:
        return "finding: " + severity + " " + code + "\n"
    return (
        "finding: " + severity + " " + code + " " + label + ": " + str(element) + "\n"
    )


def render_findings(items: list[Finding], label: str) -> str:
    text = ""
    for item in items:
        text += finding_line(item.code, item.element, item.severity, label)
    return text
