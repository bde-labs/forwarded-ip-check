"""Command line for parse, to-forwarded, select, and lint-trust."""

from __future__ import annotations

import sys
import typing

from forwarded_ip_check.convert import forwarded_list, parse_xff
from forwarded_ip_check.findings import (
    Finding,
    Unreadable,
    Usage,
    dump_json,
    exit_code,
    finding_line,
    finding_payload,
    render_findings,
)
from forwarded_ip_check.grammar import parse_forwarded
from forwarded_ip_check.request import Request, default_opener, parse_request
from forwarded_ip_check.trust import canonical_peer, classify, parse_trusted
from forwarded_ip_check.walk import select_rows


def _show(text: str | None) -> str:
    if text is None:
        return "none"
    return text


def _json_mode(argv: list[str]) -> tuple[bool, list[str]]:
    if "--json" not in argv:
        return False, argv
    if argv[0] != "--json" or argv.count("--json") != 1:
        raise Usage()
    return True, argv[1:]


def _one_path(args: list[str]) -> str:
    if len(args) != 1 or args[0].startswith("-"):
        raise Usage()
    return args[0]


def _load(path: str, opener: typing.Callable[[str], str] | None) -> Request:
    if opener is None:
        text = default_opener(path)
    else:
        text = opener(path)
    if not isinstance(text, str):
        raise Unreadable()
    return parse_request(text)


def _emit_forwarded(
    stdout: typing.TextIO,
    as_json: bool,
    findings: list[Finding],
    forwarded: str | None,
) -> None:
    if as_json:
        payload: dict[str, object] = {
            "findings": finding_payload(findings),
            "forwarded": forwarded,
        }
        stdout.write(dump_json(payload))
        return
    text = ""
    if forwarded is not None:
        text += "forwarded: " + forwarded + "\n"
    text += render_findings(findings, "element")
    stdout.write(text)


def _parse(
    args: list[str],
    stdout: typing.TextIO,
    opener: typing.Callable[[str], str] | None,
    as_json: bool,
) -> int:
    request = _load(_one_path(args), opener)
    elements = parse_forwarded(",".join(request.forwarded)) if request.forwarded else ()
    fors: list[str] = []
    findings: list[Finding] = []
    for element in elements:
        if element.kind in ("ip", "hidden") and element.text is not None:
            fors.append(element.text)
        for code in element.codes:
            findings.append(Finding(code, element.index, "error"))
    if as_json:
        payload: dict[str, object] = {
            "elements": len(elements),
            "findings": finding_payload(findings),
            "fors": fors,
        }
        stdout.write(dump_json(payload))
    else:
        text = "elements: " + str(len(elements)) + "\n"
        for item in fors:
            text += "for: " + item + "\n"
        text += render_findings(findings, "element")
        stdout.write(text)
    return exit_code(findings)


def _to_forwarded(
    args: list[str],
    stdout: typing.TextIO,
    opener: typing.Callable[[str], str] | None,
    as_json: bool,
) -> int:
    request = _load(_one_path(args), opener)
    if request.x_by_present:
        findings = [Finding("conversion-ambiguous", 0, "error")]
        _emit_forwarded(stdout, as_json, findings, None)
        return 1
    if not request.x_forwarded_for:
        raise Usage()
    entries = parse_xff(",".join(request.x_forwarded_for))
    if not entries:
        raise Usage()
    findings = []
    for entry in entries:
        if entry.kind != "ip":
            findings.append(Finding("xff-bad-entry", entry.index, "error"))
    if findings:
        _emit_forwarded(stdout, as_json, findings, None)
        return 1
    _emit_forwarded(stdout, as_json, [], forwarded_list(entries))
    return 0


def _select_args(args: list[str]) -> tuple[str, str, str]:
    peer: str | None = None
    trusted: str | None = None
    path: str | None = None
    index = 0
    while index < len(args):
        token = args[index]
        if token == "--peer" and peer is None:
            if index + 1 >= len(args) or args[index + 1].startswith("-"):
                raise Usage()
            peer = args[index + 1]
            index += 2
            continue
        if token == "--trusted" and trusted is None:
            if index + 1 >= len(args) or (
                args[index + 1].startswith("-") and args[index + 1] != ""
            ):
                raise Usage()
            trusted = args[index + 1]
            index += 2
            continue
        if path is None and not token.startswith("-"):
            path = token
            index += 1
            continue
        raise Usage()
    if peer is None or trusted is None or path is None:
        raise Usage()
    return peer, trusted, path


def _select(
    args: list[str],
    stdout: typing.TextIO,
    opener: typing.Callable[[str], str] | None,
    as_json: bool,
) -> int:
    peer_text, trusted_text, path = _select_args(args)
    peer = canonical_peer(peer_text)
    networks = parse_trusted(trusted_text)
    request = _load(path, opener)
    elements = parse_forwarded(",".join(request.forwarded)) if request.forwarded else ()
    xff = parse_xff(",".join(request.x_forwarded_for)) if request.x_forwarded_for else ()
    client, left, findings = select_rows(
        peer,
        networks,
        elements,
        xff,
        bool(request.forwarded),
        bool(request.x_forwarded_for),
    )
    if as_json:
        payload: dict[str, object] = {
            "client": client,
            "findings": finding_payload(findings),
            "leftmost": left,
        }
        stdout.write(dump_json(payload))
    else:
        text = "client: " + _show(client) + "\n"
        text += "leftmost: " + _show(left) + "\n"
        text += render_findings(findings, "element")
        stdout.write(text)
    return exit_code(findings)


def _lint(args: list[str], stdout: typing.TextIO, as_json: bool) -> int:
    if len(args) < 1 or len(args) > 32:
        raise Usage()
    for arg in args:
        if arg.startswith("-"):
            raise Usage()
    results = [classify(arg) for arg in args]
    findings: list[Finding] = []
    means: list[str | None] = []
    for index, result in enumerate(results, start=1):
        means.append(result.means)
        if result.code is not None:
            findings.append(Finding(result.code, index, result.severity))
    if as_json:
        payload: dict[str, object] = {
            "findings": finding_payload(findings),
            "means": means,
            "networks": len(results),
        }
        stdout.write(dump_json(payload))
    else:
        text = ""
        for index, result in enumerate(results, start=1):
            if result.means is not None:
                text += "means: " + result.means + "\n"
            if result.code is not None:
                text += finding_line(result.code, index, result.severity, "network")
        stdout.write(text)
    return exit_code(findings)


def _dispatch(
    argv: list[str],
    stdout: typing.TextIO,
    opener: typing.Callable[[str], str] | None,
) -> int:
    as_json, rest = _json_mode(argv)
    if not rest:
        raise Usage()
    command = rest[0]
    args = rest[1:]
    if command == "parse":
        return _parse(args, stdout, opener, as_json)
    if command == "to-forwarded":
        return _to_forwarded(args, stdout, opener, as_json)
    if command == "select":
        return _select(args, stdout, opener, as_json)
    if command == "lint-trust":
        return _lint(args, stdout, as_json)
    raise Usage()


def main(
    argv: list[str] | None = None,
    stdout: typing.TextIO | None = None,
    stderr: typing.TextIO | None = None,
    opener: typing.Callable[[str], str] | None = None,
) -> int:
    if argv is None:
        argv = list(sys.argv[1:])
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr
    try:
        return _dispatch(list(argv), stdout, opener)
    except Usage:
        stderr.write("usage\n")
        return 2
    except (Unreadable, OSError, RecursionError):
        stderr.write("unreadable\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
