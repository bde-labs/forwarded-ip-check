Report which client address one saved Forwarded header allows a trusted peer to believe.

# forwarded-ip-check

[![Checks](https://github.com/bde-labs/forwarded-ip-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/forwarded-ip-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## Quickstart (30 seconds)

```bash
uvx --from git+https://github.com/bde-labs/forwarded-ip-check forwarded-ip-check
pipx install git+https://github.com/bde-labs/forwarded-ip-check
python3 -B -m forwarded_ip_check
```

```bash
python3 -B -m forwarded_ip_check select --peer 203.0.113.5 --trusted 203.0.113.0/24 samples/select-forged.txt
```

```text
client: 192.0.2.43
leftmost: 10.0.0.7
finding: error leftmost-differs
```

## What it checks

`parse` checks one `Forwarded` header. `select` walks that header from the right when the direct peer is trusted. `lint-trust` rejects a CIDR that matches every address. `to-forwarded` turns `X-Forwarded-For` into `Forwarded` the way RFC 7239 section 7.4 does.

Exit 0 means no error. Exit 1 means an error finding. A warning does not change the exit. Exit 2 means the command or the file cannot be read.

Public advisories GHSA-jqcg-44mw-7w3h, GHSA-j6qf-3m9c-vwj3, GHSA-2gff-2mmg-m73p, and GHSA-wchh-mrv2-5h4q are about trusting a forwarded client address.

## When can I believe this header

Believe the header only when the direct peer is a trusted proxy. A direct client cannot supply its own address. Errata 5275 and 5067 are Reported and are not applied. Erratum 7973 was Rejected, so parameter names stay case-insensitive.

| Input | This tool | aiohttp 3.13.3 `request.forwarded`, measured on 2026-12-06 |
| --- | --- | --- |
| `for=_gazonk` | `for` = `_gazonk` | `for` = `_gazonk` |
| `For="[2001:db8:cafe::17]:4711"` | `for` = `2001:db8:cafe::17` (port omitted) | `for` = `[2001:db8:cafe::17]:4711` |
| `for=192.0.2.60;proto=http;by=203.0.113.43` | one element, `for` = `192.0.2.60` | three keys, values unchanged |
| `for=192.0.2.43, for=198.51.100.17` | two elements | two elements |
| `for=192.0.2.43;for=198.51.100.17` | `duplicate-param`, no `for` | only `198.51.100.17` |
| `for=2001:db8::1` | `node-needs-quotes` only | `for` = `2001` |
| `for=999.1.1.1` | `bad-node` | value kept |
| `for="a,b", for=198.51.100.17` | `bad-node` on `a,b`, then `for` = `198.51.100.17` | first value `a,b`, then the second element |
| `for=1.2.3.4,,for=5.6.7.8` | two elements, empty element dropped | a middle element with no keys |

## Scope and non-goals

The tool does not decide what `host` or `by` means. It does not read `X-Forwarded-Host`, `X-Forwarded-Proto`, the PROXY protocol, `Via`, or CDN headers. It does not geolocate an address. It does not change a live server. It does not apply errata 5067 or 5275.

## Contributing

Open an issue, add a fixture under `samples/`, or send a pull request. `bash check` runs offline with `python3 -B`.
