"""Select and lint-trust tests. This list is closed."""

from __future__ import annotations

import io
import unittest

from forwarded_ip_check.cli import main


def _docs_host() -> str:
    return ".".join(("example", "com"))


def _run(argv: list[str], text: str) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()

    def opener(path: str) -> str:
        return text

    code = main(argv, out, err, opener)
    return code, out.getvalue(), err.getvalue()


def _select(peer: str, trusted: str, text: str) -> tuple[int, str, str]:
    return _run(
        ["select", "--peer", peer, "--trusted", trusted, "saved.txt"],
        text,
    )


class SelectTests(unittest.TestCase):
    def test_sec7_5_chain(self) -> None:
        body = (
            "forwarded: for=192.0.2.43, for=198.51.100.17;by=203.0.113.60;"
            "proto=http;host=" + _docs_host() + "\n"
        )
        code, out, err = _select(
            "203.0.113.60",
            "198.51.100.0/24,203.0.113.0/24",
            body,
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, "client: 192.0.2.43\nleftmost: 192.0.2.43\n")
        self.assertNotIn("finding:", out)

    def test_forged_leftmost(self) -> None:
        code, out, err = _select(
            "203.0.113.5",
            "203.0.113.0/24",
            "forwarded: for=10.0.0.7, for=192.0.2.43\n",
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "client: 192.0.2.43\nleftmost: 10.0.0.7\n"
            "finding: error leftmost-differs\n",
        )

    def test_untrusted_peer_ignores_headers(self) -> None:
        code, out, err = _select(
            "192.0.2.43",
            "",
            "forwarded: for=198.51.100.17\n",
        )
        self.assertEqual(code, 1)
        self.assertIn("client: 192.0.2.43\n", out)
        self.assertIn("leftmost: 198.51.100.17\n", out)
        self.assertIn("finding: error untrusted-peer-headers-ignored\n", out)
        self.assertNotIn("forwarded-xff-disagree", out)

    def test_untrusted_peer_no_headers(self) -> None:
        code, out, err = _select("192.0.2.43", "", "")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, "client: 192.0.2.43\nleftmost: 192.0.2.43\n")
        self.assertNotIn("finding:", out)

    def test_untrusted_both_headers_no_disagree(self) -> None:
        text = "forwarded: for=198.51.100.17\nx-forwarded-for: 203.0.113.9\n"
        code, out, err = _select("192.0.2.43", "", text)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertIn("finding: error untrusted-peer-headers-ignored\n", out)
        self.assertNotIn("forwarded-xff-disagree", out)
        self.assertIn("leftmost: 198.51.100.17\n", out)
        self.assertIn("client: 192.0.2.43\n", out)

    def test_client_hidden_stops(self) -> None:
        code, out, err = _select(
            "203.0.113.5",
            "203.0.113.0/24",
            "forwarded: for=192.0.2.43, for=_gazonk\n",
        )
        self.assertEqual(
            out,
            "client: none\nleftmost: 192.0.2.43\n"
            "finding: error client-hidden element: 2\n"
            "finding: error leftmost-differs\n",
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")

    def test_chain_gap_missing_for(self) -> None:
        code, out, err = _select(
            "203.0.113.5",
            "203.0.113.0/24",
            "forwarded: for=192.0.2.43, proto=https\n",
        )
        self.assertEqual(
            out,
            "client: none\nleftmost: 192.0.2.43\n"
            "finding: error chain-gap element: 2\n"
            "finding: error leftmost-differs\n",
        )
        self.assertEqual(code, 1)

    def test_empty_chain_trusted_peer(self) -> None:
        code, out, err = _select("203.0.113.5", "203.0.113.0/24", "")
        self.assertEqual(code, 1)
        self.assertEqual(
            out,
            "client: none\nleftmost: none\nfinding: error chain-gap\n",
        )

    def test_mapped_peer_matches_v4_trust(self) -> None:
        code, out, err = _select(
            "::ffff:198.51.100.17",
            "198.51.100.0/24",
            "forwarded: for=192.0.2.43\n",
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, "client: 192.0.2.43\nleftmost: 192.0.2.43\n")
        self.assertNotIn("untrusted-peer-headers-ignored", out)

    def test_v4_peer_matches_mapped_trust(self) -> None:
        code, out, err = _select(
            "198.51.100.17",
            "::ffff:198.51.100.0/120",
            "forwarded: for=192.0.2.43\n",
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, "client: 192.0.2.43\nleftmost: 192.0.2.43\n")
        self.assertNotIn("untrusted-peer-headers-ignored", out)

    def test_trusted_to_end(self) -> None:
        code, out, err = _select(
            "203.0.113.5",
            "203.0.113.0/24",
            "forwarded: for=203.0.113.9\n",
        )
        self.assertEqual(code, 1)
        self.assertIn("client: none\n", out)
        self.assertIn("finding: error trusted-to-end\n", out)
        self.assertIn("leftmost: 203.0.113.9\n", out)

    def test_xff_only_walk(self) -> None:
        code, out, err = _select(
            "203.0.113.5",
            "203.0.113.0/24",
            "x-forwarded-for: 192.0.2.43, 203.0.113.5\n",
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, "client: 192.0.2.43\nleftmost: 192.0.2.43\n")

    def test_headers_agree(self) -> None:
        text = "forwarded: for=192.0.2.43\nx-forwarded-for: 192.0.2.43\n"
        code, out, err = _select("203.0.113.5", "203.0.113.0/24", text)
        self.assertEqual(code, 0)
        self.assertEqual(out, "client: 192.0.2.43\nleftmost: 192.0.2.43\n")
        self.assertNotIn("forwarded-xff-disagree", out)

    def test_headers_disagree(self) -> None:
        text = "forwarded: for=192.0.2.43\nx-forwarded-for: 198.51.100.17\n"
        code, out, err = _select("203.0.113.5", "203.0.113.0/24", text)
        self.assertEqual(code, 1)
        self.assertIn("client: 192.0.2.43\n", out)
        self.assertIn("finding: error forwarded-xff-disagree\n", out)
        self.assertNotIn("leftmost-differs", out)

    def test_select_missing_peer_usage(self) -> None:
        code, out, err = _run(
            ["select", "--trusted", "10.0.0.0/8", "saved.txt"],
            "",
        )
        self.assertEqual((code, out, err), (2, "", "usage\n"))

    def test_select_missing_trusted_usage(self) -> None:
        code, out, err = _run(["select", "--peer", "192.0.2.43", "saved.txt"], "")
        self.assertEqual((code, out, err), (2, "", "usage\n"))

    def test_select_bad_peer_usage(self) -> None:
        code, out, err = _select("not-an-ip", "10.0.0.0/8", "")
        self.assertEqual((code, out, err), (2, "", "usage\n"))
        code2, out2, err2 = _select("192.0.2.43:80", "10.0.0.0/8", "")
        self.assertEqual((code2, out2, err2), (2, "", "usage\n"))

    def test_select_cidr_bad_usage(self) -> None:
        code, out, err = _select("192.0.2.43", "10.0.0.1", "")
        self.assertEqual((code, out, err), (2, "", "usage\n"))

    def test_select_cidr_host_bits_usage(self) -> None:
        code, out, err = _select("192.0.2.43", "10.0.0.0/0", "")
        self.assertEqual((code, out, err), (2, "", "usage\n"))

    def test_select_empty_trusted(self) -> None:
        code, out, err = _select("192.0.2.43", "", "")
        self.assertEqual(code, 0)
        self.assertEqual(out, "client: 192.0.2.43\nleftmost: 192.0.2.43\n")

    def test_select_trusted_whitespace_usage(self) -> None:
        code, out, err = _select("192.0.2.43", "   ", "")
        self.assertEqual((code, out, err), (2, "", "usage\n"))

    def test_select_too_many_cidrs_usage(self) -> None:
        trusted = ",".join(["10.0.0.0/8"] * 33)
        code, out, err = _select("192.0.2.43", trusted, "")
        self.assertEqual((code, out, err), (2, "", "usage\n"))

    def test_select_short_mapped_trusts_doc_peer(self) -> None:
        code, out, err = _select(
            "203.0.113.9",
            "::ffff:10.0.0.0/8",
            "forwarded: for=192.0.2.43\n",
        )
        self.assertEqual(
            out,
            "client: none\nleftmost: 192.0.2.43\n"
            "finding: error trusted-to-end\n"
            "finding: error leftmost-differs\n",
        )
        self.assertEqual(code, 1)

    def test_select_stops_on_parse_error(self) -> None:
        code, out, err = _select(
            "203.0.113.5",
            "203.0.113.0/24",
            "forwarded: for=192.0.2.43, for=999.1.1.1\n",
        )
        self.assertEqual(code, 1)
        self.assertIn("client: none\n", out)
        self.assertNotIn("client: 192.0.2.43\n", out)
        self.assertIn("finding: error bad-node element: 2\n", out)

    def test_select_stops_on_xff_bad(self) -> None:
        code, out, err = _select(
            "203.0.113.5",
            "203.0.113.0/24",
            "x-forwarded-for: 192.0.2.43, not-an-address\n",
        )
        self.assertEqual(code, 1)
        self.assertIn("client: none\n", out)
        self.assertNotIn("client: 192.0.2.43\n", out)
        self.assertIn("finding: error xff-bad-entry element: 2\n", out)

    def test_cli_overrides_file_peer(self) -> None:
        text = "peer: 10.0.0.7\nforwarded: for=192.0.2.43\n"
        code, out, err = _select("203.0.113.5", "203.0.113.0/24", text)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, "client: 192.0.2.43\nleftmost: 192.0.2.43\n")
        self.assertNotIn("untrusted-peer-headers-ignored", out)
        self.assertNotIn("10.0.0.7", out)

    def test_json_select_forged(self) -> None:
        code, out, err = _run(
            [
                "--json",
                "select",
                "--peer",
                "203.0.113.5",
                "--trusted",
                "203.0.113.0/24",
                "saved.txt",
            ],
            "forwarded: for=10.0.0.7, for=192.0.2.43\n",
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            '{"client":"192.0.2.43","findings":[{"code":"leftmost-differs","element":0,"severity":"error"}],"leftmost":"10.0.0.7"}\n',
        )

    def test_json_lint_short_and_private(self) -> None:
        code, out, err = _run(
            ["--json", "lint-trust", "::ffff:10.0.0.0/8", "10.0.0.0/8"],
            "",
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            '{"findings":[{"code":"ipv4-mapped-short-prefix","element":1,"severity":"error"}],"means":["::/8",null],"networks":2}\n',
        )

    def test_json_client_none_is_null(self) -> None:
        code, out, err = _run(
            [
                "--json",
                "select",
                "--peer",
                "198.51.100.17",
                "--trusted",
                "198.51.100.0/24,192.0.2.0/24",
                "saved.txt",
            ],
            "forwarded: for=192.0.2.43\n",
        )
        self.assertEqual(code, 1)
        self.assertEqual(
            out,
            '{"client":null,"findings":[{"code":"trusted-to-end","element":0,"severity":"error"},{"code":"leftmost-differs","element":0,"severity":"error"}],"leftmost":"192.0.2.43"}\n',
        )

    def test_mapped_short_means(self) -> None:
        code, out, err = _run(["lint-trust", "::ffff:10.0.0.0/8"], "")
        self.assertEqual(
            out,
            "means: ::/8\nfinding: error ipv4-mapped-short-prefix network: 1\n",
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        code2, out2, err2 = _run(["lint-trust", "::FFFF:10.0.0.0/8"], "")
        self.assertEqual(out2, out)
        self.assertEqual((code2, err2), (1, ""))

    def test_mapped_104_quiet(self) -> None:
        code, out, err = _run(["lint-trust", "::ffff:10.0.0.0/104"], "")
        self.assertEqual((code, out, err), (0, "", ""))

    def test_mapped_96_host_bits(self) -> None:
        code, out, err = _run(["lint-trust", "::ffff:10.0.0.0/96"], "")
        self.assertEqual(code, 1)
        self.assertEqual(out, "finding: error cidr-host-bits network: 1\n")

    def test_zero_leading_doc_prefix(self) -> None:
        code, out, err = _run(["lint-trust", "2001:db8::/32"], "")
        self.assertEqual(code, 1)
        self.assertEqual(out, "finding: error zero-leading-bits-v6 network: 1\n")

    def test_trust_all_both_families(self) -> None:
        code, out, err = _run(["lint-trust", "0.0.0.0/0"], "")
        self.assertEqual(out, "finding: error trust-all network: 1\n")
        self.assertEqual(code, 1)
        code2, out2, err2 = _run(["lint-trust", "::/0"], "")
        self.assertEqual(out2, "finding: error trust-all network: 1\n")
        self.assertEqual((code2, err2), (1, ""))

    def test_public_doc_warning_exit_0(self) -> None:
        code, out, err = _run(["lint-trust", "192.0.2.0/24"], "")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, "finding: warning public-trusted network: 1\n")

    def test_private_quiet(self) -> None:
        code, out, err = _run(["lint-trust", "10.0.0.0/8"], "")
        self.assertEqual((code, out, err), (0, "", ""))

    def test_slash7_public_warning(self) -> None:
        code, out, err = _run(["lint-trust", "10.0.0.0/7"], "")
        self.assertEqual(code, 0)
        self.assertEqual(out, "finding: warning public-trusted network: 1\n")

    def test_fe80_quiet(self) -> None:
        code, out, err = _run(["lint-trust", "fe80::/10"], "")
        self.assertEqual((code, out, err), (0, "", ""))

    def test_host_bits(self) -> None:
        code, out, err = _run(["lint-trust", "10.0.0.0/0"], "")
        self.assertEqual(code, 1)
        self.assertEqual(out, "finding: error cidr-host-bits network: 1\n")

    def test_cidr_bad(self) -> None:
        for text in ("10.0.0.1", "10.0.0.0/08", "10.0.0.0/255.0.0.0"):
            code, out, err = _run(["lint-trust", text], "")
            self.assertEqual(code, 1, text)
            self.assertEqual(err, "")
            self.assertEqual(out, "finding: error cidr-bad network: 1\n")

    def test_cgnat_public_warning(self) -> None:
        code, out, err = _run(["lint-trust", "100.64.0.0/10"], "")
        self.assertEqual(code, 0)
        self.assertEqual(out, "finding: warning public-trusted network: 1\n")

    def test_two_bad_for_nodes_both_print(self) -> None:
        code, out, err = _select(
            "192.0.2.43",
            "192.0.2.0/24",
            "forwarded: for=999.1.1.1, for=888.1.1.1\n",
        )
        self.assertEqual(
            out,
            "client: none\nleftmost: none\n"
            "finding: error bad-node element: 1\n"
            "finding: error bad-node element: 2\n",
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")

    def test_two_xff_bad_entries_both_print(self) -> None:
        code, out, err = _select(
            "192.0.2.43",
            "192.0.2.0/24",
            "x-forwarded-for: bad1, bad2\n",
        )
        self.assertEqual(
            out,
            "client: none\nleftmost: none\n"
            "finding: error xff-bad-entry element: 1\n"
            "finding: error xff-bad-entry element: 2\n",
        )
        self.assertEqual(code, 1)

    def test_lint_trust_no_cidr_usage(self) -> None:
        code, out, err = _run(["lint-trust"], "")
        self.assertEqual((code, out, err), (2, "", "usage\n"))

    def test_lint_trust_too_many_cidrs_usage(self) -> None:
        code, out, err = _run(["lint-trust"] + ["10.0.0.0/8"] * 33, "")
        self.assertEqual((code, out, err), (2, "", "usage\n"))

    def test_select_dotted_zero_prefix_usage(self) -> None:
        code, out, err = _select("192.0.2.43", "10.0.0.0/0", "")
        self.assertEqual((code, out, err), (2, "", "usage\n"))

    def test_walk_stop_from_forwarded_only(self) -> None:
        text = "forwarded: for=_gazonk\nx-forwarded-for: not-an-address\n"
        code, out, err = _select("203.0.113.5", "203.0.113.0/24", text)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "client: none\nleftmost: _gazonk\n"
            "finding: error xff-bad-entry element: 1\n"
            "finding: error client-hidden element: 1\n"
            "finding: error leftmost-differs\n",
        )
        self.assertEqual(out.count("client-hidden"), 1)
        self.assertNotIn("chain-gap", out)
        self.assertNotIn("trusted-to-end", out)


if __name__ == "__main__":
    unittest.main()
