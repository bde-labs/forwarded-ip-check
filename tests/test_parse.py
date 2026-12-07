"""Parse and to-forwarded tests. This list is closed."""

from __future__ import annotations

import io
import unittest

from forwarded_ip_check.cli import main


def _run(argv: list[str], text: str) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()

    def opener(path: str) -> str:
        return text

    code = main(argv, out, err, opener)
    return code, out.getvalue(), err.getvalue()


def _parse(text: str) -> tuple[int, str, str]:
    return _run(["parse", "saved.txt"], text)


class ParseTests(unittest.TestCase):
    def test_sec4_obf_quoted(self) -> None:
        code, out, err = _parse('forwarded: for="_gazonk"\n')
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, "elements: 1\nfor: _gazonk\n")

    def test_sec4_obf_unquoted(self) -> None:
        code, out, err = _parse("forwarded: for=_gazonk\n")
        self.assertEqual((code, err, out), (0, "", "elements: 1\nfor: _gazonk\n"))

    def test_sec4_ipv6_quoted_port(self) -> None:
        code, out, err = _parse('forwarded: For="[2001:db8:cafe::17]:4711"\n')
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("for: 2001:db8:cafe::17\n", out)
        self.assertNotIn("4711", out)

    def test_sec4_three_params(self) -> None:
        code, out, err = _parse(
            "forwarded: for=192.0.2.60;proto=http;by=203.0.113.43\n"
        )
        self.assertEqual(
            (code, err, out),
            (0, "", "elements: 1\nfor: 192.0.2.60\n"),
        )

    def test_sec4_two_elements(self) -> None:
        code, out, err = _parse(
            "forwarded: for=192.0.2.43, for=198.51.100.17\n"
        )
        self.assertEqual(
            (code, err, out),
            (0, "", "elements: 2\nfor: 192.0.2.43\nfor: 198.51.100.17\n"),
        )

    def test_sec6_3_two_obf(self) -> None:
        code, out, err = _parse("forwarded: for=_hidden, for=_SEVKISEK\n")
        self.assertEqual(
            (code, err, out),
            (0, "", "elements: 2\nfor: _hidden\nfor: _SEVKISEK\n"),
        )

    def test_sec7_1_three_forms_equal(self) -> None:
        form_1 = 'forwarded: for=192.0.2.43,for="[2001:db8:cafe::17]",for=unknown\n'
        form_2 = 'forwarded: for=192.0.2.43, for="[2001:db8:cafe::17]", for=unknown\n'
        form_3 = (
            "forwarded: for=192.0.2.43\n"
            'forwarded: for="[2001:db8:cafe::17]", for=unknown\n'
        )
        expect = (
            "elements: 3\nfor: 192.0.2.43\nfor: 2001:db8:cafe::17\nfor: unknown\n"
        )
        for text in (form_1, form_2, form_3):
            code, out, err = _parse(text)
            self.assertEqual((code, err, out), (0, "", expect))

    def test_case_insensitive_for(self) -> None:
        code, out, err = _parse("forwarded: For=192.0.2.43\n")
        self.assertEqual((code, err, out), (0, "", "elements: 1\nfor: 192.0.2.43\n"))

    def test_duplicate_param(self) -> None:
        code, out, err = _parse("forwarded: for=192.0.2.43;for=198.51.100.17\n")
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "elements: 1\nfinding: error duplicate-param element: 1\n",
        )
        self.assertNotIn("for:", out)

    def test_unquoted_ipv6_needs_quotes(self) -> None:
        code, out, err = _parse("forwarded: for=2001:db8::1\n")
        self.assertEqual(code, 1)
        self.assertEqual(
            out,
            "elements: 1\nfinding: error node-needs-quotes element: 1\n",
        )
        self.assertEqual(err, "")
        self.assertEqual(out.count("finding:"), 1)

    def test_bracket_ipv6_needs_quotes_only(self) -> None:
        code, out, err = _parse("forwarded: for=[2001:db8::1]\n")
        self.assertEqual(code, 1)
        self.assertEqual(
            out,
            "elements: 1\nfinding: error node-needs-quotes element: 1\n",
        )
        self.assertEqual(out.count("finding:"), 1)

    def test_unquoted_port_needs_quotes(self) -> None:
        code, out, err = _parse("forwarded: for=192.0.2.43:4711\n")
        self.assertEqual(
            out,
            "elements: 1\nfinding: error node-needs-quotes element: 1\n",
        )
        self.assertEqual(code, 1)
        self.assertEqual(out.count("finding:"), 1)

    def test_quoted_port_ok(self) -> None:
        code, out, err = _parse('forwarded: for="192.0.2.43:4711"\n')
        self.assertEqual((code, err, out), (0, "", "elements: 1\nfor: 192.0.2.43\n"))

    def test_bad_octet(self) -> None:
        code, out, err = _parse("forwarded: for=999.1.1.1\n")
        self.assertEqual(code, 1)
        self.assertIn("finding: error bad-node element: 1\n", out)
        self.assertNotIn("for:", out)

    def test_leading_zero_octet(self) -> None:
        code, out, err = _parse("forwarded: for=192.0.2.043\n")
        self.assertEqual(code, 1)
        self.assertIn("finding: error bad-node element: 1\n", out)
        self.assertNotIn("for:", out)

    def test_quoted_comma_kept(self) -> None:
        code, out, err = _parse('forwarded: for="a,b", for=198.51.100.17\n')
        self.assertEqual(code, 1)
        self.assertEqual(
            out,
            "elements: 2\nfor: 198.51.100.17\nfinding: error bad-node element: 1\n",
        )

    def test_empty_element_ignored(self) -> None:
        code, out, err = _parse("forwarded: for=192.0.2.43,,for=198.51.100.17\n")
        self.assertEqual(
            (code, err, out),
            (0, "", "elements: 2\nfor: 192.0.2.43\nfor: 198.51.100.17\n"),
        )

    def test_empty_pair_ignored(self) -> None:
        code, out, err = _parse("forwarded: for=192.0.2.43;;by=203.0.113.43\n")
        self.assertEqual((code, err, out), (0, "", "elements: 1\nfor: 192.0.2.43\n"))
        code2, out2, err2 = _parse("forwarded: ;;\n")
        self.assertEqual((code2, err2, out2), (0, "", "elements: 0\n"))

    def test_bad_proto(self) -> None:
        code, out, err = _parse("forwarded: for=192.0.2.43;proto=123\n")
        self.assertEqual(code, 1)
        self.assertEqual(
            out,
            "elements: 1\nfinding: error bad-proto element: 1\n",
        )
        self.assertNotIn("for:", out)

    def test_unknown_any_case(self) -> None:
        code, out, err = _parse("forwarded: for=UnKnOwN\n")
        self.assertEqual((code, err, out), (0, "", "elements: 1\nfor: unknown\n"))

    def test_ipv4_mapped_canonical(self) -> None:
        code, out, err = _parse('forwarded: for="[::ffff:192.0.2.43]"\n')
        self.assertEqual((code, err, out), (0, "", "elements: 1\nfor: 192.0.2.43\n"))

    def test_htab_bad_token(self) -> None:
        code, out, err = _parse('forwarded: for="a\tb"\n')
        self.assertEqual(code, 1)
        self.assertIn("finding: error bad-token element: 1\n", out)

    def test_cr_unreadable(self) -> None:
        code, out, err = _parse("forwarded: for=192.0.2.43\r\n")
        self.assertEqual((code, out, err), (2, "", "unreadable\n"))

    def test_unclosed_quote(self) -> None:
        code, out, err = _parse('forwarded: for="abc\n')
        self.assertEqual(code, 1)
        self.assertIn("finding: error bad-token element: 1\n", out)
        self.assertNotIn("for:", out)

    def test_quoted_pair_unescape(self) -> None:
        code, out, err = _parse('forwarded: for="_hid\\den"\n')
        self.assertEqual((code, err, out), (0, "", "elements: 1\nfor: _hidden\n"))

    def test_blank_line_ignored(self) -> None:
        code, out, err = _parse("\nforwarded: for=192.0.2.43\n\n")
        self.assertEqual((code, err, out), (0, "", "elements: 1\nfor: 192.0.2.43\n"))

    def test_missing_colon_unreadable(self) -> None:
        code, out, err = _parse("forwarded for=192.0.2.43\n")
        self.assertEqual((code, out, err), (2, "", "unreadable\n"))
        code2, out2, err2 = _parse("   \n")
        self.assertEqual((code2, out2, err2), (2, "", "unreadable\n"))
        code3, out3, err3 = _parse("Forwarded: for=192.0.2.43\n")
        self.assertEqual((code3, out3, err3), (2, "", "unreadable\n"))
        code4, out4, err4 = _parse("peer: 192.0.2.43\npeer: 198.51.100.17\n")
        self.assertEqual((code4, out4, err4), (2, "", "unreadable\n"))

    def test_extension_param_ok(self) -> None:
        code, out, err = _parse("forwarded: for=192.0.2.43;secret=1\n")
        self.assertEqual((code, err, out), (0, "", "elements: 1\nfor: 192.0.2.43\n"))

    def test_host_syntax_only(self) -> None:
        code, out, err = _parse("forwarded: for=192.0.2.43;host=203.0.113.43\n")
        self.assertEqual((code, err, out), (0, "", "elements: 1\nfor: 192.0.2.43\n"))

    def test_port_65536_bad_node(self) -> None:
        code, out, err = _parse('forwarded: for="192.0.2.43:65536"\n')
        self.assertEqual(code, 1)
        self.assertIn("finding: error bad-node element: 1\n", out)
        self.assertNotIn("for:", out)

    def test_port_0_ok(self) -> None:
        code, out, err = _parse('forwarded: for="192.0.2.43:0"\n')
        self.assertEqual((code, err, out), (0, "", "elements: 1\nfor: 192.0.2.43\n"))

    def test_sec7_4_convert(self) -> None:
        code, out, err = _run(
            ["to-forwarded", "saved.txt"],
            "x-forwarded-for: 192.0.2.43, 2001:db8:cafe::17\n",
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            'forwarded: for=192.0.2.43, for="[2001:db8:cafe::17]"\n',
        )

    def test_xff_port_quoted(self) -> None:
        code, out, err = _run(
            ["to-forwarded", "saved.txt"],
            "x-forwarded-for: 192.0.2.43:4711\n",
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, 'forwarded: for="192.0.2.43:4711"\n')

    def test_xff_mapped_to_ipv4(self) -> None:
        code, out, err = _run(
            ["to-forwarded", "saved.txt"],
            "x-forwarded-for: [::ffff:192.0.2.43]\n",
        )
        self.assertEqual((code, err, out), (0, "", "forwarded: for=192.0.2.43\n"))

    def test_to_forwarded_no_xff_usage(self) -> None:
        code, out, err = _run(["to-forwarded", "saved.txt"], "peer: 192.0.2.43\n")
        self.assertEqual((code, out, err), (2, "", "usage\n"))

    def test_conversion_ambiguous(self) -> None:
        code, out, err = _run(
            ["to-forwarded", "saved.txt"],
            "x-forwarded-by: proxy\nx-forwarded-for: 192.0.2.43\n",
        )
        self.assertEqual(code, 1)
        self.assertEqual(out, "finding: error conversion-ambiguous\n")
        self.assertNotIn("forwarded:", out)

    def test_x_by_without_xff_ambiguous(self) -> None:
        code, out, err = _run(["to-forwarded", "saved.txt"], "x-forwarded-by:\n")
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(out, "finding: error conversion-ambiguous\n")

    def test_xff_bad_blocks_conversion(self) -> None:
        code, out, err = _run(
            ["to-forwarded", "saved.txt"],
            "x-forwarded-for: 192.0.2.43, not-an-address\n",
        )
        self.assertEqual(code, 1)
        self.assertEqual(out, "finding: error xff-bad-entry element: 2\n")
        self.assertNotIn("forwarded:", out)

    def test_json_only_slot_1(self) -> None:
        bad, out, err = _run(
            ["parse", "--json", "saved.txt"],
            "forwarded: for=192.0.2.43\n",
        )
        self.assertEqual((bad, out, err), (2, "", "usage\n"))
        twice, out2, err2 = _run(
            ["--json", "--json", "parse", "saved.txt"],
            "forwarded: for=192.0.2.43\n",
        )
        self.assertEqual((twice, out2, err2), (2, "", "usage\n"))
        code, out3, err3 = _run(
            ["--json", "parse", "saved.txt"],
            "forwarded: for=192.0.2.43, for=198.51.100.17\n",
        )
        self.assertEqual(code, 0)
        self.assertEqual(err3, "")
        self.assertEqual(
            out3,
            '{"elements":2,"findings":[],"fors":["192.0.2.43","198.51.100.17"]}\n',
        )

    def test_oserror_unreadable(self) -> None:
        out = io.StringIO()
        err = io.StringIO()

        def opener(path: str) -> str:
            raise OSError("denied")

        code = main(["parse", "saved.txt"], out, err, opener)
        self.assertEqual((code, out.getvalue(), err.getvalue()), (2, "", "unreadable\n"))

    def test_recursion_unreadable(self) -> None:
        out = io.StringIO()
        err = io.StringIO()

        def opener(path: str) -> str:
            raise RecursionError("loop")

        code = main(["to-forwarded", "saved.txt"], out, err, opener)
        self.assertEqual((code, out.getvalue(), err.getvalue()), (2, "", "unreadable\n"))

    def test_oversize_unreadable(self) -> None:
        code, out, err = _parse("forwarded: " + ("a" * 2049) + "\n")
        self.assertEqual((code, out, err), (2, "", "unreadable\n"))
        kept, out2, err2 = _parse("forwarded: " + ("b" * 2040) + "\n")
        self.assertNotEqual(kept, 2)
        self.assertEqual(err2, "")
        self.assertNotEqual(out2, "")
        self.assertEqual(len("forwarded: " + ("b" * 2040)), 2051)
        still, _out3, err3 = _parse("forwarded: " + ("c" * 2048) + "\n")
        self.assertNotEqual(still, 2)
        self.assertEqual(err3, "")
        many = "forwarded: " + ",".join(["for=192.0.2.43"] * 33) + "\n"
        over, out4, err4 = _parse(many)
        self.assertEqual((over, out4, err4), (2, "", "unreadable\n"))

    def test_bad_element_omits_for_line(self) -> None:
        code, out, err = _parse("forwarded: for=192.0.2.43;proto=123\n")
        self.assertEqual(code, 1)
        self.assertNotIn("for:", out)
        self.assertEqual(err, "")
        jcode, jout, jerr = _run(
            ["--json", "parse", "saved.txt"],
            "forwarded: for=192.0.2.43;proto=123\n",
        )
        self.assertEqual(jcode, 1)
        self.assertEqual(jerr, "")
        self.assertIn('"fors":[]', jout)

    def test_to_forwarded_empty_xff_usage(self) -> None:
        code, out, err = _run(["to-forwarded", "saved.txt"], "x-forwarded-for:\n")
        self.assertEqual((code, out, err), (2, "", "usage\n"))
        code2, out2, err2 = _run(
            ["to-forwarded", "saved.txt"],
            "x-forwarded-for: ,\n",
        )
        self.assertEqual((code2, out2, err2), (2, "", "usage\n"))

    def test_json_to_forwarded_exit_1_null(self) -> None:
        code, out, err = _run(
            ["--json", "to-forwarded", "saved.txt"],
            "x-forwarded-by:\n",
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            '{"findings":[{"code":"conversion-ambiguous","element":0,"severity":"error"}],"forwarded":null}\n',
        )


if __name__ == "__main__":
    unittest.main()
