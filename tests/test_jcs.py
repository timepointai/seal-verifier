"""RFC 8785 vectors, copied from Timepoint's seal tooling tests (scripts/seal/test_seal.py)."""

import hashlib
import unittest

from sealverify.jcs import canonicalize, digest, load_json


class CanonicalizationTests(unittest.TestCase):
    def test_rfc8785_string_and_utf16_key_order(self):
        value = {"": 1, "😀": 2, "a": "line\nquote\""}
        self.assertEqual(canonicalize(value), '{"a":"line\\nquote\\\"","😀":2,"":1}')

    def test_ecmascript_number_formatting(self):
        self.assertEqual(canonicalize([1, -0.0, 1e-6, 1e-7, 1e20, 1e21]), '[1,0,0.000001,1e-7,100000000000000000000,1e+21]')

    def test_sha256_vector(self):
        canonical = '{"a":1,"b":2}'
        expected = "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"
        self.assertEqual(hashlib.sha256(canonical.encode()).hexdigest(), expected)
        self.assertEqual(digest({"b": 2, "a": 1}), expected)

    def test_rejects_duplicate_keys_and_non_finite_numbers(self):
        with self.assertRaises(ValueError):
            load_json('{"x":1,"x":2}')
        with self.assertRaises(ValueError):
            load_json('{"x":NaN}')
        with self.assertRaises(ValueError):
            canonicalize(10 ** 10000)


if __name__ == "__main__":
    unittest.main()
