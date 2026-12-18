"""Tests of the bundled YAML subset reader/writer (miniyaml.py)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import miniyaml as my  # noqa: E402

DOC = """\
# comment
schema: rsh-zone-model/1
plain: hello world   # trailing comment
quoted: "a: b # not a comment"
single: 'it''s'
num: 51820
flt: 1.5
yes_is_bool: yes
nul: ~
empty_map: {}
flow: {a: 1, b: [x, "y z"], c: 'q'}
seq_same_indent:
- one
- {k: v}
- name: item
  ports: [80, 443]
  nested:
    - deep
seq_indented:
  - a
  - - b
    - c
literal: |
  line one
    indented
  line three
folded: >-
  folded
  text
multi: plain
  continued
"""


class LoadTests(unittest.TestCase):
    def test_subset(self):
        d = my.safe_load(DOC)
        self.assertEqual(d["schema"], "rsh-zone-model/1")
        self.assertEqual(d["plain"], "hello world")
        self.assertEqual(d["quoted"], "a: b # not a comment")
        self.assertEqual(d["single"], "it's")
        self.assertEqual(d["num"], 51820)
        self.assertEqual(d["flt"], 1.5)
        self.assertIs(d["yes_is_bool"], True)  # YAML 1.1 booleans, like PyYAML safe_load
        self.assertIsNone(d["nul"])
        self.assertEqual(d["empty_map"], {})
        self.assertEqual(d["flow"], {"a": 1, "b": ["x", "y z"], "c": "q"})
        self.assertEqual(d["seq_same_indent"], ["one", {"k": "v"},
                                                {"name": "item", "ports": [80, 443], "nested": ["deep"]}])
        self.assertEqual(d["seq_indented"], ["a", ["b", "c"]])
        self.assertEqual(d["literal"], "line one\n  indented\nline three\n")
        self.assertEqual(d["folded"], "folded text")
        self.assertEqual(d["multi"], "plain continued")

    def test_apostrophe_in_flow_plain_scalar(self):
        self.assertEqual(my.safe_load("a: {d: the agent's probe, e: [x]}\n"),
                         {"a": {"d": "the agent's probe", "e": ["x"]}})

    def test_multi_document(self):
        docs = list(my.safe_load_all("---\na: 1\n---\nb: 2\n...\n"))
        self.assertEqual(docs, [{"a": 1}, {"b": 2}])

    def test_refusals(self):
        for bad in ("a: &x 1\nb: *x\n", "a: !!str 1\n", "a: 1\na: 2\n", "\tkey: v\n", "? complex\n: v\n"):
            with self.subTest(bad=bad), self.assertRaises(my.YAMLError):
                my.safe_load(bad)


class DumpTests(unittest.TestCase):
    def test_round_trip(self):
        d = my.safe_load(DOC)
        self.assertEqual(my.safe_load(my.dump(d)), d)

    def test_ambiguous_strings_are_quoted(self):
        for s in ("yes", "no", "on", "null", "true", "1.0", "0x10", "-x", "a: b", "#c", "", " lead", "10", "*a"):
            with self.subTest(s=s):
                self.assertEqual(my.safe_load(my.dump({"k": s})), {"k": s})
                self.assertIn('"', my.dump({"k": s}))

    def test_deterministic(self):
        d = {"b": [1, {"x": "z"}], "a": {"c": []}, "y": "n"}
        self.assertEqual(my.dump(d), my.dump(d))
        self.assertEqual(my.dump(d), 'b:\n- 1\n- x: z\na:\n  c: []\n"y": "n"\n')


if __name__ == "__main__":
    unittest.main()
