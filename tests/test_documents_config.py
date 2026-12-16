"""documents.toml: the governing-documents list the report reads -
validation of kinds, required keys, dates, file paths and
duplicates."""

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)
import documents_config  # noqa: E402


def entry(kind="plan", title="Plan", revision="red. 1",
          date="2026-11-30", file=None, ref=None):
    text = "[[document]]\n"
    text += f'kind = "{kind}"\n'
    text += f'title = "{title}"\n'
    text += f'revision = "{revision}"\n'
    text += f"date = {date}\n"
    if file is not None:
        text += f'file = "{file}"\n'
    if ref is not None:
        text += f'ref = "{ref}"\n'
    return text


class DocumentsConfigTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(self._cleanup)
        self.path = os.path.join(self.dir, "documents.toml")

    def _cleanup(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, text):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return self.path

    def load(self, text):
        return documents_config.load(self.write(text))

    def assert_config_error(self, text, needle=""):
        with self.assertRaises(documents_config.ConfigError) as ctx:
            self.load(text)
        if needle:
            self.assertIn(needle, str(ctx.exception))

    # - happy paths -------------------------------------------------

    def test_absent_file_gives_empty_list(self):
        self.assertEqual(documents_config.load(self.path), [])

    def test_valid_entry_all_fields(self):
        os.makedirs(os.path.join(self.dir, "documents"))
        with open(os.path.join(self.dir, "documents", "plan.pdf"),
                  "wb") as fh:
            fh.write(b"%PDF-fake")
        out = self.load(entry(file="documents/plan.pdf",
                              ref="plan register"))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["kind"], "plan")
        self.assertEqual(out[0]["title"], "Plan")
        self.assertEqual(out[0]["revision"], "red. 1")
        self.assertEqual(out[0]["date"], "2026-11-30")
        self.assertEqual(out[0]["file"], "documents/plan.pdf")
        self.assertEqual(out[0]["ref"], "plan register")

    def test_file_order_preserved(self):
        out = self.load(entry(kind="test-specification",
                              title="Spec", revision="r1")
                        + entry(kind="plan", title="Plan", revision="r1")
                        + entry(kind="other", title="Note",
                                revision="draft"))
        self.assertEqual([e["kind"] for e in out],
                         ["test-specification", "plan", "other"])
        self.assertEqual([e["title"] for e in out],
                         ["Spec", "Plan", "Note"])

    def test_optional_keys_default_to_none(self):
        out = self.load(entry())
        self.assertIsNone(out[0]["file"])
        self.assertIsNone(out[0]["ref"])

    def test_empty_document_list(self):
        self.assertEqual(self.load("document = []\n"), [])

    # - top level ---------------------------------------------------

    def test_top_level_unknown_key(self):
        self.assert_config_error("[[document]]\nkind = \"plan\"\n"
                                 "title = \"t\"\nrevision = \"r\"\n"
                                 "date = 2026-01-01\n"
                                 "extra = 1\n", "unknown keys")

    def test_other_top_level_key(self):
        self.assert_config_error("[meta]\nx = 1\n", "unknown keys")

    def test_document_not_a_list(self):
        self.assert_config_error('document = "plan"\n',
                                 "must be a list")

    def test_entry_not_a_table(self):
        self.assert_config_error('document = ["plan"]\n',
                                 "must be a table")

    # - entry keys ---------------------------------------------------

    def test_unknown_entry_key(self):
        self.assert_config_error(
            "[[document]]\nkind = \"plan\"\ntitle = \"t\"\n"
            "revision = \"r\"\ndate = 2026-01-01\nextra = \"x\"\n",
            "unknown keys")

    def test_missing_required_keys(self):
        for drop in ("kind", "title", "revision", "date"):
            lines = entry().splitlines(keepends=True)
            lines = [l for l in lines if not l.startswith(drop + " ")]
            self.assert_config_error("".join(lines), "missing keys")

    def test_bad_kind(self):
        self.assert_config_error(entry(kind="spec"), "kind")
        self.assert_config_error(entry(kind="PLAN"), "kind")

    def test_all_kinds_accepted(self):
        for kind in ("plan", "test-specification",
                     "bench-justification", "other"):
            out = self.load(entry(kind=kind))
            self.assertEqual(out[0]["kind"], kind)

    # - dates ---------------------------------------------------------

    def test_string_date_rejected(self):
        self.assert_config_error(entry(date='"2026-11-30"'), "date")

    def test_datetime_rejected(self):
        self.assert_config_error(entry(date="2026-11-30T10:00:00"),
                                 "date")

    def test_integer_date_rejected(self):
        self.assert_config_error(entry(date="20261130"), "date")

    # - text fields ---------------------------------------------------

    def test_empty_title_rejected(self):
        self.assert_config_error(entry(title="  "), "title")

    def test_empty_revision_rejected(self):
        self.assert_config_error(entry(revision=""), "revision")

    def test_control_char_in_title_rejected(self):
        self.assert_config_error(entry(title="a\tb"), "control")

    def test_empty_ref_rejected(self):
        self.assert_config_error(entry(ref=" "), "ref")

    def test_ref_must_be_string(self):
        text = ("[[document]]\nkind = \"plan\"\ntitle = \"t\"\n"
                "revision = \"r\"\ndate = 2026-01-01\nref = 5\n")
        self.assert_config_error(text, "ref")

    # - file ----------------------------------------------------------

    def test_file_absolute_rejected(self):
        self.assert_config_error(entry(file="/etc/passwd"), "file")

    def test_file_dotdot_rejected(self):
        self.assert_config_error(entry(file="../x"), "file")

    def test_file_missing_rejected(self):
        self.assert_config_error(entry(file="documents/absent.pdf"),
                                 "regular file")

    def test_file_directory_rejected(self):
        os.makedirs(os.path.join(self.dir, "documents"))
        self.assert_config_error(entry(file="documents"),
                                 "regular file")

    def test_file_symlink_rejected(self):
        os.makedirs(os.path.join(self.dir, "documents"))
        target = os.path.join(self.dir, "real.pdf")
        with open(target, "wb") as fh:
            fh.write(b"x")
        os.symlink(target, os.path.join(self.dir, "documents", "p.pdf"))
        self.assert_config_error(entry(file="documents/p.pdf"),
                                 "symlink")

    def test_file_under_git_rejected(self):
        os.makedirs(os.path.join(self.dir, ".git"))
        with open(os.path.join(self.dir, ".git", "plan.pdf"),
                  "wb") as fh:
            fh.write(b"x")
        self.assert_config_error(entry(file=".git/plan.pdf"),
                                 ".git")
        self.assert_config_error(entry(file="documents/.git/p.pdf"),
                                 ".git")

    def test_file_symlinked_component_rejected(self):
        os.makedirs(os.path.join(self.dir, "real-dir"))
        with open(os.path.join(self.dir, "real-dir", "p.pdf"),
                  "wb") as fh:
            fh.write(b"x")
        os.symlink(os.path.join(self.dir, "real-dir"),
                   os.path.join(self.dir, "documents"))
        self.assert_config_error(entry(file="documents/p.pdf"),
                                 "symlink")

    # - duplicates -----------------------------------------------------

    def test_duplicate_kind_title_revision_rejected(self):
        self.assert_config_error(entry() + entry(), "duplicate")

    def test_same_title_different_revision_ok(self):
        out = self.load(entry(revision="red. 1")
                        + entry(revision="red. 2"))
        self.assertEqual(len(out), 2)

    def test_same_key_different_kind_ok(self):
        out = self.load(entry(kind="plan")
                        + entry(kind="other"))
        self.assertEqual(len(out), 2)

    # - malformed TOML ---------------------------------------------------

    def test_unparseable_toml_rejected(self):
        self.assert_config_error("[[document]\nkind = \n", "parse")


if __name__ == "__main__":
    unittest.main()
