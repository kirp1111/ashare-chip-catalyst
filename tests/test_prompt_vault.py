import shutil
import tempfile
import unittest
from pathlib import Path
from prompt_vault import ROOT, verify


class TestPromptVault(unittest.TestCase):
    def test_catalog(self):
        current, blobs = verify()
        self.assertEqual(len(blobs), 2)
        self.assertEqual(len(current), 1)
        self.assertEqual(current, {("CHIP", "4.3.2")})
        self.assertEqual((ROOT / "VERSION").read_text().strip(), "4.3.2")
        versions = {v["version"]: v["prompt_sha256"] for v, _ in blobs}
        self.assertEqual(versions, {
            "2026-12-13": "7a076d8a3486d19543e973ca057fea292aa12ce005d9b85d556e738a8edab269",
            "4.3.2": "3d625ec7816436c01b40cb88e26c83f593008fe09686bdd02775257f90d12a5d",
        })

    def test_reject_plaintext(self):
        with tempfile.TemporaryDirectory() as work:
            tmp = Path(work)
            shutil.copytree(ROOT / "prompts", tmp / "prompts")
            (tmp / "prompts" / "example.txt").write_text("synthetic")
            with self.assertRaisesRegex(ValueError, "plaintext"):
                verify(tmp)

    def test_reject_changed_record(self):
        with tempfile.TemporaryDirectory() as work:
            tmp = Path(work)
            shutil.copytree(ROOT / "prompts", tmp / "prompts")
            f = next((tmp / "prompts").rglob("prompt.enc"))
            f.write_bytes(f.read_bytes() + b"X")
            with self.assertRaisesRegex(ValueError, "Changed ciphertext"):
                verify(tmp)
