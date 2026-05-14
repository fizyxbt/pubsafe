from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pubsafe.cli import audit, init_repo


class PubsafeTests(unittest.TestCase):
    def test_init_does_not_overwrite_without_force(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            readme = root / "README_PUBSAFE.md"
            readme.write_text("keep me", encoding="utf-8")

            written = init_repo(root, force=False)

            self.assertNotIn(readme, written)
            self.assertEqual("keep me", readme.read_text(encoding="utf-8"))

    def test_init_overwrites_with_force(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            readme = root / "README_PUBSAFE.md"
            readme.write_text("replace me", encoding="utf-8")

            written = init_repo(root, force=True)

            self.assertIn(readme, written)
            self.assertIn("Public Repository Safety Notes", readme.read_text(encoding="utf-8"))

    def test_audit_flags_env_files_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key_name = "TOK" + "EN"
            secret_value = "abcd" * 4
            (root / ".env").write_text(f"{key_name}={secret_value}", encoding="utf-8")
            (root / "README.md").write_text("empty", encoding="utf-8")

            findings = audit(root)
            messages = "\n".join(f"{item.path} {item.message}" for item in findings)

            self.assertIn(".env", messages)
            self.assertIn("possible secret", messages)

    def test_audit_clean_generated_repo(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            init_repo(root)
            (root / "README.md").write_text(
                "\n".join(
                    [
                        "# Demo",
                        "## Privacy",
                        "## Security",
                        "## No telemetry",
                        "## Local-only behavior",
                        "## What files are generated",
                        "## Safe usage before running in a real repo",
                    ]
                ),
                encoding="utf-8",
            )

            findings = audit(root)

            self.assertFalse([item for item in findings if item.severity == "error"])


if __name__ == "__main__":
    unittest.main()
