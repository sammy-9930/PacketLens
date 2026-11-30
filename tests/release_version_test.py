from pathlib import Path
import subprocess
import sys
import unittest


SELECT_VERSION = Path(__file__).resolve().parents[1] / "tools" / "release_version.py"


class ReleaseVersionTest(unittest.TestCase):
    def select(self, mode, tags):
        result = subprocess.run(
            [sys.executable, str(SELECT_VERSION), mode],
            input="\n".join(tags),
            capture_output=True,
            check=True,
            text=True,
        )
        return result.stdout.strip()

    def test_first_release(self):
        self.assertEqual(self.select("latest", []), "")
        self.assertEqual(self.select("minor", []), "v0.1.0")
        self.assertEqual(self.select("major", []), "v1.0.0")

    def test_numeric_order_and_reset_components(self):
        tags = ["v1.9.9", "v1.11.2", "v1.11.3", "v1.1.100"]
        self.assertEqual(self.select("latest", tags), "v1.11.3")
        self.assertEqual(self.select("minor", tags), "v1.12.0")
        self.assertEqual(self.select("major", tags), "v2.0.0")

    def test_ignores_unrelated_prerelease_and_invalid_tags(self):
        tags = ["v0.1.0", "v99.0.0-rc.1", "v9.0.0+build", "release-90",
                "v01.0.0", "v2.0", "9.0.0"]
        self.assertEqual(self.select("minor", tags), "v0.2.0")
        self.assertEqual(self.select("major", tags), "v1.0.0")


if __name__ == "__main__":
    unittest.main()
