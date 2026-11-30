from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECKER = Path(__file__).resolve().parents[1] / "tools" / "check_coverage.py"


class CoverageGateTest(unittest.TestCase):
    def run_gate(self, covered, total, baseline=(872, 1000)):
        with tempfile.TemporaryDirectory() as folder:
            current = Path(folder) / "current.xml"
            current.write_text(f'<coverage lines-covered="{covered}" lines-valid="{total}"/>')
            args = [str(current)]
            if baseline is not None:
                reference = Path(folder) / "baseline.xml"
                reference.write_text(
                    f'<coverage lines-covered="{baseline[0]}" lines-valid="{baseline[1]}"/>'
                )
                args += ["--baseline", str(reference)]
            result = subprocess.run([sys.executable, str(CHECKER), *args],
                                    capture_output=True, text=True)
            return result.returncode

    def test_rejects_exactly_one_point_and_larger_drops(self):
        self.assertEqual(self.run_gate(431, 500), 1)
        self.assertEqual(self.run_gate(850, 1000), 1)

    def test_accepts_smaller_drops_even_when_display_rounds_to_one_point(self):
        self.assertEqual(self.run_gate(862001, 1000000), 0)
        self.assertEqual(self.run_gate(900, 1000), 0)

    def test_uses_bootstrap_only_when_no_baseline_report_is_supplied(self):
        self.assertEqual(self.run_gate(868, 995, baseline=None), 0)
        self.assertEqual(self.run_gate(0, 995, baseline=None), 1)

    def test_invalid_reports_fail_closed(self):
        self.assertEqual(self.run_gate(0, 0), 2)
        self.assertEqual(self.run_gate(872, 1000, baseline=(1001, 1000)), 2)


if __name__ == "__main__":
    unittest.main()
