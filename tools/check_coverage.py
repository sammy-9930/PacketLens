#!/usr/bin/env python3
"""Fail CI when line coverage drops by at least one percentage point."""

import argparse
from fractions import Fraction
import sys
import xml.etree.ElementTree as ET


# Measured before the gate was added, for commits predating the coverage target.
BOOTSTRAP_BASELINE = Fraction(868, 995)
MAX_DROP = Fraction(1, 100)


def line_coverage(path):
    root = ET.parse(path).getroot()
    if root.tag != "coverage":
        raise ValueError(f"{path}: expected a Cobertura coverage report")
    covered = int(root.attrib["lines-covered"])
    total = int(root.attrib["lines-valid"])
    if total <= 0 or not 0 <= covered <= total:
        raise ValueError(f"{path}: invalid coverage line counts")
    return Fraction(covered, total)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", help="current Cobertura XML report")
    parser.add_argument("--baseline", help="baseline Cobertura XML report")
    args = parser.parse_args(argv)
    try:
        current = line_coverage(args.current)
        baseline = line_coverage(args.baseline) if args.baseline else BOOTSTRAP_BASELINE
    except (OSError, ET.ParseError, KeyError, ValueError) as error:
        print(f"Coverage check failed: {error}", file=sys.stderr)
        return 2

    drop = baseline - current
    source = "baseline report" if args.baseline else "bootstrap baseline"
    print(f"Line coverage: {float(current):.3%} vs {float(baseline):.3%} {source} "
          f"({float(-100 * drop):+.3f} percentage points)")
    if drop >= MAX_DROP:
        print("Coverage check failed: line coverage decreased by at least 1 percentage point.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
