#!/usr/bin/env python3
"""Read stable vMAJOR.MINOR.PATCH tags and select the next release version."""

import argparse
import re
import sys


VERSION = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def select_version(tags, mode):
    versions = []
    for tag in tags:
        match = VERSION.fullmatch(tag.strip())
        if match:
            versions.append(tuple(map(int, match.groups())))
    if mode == "latest" and not versions:
        return ""
    major, minor, patch = max(versions, default=(0, 0, 0))
    if mode == "major":
        major, minor, patch = major + 1, 0, 0
    elif mode == "minor":
        minor, patch = minor + 1, 0
    return f"v{major}.{minor}.{patch}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("latest", "minor", "major"))
    args = parser.parse_args()
    print(select_version(sys.stdin, args.mode))
