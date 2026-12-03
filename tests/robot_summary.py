"""Write a Markdown summary of Renode / Robot Framework results.

    python3 tests/robot_summary.py RESULTS_DIR >> "$GITHUB_STEP_SUMMARY"

Reads RESULTS_DIR/robot_output.xml (written by renode-test -r) and lists
each suite with its passed / failed counts and the names of failed tests.
Exits with 1 if the file is missing.
"""

import sys
import xml.etree.ElementTree as ElementTree
from pathlib import Path


def summarize(path):
    root = ElementTree.parse(path).getroot()
    lines = ["### Renode tests", "", "| Suite | Passed | Failed |", "| --- | --- | --- |"]
    failed_tests = []
    total_pass = total_fail = 0
    for suite in root.iter("suite"):
        tests = suite.findall("test")
        if not tests:
            continue
        passed = sum(1 for t in tests if t.find("status").get("status") == "PASS")
        failed = [t.get("name") for t in tests if t.find("status").get("status") == "FAIL"]
        total_pass += passed
        total_fail += len(failed)
        name = suite.get("source") or suite.get("name")
        lines.append(f"| {Path(name).name} | {passed} | {len(failed)} |")
        failed_tests += [f"{Path(name).name}: {test}" for test in failed]
    lines.append(f"| **total** | **{total_pass}** | **{total_fail}** |")
    if failed_tests:
        lines += ["", "Failed:", ""] + [f"- {test}" for test in failed_tests]
    return "\n".join(lines) + "\n"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    path = Path(sys.argv[1]) / "robot_output.xml"
    if not path.is_file():
        print(f"### Renode tests\n\nNo results: {path} is missing.")
        return 1
    print(summarize(path), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
