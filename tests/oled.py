"""Read the simulated SSD1306 display as text (used by the Robot tests).

    python3 tests/oled.py text FRAME
        print the 8 text lines
    python3 tests/oled.py expect FRAME LINE...
        check the first lines of the display (missing lines: blank)
    python3 tests/oled.py request FRAME REQUEST_ID DIGEST TARGET
        check the display shows the request exactly as the host prints it
        (signer_lab.protocol.display_lines; needs PYTHONPATH=host)

FRAME is the output of 'sysbus.i2c1.oled Frame' (1024 bytes in hex). The
font comes from scripts/font5x7.py, the source of the firmware's table.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import font5x7  # noqa: E402


def screen_text(frame_hex):
    return font5x7.decode_screen(bytes.fromhex(frame_hex.strip()))


def compare(actual, expected):
    if len(expected) > len(actual):
        print(f"Expected {len(expected)} lines, the display has {len(actual)}.")
        return 1
    expected = list(expected) + [""] * (len(actual) - len(expected))
    if actual == expected:
        return 0
    print("Display does not match.")
    for number, (got, want) in enumerate(zip(actual, expected, strict=True)):
        marker = " " if got == want else "!"
        print(f"{marker} {number}: shown {got!r}, expected {want!r}")
    return 1


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    command, frame = sys.argv[1], sys.argv[2]
    lines = screen_text(frame)
    if command == "text":
        for line in lines:
            print(line)
        return 0
    if command == "expect":
        return compare(lines, sys.argv[3:])
    if command == "request" and len(sys.argv) == 6:
        from signer_lab.protocol import display_lines

        return compare(lines, display_lines(*sys.argv[3:6]))
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main())
