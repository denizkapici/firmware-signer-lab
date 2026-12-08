"""Read the simulated SSD1306 display as text (used by the Robot tests).

    python3 tests/oled.py text FRAME
        print the 8 text lines
    python3 tests/oled.py expect FRAME LINE...
        check the first lines of the display (missing lines: blank)
    python3 tests/oled.py request FRAME REQUEST_ID DIGEST TARGET
        check the display shows the request exactly as the host prints it
        (signer_lab.protocol.display_lines)
    python3 tests/oled.py code REQUEST_ID DIGEST TARGET EXPIRES_AT
        print the confirmation code the host prints for the request
    python3 tests/oled.py approval FRAME REQUEST_ID DIGEST TARGET CODE
        check the secure element's approval screen shows the request and
        CODE among four codes; print how many clockwise detents move the
        '>' marker from the selected code to CODE

FRAME is the output of 'sysbus.i2c1.oled Frame' (1024 bytes in hex). The
font comes from scripts/font5x7.py, the source of the firmware's table.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "host"))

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


def approval(lines, request_id, digest, target, code):
    from signer_lab.protocol import approval_lines

    if compare(lines[:7], approval_lines(request_id, digest, target)):
        return 1
    # " 4821 1937>0254 7710": a marker (' ' or '>') before each code.
    choices = lines[7].ljust(20)
    codes = [choices[5 * i + 1:5 * i + 5] for i in range(4)]
    markers = [choices[5 * i] for i in range(4)]
    if markers.count(">") != 1 or code not in codes or len(set(codes)) != 4:
        print(f"Codes line {lines[7]!r} does not offer {code} once, among four.")
        return 1
    print((codes.index(code) - markers.index(">")) % 4)
    return 0


def main():
    if len(sys.argv) == 6 and sys.argv[1] == "code":
        from signer_lab.protocol import confirmation_code

        request_id, digest, target, expires_at = sys.argv[2:6]
        print(confirmation_code(request_id, digest, target, int(expires_at)))
        return 0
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
    if command == "approval" and len(sys.argv) == 7:
        return approval(lines, *sys.argv[3:7])
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main())
