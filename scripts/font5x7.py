"""The 5x7 display font: one source for the firmware table and the tests.

    python3 scripts/font5x7.py firmware/font5x7.c   # regenerate the C table

Each glyph is drawn below as 7 rows of 5 characters ('#' = pixel on).
The firmware stores it column by column (bit 0 = top row), the format the
SSD1306 expects. Every character cell is 6 pixels wide (5 + 1 space), so a
128-pixel line holds 21 characters. Lower-case letters are shown in upper
case. tests/oled.py uses decode_screen() to read text back from the
simulated display.
"""

import sys

WIDTH, HEIGHT, CELL = 5, 7, 6
COLUMNS = 21
LINES = 8

_ART = {
    " ": [".....", ".....", ".....", ".....", ".....", ".....", "....."],
    "0": [".###.", "#...#", "#..##", "#.#.#", "##..#", "#...#", ".###."],
    "1": ["..#..", ".##..", "..#..", "..#..", "..#..", "..#..", ".###."],
    "2": [".###.", "#...#", "....#", "...#.", "..#..", ".#...", "#####"],
    "3": ["#####", "...#.", "..#..", "...#.", "....#", "#...#", ".###."],
    "4": ["...#.", "..##.", ".#.#.", "#..#.", "#####", "...#.", "...#."],
    "5": ["#####", "#....", "####.", "....#", "....#", "#...#", ".###."],
    "6": ["..##.", ".#...", "#....", "####.", "#...#", "#...#", ".###."],
    "7": ["#####", "....#", "...#.", "..#..", ".#...", ".#...", ".#..."],
    "8": [".###.", "#...#", "#...#", ".###.", "#...#", "#...#", ".###."],
    "9": [".###.", "#...#", "#...#", ".####", "....#", "...#.", ".##.."],
    "A": [".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"],
    "B": ["####.", "#...#", "#...#", "####.", "#...#", "#...#", "####."],
    "C": [".###.", "#...#", "#....", "#....", "#....", "#...#", ".###."],
    "D": ["###..", "#..#.", "#...#", "#...#", "#...#", "#..#.", "###.."],
    "E": ["#####", "#....", "#....", "####.", "#....", "#....", "#####"],
    "F": ["#####", "#....", "#....", "####.", "#....", "#....", "#...."],
    "G": [".###.", "#...#", "#....", "#.###", "#...#", "#...#", ".####"],
    "H": ["#...#", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"],
    "I": [".###.", "..#..", "..#..", "..#..", "..#..", "..#..", ".###."],
    "J": ["..###", "...#.", "...#.", "...#.", "...#.", "#..#.", ".##.."],
    "K": ["#...#", "#..#.", "#.#..", "##...", "#.#..", "#..#.", "#...#"],
    "L": ["#....", "#....", "#....", "#....", "#....", "#....", "#####"],
    "M": ["#...#", "##.##", "#.#.#", "#.#.#", "#...#", "#...#", "#...#"],
    "N": ["#...#", "#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#"],
    "O": [".###.", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."],
    "P": ["####.", "#...#", "#...#", "####.", "#....", "#....", "#...."],
    "Q": [".###.", "#...#", "#...#", "#...#", "#.#.#", "#..#.", ".##.#"],
    "R": ["####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"],
    "S": [".####", "#....", "#....", ".###.", "....#", "....#", "####."],
    "T": ["#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."],
    "U": ["#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."],
    "V": ["#...#", "#...#", "#...#", "#...#", "#...#", ".#.#.", "..#.."],
    "W": ["#...#", "#...#", "#...#", "#.#.#", "#.#.#", "#.#.#", ".#.#."],
    "X": ["#...#", "#...#", ".#.#.", "..#..", ".#.#.", "#...#", "#...#"],
    "Y": ["#...#", "#...#", ".#.#.", "..#..", "..#..", "..#..", "..#.."],
    "Z": ["#####", "....#", "...#.", "..#..", ".#...", "#....", "#####"],
    "-": [".....", ".....", ".....", "#####", ".....", ".....", "....."],
    "_": [".....", ".....", ".....", ".....", ".....", ".....", "#####"],
    ".": [".....", ".....", ".....", ".....", ".....", ".##..", ".##.."],
    ":": [".....", ".##..", ".##..", ".....", ".##..", ".##..", "....."],
    "#": [".#.#.", ".#.#.", "#####", ".#.#.", "#####", ".#.#.", ".#.#."],
    "?": [".###.", "#...#", "....#", "...#.", "..#..", ".....", "..#.."],
    "!": ["..#..", "..#..", "..#..", "..#..", "..#..", ".....", "..#.."],
    "/": [".....", "....#", "...#.", "..#..", ".#...", "#....", "....."],
    "(": ["...#.", "..#..", ".#...", ".#...", ".#...", "..#..", "...#."],
    ")": [".#...", "..#..", "...#.", "...#.", "...#.", "..#..", ".#..."],
    "*": [".....", "..#..", "#.#.#", ".###.", "#.#.#", "..#..", "....."],
    ",": [".....", ".....", ".....", ".....", ".##..", "..#..", ".#..."],
    ">": [".#...", "..#..", "...#.", "....#", "...#.", "..#..", ".#..."],
}

# Shown for any character without a glyph: a filled box, so an unexpected
# character is visible instead of silently missing.
UNKNOWN = ["#####"] * HEIGHT


def columns(art):
    """Rows of '#'/'.' -> 5 column bytes, bit 0 = top row."""
    assert len(art) == HEIGHT and all(len(row) == WIDTH for row in art), art
    result = []
    for x in range(WIDTH):
        byte = 0
        for y in range(HEIGHT):
            if art[y][x] == "#":
                byte |= 1 << y
        result.append(byte)
    return bytes(result)


GLYPHS = {char: columns(art) for char, art in _ART.items()}
_BY_COLUMNS = {}
for _char, _cols in GLYPHS.items():
    assert _cols not in _BY_COLUMNS, f"glyph for {_char!r} is not unique"
    _BY_COLUMNS[_cols] = _char


def glyph(char):
    return GLYPHS.get(char.upper(), columns(UNKNOWN))


def decode_line(page):
    """128 column bytes of one 8-pixel page -> text (trailing spaces kept)."""
    text = ""
    for cell in range(COLUMNS):
        cols = bytes(b & 0x7F for b in page[cell * CELL:cell * CELL + WIDTH])
        text += _BY_COLUMNS.get(cols, "�")
    return text


def decode_screen(frame):
    """1024-byte SSD1306 frame (8 pages x 128 columns) -> 8 text lines."""
    if len(frame) != 128 * LINES:
        raise ValueError("expected a 1024-byte frame")
    return [decode_line(frame[128 * page:128 * (page + 1)]).rstrip() for page in range(LINES)]


def c_source():
    first, last = 32, 127
    lines = [
        "/* Generated by scripts/font5x7.py - do not edit. */",
        '#include "font5x7.h"',
        "",
        "/* Printable ASCII 32..126, 5 columns each, bit 0 = top row.",
        " * Characters without a glyph are a filled box. */",
        f"const uint8_t font5x7[{last - first}][5] = {{",
    ]
    for code in range(first, last):
        char = chr(code)
        cols = GLYPHS.get(char) if not char.islower() else GLYPHS.get(char.upper())
        if cols is None:
            cols = columns(UNKNOWN)
        values = ", ".join(f"0x{b:02x}" for b in cols)
        shown = char if char not in "\\'" else "\\" + char
        lines.append(f"    {{ {values} }}, /* '{shown}' */")
    lines.append("};")
    return "\n".join(lines) + "\n"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], "w", encoding="ascii") as stream:
        stream.write(c_source())


if __name__ == "__main__":
    main()
