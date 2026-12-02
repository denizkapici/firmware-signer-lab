"""Write a 128 KB boot-state sector image (flash sector 7) for Renode tests.

    make_boot_state.py OUT RECORD...

RECORD is "seq,active,pending,tried,min" (active/pending: A, B or none),
or "torn" for a record whose check word is wrong. The rest of the sector
is erased (0xFF). Format: firmware/bootstate.c."""

import struct
import sys

SECTOR = 128 * 1024
SLOTS = {"A": 0, "B": 1, "none": 0xFF}

out, *records = sys.argv[1:]
data = bytearray()
for record in records:
    if record == "torn":
        # Claims sequence 0x7FFFFFFF with active B, but the check is wrong.
        data += struct.pack("<IIII", 0x7FFFFFFF, 0x5A010000 | 0xFF00, 0, 0x12345678)
        continue
    seq, active, pending, tried, minimum = record.split(",")
    w0 = int(seq)
    w1 = (0x5A << 24) | (SLOTS[active] << 16) | (SLOTS[pending] << 8) | int(tried)
    w2 = int(minimum)
    w3 = ~(w0 ^ w1 ^ w2) & 0xFFFFFFFF
    data += struct.pack("<IIII", w0, w1, w2, w3)
data += b"\xff" * (SECTOR - len(data))

with open(out, "wb") as stream:
    stream.write(data)
