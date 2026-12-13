"""Write starting inputs for the fuzz targets (see docs/fuzzing.md).

    python3 fuzz/make_seeds.py OUTPUT_DIR

Seeds are valid conversations the fuzzer can mutate: a full approval with
the person choosing the code on the secure element, a wrong code, a
cancel, a timeout, a complete signed firmware update
(signed with the fuzz image key), and so on. Run with PYTHONPATH=host.
"""

import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from signer_lab import firmware_image

# Special bytes understood by fuzz_protocol.c.
OVERFLOW, WAIT_25MS, CHOOSE, WAIT_31S = b"\xfc", b"\xfd", b"\xfe", b"\xff"
WRONG_CODE = b"\xf9"      # the person chooses another code
LOCK = b"\xf8"            # the secure element locks or unlocks
DISPLAY_FAILS = b"\xfb"   # toggles the secure element display failing
LINK_DOWN = b"\xfa"       # toggles the secure element link

FUZZ_IMAGE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
SLOT_A, SLOT_B = 0x08020000, 0x08040000
HEADER = 0x200

REQUEST_ID = "0123456789abcdef0123456789abcdef"
DIGEST = "ab" * 32
REQUEST = f"REQUEST3 {REQUEST_ID} {DIGEST} production 1999999999\n".encode()


def line(text):
    return text.encode() + b"\n"


def small_image(slot_address, version):
    """Smallest image the bootloader accepts: stack pointer and entry."""
    application = struct.pack("<IIII", 0x20020000, slot_address + HEADER + 9, 0, 0)
    return firmware_image.build_image(application, version, FUZZ_IMAGE_KEY)


def update(image):
    data = line(f"FWBEGIN {len(image)}")
    for offset in range(0, len(image), 96):
        data += line(f"FWDATA {offset} {image[offset:offset + 96].hex()}")
    return data + line("FWEND")


def protocol_seeds():
    press = WAIT_25MS + CHOOSE + WAIT_25MS
    image = small_image(SLOT_B, 2)
    return {
        "commands": b"".join(line(c) for c in (
            "PING", "STATUS", "PUBKEY", "COUNTER", "BUTTON", "LED ON", "LED OFF",
            "FWINFO", "CANCEL", "FWEND", "FWABORT", "NOPE",
            "ATTEST " + "0" * 32, "ATTEST xyz", "ATTEST " + "A" * 32)),
        "approve": REQUEST + press,
        "approve-twice": REQUEST + press + REQUEST + WAIT_25MS + press,
        "wrong-code": REQUEST + WRONG_CODE + REQUEST + press,
        "locked": LOCK + REQUEST + LOCK + REQUEST + press,
        "cancel": REQUEST + line("STATUS") + line("CANCEL") + line("STATUS"),
        "timeout": REQUEST + WAIT_31S + REQUEST + press,
        "link-lost-while-pending": (REQUEST + LINK_DOWN + press + WAIT_31S + WAIT_31S
                                    + LINK_DOWN + REQUEST + press),
        "busy": REQUEST + REQUEST + line("FWBEGIN 1024") + line("REBOOT"),
        "update": update(image) + line("FWINFO"),
        "link-down": LINK_DOWN + REQUEST + press + LINK_DOWN + REQUEST + press,
        "display-failure": (DISPLAY_FAILS + REQUEST + line("STATUS")
                            + DISPLAY_FAILS + REQUEST + press),
        "update-then-request": line("FWBEGIN 1024") + REQUEST + line("FWABORT") + REQUEST,
        "update-old-version": update(small_image(SLOT_B, 0)),
        "update-bad-signature": update(image[:100] + b"\x00" + image[101:]),
        "update-reboot": update(image) + line("REBOOT"),
        "errors": b"PING\x01\n" + b"A" * 300 + b"\n" + b"PI" + OVERFLOW + b"NG\n"
                  + line("REQUEST3") + line("REQUEST3 x y z 1") + line("FWDATA 0 zz"),
    }


def image_seeds():
    def framed(flags, slot_units, image):
        return bytes([flags]) + struct.pack("<H", slot_units) + image

    valid_a = small_image(SLOT_A, 7)
    valid_b = small_image(SLOT_B, 7)
    return {
        "valid-a": framed(0, 255, valid_a),
        "valid-b": framed(2, 255, valid_b),
        "resign-a": framed(1, 255, valid_a),
        "resign-b-in-a": framed(1, 255, valid_b),
        "erased": framed(1, 255, b"\xff" * 16),
        "small-slot": framed(1, 0, valid_a),
        "tampered": framed(0, 255, valid_a[:-1] + b"\x00"),
    }


def flash_log_seeds():
    erased = b"\x00"

    def raw(words):
        data = b"".join(struct.pack("<I", w) for w in words)
        data += b"\xff" * (-len(data) % 8)
        return b"\x01" + bytes([len(data) // 8]) + data

    counter_entries = raw([5, ~5 & 0xFFFFFFFF, 9, ~9 & 0xFFFFFFFF, 7, 0])
    record = [3, 0x5A00FF00, 4]
    boot_record = raw(record + [~(record[0] ^ record[1] ^ record[2]) & 0xFFFFFFFF])
    full = b"\x02\x05\x00\x00\x00"
    ops = (b"\x00" * 3 + b"\x01\x01\x01\x00\x09" + b"\x02" + b"\x00"
           + b"\x03\x01\x01\xff\x00\xff\x00" + b"\x00" + b"\x02"
           + b"\x03\x00\x03\x00\x00\x00\x00" + b"\x01\x00\x02\x01\x0a" + b"\x02"
           + b"\x04\x00" + b"\x04\x01")
    return {
        "empty": erased * 5 + ops,
        "existing": counter_entries + erased + boot_record + erased + erased + ops,
        "full-counter": full + erased + erased + erased + erased + b"\x00" * 4 + b"\x02",
        "full-bootstate": erased + erased + full + erased + erased + b"\x01\x00\x00\x00\x01" * 3,
        "power-cuts": erased * 5 + (b"\x03\x01\x02\x00\x00\x00\x00\x00\x00") * 4,
        "keystore": erased * 4 + b"\x01\x0c" + b"\x00" * 96 + b"\x04\x00\x04\x01",
    }


def secure_element_seeds():
    fields = f"{REQUEST_ID} {DIGEST} production 1999999999"
    # Lines starting with '!' are the person at the secure element.
    server = b"\x00" + "\n".join([
        "INFO", f"REQUEST {fields}", "!OK", f"REQUEST {fields}", f"REQUEST {fields}",
        "!WRONG", f"REQUEST {fields}", "CANCEL", "CANCEL", f"REQUEST {fields}", "!WAIT",
        "!LOCK", f"REQUEST {fields}", "!LOCK", f"SIGN {fields}", "REQUEST x y z 1",
        "ATTEST " + "0123456789abcdef" * 2, "ATTEST " + "G" * 32, "ATTEST",
        "!BUSY", f"REQUEST {fields}", "!BUSY", "!RESTORE " + "5a" * 32, f"REQUEST {fields}",
        "!OK", "!RESTORE " + "00" * 31,
        "REQUEST", f"REQUEST {fields} extra", "!OK", "BOGUS", "INFO extra", "", "S" * 250,
    ]).encode()
    key, sig = "ab" * 32, "cd" * 64
    client = b"\x01" + "\n".join([
        f"SE LOADED 5 {key}", "PENDING", f"SIG 6 {sig}", "PENDING", "SIG 5 " + sig,
        "PENDING", "REJECTED", "PENDING", "TIMEOUT", "ERR LOCKED", "ERR BUSY",
        "PENDING", "ERR COUNTER_FAILURE", "PENDING", f"SIG 4294967295 {sig}",
        "PENDING", f"SIG 07 {sig}", "PENDING", "SIG 8 abc", "PENDING", "noise",
        "ERR NOT_PENDING", "PENDING", "CANCELLED",
    ]).encode()
    client_states = [
        b"\x01" + text.encode() for text in (
            f"SE GENERATED 0 {key}\nPENDING\nSIG 1 {sig}",
            "SE CORRUPT 3 -\nPENDING\nSIG 4 " + sig,
            "SE FAILED 0 -",
            f"SE LOADED 01 {key}",
            f"SE LOADED 1 {key[:-1]}",
            "SE MAYBE 1 -",
            "garbage",
        )
    ]
    seeds = {"server": server, "client": client}
    seeds.update({f"client-{i}": s for i, s in enumerate(client_states)})
    return seeds


def pin_store_seeds():
    # fuzz_pin_store.c: start byte, then operations
    # (0 correct, 1 wrong <pin>, 2 reboot, 3 fault <kind keep mask>,
    #  4 set <pin>, 5 invalid <pin> <position>).
    pin, other = bytes([1, 2, 3, 4, 5, 6]), bytes([9, 9, 9, 9, 9, 9])
    correct, wrong, reboot = b"\x00", b"\x01" + other, b"\x02"

    def fault(kind, keep=0, mask=0):
        return b"\x03" + bytes([kind, keep]) + mask.to_bytes(4, "little")

    start = b"\x01" + pin + b"\x00"
    return {
        "set-then-check": b"\x00" + b"\x04" + pin + correct + wrong + correct,
        "ten-wrong": start + wrong * 10 + reboot + correct,
        "nine-wrong-then-correct": start + wrong * 9 + correct + wrong,
        "stored-attempts": b"\x01" + pin + b"\x02\x09" + wrong + reboot,
        "rotation": b"\x01" + pin + b"\x01\x01" + correct + wrong + correct + reboot,
        "power-cut-in-check": start + fault(2, 0, 0x00FF0000) + wrong + wrong,
        "error-in-wipe": start + wrong * 9 + fault(1) + wrong + reboot,
        "power-cut-in-set": b"\x00" + fault(2, 3) + b"\x04" + pin + correct,
        "invalid": start + b"\x05" + pin + b"\x02" + b"\x04" + other,
    }


def ui_seeds():
    # fuzz_ui.c: start byte (0 blank, 1 PIN 123456, 2 PIN + stored wrong
    # PINs; +3: no display), then encoder pins / special bytes.
    cw, ccw, press, request = b"\xf0", b"\xf1", b"\xf2", b"\xf3\x01\x2c"  # code 0300
    cancel, wait_31s, restart = b"\xf4", b"\xf5", b"\xf6"
    display_fails, rng_fails, outcome = b"\xf7", b"\xf8", b"\xf9\x00"
    # Key backup (v0.16): 0xF9 then 1 (+5: share 2, +10: share 3) types a
    # share of the device key, 2 with a wrong digit, 3 of another key,
    # 4 opens RESTORE KEY.
    share_1, share_2, share_3 = b"\xf9\x01", b"\xf9\x06", b"\xf9\x0b"
    typo, other_2, open_restore = b"\xf9\x07", b"\xf9\x08", b"\xf9\x04"
    pin, wrong_pin, choose, choose_wrong = b"\xfa", b"\xfb\x00", b"\xfc", b"\xfd"
    second, wait_25ms = b"\xfe", b"\xff"
    unlocked = b"\x01" + pin
    # A detent with contact bounce, as raw pin levels (bits: A, B, switch).
    bouncy = bytes([0x0F, 0x0D, 0x0F, 0x0D, 0x0C, 0x0D, 0x0C, 0x0E, 0x0C, 0x0E, 0x0F])
    return {
        "set-pin": b"\x00" + pin + pin + request + choose + outcome,
        "set-pin-differs": b"\x00" + pin + wrong_pin + pin + pin,
        "set-pin-rng-fails": b"\x00" + rng_fails + pin + pin + rng_fails + pin + pin,
        "approve": unlocked + request + choose + request + choose_wrong,
        "approve-turning": unlocked + request + cw + ccw + ccw + cw + choose,
        "timeout": unlocked + request + second * 29 + wait_31s + request + choose,
        "cancel": unlocked + request + cancel + cancel + request + choose,
        "ten-wrong": b"\x01" + wrong_pin * 10 + pin,
        "stored-wrong": b"\x02\x09" + wrong_pin + pin,
        "restart-while-approving": unlocked + request + restart + pin + request + choose,
        "display-fails": unlocked + display_fails + request + display_fails + request
                         + display_fails + cw + choose,
        "no-display": b"\x04" + pin + request,
        "bouncy-encoder": b"\x01" + bouncy * 3 + press + pin + request + bouncy + press,
        "switch-held-at-start": b"\x01" + b"\x03" + press + wait_25ms + pin,
        "bad-code": unlocked + b"\xf3\x27\x10" + request + choose,
        "idle-lock": unlocked + wait_31s * 10 + request + pin + request + choose,
        # A choice at the moment the approval times out, then a long stall:
        # the idle time counts from the press, not from the next poll.
        "idle-lock-after-press": unlocked + b"\x12" + request + wait_31s * 11,
        "activity-keeps-unlocked": unlocked + (wait_31s * 9 + cw) * 3 + request + choose,
        "backup-2-of-3": unlocked + press + cw + press + press * 3 + request + choose,
        "backup-3-of-5": unlocked + press + cw * 2 + press + press * 5 + press,
        "backup-rng-fails": unlocked + rng_fails + press + cw + press + rng_fails + request,
        "menu-blocks-requests": unlocked + press + request + cw + ccw + press + request
                                + choose,
        "restore": unlocked + open_restore + share_3 + share_1 + cw + press + request,
        "restore-cancel": unlocked + open_restore + share_1 + share_2 + press + request,
        "restore-typo": unlocked + open_restore + typo + share_1 + share_1 + share_2 + ccw
                        + press,
        "restore-other-backup": unlocked + open_restore + share_1 + other_2 + share_2 + cw
                                + display_fails + ccw + press,
        "restore-idle-lock": unlocked + open_restore + share_1 + wait_31s * 10 + pin
                             + request + choose,
    }


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    output = Path(sys.argv[1])
    for target, seeds in (
        ("fuzz_protocol", protocol_seeds()),
        ("fuzz_image", image_seeds()),
        ("fuzz_flash_logs", flash_log_seeds()),
        ("fuzz_secure_element", secure_element_seeds()),
        ("fuzz_pin_store", pin_store_seeds()),
        ("fuzz_ui", ui_seeds()),
    ):
        directory = output / target
        directory.mkdir(parents=True, exist_ok=True)
        for name, data in seeds.items():
            (directory / name).write_bytes(data)
    print(f"Seeds written to {output}")


if __name__ == "__main__":
    main()
