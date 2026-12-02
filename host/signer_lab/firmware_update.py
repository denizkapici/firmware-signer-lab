"""Firmware update over the signer's UART (A/B slots, see docs/secure-boot.md).

The device runs one slot and accepts a new image only for the other one,
so the host needs an image linked for each slot and picks the right one.
"""

import re
import struct
import time
from dataclasses import dataclass

from . import firmware_image
from .transport import Connection, TransportError

CHUNK = 96  # bytes per FWDATA line; must match firmware/update.c
INFO_PATTERN = re.compile(
    r"FWINFO slot=([AB]) version=(\d+) min=(\d+) pending=(A|B|none)"
)


@dataclass(frozen=True)
class FirmwareInfo:
    slot: str
    version: int
    min_version: int
    pending: str


def parse_info(line):
    match = INFO_PATTERN.fullmatch(line)
    if match is None:
        raise TransportError(f"Unexpected answer to FWINFO: {line!r}")
    slot, version, minimum, pending = match.groups()
    return FirmwareInfo(slot, int(version), int(minimum), pending)


def read_info(connection, timeout=10.0):
    return parse_info(connection.ask("FWINFO", timeout, quiet=True))


def _expect(answer, expected):
    if answer != expected:
        raise TransportError(f"Expected {expected!r}, got {answer!r}")


def image_version(image):
    if len(image) < firmware_image.HEADER_SIZE:
        raise ValueError("Image is shorter than its header.")
    return struct.unpack_from("<I", image, 12)[0]


def upload(connection, image, target, *, log=print, timeout=30.0):
    """Write `image` into the device's inactive slot and stage it."""
    if len(image) % 4:
        raise ValueError("Image size must be a multiple of 4.")

    _expect(connection.ask(f"FWBEGIN {len(image)}", timeout), f"FWREADY slot={target}")

    reported = -1
    for offset in range(0, len(image), CHUNK):
        chunk = image[offset:offset + CHUNK]
        answer = connection.ask(f"FWDATA {offset} {chunk.hex()}", timeout, quiet=True)
        _expect(answer, f"FWOK {offset + len(chunk)}")
        percent = (offset + len(chunk)) * 100 // len(image)
        if percent // 10 != reported // 10:
            reported = percent
            log(f"Uploaded {percent}%", flush=True)

    answer = connection.ask("FWEND", timeout)
    _expect(answer, f"FWSTAGED slot={target} version={image_version(image)}")
    log(answer, flush=True)


def wait_for_confirmation(connection, target, version, timeout, *, log=print):
    """After REBOOT: succeed only if the new slot starts and confirms.

    On a failure that the device recovers from by itself (a fault, the
    watchdog, a rollback) keep reading until the previous firmware is up
    again, so that the device answers commands when this returns. Commands
    sent while the bootloader runs would be lost.
    """
    deadline = time.monotonic() + timeout
    confirmed = False
    failure = None
    while True:
        try:
            line = connection.read_line(deadline).rstrip("\r\n")
        except TransportError:
            if failure is not None:
                raise TransportError(failure) from None
            raise

        if line.startswith("BOOT "):
            log(line, flush=True)
        if line == "BOOT HALT":
            raise TransportError("Update failed, device reports: BOOT HALT")
        if failure is None and (
            line == f"BOOT ROLLBACK {target}" or line.startswith("FAULT ")
        ):
            failure = f"Update failed, device reports: {line}"
        if line == "INFO FIRMWARE_CONFIRMED":
            confirmed = True
        if line.startswith("INFO FIRMWARE slot="):
            expected = f"INFO FIRMWARE slot={target} version={version}"
            if line != expected and failure is None:
                failure = f"New firmware did not start; running: {line[5:]}"
        if line == "Signer firmware started":
            if failure is not None:
                raise TransportError(failure)
            if not confirmed:
                raise TransportError("New firmware started but did not confirm itself.")
            return


def update(port, images, *, timeout=120.0, reboot=True, public_key=None, log=print):
    """Install the image for the inactive slot. `images` maps 'A'/'B' to
    the signed slot image for that slot. Returns (before, after) info."""
    with Connection(port, log=log) as connection:
        before = read_info(connection)
        target = "B" if before.slot == "A" else "A"
        image = images[target]

        version = image_version(image)
        if public_key is not None:
            firmware_image.verify_image(
                image, public_key,
                slot_address=firmware_image.SLOT_ADDRESSES[target.lower()],
            )
        if version < before.min_version:
            raise ValueError(
                f"Image version {version} is below the device minimum {before.min_version}."
            )

        log(f"Device runs slot {before.slot} version {before.version}; "
            f"writing version {version} to slot {target}.", flush=True)
        upload(connection, image, target, log=log)

        if not reboot:
            return before, None

        _expect(connection.ask("REBOOT", 10.0), "REBOOTING")
        wait_for_confirmation(connection, target, version, timeout, log=log)
        after = read_info(connection)
        if (after.slot, after.version) != (target, version):
            raise TransportError(f"Unexpected state after update: {after}")
        return before, after
