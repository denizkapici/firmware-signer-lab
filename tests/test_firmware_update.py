"""Host side of the UART firmware update, against a fake device on a PTY."""

import os
import pty
import select
import struct
import threading
import time
import unittest

import helpers  # noqa: F401
from signer_lab import firmware_update
from signer_lab.transport import TransportError


def image(version, size=1000):
    header = struct.pack("<IIII", 0x49574653, 1, size - 0x200, version)
    return header + bytes(size - len(header))


class FakeDevice:
    """Minimal model of firmware/update.c; `after_reboot` lists the lines
    the device prints when it restarts."""

    def __init__(self, slot="A", version=1, minimum=1, after_reboot=None):
        self.master, self.slave = pty.openpty()
        self.port = os.ttyname(self.slave)
        self.slot, self.version, self.minimum = slot, version, minimum
        self.after_reboot = after_reboot
        self.received = bytearray()
        self.commands = []
        self.errors = []
        self.stop = False
        self.thread = threading.Thread(target=self.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc_info):
        self.stop = True
        self.thread.join(timeout=3)
        os.close(self.slave)
        os.close(self.master)
        if self.errors:
            raise self.errors[0]

    def write(self, *lines):
        for line in lines:
            os.write(self.master, (line + "\r\n").encode("ascii"))

    def run(self):
        buffer = bytearray()
        try:
            while not self.stop:
                if not select.select([self.master], [], [], 0.05)[0]:
                    continue
                buffer += os.read(self.master, 4096)
                while b"\n" in buffer:
                    line, _, rest = bytes(buffer).partition(b"\n")
                    buffer = bytearray(rest)
                    self.handle(line.decode("ascii").rstrip("\r"))
        except OSError:
            pass
        except BaseException as error:  # reported in the test thread
            self.errors.append(error)

    def handle(self, command):
        self.commands.append(command.split(" ")[0])
        target = "B" if self.slot == "A" else "A"
        if command == "FWINFO":
            self.write(f"FWINFO slot={self.slot} version={self.version} "
                       f"min={self.minimum} pending=none")
        elif command.startswith("FWBEGIN "):
            self.size = int(command.split()[1])
            self.data = bytearray()
            self.write(f"FWREADY slot={target}")
        elif command.startswith("FWDATA "):
            _, offset, data = command.split()
            assert int(offset) == len(self.data)
            self.data += bytes.fromhex(data)
            self.write(f"FWOK {len(self.data)}")
        elif command == "FWEND":
            version = struct.unpack_from("<I", self.data, 12)[0]
            self.staged = version
            self.write(f"FWSTAGED slot={target} version={version}")
        elif command == "REBOOT":
            self.write("REBOOTING")
            time.sleep(0.05)
            lines = self.after_reboot or [
                "BOOT signer-lab bootloader", f"BOOT TRY {target}",
                f"BOOT SLOT {target} OK version={self.staged}",
                f"INFO FIRMWARE slot={target} version={self.staged}",
                "INFO FIRMWARE_CONFIRMED", "Signer firmware started",
            ]
            if not self.after_reboot:
                self.slot, self.version = target, self.staged
                self.minimum = max(self.minimum, self.staged)
            self.write(*lines)


def run_update(device, images, **options):
    return firmware_update.update(
        device.port, images, timeout=5, log=lambda *a, **k: None, **options
    )


class FirmwareUpdateTests(unittest.TestCase):
    def test_successful_update_targets_the_inactive_slot(self):
        images = {"A": image(9), "B": image(2)}
        with FakeDevice(slot="A") as device:
            before, after = run_update(device, images)
        self.assertEqual((before.slot, before.version), ("A", 1))
        self.assertEqual((after.slot, after.version, after.min_version), ("B", 2, 2))
        self.assertEqual(bytes(device.data), images["B"])
        self.assertEqual(device.commands.count("FWDATA"), -(-1000 // 96))

    def test_device_running_b_receives_the_slot_a_image(self):
        images = {"A": image(3), "B": image(9)}
        with FakeDevice(slot="B", version=2, minimum=2) as device:
            _, after = run_update(device, images)
        self.assertEqual(bytes(device.data), images["A"])
        self.assertEqual((after.slot, after.version), ("A", 3))

    def test_no_reboot_only_stages(self):
        with FakeDevice() as device:
            before, after = run_update(device, {"A": image(9), "B": image(2)}, reboot=False)
        self.assertIsNone(after)
        self.assertNotIn("REBOOT", device.commands)

    def test_rollback_is_reported_as_failure(self):
        after_reboot = [
            "BOOT TRY B", "BOOT SLOT B OK version=2", "INFO TEST_HANG",
            "BOOT signer-lab bootloader", "BOOT ROLLBACK B", "BOOT SLOT A OK version=1",
            "INFO FIRMWARE slot=A version=1", "Signer firmware started",
        ]
        with FakeDevice(after_reboot=after_reboot) as device:
            start = time.monotonic()
            with self.assertRaisesRegex(TransportError, "ROLLBACK B"):
                run_update(device, {"A": image(9), "B": image(2)})
            # Returned as soon as the old firmware was up, not at the timeout.
            self.assertLess(time.monotonic() - start, 4)

    def test_failure_waits_until_the_previous_firmware_is_up(self):
        # The old firmware prints its start line only after a delay; the
        # host must not return (and send commands) before that.
        after_reboot = ["BOOT ROLLBACK B", "BOOT SLOT A OK version=1"]
        with FakeDevice(after_reboot=after_reboot) as device:
            def late_start():
                time.sleep(0.5)
                device.write("INFO FIRMWARE slot=A version=1", "Signer firmware started")

            threading.Thread(target=late_start, daemon=True).start()
            start = time.monotonic()
            with self.assertRaisesRegex(TransportError, "ROLLBACK B"):
                run_update(device, {"A": image(9), "B": image(2)})
            self.assertGreaterEqual(time.monotonic() - start, 0.5)

    def test_failure_is_reported_even_if_the_device_stays_silent(self):
        after_reboot = ["BOOT ROLLBACK B"]
        with FakeDevice(after_reboot=after_reboot) as device:
            with self.assertRaisesRegex(TransportError, "ROLLBACK B"):
                firmware_update.update(
                    device.port, {"A": image(9), "B": image(2)},
                    timeout=1, log=lambda *a, **k: None,
                )

    def test_old_firmware_still_running_is_reported(self):
        after_reboot = ["BOOT SLOT A OK version=1", "INFO FIRMWARE slot=A version=1",
                        "Signer firmware started"]
        with FakeDevice(after_reboot=after_reboot) as device:
            with self.assertRaisesRegex(TransportError, "did not start"):
                run_update(device, {"A": image(9), "B": image(2)})

    def test_unconfirmed_start_is_reported(self):
        after_reboot = ["BOOT SLOT B OK version=2", "INFO FIRMWARE slot=B version=2",
                        "Signer firmware started"]
        with FakeDevice(after_reboot=after_reboot) as device:
            with self.assertRaisesRegex(TransportError, "did not confirm"):
                run_update(device, {"A": image(9), "B": image(2)})

    def test_downgrade_is_refused_before_sending(self):
        with FakeDevice(version=5, minimum=5) as device:
            with self.assertRaisesRegex(ValueError, "below the device minimum"):
                run_update(device, {"A": image(9), "B": image(4)})
        self.assertEqual(device.commands, ["FWINFO"])

    def test_info_parsing(self):
        info = firmware_update.parse_info("FWINFO slot=B version=7 min=6 pending=A")
        self.assertEqual(info, firmware_update.FirmwareInfo("B", 7, 6, "A"))
        for line in ("FWINFO slot=C version=1 min=1 pending=none", "FWINFO", "PONG"):
            with self.subTest(line=line):
                with self.assertRaises(TransportError):
                    firmware_update.parse_info(line)


if __name__ == "__main__":
    unittest.main()
