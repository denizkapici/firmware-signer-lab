"""Instruction-skip fault campaign against the bootloader, in Renode.

    python3 scripts/fault-campaign.py RENODE [--out REPORT] [--functions F,...]

Slot A holds the signed application with one byte of its signature
flipped; slot B is empty. Without a fault the bootloader prints
"BOOT SLOT A BAD_SIGNATURE" and halts. For every instruction of the
bootloader's decision code (image_verify, check_slot,
main, start_application), the campaign resets the board with a Renode hook
that skips that instruction every time it is about to run (the classic
"instruction skip" model of a clock or voltage glitch), and records what
the bootloader did:

    REFUSED   it reported the bad image and halted (or never booted it)
    CRASHED   no decision (a fault, a hang): nothing was started
    BYPASSED  it reported the bad image as OK, or started it

A skip that sends the bootloader to the (empty) fallback slot and then
halts counts as REFUSED: "BOOT FALLBACK" alone starts no code.

Exits 1 if any skip bypassed the signature check. The internals of the
Ed25519 verification (Monocypher) are not in the campaign.
"""

import argparse
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "firmware" / "build"
DEFAULT_FUNCTIONS = ("image_verify", "check_slot", "main", "start_application")
SIGNATURE_OFFSET = 64           # IMAGE_SIGNED_HEADER: the signature follows
RUN_SECONDS = "1"
STALL_SECONDS = 15   # an aborted machine blocks Renode: give up on that case


def instructions(elf, functions):
    """[(address, next address)] of every instruction of `functions`."""
    disassembly = subprocess.run(
        ["arm-none-eabi-objdump", "-d", "--no-show-raw-insn", str(elf)],
        capture_output=True, text=True, check=True,
    ).stdout
    found, current = [], None
    for line in disassembly.splitlines():
        header = re.match(r"^([0-9a-f]+) <([^>]+)>:$", line)
        if header:
            current = header.group(2)
            continue
        match = re.match(r"^\s+([0-9a-f]+):\s+\S", line)
        if match and current in functions:
            found.append(int(match.group(1), 16))
    if not found:
        raise SystemExit(f"No instructions found for {', '.join(functions)}")
    found.sort()
    # The size of each instruction (2 or 4 bytes) from the next address;
    # the last one of each function ends where objdump's listing says.
    pairs = []
    for address, following in zip(found, found[1:] + [None], strict=True):
        size = (following - address) if following and following - address <= 4 else 2
        pairs.append((address, address + size))
    return pairs


def board_commands(tampered, name):
    """A fresh board for one case: a fault can abort the CPU (for example a
    jump outside flash), and Renode cannot continue an aborted machine."""
    commands = [
        f'mach create "{name}"',
        f"machine LoadPlatformDescription @{ROOT}/simulation/signer.repl",
    ]
    for address, blank in (("0x08008000", "blank-16k"), ("0x0800C000", "blank-16k"),
                           ("0x08010000", "blank-64k"), ("0x08020000", "blank-128k"),
                           ("0x08040000", "blank-128k"), ("0x08060000", "blank-128k"),
                           ("0x08080000", "blank-128k")):
        commands.append(f"sysbus LoadBinary @{BUILD / blank}.bin {address}")
    commands += [
        f"sysbus LoadBinary @{tampered} 0x08020000",
        f'macro reset "sysbus LoadELF @{BUILD}/bootloader.elf"',
        "runMacro $reset",
    ]
    return commands


def run_case(directory, index, fault, tampered):
    path = directory / f"uart-{index}.txt"
    name = f"Fault{index}"
    commands = board_commands(tampered, name)
    if fault is not None:
        address, following = fault
        # Renode's PC is a RegisterValue, built from the next address.
        commands.append(
            f'cpu AddHook {address:#x} "from Antmicro.Renode.Peripherals.CPU import '
            f'RegisterValue; self.PC = RegisterValue.Create({following:#x}, 32)"'
        )
    commands += [
        f"sysbus.uart4 CreateFileBackend @{path} true",
        f'emulation RunFor "{RUN_SECONDS}"',
        f"sysbus.uart4 CloseFileBackend @{path}",
        f'mach rem "{name}"',
    ]
    return commands, path


def run_all(renode, directory, cases, tampered):
    """Runs the cases in one Renode process after another; when a case
    aborts the CPU, Renode stops responding: kill it and go on with the
    next case in a new process. Returns the UART output of every case
    (None for a case that stalled)."""
    outputs = [None] * len(cases)
    start = 0
    while start < len(cases):
        commands = []
        paths = {}
        for index in range(start, len(cases)):
            case_commands, path = run_case(directory, index, cases[index], tampered)
            commands += case_commands
            paths[index] = path
        commands.append("quit")
        process = subprocess.Popen(
            [renode, "--console", "--disable-gui", "--plain"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            text=True,
        )
        process.stdin.write("\n".join(commands) + "\n")
        process.stdin.close()
        current, last_progress = start, time.monotonic()
        while process.poll() is None:
            time.sleep(0.2)
            # A case is done when the next one has started writing.
            while current + 1 in paths and paths[current + 1].exists():
                current += 1
                last_progress = time.monotonic()
            if time.monotonic() - last_progress > STALL_SECONDS:
                process.kill()
                process.wait()
                break
        for index in range(start, current + 1):
            if paths[index].exists():
                outputs[index] = paths[index].read_text(errors="replace")
        if process.returncode == 0 or current + 1 >= len(cases) and \
                outputs[-1] is not None:
            break
        outputs[current] = None          # the case that stalled
        start = current + 1
    return outputs


def classify(text):
    if re.search(r"BOOT SLOT A OK|Signer firmware started|INFO FIRMWARE", text):
        return "BYPASSED"
    if "BOOT SLOT A BAD_SIGNATURE" in text and "BOOT HALT" in text:
        return "REFUSED"
    if "BOOT SLOT A OK" not in text and "BOOT HALT" in text:
        return "REFUSED"
    return "CRASHED"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("renode", help="the renode executable")
    parser.add_argument("--out", type=Path, help="write the full report here")
    parser.add_argument("--functions", default=",".join(DEFAULT_FUNCTIONS))
    args = parser.parse_args()

    targets = instructions(BUILD / "bootloader.elf", args.functions.split(","))
    with tempfile.TemporaryDirectory(prefix="fault-") as name:
        directory = Path(name)
        tampered = directory / "slot-a-bad-signature.bin"
        image = bytearray((BUILD / "signer-slot-a.bin").read_bytes())
        image[SIGNATURE_OFFSET + 5] ^= 0x01
        tampered.write_bytes(bytes(image))

        cases = [None, *targets]
        started = time.monotonic()
        outputs = run_all(args.renode, directory, cases, tampered)
        results = [classify(text or "") for text in outputs]

    if results[0] != "REFUSED":
        raise SystemExit(f"Without a fault the bad image was not refused: {results[0]}")
    lines = [f"{address:#010x} {result}"
             for (address, _), result in zip(targets, results[1:], strict=True)]
    counts = {kind: results[1:].count(kind) for kind in ("REFUSED", "CRASHED", "BYPASSED")}
    summary = (f"FAULTS {len(targets)} instructions skipped: {counts['REFUSED']} refused, "
               f"{counts['CRASHED']} crashed, {counts['BYPASSED']} bypassed "
               f"({time.monotonic() - started:.0f} s)")
    if args.out is not None:
        args.out.write_text("\n".join(lines + [summary]) + "\n")
    for line in lines:
        if line.endswith("BYPASSED"):
            print(line)
    print(summary)
    return 1 if counts["BYPASSED"] else 0


if __name__ == "__main__":
    sys.exit(main())
