"""Command line interface: python -m signer_lab <command> ..."""

import argparse
import math
import secrets
import sqlite3
import sys
import time
from pathlib import Path

from . import firmware_image, firmware_update, minisign
from .keys import key_id, load_trusted_key, parse_public_key, save_public_key
from .protocol import (
    Operation,
    approval_lines,
    check_response,
    confirmation_code,
    sha256_file,
)
from .receipt import load_receipt, save_receipt, verify_receipt
from .store import Approval, ApprovalStore
from .transport import Connection, TransportError, exchange_command, query

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_NOT_APPROVED = 2

NOT_ACCEPTED_REASONS = {
    "REJECTED3": " (a wrong code was chosen, or the person rejected it on the device)",
    "TIMEOUT3": " (nobody chose a code in time)",
    "CANCELLED3": " (the request was cancelled)",
}


def add_trust_options(parser):
    parser.add_argument(
        "--public-key-file", type=Path, required=True,
        help="enrolled device public key (from 'signer-lab enroll')",
    )


def trusted_key(args):
    return load_trusted_key(args.public_key_file)


def new_operation(file, target, request_id, ttl, now):
    return Operation(
        request_id or secrets.token_hex(16),
        sha256_file(file),
        target,
        int(now) + ttl,
    )


def command_enroll(args):
    """Read the device public key once and store it as the trusted key."""
    if args.key_out.exists():
        raise FileExistsError(f"Key file already exists: {args.key_out}")

    line = query(args.port, "PUBKEY", args.timeout).rstrip("\r\n")
    parts = line.split(" ")
    if len(parts) != 2 or parts[0] != "PUBKEY":
        raise TransportError(f"Unexpected answer to PUBKEY: {line!r}")

    public_key = parse_public_key(parts[1])
    save_public_key(args.key_out, public_key)
    print(f"ENROLLED {key_id(public_key)}")
    print(f"Public key saved: {args.key_out}")
    print("Check this key ID against the device before trusting it.")
    return EXIT_OK


def command_request(args):
    """Print the REQUEST3 line for manual use (no state is recorded)."""
    operation = new_operation(args.file, args.target, args.request_id, args.ttl, time.time())
    print(operation.request_line())
    return EXIT_OK


def command_approve(args):
    """Register, ask the device, verify, consume, and save a receipt."""
    key = trusted_key(args)
    if args.receipt_out is not None and args.receipt_out.exists():
        raise FileExistsError(f"Receipt already exists: {args.receipt_out}")

    now = time.time()
    operation = new_operation(args.file, args.target, args.request_id, args.ttl, now)
    store = ApprovalStore(args.database)
    store.register(
        operation.request_id, operation.digest, operation.target,
        now=now, expires_at=operation.expires_at,
    )

    def classify(line):
        status = check_response(line, operation, key).status
        return "PENDING" if status == "PENDING3" else status

    # The secure element shows the request and four codes (threats T5, T6):
    # the person checks the request, then chooses the code printed here.
    code = confirmation_code(
        operation.request_id, operation.digest, operation.target, operation.expires_at,
    )
    print("On the device, check the request and choose this code with the encoder:",
          flush=True)
    print(f"  CODE {code}", flush=True)
    print("The device display should show:", flush=True)
    for text in approval_lines(operation.request_id, operation.digest, operation.target):
        if text:
            print(f"  {text}", flush=True)
    print("If it shows anything else, do not choose this code: let it time out.", flush=True)

    line = exchange_command(args.port, operation.request_line(), args.timeout, classify)
    response = check_response(line, operation, key)
    if response.status != "APPROVED3":
        print(f"NOT ACCEPTED: {response.status}{NOT_ACCEPTED_REASONS.get(response.status, '')}")
        return EXIT_NOT_APPROVED

    # Refuse to consume if the file changed while waiting for the person.
    if sha256_file(args.file) != operation.digest:
        raise ValueError("File changed during approval.")

    store.consume(
        operation.request_id, operation.digest, operation.target,
        expires_at=operation.expires_at,
        approvals=[Approval(key, response.counter, response.signature)],
        allowed_keys={key}, required=1,
    )
    if args.receipt_out is not None:
        save_receipt(args.receipt_out, response, trusted_key=key)
        print(f"Receipt saved: {args.receipt_out}")

    print(
        f"ACCEPTED3 {operation.request_id} {operation.digest} {operation.target} "
        f"counter={response.counter}"
    )
    print(f"Ed25519 signature verified with {key_id(key)}.")
    return EXIT_OK


def command_accept(args):
    """Consume a registered approval using a receipt (single use)."""
    key = trusted_key(args)
    response = load_receipt(args.receipt, trusted_key=key)
    operation = response.operation

    if operation.target != args.target:
        raise ValueError("Receipt was issued for another target.")
    if sha256_file(args.file) != operation.digest:
        raise ValueError("File digest does not match the receipt.")

    ApprovalStore(args.database).consume(
        operation.request_id, operation.digest, operation.target,
        expires_at=operation.expires_at,
        approvals=[Approval(key, response.counter, response.signature)],
        allowed_keys={key}, required=1,
    )
    print(
        f"ACCEPTED3 {operation.request_id} {operation.digest} {operation.target} "
        f"counter={response.counter}"
    )
    return EXIT_OK


def command_verify(args):
    """Offline check of a receipt. Does not consume anything."""
    key = trusted_key(args)
    response = verify_receipt(args.file, args.receipt, trusted_key=key, target=args.target)
    operation = response.operation
    print(
        f"VALID {operation.request_id} {operation.digest} {operation.target} "
        f"{operation.expires_at} counter={response.counter}"
    )
    print(f"File digest and Ed25519 signature verified with {key_id(key)}.")
    print("Note: this does not prove the approval is unused; use 'accept' for that.")
    return EXIT_OK


def command_firmware_keygen(args):
    public_key = firmware_image.generate_key(args.out)
    print(f"Firmware signing key written: {args.out} (keep it secret)")
    print(f"Public key: {public_key.hex()}")
    return EXIT_OK


def command_firmware_public_key(args):
    public_key = firmware_image.public_key_bytes(firmware_image.load_private_key(args.key))
    if args.c_header is not None:
        args.c_header.write_text(firmware_image.public_key_c_header(public_key), "ascii")
    if args.out is not None:
        args.out.write_text(public_key.hex() + "\n", "ascii")
    print(public_key.hex())
    return EXIT_OK


def command_firmware_sign(args):
    private_key = firmware_image.load_private_key(args.key)
    image = firmware_image.build_image(args.application.read_bytes(), args.version, private_key)
    # Check the result exactly as the bootloader will, for the target slot.
    info = firmware_image.verify_image(
        image, firmware_image.public_key_bytes(private_key),
        slot_address=firmware_image.SLOT_ADDRESSES[args.slot],
    )
    args.out.write_bytes(image)
    print(
        f"Signed image written: {args.out} "
        f"(slot {args.slot.upper()}, version {info.version}, {info.size} bytes)"
    )
    return EXIT_OK


def command_firmware_verify(args):
    public_key = load_trusted_key(args.public_key_file)
    info = firmware_image.verify_image(
        args.image.read_bytes(), public_key,
        slot_address=firmware_image.SLOT_ADDRESSES[args.slot],
    )
    print(
        f"VALID firmware slot={args.slot.upper()} version={info.version} "
        f"size={info.size} entry=0x{info.entry:08x}"
    )
    return EXIT_OK


def command_firmware_info(args):
    with Connection(args.port) as connection:
        info = firmware_update.read_info(connection, args.timeout)
    print(f"slot={info.slot} version={info.version} min={info.min_version} "
          f"pending={info.pending}")
    return EXIT_OK


def command_firmware_update(args):
    images = {"A": args.slot_a.read_bytes(), "B": args.slot_b.read_bytes()}
    public_key = None
    if args.public_key_file is not None:
        public_key = parse_public_key(args.public_key_file.read_text(encoding="ascii"))
    before, after = firmware_update.update(
        args.port, images, timeout=args.timeout, reboot=not args.no_reboot,
        public_key=public_key,
    )
    if after is None:
        print("STAGED: the new image starts on the next reset.")
    else:
        print(f"UPDATED slot {before.slot} v{before.version} -> "
              f"slot {after.slot} v{after.version} (minimum now {after.min_version})")
    return EXIT_OK


RELEASE_FIRMWARE_KEY = "firmware-release.pub"
RELEASE_MINISIGN_KEY = "release.minisign.pub"


def command_release_keys(args):
    """Write the public halves of a release key, ready to commit."""
    private_key = firmware_image.load_private_key(args.key)
    firmware_key = firmware_image.public_key_bytes(private_key)
    secret = minisign.derive_secret_key(private_key)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / RELEASE_FIRMWARE_KEY).write_text(firmware_key.hex() + "\n", "ascii")
    (args.out_dir / RELEASE_MINISIGN_KEY).write_text(
        minisign.format_public_key(secret.public), "ascii"
    )
    print(f"Firmware image key: {firmware_key.hex()}")
    print(f"minisign key ID:    {secret.public.text()}")
    print(f"Public keys written to {args.out_dir}")
    return EXIT_OK


def trusted_comment(name, timestamp, release):
    comment = f"timestamp:{timestamp}\tfile:{name}\thashed"
    if release is not None:
        comment += f"\trelease:{release}"
    return comment


def command_release_sign(args):
    secret = minisign.derive_secret_key(firmware_image.load_private_key(args.key))
    timestamp = int(time.time()) if args.timestamp is None else args.timestamp
    for path in args.files:
        output = path.with_name(path.name + ".minisig")
        text = minisign.sign(
            path.read_bytes(), secret, trusted_comment(path.name, timestamp, args.release)
        )
        with open(output, "x", encoding="ascii") as stream:
            stream.write(text)
        print(f"Signed {path.name} -> {output.name}")
    print(f"minisign key ID: {secret.public.text()}")
    return EXIT_OK


def command_release_verify(args):
    public = minisign.load_public_key(args.minisign_key)
    for path in args.files:
        signature = path.with_name(path.name + ".minisig").read_text(encoding="ascii")
        comment = minisign.verify(path.read_bytes(), signature, public)
        fields = dict(
            item.split(":", 1) for item in comment.split("\t") if ":" in item
        )
        # The trusted comment is signed: it stops a signed file from being
        # passed off under another name or as part of another release.
        if fields.get("file") != path.name:
            raise ValueError(f"{path.name}: signature was made for {fields.get('file')!r}")
        if args.release is not None and fields.get("release") != args.release:
            raise ValueError(
                f"{path.name}: signature is for release {fields.get('release')!r}, "
                f"not {args.release!r}"
            )
        print(f"VERIFIED {path.name} ({comment})")
    print(f"All signatures valid for minisign key {public.text()}.")
    return EXIT_OK


def firmware_version(text):
    value = int(text)
    if not 0 <= value <= firmware_image.MAX_VERSION:
        raise argparse.ArgumentTypeError("must be between 0 and 4294967295")
    return value


def positive_finite(text):
    value = float(text)
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("must be finite and positive")
    return value


def ttl_seconds(text):
    value = int(text)
    if not 1 <= value <= 86400:
        raise argparse.ArgumentTypeError("must be between 1 and 86400 seconds")
    return value


def build_parser():
    parser = argparse.ArgumentParser(
        prog="signer-lab",
        description="Host client for the firmware signer approved on its secure element.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    enroll = commands.add_parser("enroll", help="store the device public key (first use)")
    enroll.add_argument("--port", required=True, help="serial/PTY path, e.g. /tmp/signer-uart")
    enroll.add_argument("--key-out", type=Path, required=True)
    enroll.add_argument("--timeout", type=positive_finite, default=10.0)
    enroll.set_defaults(handler=command_enroll)

    request = commands.add_parser("request", help="print a REQUEST3 line for a file")
    request.add_argument("file", type=Path)
    request.add_argument("--target", required=True)
    request.add_argument("--request-id")
    request.add_argument("--ttl", type=ttl_seconds, default=300)
    request.set_defaults(handler=command_request)

    approve = commands.add_parser("approve", help="request device approval for a file")
    approve.add_argument("file", type=Path)
    approve.add_argument("--port", required=True, help="serial/PTY path, e.g. /tmp/signer-uart")
    approve.add_argument("--database", type=Path, required=True)
    approve.add_argument("--target", required=True)
    approve.add_argument("--request-id")
    approve.add_argument("--ttl", type=ttl_seconds, default=300)
    approve.add_argument("--timeout", type=positive_finite, default=60.0)
    approve.add_argument("--receipt-out", type=Path)
    add_trust_options(approve)
    approve.set_defaults(handler=command_approve)

    accept = commands.add_parser("accept", help="consume an approval receipt once")
    accept.add_argument("file", type=Path)
    accept.add_argument("--receipt", type=Path, required=True)
    accept.add_argument("--database", type=Path, required=True)
    accept.add_argument("--target", required=True)
    add_trust_options(accept)
    accept.set_defaults(handler=command_accept)

    verify = commands.add_parser("verify", help="verify a receipt offline")
    verify.add_argument("file", type=Path)
    verify.add_argument("--receipt", type=Path, required=True)
    verify.add_argument("--target")
    add_trust_options(verify)
    verify.set_defaults(handler=command_verify)

    firmware = commands.add_parser("firmware", help="signed images for the secure bootloader")
    firmware_commands = firmware.add_subparsers(dest="firmware_command", required=True)

    keygen = firmware_commands.add_parser("keygen", help="create a firmware signing key")
    keygen.add_argument("--out", type=Path, required=True)
    keygen.set_defaults(handler=command_firmware_keygen)

    public = firmware_commands.add_parser("public-key", help="print or export the public key")
    public.add_argument("--key", type=Path, required=True)
    public.add_argument("--out", type=Path, help="write the public key as hex")
    public.add_argument("--c-header", type=Path, help="write a C header for the bootloader")
    public.set_defaults(handler=command_firmware_public_key)

    sign = firmware_commands.add_parser("sign", help="build a signed slot image")
    sign.add_argument("application", type=Path, help="raw application binary (.bin)")
    sign.add_argument("--key", type=Path, required=True)
    sign.add_argument("--version", type=firmware_version, required=True)
    sign.add_argument("--slot", choices=("a", "b"), default="a",
                      help="slot the binary was linked for (default: a)")
    sign.add_argument("--out", type=Path, required=True)
    sign.set_defaults(handler=command_firmware_sign)

    check = firmware_commands.add_parser("verify", help="check a slot image like the bootloader")
    check.add_argument("image", type=Path)
    check.add_argument("--public-key-file", type=Path, required=True)
    check.add_argument("--slot", choices=("a", "b"), default="a")
    check.set_defaults(handler=command_firmware_verify)

    info = firmware_commands.add_parser("info", help="show running slot and version")
    info.add_argument("--port", required=True)
    info.add_argument("--timeout", type=positive_finite, default=10.0)
    info.set_defaults(handler=command_firmware_info)

    update = firmware_commands.add_parser(
        "update", help="install a signed image into the inactive slot over UART"
    )
    update.add_argument("--port", required=True)
    update.add_argument("--slot-a", type=Path, required=True,
                        help="signed image linked for slot A")
    update.add_argument("--slot-b", type=Path, required=True,
                        help="signed image linked for slot B")
    update.add_argument("--public-key-file", type=Path,
                        help="firmware public key: check the image before sending it")
    update.add_argument("--timeout", type=positive_finite, default=120.0,
                        help="seconds to wait for the new firmware to confirm")
    update.add_argument("--no-reboot", action="store_true",
                        help="stage the image but do not restart the device")
    update.set_defaults(handler=command_firmware_update)

    release = commands.add_parser("release", help="release keys and minisign signatures")
    release_commands = release.add_subparsers(dest="release_command", required=True)

    release_keys = release_commands.add_parser(
        "keys", help="export the public keys of a release key"
    )
    release_keys.add_argument("--key", type=Path, required=True, help="release key (hex seed)")
    release_keys.add_argument("--out-dir", type=Path, required=True)
    release_keys.set_defaults(handler=command_release_keys)

    release_sign = release_commands.add_parser(
        "sign", help="write a minisign signature (<file>.minisig) for each file"
    )
    release_sign.add_argument("files", type=Path, nargs="+")
    release_sign.add_argument("--key", type=Path, required=True, help="release key (hex seed)")
    release_sign.add_argument("--release", help="release tag recorded in the trusted comment")
    release_sign.add_argument("--timestamp", type=int,
                              help="timestamp for the trusted comment (default: now)")
    release_sign.set_defaults(handler=command_release_sign)

    release_verify = release_commands.add_parser(
        "verify", help="check minisign signatures (<file>.minisig)"
    )
    release_verify.add_argument("files", type=Path, nargs="+")
    release_verify.add_argument("--minisign-key", type=Path, required=True,
                                help="minisign public key file")
    release_verify.add_argument("--release", help="require this release tag")
    release_verify.set_defaults(handler=command_release_verify)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"Error: {error}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
