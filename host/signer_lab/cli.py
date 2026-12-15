"""Command line interface: python -m signer_lab <command> ..."""

import argparse
import itertools
import json
import math
import secrets
import sqlite3
import sys
import time
from pathlib import Path

from . import dashboard, firmware_image, firmware_update, gate, minisign, shamir, tlog
from .keys import key_id, load_trusted_key, parse_public_key, save_public_key
from .policy import load_policy
from .protocol import (
    Operation,
    approval_lines,
    check_response,
    confirmation_code,
    firmware_measurement,
    sha256_file,
    verify_attestation,
)
from .receipt import (
    load_device_receipts,
    load_operation,
    load_quorum_receipt,
    load_receipt,
    receipt_kind,
    save_operation,
    save_quorum_receipt,
    save_receipt,
    verify_quorum_receipt,
    verify_receipt,
)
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


def add_trust_options(parser, policy=False):
    """--public-key-file (one enrolled device); with policy=True, or
    --policy (M-of-N, see docs/m-of-n.md) instead."""
    if not policy:
        parser.add_argument(
            "--public-key-file", type=Path, required=True,
            help="enrolled device public key (from 'signer-lab enroll')",
        )
        return
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--public-key-file", type=Path,
        help="enrolled device public key (one device approves)",
    )
    group.add_argument(
        "--policy", type=Path,
        help="approval policy: which devices approve each target, and how many",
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


def command_attest(args):
    """Ask the device which secure element firmware it runs (v0.15)."""
    key = trusted_key(args)
    nonce = secrets.token_hex(16)
    line = query(args.port, f"ATTEST {nonce}", args.timeout).rstrip("\r\n")
    measurement, counter = verify_attestation(line, nonce, key)
    print(f"ATTESTED {measurement} counter={counter}")
    print(f"Signed by {key_id(key)} for nonce {nonce}.")
    if args.expect_image is None:
        return EXIT_OK
    expected = firmware_measurement(args.expect_image.read_bytes())
    if measurement != expected:
        print(f"MISMATCH: {args.expect_image} measures {expected}")
        return EXIT_NOT_APPROVED
    print(f"MATCHES {args.expect_image}")
    return EXIT_OK


def command_backup_check(args):
    """Check key backup shares (v0.16) on an offline computer: each share's
    check digits, and that every `threshold` of them give the enrolled key
    back. The seed itself is never printed."""
    key = trusted_key(args)
    text = sys.stdin.read() if str(args.shares) == "-" else args.shares.read_text()
    shares = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            shares.append(shamir.Share.decode(line))
        except ValueError as error:
            raise ValueError(f"line {number}: {error}") from error
        print(f"Share {shares[-1].x}: check OK")
    if not shares:
        raise ValueError("No shares given.")
    threshold = shares[0].threshold
    if len(shares) < threshold:
        raise ValueError(f"This backup needs {threshold} shares, {len(shares)} given.")
    for group in itertools.combinations(shares, threshold):
        numbers = "+".join(str(share.x) for share in group)
        if shamir.public_key(shamir.combine(list(group))) != key:
            print(f"MISMATCH: shares {numbers} do not give the enrolled key")
            return EXIT_NOT_APPROVED
        print(f"Shares {numbers}: the enrolled key")
    print(f"MATCHES {key_id(key)}")
    return EXIT_OK


def command_request(args):
    """Print the REQUEST3 line. With --database the operation is registered,
    with --out it is written for the approvers (M-of-N)."""
    if args.out is not None and args.out.exists():
        raise FileExistsError(f"Operation file already exists: {args.out}")
    now = time.time()
    operation = new_operation(args.file, args.target, args.request_id, args.ttl, now)
    if args.database is not None:
        ApprovalStore(args.database).register(
            operation.request_id, operation.digest, operation.target,
            now=now, expires_at=operation.expires_at,
        )
    if args.out is not None:
        save_operation(args.out, operation)
        print(f"Operation saved: {args.out}")
    print(operation.request_line())
    return EXIT_OK


def ask_device(port, operation, key, timeout):
    """Show the code, send REQUEST3, wait for the person's choice. Returns
    the verified response (APPROVED3 or another final status)."""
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

    line = exchange_command(port, operation.request_line(), timeout, classify)
    response = check_response(line, operation, key)
    if response.status != "APPROVED3":
        print(f"NOT ACCEPTED: {response.status}{NOT_ACCEPTED_REASONS.get(response.status, '')}")
    return response


def command_approve(args):
    """Ask one device. Without --operation: register, ask, verify, consume
    (one device approves). With --operation: only ask and save this
    device's receipt; 'accept' combines the receipts (M-of-N)."""
    key = trusted_key(args)
    if args.receipt_out is not None and args.receipt_out.exists():
        raise FileExistsError(f"Receipt already exists: {args.receipt_out}")
    if args.operation is not None:
        return approve_operation(args, key)
    if args.file is None or args.database is None or args.target is None:
        raise ValueError("approve needs FILE, --database and --target (or --operation).")

    now = time.time()
    operation = new_operation(args.file, args.target, args.request_id, args.ttl, now)
    store = ApprovalStore(args.database)
    store.register(
        operation.request_id, operation.digest, operation.target,
        now=now, expires_at=operation.expires_at,
    )

    response = ask_device(args.port, operation, key, args.timeout)
    if response.status != "APPROVED3":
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


def approve_operation(args, key):
    """One approver's part of an M-of-N approval: nothing is consumed."""
    if args.receipt_out is None:
        raise ValueError("approve --operation needs --receipt-out.")
    if args.database is not None or args.request_id is not None:
        raise ValueError("approve --operation takes the operation from the file only.")
    operation = load_operation(args.operation)
    if args.target is not None and args.target != operation.target:
        raise ValueError("The operation is for another target.")
    if args.file is not None and sha256_file(args.file) != operation.digest:
        raise ValueError("File digest does not match the operation.")
    if operation.expires_at <= time.time():
        raise ValueError("The operation has expired.")

    response = ask_device(args.port, operation, key, args.timeout)
    if response.status != "APPROVED3":
        return EXIT_NOT_APPROVED
    save_receipt(args.receipt_out, response, trusted_key=key)
    print(f"APPROVED3 {operation.request_id} counter={response.counter} by {key_id(key)}")
    print(f"Receipt saved: {args.receipt_out} (not consumed: 'accept' combines receipts)")
    return EXIT_OK


def command_accept(args):
    """Consume a registered operation once: with --public-key-file one
    device receipt; with --policy the device receipts that meet the policy."""
    if args.log is not None and (args.policy is None or args.receipt_out is None):
        raise ValueError("accept --log needs --policy and --receipt-out.")
    if args.policy is None:
        if len(args.receipt) != 1:
            raise ValueError("With --public-key-file, give exactly one --receipt.")
        key = trusted_key(args)
        response = load_receipt(args.receipt[0], trusted_key=key)
        operation = response.operation
        approvals = [Approval(key, response.counter, response.signature)]
        allowed, required, names = {key}, 1, [key_id(key)]
    else:
        if args.receipt_out is not None and args.receipt_out.exists():
            raise FileExistsError(f"Receipt already exists: {args.receipt_out}")
        policy = load_policy(args.policy)
        operation, approvals = load_device_receipts(args.receipt, policy=policy)
        names = policy.check_quorum(
            operation.target, [approval.trusted_key for approval in approvals]
        )
        allowed = set(policy.approver_keys(operation.target).values())
        required = policy.rule(operation.target).required

    if operation.target != args.target:
        raise ValueError("Receipt was issued for another target.")
    if sha256_file(args.file) != operation.digest:
        raise ValueError("File digest does not match the receipt.")

    ApprovalStore(args.database).consume(
        operation.request_id, operation.digest, operation.target,
        expires_at=operation.expires_at, approvals=approvals,
        allowed_keys=allowed, required=required,
    )
    if args.policy is not None and args.receipt_out is not None:
        save_quorum_receipt(args.receipt_out, operation, approvals)
        print(f"Receipt saved: {args.receipt_out}")
        if args.log is not None:
            receipt = json.loads(args.receipt_out.read_text(encoding="utf-8"))
            index = tlog.TransparencyLog(args.log).append(receipt)
            print(f"Logged as entry {index} in {args.log}")
    counters = ",".join(str(approval.counter) for approval in approvals)
    print(
        f"ACCEPTED3 {operation.request_id} {operation.digest} {operation.target} "
        f"counter={counters}"
    )
    if args.policy is not None:
        print(f"Approved by {', '.join(names)} (policy sha256 {policy.sha256[:16]}).")
    return EXIT_OK


def command_verify(args):
    """Offline check of a receipt. Does not consume anything."""
    if args.policy is None:
        key = trusted_key(args)
        response = verify_receipt(args.file, args.receipt, trusted_key=key,
                                  target=args.target)
        operation = response.operation
        print(
            f"VALID {operation.request_id} {operation.digest} {operation.target} "
            f"{operation.expires_at} counter={response.counter}"
        )
        print(f"File digest and Ed25519 signature verified with {key_id(key)}.")
    else:
        policy = load_policy(args.policy)
        if receipt_kind(args.receipt) == "quorum":
            operation, approvals, names = verify_quorum_receipt(
                args.file, args.receipt, policy=policy, target=args.target,
            )
        else:
            operation, approvals = load_device_receipts([args.receipt], policy=policy)
            names = policy.check_quorum(operation.target, [approvals[0].trusted_key])
            verify_receipt(args.file, args.receipt, trusted_key=approvals[0].trusted_key,
                           target=args.target)
        counters = ",".join(str(approval.counter) for approval in approvals)
        print(
            f"VALID {operation.request_id} {operation.digest} {operation.target} "
            f"{operation.expires_at} counter={counters}"
        )
        print(f"File digest and signatures verified; approved by {', '.join(names)}, "
              f"as the policy requires (sha256 {policy.sha256[:16]}).")
    print("Note: this does not prove the approval is unused; use 'accept' for that.")
    return EXIT_OK


def command_gate_check(args):
    """On the deployment target: allow this file once, or refuse."""
    policy = load_policy(args.policy)
    log_key = None if args.log_key is None else tlog.load_log_public_key(args.log_key)
    operation, names = gate.check_and_record(
        args.file, args.receipt, policy=policy, target=args.target,
        state_path=args.state, log_dir=args.log, log_public_key=log_key,
    )
    print(f"DEPLOY-OK {operation.request_id} {operation.digest} {operation.target}")
    print(f"Approved by {', '.join(names)} (policy sha256 {policy.sha256[:16]}); "
          f"recorded in {args.state}.")
    return EXIT_OK


def command_gate_status(args):
    """Show what the deployment target has accepted."""
    state = gate.load_state(args.state, args.target)
    print(f"TARGET {state['target']}: {len(state['deployed'])} deployments")
    if state["log"] is not None:
        print(f"LOG size {state['log']['size']} root {state['log']['root']}")
    for device, counter in sorted(state["counters"].items()):
        print(f"COUNTER {device} {counter}")
    for entry in state["deployed"][-args.last:]:
        print(f"DEPLOYED {entry['request_id']} {entry['digest']} at {entry['deployed_at']} "
              f"by {', '.join(entry['approved_by'])}")
    return EXIT_OK


def command_log_init(args):
    log = tlog.TransparencyLog.create(args.log)
    print(f"LOG {args.log} created; public key {log.public_path} "
          f"(give a copy to every verifier); keep {log.key_path} private.")
    return EXIT_OK


def command_log_append(args):
    """Append a quorum receipt that meets the policy (accept --log does this)."""
    policy = load_policy(args.policy)
    receipt = json.loads(args.receipt.read_text(encoding="utf-8"))
    load_quorum_receipt(args.receipt, policy=policy)
    index = tlog.TransparencyLog(args.log).append(receipt)
    print(f"Logged as entry {index} in {args.log}")
    return EXIT_OK


def command_log_status(args):
    size, root, _ = tlog.TransparencyLog(args.log).verify(
        tlog.load_log_public_key(args.log_key)
    )
    print(f"LOG size {size} root {root.hex()}")
    print("Signed checkpoint verified; the entries match it.")
    return EXIT_OK


def command_log_audit(args):
    """Every logged approval, and device counters that are not in the log."""
    policy = load_policy(args.policy)
    size, root, entries = tlog.TransparencyLog(args.log).verify(
        tlog.load_log_public_key(args.log_key)
    )
    names = {key_id(key): name for name, key in policy.devices.items()}
    counters = {}
    for index, entry in enumerate(entries):
        receipt = json.loads(entry)
        approvals = ", ".join(
            f"{names.get(a['key_id'], a['key_id'][:24])}#{a['counter']}"
            for a in receipt["approvals"]
        )
        print(f"ENTRY {index} {receipt['request_id']} {receipt['target']} "
              f"{receipt['digest'][:16]} {approvals}")
        for approval in receipt["approvals"]:
            counters.setdefault(approval["key_id"], []).append(approval["counter"])
    gaps = 0
    for device, values in sorted(counters.items()):
        values.sort()
        missing = sorted(set(range(1, values[-1] + 1)) - set(values))
        if missing:
            gaps += 1
            print(f"GAP {names.get(device, device)}: counters {dashboard.ranges(missing)} "
                  "were signed but are not in the log")
    print(f"LOG size {size} root {root.hex()}: {len(entries)} entries, "
          f"{gaps} devices with gaps")
    return EXIT_OK


def command_dashboard(args):
    """Serve the read-only status page, or write it once (--once)."""
    sources = dashboard.Sources(args.database, policy=args.policy, log=args.log,
                                log_key=args.log_key, gate_states=args.gate_state)
    if args.once is not None:
        state = dashboard.snapshot(sources)
        if args.once.suffix == ".json":
            args.once.write_text(json.dumps(state, indent=2) + "\n", "utf-8")
        else:
            args.once.write_text(dashboard.render(state, refresh=0), "utf-8")
        print(f"Dashboard written: {args.once} ({len(state['pending'])} pending, "
              f"{len(state['consumed'])} consumed, {len(state['errors'])} errors)")
        return EXIT_OK
    server = dashboard.make_server(sources, bind=args.bind, port=args.port,
                                   allow_remote=args.allow_remote, refresh=args.refresh)
    host, port = server.server_address[:2]
    print(f"Dashboard on http://{'localhost' if args.bind == '127.0.0.1' else host}:{port}/ "
          "(read-only; Ctrl-C to stop)")
    if args.allow_remote:
        print("Warning: --allow-remote: anyone who can connect sees the page (no login).")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return EXIT_OK


def command_policy_check(args):
    """Parse a policy strictly and print what it allows."""
    policy = load_policy(args.policy)
    print(f"POLICY sha256 {policy.sha256}")
    for name, key in policy.devices.items():
        print(f"DEVICE {name} {key_id(key)}")
    for target, rule in policy.targets.items():
        print(f"TARGET {target} {rule.required} of {', '.join(rule.approvers)}")
    return EXIT_OK


def command_firmware_keygen(args):
    public_key = firmware_image.generate_key(args.out)
    print(f"Firmware signing key written: {args.out} (keep it secret)")
    print(f"Public key: {public_key.hex()}")
    return EXIT_OK


def command_firmware_public_key(args):
    if args.key is not None:
        public_key = firmware_image.public_key_bytes(firmware_image.load_private_key(args.key))
    else:
        # Only the public key: enough for the bootloader (reproducing a
        # release without its private key, v0.18).
        public_key = load_trusted_key(args.public_key_file)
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


def command_firmware_compare(args):
    """A released slot image against an application built from source: the
    image must be valid (signature, vectors) and hold exactly that build."""
    public_key = load_trusted_key(args.public_key_file)
    application, info = firmware_image.application_of(
        args.image.read_bytes(), public_key,
        slot_address=firmware_image.SLOT_ADDRESSES[args.slot],
    )
    built = args.application.read_bytes()
    built += b"\xff" * (-len(built) % 4)
    if application != built:
        print(f"DIFFERENT {args.image}: the signed application is not this build "
              f"({len(application)} bytes signed, {len(built)} built)")
        return EXIT_NOT_APPROVED
    print(f"REPRODUCED slot={args.slot.upper()} version={info.version} size={info.size}")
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

    attest = commands.add_parser(
        "attest", help="which secure element firmware does the device run? (signed)"
    )
    attest.add_argument("--port", required=True, help="serial/PTY path, e.g. /tmp/signer-uart")
    attest.add_argument("--timeout", type=positive_finite, default=10.0)
    attest.add_argument("--expect-image", type=Path,
                        help="secure element firmware (.bin) it must be running")
    add_trust_options(attest)
    attest.set_defaults(handler=command_attest)

    request = commands.add_parser(
        "request", help="create an operation (print it, register it, write it)"
    )
    request.add_argument("file", type=Path)
    request.add_argument("--target", required=True)
    request.add_argument("--request-id")
    request.add_argument("--ttl", type=ttl_seconds, default=300)
    request.add_argument("--database", type=Path, help="register the operation")
    request.add_argument("--out", type=Path, help="write the operation file for approvers")
    request.set_defaults(handler=command_request)

    approve = commands.add_parser("approve", help="request device approval for a file")
    approve.add_argument("file", type=Path, nargs="?")
    approve.add_argument("--port", required=True, help="serial/PTY path, e.g. /tmp/signer-uart")
    approve.add_argument("--operation", type=Path,
                         help="approve this operation file (M-of-N): save a receipt only")
    approve.add_argument("--database", type=Path)
    approve.add_argument("--target")
    approve.add_argument("--request-id")
    approve.add_argument("--ttl", type=ttl_seconds, default=300)
    approve.add_argument("--timeout", type=positive_finite, default=60.0)
    approve.add_argument("--receipt-out", type=Path)
    add_trust_options(approve)
    approve.set_defaults(handler=command_approve)

    accept = commands.add_parser("accept", help="consume an approval once (receipts)")
    accept.add_argument("file", type=Path)
    accept.add_argument("--receipt", type=Path, required=True, action="append",
                        help="device receipt; repeat for each device (with --policy)")
    accept.add_argument("--database", type=Path, required=True)
    accept.add_argument("--target", required=True)
    accept.add_argument("--receipt-out", type=Path,
                        help="with --policy: write the combined (quorum) receipt")
    accept.add_argument("--log", type=Path,
                        help="with --receipt-out: append it to this transparency log")
    add_trust_options(accept, policy=True)
    accept.set_defaults(handler=command_accept)

    verify = commands.add_parser("verify", help="verify a receipt offline")
    verify.add_argument("file", type=Path)
    verify.add_argument("--receipt", type=Path, required=True)
    verify.add_argument("--target")
    add_trust_options(verify, policy=True)
    verify.set_defaults(handler=command_verify)

    gate_parser = commands.add_parser(
        "gate", help="deployment gate: the target's own check (single use, counters)"
    )
    gate_commands = gate_parser.add_subparsers(dest="gate_command", required=True)
    gate_check = gate_commands.add_parser(
        "check", help="allow a deployment once: quorum receipt, own policy, own state"
    )
    gate_check.add_argument("file", type=Path)
    gate_check.add_argument("--receipt", type=Path, required=True,
                            help="quorum receipt (from accept --policy --receipt-out)")
    gate_check.add_argument("--policy", type=Path, required=True,
                            help="the target's own copy of the policy")
    gate_check.add_argument("--target", required=True)
    gate_check.add_argument("--state", type=Path, required=True,
                            help="the target's gate state (JSON, created if missing)")
    gate_check.add_argument("--log", type=Path, help="transparency log (a copy will do)")
    gate_check.add_argument("--log-key", type=Path,
                            help="the target's copy of the log's public key")
    gate_check.set_defaults(handler=command_gate_check)
    gate_status = gate_commands.add_parser("status", help="show the gate state")
    gate_status.add_argument("--state", type=Path, required=True)
    gate_status.add_argument("--target", required=True)
    gate_status.add_argument("--last", type=int, default=10, help="deployments to list")
    gate_status.set_defaults(handler=command_gate_status)

    log_parser = commands.add_parser("log", help="transparency log of accepted approvals")
    log_commands = log_parser.add_subparsers(dest="log_command", required=True)
    log_init = log_commands.add_parser("init", help="create a log and its signing key")
    log_init.add_argument("log", type=Path)
    log_init.set_defaults(handler=command_log_init)
    log_append = log_commands.add_parser("append", help="append a quorum receipt")
    log_append.add_argument("log", type=Path)
    log_append.add_argument("--receipt", type=Path, required=True)
    log_append.add_argument("--policy", type=Path, required=True)
    log_append.set_defaults(handler=command_log_append)
    log_status = log_commands.add_parser("status", help="verify the log and its checkpoint")
    log_status.add_argument("log", type=Path)
    log_status.add_argument("--log-key", type=Path, required=True)
    log_status.set_defaults(handler=command_log_status)
    log_audit = log_commands.add_parser(
        "audit", help="list every logged approval and counter gaps per device"
    )
    log_audit.add_argument("log", type=Path)
    log_audit.add_argument("--log-key", type=Path, required=True)
    log_audit.add_argument("--policy", type=Path, required=True)
    log_audit.set_defaults(handler=command_log_audit)

    board = commands.add_parser("dashboard", help="read-only status page (v0.19)")
    board.add_argument("--database", type=Path, required=True)
    board.add_argument("--policy", type=Path, help="names the devices, shows what targets need")
    board.add_argument("--log", type=Path, help="transparency log directory")
    board.add_argument("--log-key", type=Path, help="the log's public key")
    board.add_argument("--gate-state", type=Path, action="append", default=[],
                       help="a deployment target's gate state file (repeatable)")
    board.add_argument("--bind", default="127.0.0.1")
    board.add_argument("--port", type=int, default=8765)
    board.add_argument("--allow-remote", action="store_true",
                       help="allow a non-loopback --bind (the page has no login)")
    board.add_argument("--refresh", type=int, default=10, help="seconds between reloads")
    board.add_argument("--once", type=Path,
                       help="write the page (.html) or the data (.json) once and exit")
    board.set_defaults(handler=command_dashboard)

    backup = commands.add_parser("backup", help="key backup shares (Shamir, v0.16)")
    backup_commands = backup.add_subparsers(dest="backup_command", required=True)
    backup_check = backup_commands.add_parser(
        "check", help="check shares written down from the device (offline!)"
    )
    backup_check.add_argument(
        "--shares", type=Path, required=True,
        help="file with one share per line as the device shows it, or - for stdin",
    )
    add_trust_options(backup_check)
    backup_check.set_defaults(handler=command_backup_check)

    policy = commands.add_parser("policy", help="approval policies (M-of-N)")
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    policy_check = policy_commands.add_parser("check", help="validate and show a policy")
    policy_check.add_argument("policy", type=Path)
    policy_check.set_defaults(handler=command_policy_check)

    firmware = commands.add_parser("firmware", help="signed images for the secure bootloader")
    firmware_commands = firmware.add_subparsers(dest="firmware_command", required=True)

    keygen = firmware_commands.add_parser("keygen", help="create a firmware signing key")
    keygen.add_argument("--out", type=Path, required=True)
    keygen.set_defaults(handler=command_firmware_keygen)

    public = firmware_commands.add_parser("public-key", help="print or export the public key")
    public_source = public.add_mutually_exclusive_group(required=True)
    public_source.add_argument("--key", type=Path, help="the signing key (private)")
    public_source.add_argument("--public-key-file", type=Path,
                               help="only the public key (to rebuild a release)")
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

    compare = firmware_commands.add_parser(
        "compare", help="check that a signed slot image holds exactly a build"
    )
    compare.add_argument("image", type=Path, help="released slot image")
    compare.add_argument("application", type=Path, help="application built from source (.bin)")
    compare.add_argument("--public-key-file", type=Path, required=True)
    compare.add_argument("--slot", choices=("a", "b"), default="a")
    compare.set_defaults(handler=command_firmware_compare)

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
