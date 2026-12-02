"""Upload a slot image and stage it WITHOUT the host-side version check of
'signer-lab firmware update'. Tests only: proves that the device itself
refuses a downgrade."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))

from signer_lab import firmware_update  # noqa: E402
from signer_lab.transport import Connection, TransportError  # noqa: E402

port, image_path, target = sys.argv[1:]
try:
    with Connection(port) as connection:
        firmware_update.upload(connection, Path(image_path).read_bytes(), target)
except TransportError as error:
    print(f"Error: {error}", file=sys.stderr)
    raise SystemExit(1) from None
