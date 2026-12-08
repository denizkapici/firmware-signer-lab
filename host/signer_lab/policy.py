"""Approval policy: which devices may approve each target, and how many must.

A policy is a JSON file kept with the deployment configuration:

    {
      "version": 1,
      "devices": {
        "alice": "<64 hex: device public key>",
        "bob": "<64 hex>"
      },
      "targets": {
        "staging":    {"approvers": ["alice", "bob"], "required": 1},
        "production": {"approvers": ["alice", "bob"], "required": 2}
      }
    }

Every device signs the same operation with its own key (M-of-N): an
operation for a target is accepted only with valid signatures from at
least `required` different devices among its `approvers`. A target that
is not in the policy cannot be approved at all. Parsing is strict: unknown
or duplicate fields, a device key listed twice, or an impossible quorum
make the whole file invalid, so a typo cannot weaken the rules silently.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from .keys import key_id, parse_public_key
from .protocol import TARGET_PATTERN

POLICY_VERSION = 1
NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class TargetRule:
    approvers: tuple    # device names
    required: int


@dataclass(frozen=True)
class Policy:
    devices: dict       # name -> 32-byte public key
    targets: dict       # target -> TargetRule
    sha256: str         # of the file as read, to identify the policy in logs

    def rule(self, target):
        try:
            return self.targets[target]
        except KeyError:
            raise PolicyError(f"Target {target!r} is not in the policy.") from None

    def approver_keys(self, target):
        """Public keys allowed to approve `target`, by device name."""
        return {name: self.devices[name] for name in self.rule(target).approvers}

    def device_for_key_id(self, wanted):
        """(name, public key) of the device with this key ID."""
        for name, key in self.devices.items():
            if key_id(key) == wanted:
                return name, key
        raise PolicyError("Receipt was signed by a device that is not in the policy.")

    def check_quorum(self, target, keys):
        """Raise PolicyError unless `keys` (public keys that made valid
        signatures) include enough different approvers of `target`.
        Returns the names of the approvers that count, sorted."""
        rule = self.rule(target)
        allowed = self.approver_keys(target)
        names = sorted(name for name, key in allowed.items() if key in set(keys))
        if len(names) < rule.required:
            raise PolicyError(
                f"Target {target!r} needs {rule.required} of "
                f"{', '.join(rule.approvers)}; approved by "
                f"{', '.join(names) if names else 'none of them'}."
            )
        return names


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PolicyError(f"Duplicate field {key!r} in the policy.")
        result[key] = value
    return result


def _expect_fields(value, fields, where):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise PolicyError(f"{where} must have exactly the fields {', '.join(fields)}.")


def parse_policy(data):
    """Parse policy JSON (bytes or str) strictly."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PolicyError(f"Policy is not valid JSON: {error}") from error

    _expect_fields(document, ("version", "devices", "targets"), "The policy")
    version = document["version"]
    if isinstance(version, bool) or version != POLICY_VERSION:
        raise PolicyError(f"Unsupported policy version (expected {POLICY_VERSION}).")

    devices = {}
    seen_keys = set()
    if not isinstance(document["devices"], dict) or not document["devices"]:
        raise PolicyError("The policy must list at least one device.")
    for name, text in document["devices"].items():
        if NAME_PATTERN.fullmatch(name) is None:
            raise PolicyError(f"Invalid device name {name!r}.")
        if not isinstance(text, str):
            raise PolicyError(f"Device {name!r}: the key must be a string.")
        try:
            key = parse_public_key(text)
        except ValueError as error:
            raise PolicyError(f"Device {name!r}: {error}") from error
        if key in seen_keys:
            # Two names for one key would count one device twice.
            raise PolicyError(f"Device {name!r} has the same key as another device.")
        seen_keys.add(key)
        devices[name] = key

    targets = {}
    if not isinstance(document["targets"], dict) or not document["targets"]:
        raise PolicyError("The policy must list at least one target.")
    for target, rule in document["targets"].items():
        if TARGET_PATTERN.fullmatch(target) is None:
            raise PolicyError(f"Invalid target name {target!r}.")
        _expect_fields(rule, ("approvers", "required"), f"Target {target!r}")
        approvers = rule["approvers"]
        required = rule["required"]
        if not isinstance(approvers, list) or not approvers:
            raise PolicyError(f"Target {target!r}: approvers must be a non-empty list.")
        for name in approvers:
            if not isinstance(name, str) or name not in devices:
                raise PolicyError(f"Target {target!r}: unknown device {name!r}.")
        if len(set(approvers)) != len(approvers):
            raise PolicyError(f"Target {target!r}: a device is listed twice.")
        if (
            isinstance(required, bool)
            or not isinstance(required, int)
            or not 1 <= required <= len(approvers)
        ):
            raise PolicyError(
                f"Target {target!r}: required must be from 1 to {len(approvers)}."
            )
        targets[target] = TargetRule(tuple(approvers), required)

    return Policy(devices, targets, hashlib.sha256(data).hexdigest())


def load_policy(path):
    if path is None:
        raise PolicyError("A policy file is required.")
    return parse_policy(Path(path).read_bytes())
