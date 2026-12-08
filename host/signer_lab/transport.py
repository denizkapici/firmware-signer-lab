"""Linux serial/PTY transport. Uses only the standard library."""

import os
import select
import termios
import time
import tty

STARTUP_LINE = "Signer firmware started\r\n"


class TransportError(ValueError):
    pass


def _write_all(fd, data, deadline):
    offset = 0
    while offset < len(data):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TransportError("UART write timed out.")
        _, writable, _ = select.select([], [fd], [], remaining)
        if not writable:
            raise TransportError("UART write timed out.")
        try:
            count = os.write(fd, data[offset:])
        except BlockingIOError:
            continue
        if count == 0:
            raise TransportError("UART connection closed.")
        offset += count


def _is_device_notice(line):
    """Lines a (re)starting device prints that answer no command."""
    if line.startswith("BOOT "):
        # Bootloader output. A rejected slot can still be followed by a
        # rollback or fallback to the other slot; only a halt is final.
        if line.rstrip("\r\n") == "BOOT HALT":
            raise TransportError("Device did not boot: BOOT HALT")
        return True
    return line == STARTUP_LINE or line.startswith(("INFO ", "WARN "))


class Connection:
    """One open serial/PTY connection for several commands."""

    def __init__(self, port, *, max_line=512, log=print):
        self.port = port
        self.max_line = max_line
        self.log = log
        self.fd = None
        self._old_settings = None
        self._buffer = bytearray()

    def __enter__(self):
        self.fd = os.open(self.port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            self._old_settings = termios.tcgetattr(self.fd)
            tty.setraw(self.fd)
            termios.tcflush(self.fd, termios.TCIFLUSH)
        except BaseException:
            os.close(self.fd)
            raise
        return self

    def __exit__(self, *exc_info):
        try:
            if self._old_settings is not None:
                try:
                    termios.tcsetattr(self.fd, termios.TCSANOW, self._old_settings)
                except termios.error as error:
                    # A disconnected PTY cannot restore terminal settings.
                    if error.args[0] not in (5, 6):
                        raise TransportError(
                            "Could not restore UART terminal settings."
                        ) from error
        finally:
            os.close(self.fd)

    def send(self, command, timeout, *, quiet=False):
        _write_all(self.fd, (command + "\r\n").encode("ascii"), time.monotonic() + timeout)
        if not quiet:
            self.log(f"Sent: {command}", flush=True)

    def read_line(self, deadline):
        """Next complete line, unfiltered (including its line ending)."""
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                line = bytes(self._buffer[:newline + 1])
                del self._buffer[:newline + 1]
                return line.decode("ascii")
            if len(self._buffer) > self.max_line:
                raise TransportError("UART response line is too long.")

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TransportError("Host timed out; firmware result is unknown.")
            readable, _, _ = select.select([self.fd], [], [], remaining)
            if not readable:
                raise TransportError("Host timed out; firmware result is unknown.")
            try:
                chunk = os.read(self.fd, 4096)
            except BlockingIOError:
                continue
            if not chunk:
                raise TransportError("UART connection closed.")
            self._buffer.extend(chunk)

    def read_answer(self, deadline):
        """Next line that answers a command (device notices skipped)."""
        while True:
            line = self.read_line(deadline)
            if len(line) > self.max_line:
                raise TransportError("UART response line is too long.")
            if _is_device_notice(line):
                continue
            if line.startswith("ERR ") or line.startswith("FAULT "):
                raise TransportError("Firmware: " + line.rstrip("\r\n"))
            return line

    def ask(self, command, timeout, *, quiet=False):
        """Send a command with a single answer line; return it stripped."""
        self.send(command, timeout, quiet=quiet)
        return self.read_answer(time.monotonic() + timeout).rstrip("\r\n")


def _session(port, command, timeout, handle_line, max_line, log):
    """Send `command`, then feed each answer line to `handle_line` until it
    returns something other than None, and return that value."""
    with Connection(port, max_line=max_line, log=log) as connection:
        deadline = time.monotonic() + timeout
        connection.send(command, timeout)
        while True:
            result = handle_line(connection.read_answer(deadline))
            if result is not None:
                return result


def query(port, command, timeout, *, max_line=512, log=print):
    """Send a command that has exactly one answer line, and return it."""
    return _session(port, command, timeout, lambda line: line, max_line, log)


def exchange_command(port, command, timeout, classify, *, max_line=512, log=print):
    """Send one approval request and return the final response line.

    `classify(line)` must return "PENDING" for the intermediate pending
    response and any other value for a final response; it raises
    ValueError for lines that do not belong to this exchange. Exactly one
    PENDING must precede the final response.
    """
    pending_seen = False

    def handle(line):
        nonlocal pending_seen
        kind = classify(line)
        if kind == "PENDING":
            if pending_seen:
                raise TransportError("Repeated PENDING response.")
            pending_seen = True
            log("PENDING: choose the code on the device.", flush=True)
            return None

        if not pending_seen:
            raise TransportError("Final result arrived before PENDING.")

        log("Received: " + line.rstrip("\r\n"), flush=True)
        return line

    return _session(port, command, timeout, handle, max_line, log)
