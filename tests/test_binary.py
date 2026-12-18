#!/usr/bin/env python3
"""Integration tests for the single static socat-enc binary."""
import fcntl
import json
import os
import pty
import re
import secrets
import select
import shlex
import signal
import socket
import struct
import subprocess
import tempfile
import termios
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(os.environ.get("SOCAT_ENC_BIN", ROOT / "dist" / "socat-enc-linux-amd64")).resolve()
PROMPT = b"BINPROMPT_TTY> "
TEST_URL = "https://example.invalid/socat-enc-linux-amd64"


def base_env(extra=None):
    env = os.environ.copy()
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    env["TERM"] = "xterm-256color"
    if extra:
        env.update({k: str(v) for k, v in extra.items()})
    return env


def reserve_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def port_is_listening(port):
    suffix = f":{port:04X}"
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            text = Path(path).read_text()
        except OSError:
            continue
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 4 and parts[3] == "0A" and parts[1].endswith(suffix):
                return True
    return False


def terminate_process(proc, timeout=2.0):
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                pass


def cleanup_process(proc, timeout=2.0):
    terminate_process(proc, timeout=timeout)
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


class ListenerProc:
    """Run the static binary listener under a PTY and parse its output."""

    def __init__(self, port, url=TEST_URL, rows=37, cols=111):
        self.port = port
        self.rows = rows
        self.cols = cols
        self.master_fd, slave_fd = pty.openpty()
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.check_fd = os.dup(slave_fd)
        self.one_liner = None
        self.host_port = None

        def setup_ctty():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        args = [
            str(BIN),
            "listen",
            "--bind",
            "127.0.0.1",
            "--port",
            str(port),
            "--advertise",
            "127.0.0.1",
            "--url",
            url,
        ]
        try:
            self.proc = subprocess.Popen(
                args,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=base_env(),
                close_fds=True,
                preexec_fn=setup_ctty,
            )
        finally:
            os.close(slave_fd)
        self.buffer = bytearray()

    def output(self):
        self.read_available(0.0)
        return bytes(self.buffer)

    def read_available(self, timeout=0.05):
        fd = self.master_fd
        if fd is None:
            return False
        got = False
        first = True
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            wait = max(0.0, deadline - time.monotonic()) if first else 0.0
            try:
                ready, _, _ = select.select([fd], [], [], wait)
            except (OSError, ValueError):
                break
            if not ready:
                break
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            self.buffer.extend(chunk)
            got = True
            first = False
        return got

    def send(self, data):
        if isinstance(data, str):
            data = data.encode()
        if self.master_fd is None:
            raise AssertionError("listener PTY is closed")
        view = memoryview(data)
        try:
            while view:
                written = os.write(self.master_fd, view)
                view = view[written:]
        except OSError as exc:
            self.read_available(0.05)
            raise AssertionError(f"could not write to listener PTY: {exc}; tail={bytes(self.buffer[-2000:])!r}") from exc

    def wait_for(self, pattern, start=0, timeout=10.0):
        if isinstance(pattern, str):
            pattern = pattern.encode()
        regex = pattern if hasattr(pattern, "search") else re.compile(pattern)
        deadline = time.monotonic() + timeout
        while True:
            match = regex.search(bytes(self.buffer), start)
            if match:
                return match
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                tail = bytes(self.buffer[max(0, start - 200):])[-3000:]
                raise AssertionError(f"timed out waiting for {pattern!r}; rc={self.proc.poll()} tail={tail!r}")
            self.read_available(min(remaining, 0.2))

    def wait_ready(self, timeout=6.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.read_available(0.05)
            text = bytes(self.buffer).decode("utf-8", "replace")
            lines = text.splitlines()
            one_liner = None
            for i, line in enumerate(lines):
                if line.startswith("[*] Remote one-liner") and i + 1 < len(lines):
                    one_liner = lines[i + 1].strip()
                    break
            host_match = re.search(r"&& /tmp/socat-enc (\S+)$", one_liner or "")
            if one_liner and host_match and "Waiting for an authenticated connection" in text:
                if port_is_listening(self.port):
                    self.one_liner = one_liner
                    self.host_port = host_match.group(1)
                    return
            if self.proc.poll() is not None:
                self.read_available(0.1)
                raise AssertionError(f"listener exited early rc={self.proc.returncode}: {bytes(self.buffer)!r}")
            time.sleep(0.02)
        raise AssertionError(f"listener did not become ready; output={bytes(self.buffer)!r}")

    def wait_raw(self, timeout=6.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                attrs = termios.tcgetattr(self.check_fd)
            except termios.error:
                attrs = None
            if attrs is not None and not (attrs[3] & termios.ICANON) and not (attrs[3] & termios.ECHO):
                return
            if self.proc.poll() is not None:
                self.read_available(0.1)
                raise AssertionError(f"listener exited before raw mode rc={self.proc.returncode}: {bytes(self.buffer)!r}")
            self.read_available(0.02)
            time.sleep(0.01)
        raise AssertionError(f"listener terminal never entered raw mode; output={bytes(self.buffer)!r}")

    def wait_exit(self, timeout=10.0):
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            self.read_available(0.1)
            raise AssertionError(f"listener did not exit; output={bytes(self.buffer)!r}") from exc
        self.read_available(0.1)
        return rc

    def stop(self):
        self.read_available(0.01)
        terminate_process(self.proc)
        self.read_available(0.05)
        for attr in ("master_fd", "check_fd"):
            fd = getattr(self, attr)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, attr, None)


class RecordingRelay:
    """TCP relay that records ciphertext in both directions."""

    def __init__(self, upstream_port):
        self.upstream_port = upstream_port
        self.listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listen_sock.bind(("127.0.0.1", 0))
        self.listen_sock.listen(1)
        self.listen_sock.settimeout(0.1)
        self.port = self.listen_sock.getsockname()[1]
        self.c2s = bytearray()
        self.s2c = bytearray()
        self.connected = threading.Event()
        self.done = threading.Event()
        self.error = None
        self._stop = threading.Event()
        self._client = None
        self._upstream = None
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        client = None
        while not self._stop.is_set():
            try:
                client, _ = self.listen_sock.accept()
                break
            except socket.timeout:
                continue
            except OSError:
                self.done.set()
                return
        if client is None:
            self.done.set()
            return
        try:
            upstream = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=5.0)
            upstream.settimeout(None)
        except OSError as exc:
            self.error = exc
            try:
                client.close()
            except OSError:
                pass
            self.done.set()
            return
        client.settimeout(None)
        self._client = client
        self._upstream = upstream
        self.connected.set()
        c2s_thread = threading.Thread(target=self._pump, args=(client, upstream, self.c2s), daemon=True)
        s2c_thread = threading.Thread(target=self._pump, args=(upstream, client, self.s2c), daemon=True)
        c2s_thread.start()
        s2c_thread.start()
        c2s_thread.join()
        s2c_thread.join()
        for sock in (client, upstream):
            try:
                sock.close()
            except OSError:
                pass
        self.done.set()

    @staticmethod
    def _pump(src, dst, buf):
        while True:
            try:
                data = src.recv(65536)
            except OSError:
                break
            if not data:
                break
            buf.extend(data)
            try:
                dst.sendall(data)
            except OSError:
                break
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def wait_done(self, timeout=10.0):
        if not self.done.wait(timeout):
            raise AssertionError("recording relay did not finish")
        if self.error is not None:
            raise AssertionError(f"relay upstream connection failed: {self.error}")

    def close(self):
        self._stop.set()
        try:
            self.listen_sock.close()
        except OSError:
            pass
        for sock in (self._client, self._upstream):
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
        self._thread.join(timeout=2.0)
        self.done.set()


def start_connector(target, extra_args=None, env=None):
    args = [str(BIN), target]
    if extra_args:
        args.extend(extra_args)
    return subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=base_env(env),
        start_new_session=True,
    )


def parse_tls_records(data):
    records = []
    offset = 0
    while offset + 5 <= len(data):
        content_type = data[offset]
        version = (data[offset + 1], data[offset + 2])
        length = int.from_bytes(data[offset + 3:offset + 5], "big")
        if content_type not in (20, 21, 22, 23) or version[0] != 3 or version[1] > 4 or length > 18432:
            return records, False
        end = offset + 5 + length
        if end > len(data):
            return records, False
        records.append((content_type, version, data[offset + 5:end]))
        offset = end
    return records, offset == len(data)


def record_type_counts(records):
    names = {20: "change_cipher_spec", 21: "alert", 22: "handshake", 23: "application_data"}
    counts = {}
    for content_type, _, _ in records:
        name = names.get(content_type, str(content_type))
        counts[name] = counts.get(name, 0) + 1
    return counts


class BinaryTests(unittest.TestCase):
    maxDiff = None

    def test_help_version_and_argument_validation(self):
        version_proc = subprocess.run([str(BIN), "version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10.0)
        self.assertEqual(version_proc.returncode, 0)
        self.assertTrue(version_proc.stdout.startswith("socat-enc "))
        help_proc = subprocess.run([str(BIN), "help"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10.0)
        self.assertEqual(help_proc.returncode, 0)
        self.assertIn("socat-enc HOST[:PORT]", help_proc.stdout)
        missing = subprocess.run([str(BIN), "connect"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10.0)
        self.assertNotEqual(missing.returncode, 0)
        bad_fp = subprocess.run(
            [str(BIN), "connect", "127.0.0.1:1", "--fingerprint", "abc", "--token", "x"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10.0,
        )
        self.assertNotEqual(bad_fp.returncode, 0)
        self.assertIn("fingerprint", bad_fp.stderr.lower())
        no_tty = subprocess.run(
            [str(BIN), "listen", "--port", str(reserve_port())],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10.0,
        )
        self.assertNotEqual(no_tty.returncode, 0)
        self.assertIn("interactive terminal", no_tty.stderr)

    def test_rejects_plaintext_wrong_fingerprint_and_wrong_token(self):
        port = reserve_port()
        listener = ListenerProc(port)
        self.addCleanup(listener.stop)
        listener.wait_ready()
        host_port = listener.host_port
        self.assertEqual(host_port, f"127.0.0.1:{port}")

        # A plaintext client must not get a shell; TLS is required before auth.
        plain = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        plain.settimeout(1.0)
        try:
            plain.sendall(b"AUTH1 dummy-token\n")
            try:
                plain.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            try:
                plain.recv(4096)
            except (socket.timeout, ConnectionResetError, BrokenPipeError):
                pass
        finally:
            plain.close()
        time.sleep(0.25)
        self.assertIsNone(listener.proc.poll(), "listener died after a plaintext probe")

        wrong_fp = "00" * 32
        bad_fp_proc = subprocess.run(
            [str(BIN), "connect", host_port, "--fingerprint", wrong_fp],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10.0, env=base_env(),
        )
        self.assertNotEqual(bad_fp_proc.returncode, 0, "client accepted an unpinned certificate")
        self.assertIn(b"fingerprint mismatch", bad_fp_proc.stderr.lower())
        time.sleep(0.25)
        self.assertIsNone(listener.proc.poll(), "listener died after a bad-fingerprint probe")

        bad_token_proc = subprocess.run(
            [str(BIN), "connect", host_port, "--token", "A" * 43],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10.0, env=base_env(),
        )
        self.assertNotEqual(bad_token_proc.returncode, 0, "listener accepted a bad token")
        self.assertIn(b"rejected authentication", bad_token_proc.stderr.lower())
        time.sleep(0.25)
        self.assertIsNone(listener.proc.poll(), "listener died after a bad-token probe")

        # Listener must still accept the correct credentials afterwards.
        connector = start_connector(host_port, ["--verbose"], {"TERM": "dumb"})
        self.addCleanup(cleanup_process, connector)
        listener.wait_raw(timeout=6.0)
        listener.read_available(0.02)
        start = len(listener.buffer)
        listener.send(b"PS1='BINPROMPT_''TTY> '\n")
        listener.wait_for(PROMPT, start, timeout=10.0)
        nonce = secrets.token_hex(6).upper()
        marker = f"AUTH_OK_{nonce}".encode()
        cmd = f"printf 'AUTH_%s\\n' OK_{nonce}\n".encode()
        listener.read_available(0.02)
        start = len(listener.buffer)
        listener.send(cmd)
        match = listener.wait_for(marker, start, timeout=5.0)
        listener.wait_for(PROMPT, match.end(), timeout=5.0)
        self.assertIn(marker, bytes(listener.buffer[start:]))
        listener.read_available(0.02)
        listener.send(b"exit\n")
        target_out, target_err = connector.communicate(timeout=10.0)
        listener_rc = listener.wait_exit(timeout=10.0)
        target_log = target_err.decode("utf-8", "replace")
        self.assertEqual(connector.returncode, 0, f"connector failed: {target_log}")
        self.assertEqual(listener_rc, 0, f"listener failed: {bytes(listener.buffer)!r}")
        self.assertIn("TLS 1.", target_log)

    def test_shell_resolution_without_bash_in_path_and_sh_fallback(self):
        # Part 1: PATH has no bash at all, matching a common reverse-shell
        # target. The connector must find an absolute shell and still start.
        port = reserve_port()
        listener = ListenerProc(port)
        self.addCleanup(listener.stop)
        listener.wait_ready()
        connector = start_connector(listener.host_port, ["--verbose"], {"TERM": "dumb", "PATH": "/nonexistent"})
        self.addCleanup(cleanup_process, connector)
        listener.wait_raw(timeout=6.0)

        listener.read_available(0.02)
        start = len(listener.buffer)
        listener.send(b"PS1='BINPROMPT_''TTY> '\n")
        listener.wait_for(PROMPT, start, timeout=10.0)
        nonce = secrets.token_hex(6).upper()
        marker = f"PATH_OK_{nonce}".encode()
        listener.read_available(0.02)
        start = len(listener.buffer)
        cmd = f"printf 'PATH_%s\\n' OK_{nonce}; [ -t 0 ] && printf 'PATH_%s\\n' TTY_YES\n".encode()
        listener.send(cmd)
        match = listener.wait_for(marker, start, timeout=8.0)
        listener.wait_for(PROMPT, match.end(), timeout=8.0)
        segment = bytes(listener.buffer[start:])
        self.assertIn(b"PATH_TTY_YES", segment)
        self.assertNotIn(b"executable file not found", segment)

        listener.read_available(0.02)
        listener.send(b"exit\n")
        target_out, target_err = connector.communicate(timeout=10.0)
        listener_rc = listener.wait_exit(timeout=10.0)
        target_log = target_err.decode("utf-8", "replace")
        self.assertEqual(connector.returncode, 0, f"connector failed without bash in PATH: {target_log}")
        self.assertEqual(listener_rc, 0, f"listener failed: {bytes(listener.buffer)!r}")
        self.assertRegex(target_log, r"starting /\S+ -[li]")
        self.assertIn("starting /", target_log)

        # Part 2: explicit non-bash shell fallback runs with -i instead of -li.
        port2 = reserve_port()
        listener2 = ListenerProc(port2)
        self.addCleanup(listener2.stop)
        listener2.wait_ready()
        connector2 = start_connector(
            listener2.host_port, ["--verbose", "--shell", "/bin/sh"], {"TERM": "dumb"}
        )
        self.addCleanup(cleanup_process, connector2)
        listener2.wait_raw(timeout=6.0)

        sh_prompt = b"SHPROMPT_TTY> "
        listener2.read_available(0.02)
        start2 = len(listener2.buffer)
        listener2.send(b"PS1='SHPROMPT_''TTY> '\n")
        listener2.wait_for(sh_prompt, start2, timeout=10.0)
        nonce2 = secrets.token_hex(6).upper()
        marker2 = f"SH_OK_{nonce2}".encode()
        listener2.read_available(0.02)
        start2 = len(listener2.buffer)
        cmd2 = f"printf 'SH_%s\\n' OK_{nonce2}; [ -t 0 ] && printf 'SH_%s\\n' TTY_YES\n".encode()
        listener2.send(cmd2)
        match2 = listener2.wait_for(marker2, start2, timeout=8.0)
        listener2.wait_for(sh_prompt, match2.end(), timeout=8.0)
        self.assertIn(b"SH_TTY_YES", bytes(listener2.buffer[start2:]))

        listener2.read_available(0.02)
        listener2.send(b"exit\n")
        target_out2, target_err2 = connector2.communicate(timeout=10.0)
        listener_rc2 = listener2.wait_exit(timeout=10.0)
        target_log2 = target_err2.decode("utf-8", "replace")
        self.assertEqual(connector2.returncode, 0, f"sh fallback failed: {target_log2}")
        self.assertEqual(listener_rc2, 0, f"listener failed: {bytes(listener2.buffer)!r}")
        self.assertIn("/sh -i", target_log2)

    def test_encrypted_interactive_pty_and_wire(self):
        port = reserve_port()
        listener = ListenerProc(port)
        self.addCleanup(listener.stop)
        listener.wait_ready()

        # Generated one-liner should be minimal: no credential flags, no subcommand.
        self.assertIn(TEST_URL, listener.one_liner)
        self.assertIn("wget -qO /tmp/socat-enc", listener.one_liner)
        self.assertIn("chmod +x /tmp/socat-enc", listener.one_liner)
        self.assertTrue(listener.one_liner.endswith(f"/tmp/socat-enc {listener.host_port}"), listener.one_liner)
        for banned in ("--fingerprint", "--token", "--shell", " connect "):
            self.assertNotIn(banned, listener.one_liner)

        relay = RecordingRelay(port)
        self.addCleanup(relay.close)
        connector = start_connector(f"127.0.0.1:{relay.port}", ["--verbose"], {"TERM": "dumb"})
        self.addCleanup(cleanup_process, connector)
        self.assertTrue(relay.connected.wait(5.0), f"relay never saw connection; listener={listener.output()!r}")
        self.assertIsNone(relay.error)
        listener.wait_raw(timeout=6.0)

        start = len(listener.buffer)
        listener.send(b"PS1='BINPROMPT_''TTY> '\n")
        listener.wait_for(PROMPT, start, timeout=10.0)
        nonce = secrets.token_hex(6).upper()
        lower_nonce = nonce.lower()

        def run_wait(cmd, marker, timeout=10.0):
            listener.read_available(0.02)
            start_at = len(listener.buffer)
            listener.send(cmd)
            match = listener.wait_for(marker, start_at, timeout=timeout)
            listener.wait_for(PROMPT, match.end(), timeout=timeout)
            return start_at

        # 1. PTY, TERM fallback, stderr, and initial window size propagation.
        marker_tty = f"END_TTY_{nonce}".encode()
        tty_cmd = (
            "printf 'ENV_%s|%s\\n' \"$TERM\" \"$BASH_VERSION\"; "
            "[ -t 0 ] && printf 'ISATTY_%s\\n' YES || printf 'ISATTY_%s\\n' NO; "
            "printf 'ERR_%s\\n' CHECK >&2; "
            "printf 'SIZE_%s\\n' \"$(stty size)\"; "
            f"printf 'END_%s\\n' TTY_{nonce}\n"
        ).encode()
        start_tty = run_wait(tty_cmd, marker_tty)
        seg = bytes(listener.buffer[start_tty:])
        self.assertIn(b"ENV_xterm-256color|", seg)
        self.assertIn(b"ISATTY_YES", seg)
        self.assertIn(b"ERR_CHECK", seg)
        self.assertIn(b"SIZE_37 111", seg, "local terminal size was not propagated to the remote PTY")

        # 2. Tab completion.
        tab_dir = tempfile.mkdtemp(prefix="socat-enc-bin-tab-")
        self.addCleanup(lambda: Path(tab_dir).exists() and __import__("shutil").rmtree(tab_dir, ignore_errors=True))
        tab_name = f"tabprobe_{lower_nonce}.dat"
        (Path(tab_dir) / tab_name).write_text("tab completion payload\n")
        cd_start = len(listener.buffer)
        listener.send(f"cd -- {shlex.quote(tab_dir)}\n".encode())
        listener.wait_for(PROMPT, cd_start, timeout=5.0)
        listener.read_available(0.02)
        tab_start = len(listener.buffer)
        listener.send(f"echo tabprobe_{lower_nonce[:6]}".encode() + b"\t\n")
        tab_match = listener.wait_for(tab_name.encode(), tab_start, timeout=5.0)
        listener.wait_for(PROMPT, tab_match.end(), timeout=5.0)
        self.assertIn(tab_name.encode(), bytes(listener.buffer[tab_start:]))

        # 3. Up-arrow history recall.
        hist_marker = f"HIST_ENTRY_{nonce}".encode()
        hist_start = run_wait(f"printf 'HIST_%s\\n' ENTRY_{nonce}\n".encode(), hist_marker)
        self.assertEqual(bytes(listener.buffer[hist_start:]).count(hist_marker), 1)
        listener.read_available(0.02)
        recall_start = len(listener.buffer)
        listener.send(b"\x1b[A")
        time.sleep(0.1)
        listener.send(b"\n")
        recall_match = listener.wait_for(hist_marker, recall_start, timeout=5.0)
        listener.wait_for(PROMPT, recall_match.end(), timeout=5.0)
        self.assertIn(hist_marker, bytes(listener.buffer[recall_start:]))

        # 4. Ctrl-C interrupts the remote job, not the TLS session.
        listener.read_available(0.02)
        sleep_start = len(listener.buffer)
        listener.send(b"sleep 60\n")
        listener.wait_for(b"sleep 60", sleep_start, timeout=5.0)
        time.sleep(0.3)
        self.assertIsNone(connector.poll(), "connector exited before Ctrl-C")
        self.assertIsNone(listener.proc.poll(), "listener exited before Ctrl-C")
        listener.send(b"\x03")
        listener.wait_for(PROMPT, sleep_start, timeout=5.0)
        self.assertIsNone(connector.poll(), "connector died on Ctrl-C")
        self.assertIsNone(listener.proc.poll(), "listener died on Ctrl-C")
        self.assertFalse(relay.done.is_set(), "relay closed after Ctrl-C")
        after_marker = f"AFTER_CTRL_{nonce}".encode()
        run_wait(f"printf 'AFTER_%s\\n' CTRL_{nonce}\n".encode(), after_marker)

        # 5. Job control.
        listener.read_available(0.02)
        jobs_start = len(listener.buffer)
        listener.send(b"sleep 30 &\n")
        listener.wait_for(PROMPT, jobs_start, timeout=5.0)
        listener.read_available(0.02)
        jobs_list_start = len(listener.buffer)
        listener.send(b"jobs\n")
        jobs_match = listener.wait_for(b"Running", jobs_list_start, timeout=5.0)
        listener.wait_for(PROMPT, jobs_match.end(), timeout=5.0)
        self.assertIn(b"sleep 30", bytes(listener.buffer[jobs_list_start:]))
        kill_start = len(listener.buffer)
        listener.send(b"kill %1\n")
        listener.wait_for(PROMPT, kill_start, timeout=5.0)

        # 6. Plaintext markers in transcript, zero in wire capture.
        input_canary = f"INPUT_WIRE_CANARY_{nonce}".encode()
        output_canary = f"OUTPUT_WIRE_CANARY_{nonce}".encode()
        canary_in_start = run_wait(b"true # " + input_canary + b"\n", input_canary)
        self.assertIn(input_canary, bytes(listener.buffer[canary_in_start:]))
        output_cmd = b"printf '%s%s\\n' OUTPUT_WIRE_CANARY_ " + nonce.encode() + b"\n"
        self.assertNotIn(output_canary, output_cmd)
        run_wait(output_cmd, output_canary)
        self.assertIn(output_canary, bytes(listener.buffer))

        # 7. Exit cleanly and collect evidence.
        listener.read_available(0.02)
        listener.send(b"exit\n")
        relay.wait_done(timeout=10.0)
        try:
            target_out, target_err = connector.communicate(timeout=10.0)
        except subprocess.TimeoutExpired:
            terminate_process(connector)
            target_out, target_err = connector.communicate(timeout=2.0)
            self.fail("connector did not exit after remote shell exit")
        listener_rc = listener.wait_exit(timeout=10.0)
        relay.close()

        target_log = target_err.decode("utf-8", "replace")
        self.assertEqual(connector.returncode, 0, f"connector failed rc={connector.returncode}: {target_log}")
        self.assertEqual(listener_rc, 0, f"listener failed rc={listener_rc}: {bytes(listener.buffer)!r}")
        tls_line = re.search(r"\[\*\] TLS: (.+)", target_log)
        self.assertIsNotNone(tls_line, f"missing TLS verbose line:\n{target_log}")

        c2s = bytes(relay.c2s)
        s2c = bytes(relay.s2c)
        self.assertGreater(len(c2s), 500)
        self.assertGreater(len(s2c), 500)
        c_records, c_complete = parse_tls_records(c2s)
        s_records, s_complete = parse_tls_records(s2c)
        self.assertTrue(c_complete, "client->listener capture ended inside a TLS record")
        self.assertTrue(s_complete, "listener->client capture ended inside a TLS record")
        self.assertGreaterEqual(len(c_records), 2)
        self.assertGreaterEqual(len(s_records), 2)
        self.assertEqual(c_records[0][0], 22, "first client record was not a TLS handshake")
        self.assertEqual(s_records[0][0], 22, "first server record was not a TLS handshake")
        self.assertTrue(any(r[0] == 23 for r in c_records), "no client application_data records")
        self.assertTrue(any(r[0] == 23 for r in s_records), "no server application_data records")

        markers = (
            input_canary,
            output_canary,
            b"ISATTY_YES",
            b"ERR_CHECK",
            b"HIST_ENTRY_" + nonce.encode(),
            b"SIZE_37 111",
        )
        for canary in markers:
            self.assertNotIn(canary, c2s, f"plaintext marker leaked client->listener: {canary!r}")
            self.assertNotIn(canary, s2c, f"plaintext marker leaked listener->client: {canary!r}")
        transcript = bytes(listener.buffer)
        self.assertIn(input_canary, transcript)
        self.assertIn(output_canary, transcript)

        artifact_dir = Path(os.environ.get("SOCAT_ENC_TEST_ARTIFACTS", ROOT / "test-artifacts"))
        artifact_dir.mkdir(parents=True, exist_ok=True)
        (artifact_dir / "binary-client-to-listener.tls").write_bytes(c2s)
        (artifact_dir / "binary-listener-to-client.tls").write_bytes(s2c)
        (artifact_dir / "binary-terminal-transcript.bin").write_bytes(transcript)
        (artifact_dir / "binary-connector.log").write_text(target_log)
        summary = {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "binary": str(BIN),
            "binary_version": subprocess.check_output([str(BIN), "version"], text=True).strip(),
            "one_liner_shape": listener.one_liner,
            "negotiated_tls": tls_line.group(1),
            "capture": {
                "connector_to_listener": {
                    "bytes": len(c2s),
                    "complete_tls_records": c_complete,
                    "records": record_type_counts(c_records),
                },
                "listener_to_connector": {
                    "bytes": len(s2c),
                    "complete_tls_records": s_complete,
                    "records": record_type_counts(s_records),
                },
            },
            "plaintext_markers_checked": [m.decode() for m in markers],
            "plaintext_markers_found_on_wire": [],
            "interactive_checks": {
                "pty_isatty": True,
                "stderr_merged_into_tty": True,
                "term_fallback_to_xterm_256color": True,
                "window_size_rows_37_cols_111": True,
                "tab_completion": True,
                "up_arrow_history": True,
                "ctrl_c_interrupts_remote_job_and_session_survives": True,
                "job_control_background_jobs": True,
            },
        }
        (artifact_dir / "binary-summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
