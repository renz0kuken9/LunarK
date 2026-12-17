#!/usr/bin/env python3
"""End-to-end tests for the encrypted socat method-2 setup.

The main test runs the real listener and connector scripts in separate PTYs,
puts a recording TCP relay between them, and verifies:
  * a fully interactive bash PTY (isatty, stderr, tab completion, history, Ctrl-C)
  * the captured TCP bytes are TLS records, not plaintext shell I/O
  * both sides authenticate each other's certificates
"""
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
import stat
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
GEN_CERTS = ROOT / "scripts" / "gen-certs.sh"
LISTEN_SCRIPT = ROOT / "scripts" / "listen-encrypted.sh"
CONNECT_SCRIPT = ROOT / "scripts" / "connect-reverse-encrypted.sh"
PROMPT = b"SOCATENC_PROMPT> "
SOCAT = os.environ.get("SOCAT_BIN", "socat")
SCRIPT_ENV_KEYS = (
    "CERT_DIR",
    "PORT",
    "BIND",
    "EXPECTED_CLIENT_CN",
    "MIN_TLS",
    "CIPHERS",
    "LISTENER_HOST",
    "REMOTE_TERM",
    "SHELL_BIN",
    "SOCAT_VERBOSE",
)


def base_env(extra=None):
    env = os.environ.copy()
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    for key in SCRIPT_ENV_KEYS:
        env.pop(key, None)
    if extra:
        env.update({k: str(v) for k, v in extra.items()})
    return env


def generate_certs(cert_dir, host="127.0.0.1", client="socat-client"):
    proc = subprocess.run(
        [str(GEN_CERTS), str(cert_dir), host, client],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30.0,
        env=base_env(),
    )
    if proc.returncode != 0:
        raise AssertionError(f"gen-certs.sh failed rc={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return proc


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


def wait_for_port(port, proc=None, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            out, err = proc.communicate(timeout=1.0)
            raise AssertionError(f"process exited before listening rc={proc.returncode}: out={out!r} err={err!r}")
        if port_is_listening(port):
            return
        time.sleep(0.02)
    raise AssertionError(f"port {port} did not start listening")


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
    """The real listener script running under a PTY as its local terminal."""

    def __init__(self, cert_dir, port, bind="127.0.0.1", expected_client_cn=None, extra_env=None):
        self.port = port
        self.master_fd, slave_fd = pty.openpty()
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        env = base_env({
            "CERT_DIR": str(cert_dir),
            "PORT": str(port),
            "BIND": bind,
            "TERM": "xterm-256color",
        })
        if expected_client_cn is not None:
            env["EXPECTED_CLIENT_CN"] = expected_client_cn
        if extra_env:
            env.update({k: str(v) for k, v in extra_env.items()})

        def setup_ctty():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        try:
            self.proc = subprocess.Popen(
                [str(LISTEN_SCRIPT)],
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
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
            raise AssertionError(f"could not write to listener PTY: {exc}; output tail={bytes(self.buffer[-2000:])!r}") from exc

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
                data = bytes(self.buffer)
                tail = data[max(0, start - 200):][-3000:]
                raise AssertionError(f"timed out waiting for {pattern!r}; rc={self.proc.poll()} tail={tail!r}")
            self.read_available(min(remaining, 0.2))

    def wait_listening(self, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.read_available(0.01)
            if self.proc.poll() is not None:
                self.read_available(0.1)
                raise AssertionError(f"listener exited before listening rc={self.proc.returncode}: {bytes(self.buffer)!r}")
            if port_is_listening(self.port):
                return
            time.sleep(0.02)
        raise AssertionError(f"listener did not listen on {self.port}; output={bytes(self.buffer)!r}")

    def wait_exit(self, timeout=8.0):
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
        if self.master_fd is not None:
            try:
                os.close(self.master_fd)
            except OSError:
                pass
            self.master_fd = None


class RecordingRelay:
    """Plain TCP relay that records the bytes each direction without altering them."""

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


def start_target(port, cert_dir, host="127.0.0.1", extra_env=None):
    env = base_env({
        "LISTENER_HOST": host,
        "PORT": str(port),
        "CERT_DIR": str(cert_dir),
        "TERM": "xterm-256color",
    })
    if extra_env:
        env.update({k: str(v) for k, v in extra_env.items()})
    return subprocess.Popen(
        [str(CONNECT_SCRIPT), host, str(port)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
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


class EncryptedSocatTests(unittest.TestCase):
    maxDiff = None

    def test_encrypted_interactive_pty_and_no_plaintext_on_wire(self):
        with tempfile.TemporaryDirectory(prefix="socat-enc-main-") as td:
            tmp = Path(td)
            cert_dir = tmp / "certs"
            generate_certs(cert_dir)

            for key_name in ("ca.key", "server.key", "client.key"):
                mode = stat.S_IMODE((cert_dir / key_name).stat().st_mode)
                self.assertEqual(mode, 0o600, f"{key_name} permissions were {oct(mode)}")
            san = subprocess.check_output(
                ["openssl", "x509", "-in", str(cert_dir / "server.crt"), "-noout", "-ext", "subjectAltName"],
                text=True,
            )
            self.assertIn("IP Address:127.0.0.1", san)

            server_port = reserve_port()
            listener = ListenerProc(cert_dir, server_port)
            self.addCleanup(listener.stop)
            listener.wait_listening()

            relay = RecordingRelay(server_port)
            self.addCleanup(relay.close)
            target = start_target(relay.port, cert_dir, extra_env={"SOCAT_VERBOSE": "1"})
            self.addCleanup(cleanup_process, target)

            self.assertTrue(relay.connected.wait(5.0), f"relay never saw a connection; listener={listener.output()!r}")
            self.assertIsNone(relay.error)

            # Use a deterministic prompt. The echoed assignment has a quote break
            # between SOCATENC_ and PROMPT>, so terminal echo cannot satisfy the
            # prompt match before bash has actually evaluated PS1.
            start = len(listener.buffer)
            listener.send(b"PS1='SOCATENC_''PROMPT> '\n")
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

            # 1. PTY, TERM, interactive bash, stderr and tty device.
            marker_tty = f"END_TTY_{nonce}".encode()
            tty_cmd = (
                "printf 'ENV_%s|%s\\n' \"$TERM\" \"$BASH_VERSION\"; "
                "[ -t 0 ] && printf 'ISATTY_%s\\n' YES || printf 'ISATTY_%s\\n' NO; "
                "printf 'ERR_%s\\n' CHECK >&2; "
                "printf 'TTYDEV_%s\\n' \"$(tty)\"; "
                f"printf 'END_%s\\n' TTY_{nonce}\n"
            ).encode()
            start_tty = run_wait(tty_cmd, marker_tty)
            seg = bytes(listener.buffer[start_tty:])
            self.assertIn(b"ENV_xterm-256color|", seg)
            self.assertIn(b"ISATTY_YES", seg)
            self.assertIn(b"ERR_CHECK", seg)
            self.assertRegex(seg, rb"TTYDEV_/dev/pts/\d+")

            # 2. Readline tab completion."
            tab_dir = tmp / "tab-dir"
            tab_dir.mkdir()
            tab_name = f"tabprobe_{lower_nonce}.dat"
            (tab_dir / tab_name).write_text("tab completion payload\n")
            cd_start = len(listener.buffer)
            listener.send(f"cd -- {shlex.quote(str(tab_dir))}\n".encode())
            listener.wait_for(PROMPT, cd_start, timeout=5.0)
            listener.read_available(0.02)
            tab_start = len(listener.buffer)
            listener.send(f"echo tabprobe_{lower_nonce[:6]}".encode() + b"\t\n")
            tab_match = listener.wait_for(tab_name.encode(), tab_start, timeout=5.0)
            listener.wait_for(PROMPT, tab_match.end(), timeout=5.0)
            self.assertIn(tab_name.encode(), bytes(listener.buffer[tab_start:]))

            # 3. Up-arrow history recall re-executes the previous command.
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

            # 4. Ctrl-C interrupts the remote foreground job, not socat.
            listener.read_available(0.02)
            sleep_start = len(listener.buffer)
            listener.send(b"sleep 60\n")
            listener.wait_for(b"sleep 60", sleep_start, timeout=5.0)
            time.sleep(0.3)
            self.assertIsNone(listener.proc.poll(), "listener exited before Ctrl-C")
            listener.send(b"\x03")
            listener.wait_for(PROMPT, sleep_start, timeout=5.0)
            self.assertIsNone(target.poll(), "target socat died on Ctrl-C")
            self.assertIsNone(listener.proc.poll(), "listener socat died on Ctrl-C")
            self.assertFalse(relay.done.is_set(), "relay closed after Ctrl-C")
            after_marker = f"AFTER_CTRL_{nonce}".encode()
            run_wait(f"printf 'AFTER_%s\\n' CTRL_{nonce}\n".encode(), after_marker)

            # 4b. Job control: a background job is visible to bash's jobs builtin.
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

            # 5. Canaries that must exist in the terminal transcript but never in
            # the captured TCP stream.
            input_canary = f"INPUT_WIRE_CANARY_{nonce}".encode()
            output_canary = f"OUTPUT_WIRE_CANARY_{nonce}".encode()
            canary_in_start = run_wait(b"true # " + input_canary + b"\n", input_canary)
            self.assertIn(input_canary, bytes(listener.buffer[canary_in_start:]))
            output_cmd = b"printf '%s%s\\n' OUTPUT_WIRE_CANARY_ " + nonce.encode() + b"\n"
            self.assertNotIn(output_canary, output_cmd)
            run_wait(output_cmd, output_canary)
            self.assertIn(output_canary, bytes(listener.buffer))

            # 6. Exit cleanly and collect both sides.
            listener.read_available(0.02)
            listener.send(b"exit\n")
            relay.wait_done(timeout=10.0)
            try:
                target_out, target_err = target.communicate(timeout=10.0)
            except subprocess.TimeoutExpired:
                terminate_process(target)
                target_out, target_err = target.communicate(timeout=2.0)
                self.fail("target connector did not exit after the remote shell exited")
            listener_rc = listener.wait_exit(timeout=10.0)
            relay.close()

            target_log = target_err.decode("utf-8", "replace")
            self.assertEqual(target.returncode, 0, f"target failed rc={target.returncode}: {target_log}")
            self.assertEqual(listener_rc, 0, f"listener failed rc={listener_rc}: {bytes(listener.buffer)!r}")
            proto_match = re.search(r"SSL proto version used: (TLSv[0-9.]+)", target_log)
            cipher_match = re.search(r"SSL connection using ([A-Za-z0-9_-]+)", target_log)
            self.assertIsNotNone(proto_match, f"no TLS protocol in target log:\n{target_log}")
            self.assertIsNotNone(cipher_match, f"no TLS cipher in target log:\n{target_log}")
            self.assertIn("trusting certificate", target_log)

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
            )
            for canary in markers:
                self.assertNotIn(canary, c2s, f"plaintext marker leaked client->listener: {canary!r}")
                self.assertNotIn(canary, s2c, f"plaintext marker leaked listener->client: {canary!r}")

            transcript = bytes(listener.buffer)
            self.assertIn(input_canary, transcript)
            self.assertIn(output_canary, transcript)

            artifact_dir = Path(os.environ.get("SOCAT_ENC_TEST_ARTIFACTS", ROOT / "test-artifacts"))
            artifact_dir.mkdir(parents=True, exist_ok=True)
            (artifact_dir / "client-to-listener.tls").write_bytes(c2s)
            (artifact_dir / "listener-to-client.tls").write_bytes(s2c)
            (artifact_dir / "terminal-transcript.bin").write_bytes(transcript)
            (artifact_dir / "target-socat.log").write_text(target_log)
            summary = {
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "negotiated_protocol": proto_match.group(1),
                "negotiated_cipher": cipher_match.group(1),
                "certificate_verification": "mutual TLS; server verified client cert against CA and checked client CN; client verified server cert against CA and host 127.0.0.1",
                "capture": {
                    "client_to_listener": {
                        "bytes": len(c2s),
                        "complete_tls_records": c_complete,
                        "records": record_type_counts(c_records),
                    },
                    "listener_to_client": {
                        "bytes": len(s2c),
                        "complete_tls_records": s_complete,
                        "records": record_type_counts(s_records),
                    },
                },
                "plaintext_markers_checked": [m.decode() for m in markers],
                "plaintext_markers_found_on_wire": [],
                "interactive_checks": {
                    "pty_isatty": True,
                    "remote_term": "xterm-256color",
                    "stderr_merged_into_tty": True,
                    "tab_completion": True,
                    "up_arrow_history": True,
                    "ctrl_c_interrupts_remote_job_and_session_survives": True,
                    "job_control_background_jobs": True,
                },
            }
            (artifact_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")

    def test_plaintext_client_cannot_use_tls_listener(self):
        with tempfile.TemporaryDirectory(prefix="socat-enc-plain-") as td:
            cert_dir = Path(td) / "certs"
            generate_certs(cert_dir)
            port = reserve_port()
            listener = ListenerProc(cert_dir, port)
            self.addCleanup(listener.stop)
            listener.wait_listening()

            payload = b"echo PLAINTEXT_CLIENT_SHOULD_NOT_EXEC\n"
            client = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            client.settimeout(2.0)
            received = b""
            try:
                client.sendall(payload)
                try:
                    client.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                while True:
                    try:
                        chunk = client.recv(4096)
                    except (socket.timeout, ConnectionResetError, BrokenPipeError):
                        break
                    if not chunk:
                        break
                    received += chunk
            finally:
                client.close()

            listener_rc = listener.wait_exit(timeout=8.0)
            self.assertNotEqual(listener_rc, 0, "TLS listener accepted a plaintext handshake")
            self.assertNotIn(b"PLAINTEXT_CLIENT_SHOULD_NOT_EXEC", received)
            self.assertNotIn(b"PLAINTEXT_CLIENT_SHOULD_NOT_EXEC", listener.output())

    def test_untrusted_server_certificate_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="socat-enc-badserver-") as td:
            tmp = Path(td)
            real = tmp / "real"
            rogue = tmp / "rogue"
            generate_certs(real)
            generate_certs(rogue)
            port = reserve_port()
            fake_addr = (
                f"OPENSSL-LISTEN:{port},bind=127.0.0.1,reuseaddr,cert={rogue}/server.crt,"
                f"key={rogue}/server.key,verify=0,min-version=TLS1.2"
            )
            fake = subprocess.Popen(
                [SOCAT, fake_addr, "-"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            self.addCleanup(cleanup_process, fake)
            wait_for_port(port, fake)

            real_addr = (
                f"OPENSSL:127.0.0.1:{port},cert={real}/client.crt,key={real}/client.key,"
                f"cafile={real}/ca.crt,verify=1,min-version=TLS1.2"
            )
            payload = b"CLIENT_SHOULD_NOT_SEND_AFTER_BAD_SERVER_CERT\n"
            proc = subprocess.run(
                [SOCAT, real_addr, "-"],
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10.0,
            )
            try:
                fake_out, fake_err = fake.communicate(timeout=5.0)
            except subprocess.TimeoutExpired:
                terminate_process(fake)
                fake_out, fake_err = fake.communicate(timeout=2.0)
                self.fail("fake server did not exit after rejected handshake")
            self.assertNotEqual(proc.returncode, 0, "client accepted a server cert from an untrusted CA")
            self.assertNotIn(payload.strip(), fake_out, "client sent application data to untrusted server")
            self.assertEqual(fake_out, b"")

    def test_server_name_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="socat-enc-badname-") as td:
            cert_dir = Path(td) / "certs"
            generate_certs(cert_dir, host="127.0.0.1", client="socat-client")
            port = reserve_port()
            listener = ListenerProc(cert_dir, port, bind="0.0.0.0")
            self.addCleanup(listener.stop)
            listener.wait_listening()

            addr = (
                f"OPENSSL:127.0.0.2:{port},cert={cert_dir}/client.crt,key={cert_dir}/client.key,"
                f"cafile={cert_dir}/ca.crt,verify=1,min-version=TLS1.2"
            )
            proc = subprocess.run(
                [SOCAT, addr, "exec:echo NAME_MISMATCH_BYPASSED,pty"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10.0,
            )
            listener.wait_exit(timeout=8.0)
            self.assertNotEqual(proc.returncode, 0, "client accepted a cert for 127.0.0.1 when connecting to 127.0.0.2")
            client_log = proc.stderr.decode("utf-8", "replace").lower()
            self.assertRegex(client_log, r"does not match|mismatch|not match", f"unexpected client error: {client_log}")
            self.assertNotIn(b"NAME_MISMATCH_BYPASSED", listener.output())

    def test_untrusted_client_certificate_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="socat-enc-badclient-") as td:
            tmp = Path(td)
            real = tmp / "real"
            rogue = tmp / "rogue"
            generate_certs(real)
            generate_certs(rogue)
            port = reserve_port()
            listener = ListenerProc(real, port)
            self.addCleanup(listener.stop)
            listener.wait_listening()

            rogue_addr = (
                f"OPENSSL:127.0.0.1:{port},cert={rogue}/client.crt,key={rogue}/client.key,"
                f"cafile={real}/ca.crt,verify=1,min-version=TLS1.2"
            )
            proc = subprocess.run(
                [SOCAT, rogue_addr, "exec:echo UNAUTH_CLIENT_EXECUTED,pty"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10.0,
            )
            listener_rc = listener.wait_exit(timeout=8.0)
            self.assertNotIn(b"UNAUTH_CLIENT_EXECUTED", listener.output())
            self.assertNotEqual(proc.returncode, 0, "untrusted client cert was accepted")
            self.assertNotEqual(listener_rc, 0, "listener should fail the handshake for an untrusted client cert")


if __name__ == "__main__":
    unittest.main(verbosity=2)
