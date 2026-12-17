package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/creack/pty"
)

type connectOptions struct {
	hostPort    string
	fingerprint string
	token       string
	shell       string
	verbose     bool
}

func parseConnectArgs(args []string) (connectOptions, bool, error) {
	opts := connectOptions{shell: "bash"}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--help" || arg == "-h":
			return opts, true, nil
		case arg == "--verbose" || arg == "-v":
			opts.verbose = true
		case arg == "--fingerprint" || arg == "-fingerprint":
			i++
			if i >= len(args) {
				return opts, false, errors.New("missing value for --fingerprint")
			}
			opts.fingerprint = args[i]
		case strings.HasPrefix(arg, "--fingerprint="):
			opts.fingerprint = strings.TrimPrefix(arg, "--fingerprint=")
		case arg == "--token" || arg == "-token":
			i++
			if i >= len(args) {
				return opts, false, errors.New("missing value for --token")
			}
			opts.token = args[i]
		case strings.HasPrefix(arg, "--token="):
			opts.token = strings.TrimPrefix(arg, "--token=")
		case arg == "--shell" || arg == "-shell":
			i++
			if i >= len(args) {
				return opts, false, errors.New("missing value for --shell")
			}
			opts.shell = args[i]
		case strings.HasPrefix(arg, "--shell="):
			opts.shell = strings.TrimPrefix(arg, "--shell=")
		case strings.HasPrefix(arg, "-"):
			return opts, false, fmt.Errorf("unknown connect option %q", arg)
		default:
			if opts.hostPort != "" {
				return opts, false, errors.New("connect accepts exactly one HOST[:PORT] address")
			}
			opts.hostPort = arg
		}
	}
	return opts, false, nil
}

func runConnect(args []string) (int, error) {
	opts, help, err := parseConnectArgs(args)
	if err != nil {
		return 2, err
	}
	if help {
		fmt.Fprintln(os.Stdout, "Usage: socat-enc HOST[:PORT] [--shell bash] [--verbose]")
		fmt.Fprintln(os.Stdout, "   or: socat-enc connect HOST[:PORT] [--fingerprint HEX] [--token TOKEN] [--shell bash] [--verbose]")
		fmt.Fprintln(os.Stdout, "The embedded certificate fingerprint and token are used automatically; --fingerprint and --token override them.")
		return 0, nil
	}
	if opts.hostPort == "" {
		return 2, errors.New("connect: missing HOST[:PORT]")
	}
	if opts.shell == "" {
		opts.shell = "bash"
	}
	hostPort, err := normalizeConnectTarget(opts.hostPort)
	if err != nil {
		return 2, fmt.Errorf("connect: %w", err)
	}
	fingerprintValue := opts.fingerprint
	if fingerprintValue == "" {
		fingerprintValue = embeddedFingerprint
	}
	expectedFP, err := parseFingerprint(fingerprintValue)
	if err != nil {
		return 2, fmt.Errorf("connect: %w", err)
	}
	token := opts.token
	if token == "" {
		token = embeddedToken
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return 2, errors.New("connect: token contains invalid whitespace")
	}

	dialer := &net.Dialer{Timeout: 15 * time.Second}
	rawConn, err := dialer.Dial("tcp", hostPort)
	if err != nil {
		return 1, fmt.Errorf("connect to %s: %w", hostPort, err)
	}
	defer rawConn.Close()

	tlsConn := tls.Client(rawConn, makeClientTLSConfig(expectedFP))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	err = tlsConn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		return 1, fmt.Errorf("TLS handshake with %s failed: %w", hostPort, err)
	}
	state := tlsConn.ConnectionState()
	if opts.verbose {
		fmt.Fprintf(os.Stderr, "[*] TLS: %s %s\n", tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite))
	}

	rows, cols, err := authenticateToListener(tlsConn, token)
	if err != nil {
		return 1, err
	}
	if opts.verbose {
		fmt.Fprintf(os.Stderr, "[*] authenticated; starting %s -li in a %dx%d PTY\n", opts.shell, cols, rows)
	}
	code, err := runRemoteShell(tlsConn, opts.shell, rows, cols)
	_ = tlsConn.Close()
	return code, err
}

func normalizeConnectTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty address")
	}
	host := raw
	port := "4444"
	if h, p, err := net.SplitHostPort(raw); err == nil {
		host = h
		port = p
	} else if strings.Contains(raw, ":") && !strings.Contains(raw, "::") {
		return "", fmt.Errorf("invalid address %q (use HOST or HOST:PORT)", raw)
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	if host == "" {
		return "", fmt.Errorf("invalid address %q: missing host", raw)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", fmt.Errorf("invalid port in address %q", raw)
	}
	return net.JoinHostPort(host, port), nil
}

func runRemoteShell(conn *tls.Conn, shell string, rows, cols int) (int, error) {
	cmd := exec.Command(shell, "-li")
	cmd.Env = shellEnv()
	if rows <= 0 {
		rows = 24
	}
	if cols <= 0 {
		cols = 80
	}
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)})
	if err != nil {
		return 1, fmt.Errorf("start %s -li in a PTY: %w", shell, err)
	}
	defer ptmx.Close()

	// If the listener goes away, hang up the shell by closing the master side.
	go func() {
		_, _ = io.Copy(ptmx, conn)
		_ = ptmx.Close()
	}()

	// Shell output -> TLS. On normal shell exit, Linux PTY reads end with EIO.
	_, _ = io.Copy(conn, ptmx)
	_ = conn.CloseWrite()
	waitErr := waitForShell(cmd, 2*time.Second)
	_ = conn.Close()
	_ = ptmx.Close()

	if waitErr == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		if code := exitErr.ExitCode(); code >= 0 {
			return code, nil
		}
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return 1, nil
	}
	return 1, fmt.Errorf("wait for shell: %w", waitErr)
}

func waitForShell(cmd *exec.Cmd, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return <-done
	}
}

func shellEnv() []string {
	env := os.Environ()
	termValue := os.Getenv("TERM")
	if termValue == "" || termValue == "dumb" {
		termValue = "xterm-256color"
	}
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "TERM=") {
			if !replaced {
				out = append(out, "TERM="+termValue)
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, "TERM="+termValue)
	}
	return out
}
