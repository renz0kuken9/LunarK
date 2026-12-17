package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

func runListen(args []string) (int, error) {
	fs := flag.NewFlagSet("listen", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	bind := fs.String("bind", "0.0.0.0", "bind address")
	port := fs.Int("port", 4444, "listen port")
	advertise := fs.String("advertise", "", "host/IP to advertise in the remote one-liner")
	binaryURL := fs.String("url", defaultBinaryURL, "binary download URL used in the remote one-liner")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	if fs.NArg() != 0 {
		return 2, fmt.Errorf("listen: unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if *port < 1 || *port > 65535 {
		return 2, errors.New("listen: port must be between 1 and 65535")
	}
	if *binaryURL == "" {
		return 2, errors.New("listen: --url must not be empty")
	}
	inFd := int(os.Stdin.Fd())
	if !term.IsTerminal(inFd) {
		return 2, errors.New("listen: stdin must be an interactive terminal")
	}

	token, err := newToken()
	if err != nil {
		return 1, err
	}

	listenAddr := net.JoinHostPort(*bind, strconv.Itoa(*port))
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return 1, fmt.Errorf("listen on %s: %w", listenAddr, err)
	}
	defer ln.Close()

	advert := chooseAdvertise(*advertise, *bind, ln.Addr())
	cert, fingerprint, err := generateServerCertificate(advert)
	if err != nil {
		return 1, err
	}
	hostPort := net.JoinHostPort(advert, strconv.Itoa(*port))

	fmt.Printf("[*] socat-enc %s listening on %s\n", version, ln.Addr())
	fmt.Printf("[*] TLS 1.2+ with exact certificate pinning and one-time token authentication\n")
	fmt.Printf("[*] Server certificate SHA-256: %s\n", fingerprint)
	fmt.Printf("[*] Remote one-liner (advertising %s):\n%s\n", advert, buildOneLiner(*binaryURL, hostPort, fingerprint, token))
	fmt.Printf("[*] Waiting for an authenticated connection...\n")

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: tls12CipherSuites,
	}
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			return 1, fmt.Errorf("accept: %w", err)
		}
		remote := rawConn.RemoteAddr().String()
		tlsConn := tls.Server(rawConn, tlsCfg)
		_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			fmt.Fprintf(os.Stderr, "[!] rejected %s: TLS handshake failed\n", remote)
			_ = tlsConn.Close()
			continue
		}
		if err := authenticateClient(tlsConn, token); err != nil {
			fmt.Fprintf(os.Stderr, "[!] rejected %s: %v\n", remote, err)
			_ = tlsConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.WriteString(tlsConn, "ERR authentication failed\n")
			_ = tlsConn.Close()
			time.Sleep(100 * time.Millisecond)
			continue
		}
		_ = tlsConn.SetDeadline(time.Time{})
		fmt.Fprintf(os.Stderr, "[+] authenticated %s; attaching session to local terminal\n", remote)
		sessionErr := serveTerminal(tlsConn)
		_ = tlsConn.Close()
		if sessionErr != nil {
			return 1, fmt.Errorf("session: %w", sessionErr)
		}
		fmt.Fprintf(os.Stderr, "[*] session closed\n")
		return 0, nil
	}
}

func serveTerminal(conn *tls.Conn) (retErr error) {
	inFd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(inFd)
	if err != nil {
		return fmt.Errorf("make local terminal raw: %w", err)
	}
	defer func() {
		if restoreErr := term.Restore(inFd, oldState); restoreErr != nil && retErr == nil {
			retErr = fmt.Errorf("restore local terminal: %w", restoreErr)
		}
	}()

	cols, rows, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || rows < 1 || cols < 1 {
		rows, cols = 24, 80
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "OK %d %d\n", rows, cols); err != nil {
		return fmt.Errorf("send terminal size: %w", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})

	// Make sure termination signals close the connection and let the deferred
	// terminal restore run. (In raw mode, Ctrl-C is forwarded as data instead.)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	defer signal.Stop(signals)
	go func() {
		if _, ok := <-signals; ok {
			_ = conn.Close()
		}
	}()

	go func() {
		_, _ = io.Copy(conn, os.Stdin)
		_ = conn.CloseWrite()
	}()

	_, copyErr := io.Copy(os.Stdout, conn)
	_ = conn.Close()
	if copyErr != nil && !errors.Is(copyErr, net.ErrClosed) && !errors.Is(copyErr, io.EOF) {
		return fmt.Errorf("network read: %w", copyErr)
	}
	return nil
}

func chooseAdvertise(flagValue, bind string, addr net.Addr) string {
	if v := strings.TrimSpace(flagValue); v != "" {
		return v
	}
	if bind != "" && bind != "0.0.0.0" && bind != "::" && bind != "[::]" {
		return bind
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || !ip.IsGlobalUnicast() {
					continue
				}
				if v4 := ip.To4(); v4 != nil {
					return v4.String()
				}
			}
		}
	}
	if tcpAddr, ok := addr.(*net.TCPAddr); ok && tcpAddr.IP != nil && !tcpAddr.IP.IsUnspecified() {
		return tcpAddr.IP.String()
	}
	return "127.0.0.1"
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func buildOneLiner(binaryURL, hostPort, fingerprint, token string) string {
	quotedURL := shellQuote(binaryURL)
	return fmt.Sprintf("(wget -qO /tmp/socat-enc %s || curl -fsSL %s -o /tmp/socat-enc) && chmod +x /tmp/socat-enc && /tmp/socat-enc connect %s --fingerprint %s --token %s",
		quotedURL, quotedURL, shellQuote(hostPort), fingerprint, token)
}
