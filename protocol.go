package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	authPrefix  = "AUTH1 "
	maxAuthLine = 256
)

// Explicit strong AEAD suites for TLS 1.2. TLS 1.3 cipher suites are not
// configurable in Go and use the standard library's strong defaults.
var tls12CipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
}

// readLineRaw reads through a newline one byte at a time. This deliberately
// avoids buffering any bytes past the line so the connection can be handed
// straight to the raw PTY bridge afterwards.
func readLineRaw(conn net.Conn, limit int) (string, error) {
	var buf []byte
	var one [1]byte
	for {
		n, err := conn.Read(one[:])
		if n == 1 {
			if one[0] == '\n' {
				if len(buf) > 0 && buf[len(buf)-1] == '\r' {
					buf = buf[:len(buf)-1]
				}
				return string(buf), nil
			}
			if len(buf) >= limit {
				return "", errors.New("line too long")
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", io.ErrUnexpectedEOF
			}
			return "", err
		}
	}
}

func authenticateClient(conn net.Conn, expectedToken string) error {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := readLineRaw(conn, maxAuthLine)
	if err != nil {
		return fmt.Errorf("reading authentication line: %w", err)
	}
	if !strings.HasPrefix(line, authPrefix) {
		return errors.New("bad authentication format")
	}
	supplied := strings.TrimPrefix(line, authPrefix)
	if subtle.ConstantTimeCompare([]byte(supplied), []byte(expectedToken)) != 1 {
		return errors.New("invalid token")
	}
	_ = conn.SetReadDeadline(time.Time{})
	return nil
}

func authenticateToListener(conn *tls.Conn, token string) (rows, cols int, err error) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})

	if _, err := io.WriteString(conn, authPrefix+token+"\n"); err != nil {
		return 0, 0, fmt.Errorf("send authentication: %w", err)
	}
	line, err := readLineRaw(conn, 128)
	if err != nil {
		return 0, 0, fmt.Errorf("read authentication response: %w", err)
	}
	if strings.HasPrefix(line, "ERR") {
		return 0, 0, errors.New("listener rejected authentication (check the token)")
	}
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[0] != "OK" {
		return 0, 0, errors.New("unexpected authentication response from listener")
	}
	rows, err = strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, errors.New("listener sent an invalid terminal size")
	}
	cols, err = strconv.Atoi(fields[2])
	if err != nil || rows < 1 || rows > 65535 || cols < 1 || cols > 65535 {
		return 0, 0, errors.New("listener sent an invalid terminal size")
	}
	return rows, cols, nil
}

func parseFingerprint(s string) ([]byte, error) {
	cleaned := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
	fp, err := hex.DecodeString(cleaned)
	if err != nil || len(fp) != sha256.Size {
		return nil, errors.New("fingerprint must be the 64-character SHA-256 hex digest of the listener certificate")
	}
	return fp, nil
}

func makeClientTLSConfig(expectedFP []byte) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		CipherSuites: tls12CipherSuites,
		// Standard chain/hostname verification is replaced by an exact
		// SHA-256 pin of the listener's embedded leaf certificate.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("listener presented no certificate")
			}
			actual := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(actual[:], expectedFP) != 1 {
				return fmt.Errorf("server certificate fingerprint mismatch: got %x", actual)
			}
			return nil
		},
	}
}
