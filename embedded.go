package main

import (
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
)

//go:embed embedded/server.crt
var embeddedCertPEM []byte

//go:embed embedded/server.key
var embeddedKeyPEM []byte

func loadEmbeddedListenerConfig() (tls.Certificate, string, error) {
	cert, err := tls.X509KeyPair(embeddedCertPEM, embeddedKeyPEM)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("load embedded TLS key pair: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, "", errors.New("embedded TLS certificate has no leaf")
	}
	sum := sha256.Sum256(cert.Certificate[0])
	fingerprint := hex.EncodeToString(sum[:])
	if fingerprint != embeddedFingerprint {
		return tls.Certificate{}, "", fmt.Errorf("embedded certificate fingerprint mismatch: cert=%s constant=%s", fingerprint, embeddedFingerprint)
	}
	return cert, fingerprint, nil
}
