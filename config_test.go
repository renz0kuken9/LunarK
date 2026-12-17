package main

import (
	"strings"
	"testing"
)

func TestEmbeddedCredentials(t *testing.T) {
	cert, fingerprint, err := loadEmbeddedListenerConfig()
	if err != nil {
		t.Fatalf("loadEmbeddedListenerConfig: %v", err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("embedded certificate has no leaf")
	}
	if fingerprint != embeddedFingerprint {
		t.Fatalf("fingerprint = %s, want %s", fingerprint, embeddedFingerprint)
	}
	if len(embeddedToken) != 43 {
		t.Fatalf("embeddedToken length = %d, want 43", len(embeddedToken))
	}
	for _, r := range embeddedToken {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '-' && r != '_' {
			t.Fatalf("embeddedToken contains unexpected character %q", r)
		}
	}
}

func TestNormalizeConnectTarget(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"10.0.3.4", "10.0.3.4:4444", false},
		{"10.0.3.4:5555", "10.0.3.4:5555", false},
		{"example.com", "example.com:4444", false},
		{"example.com:443", "example.com:443", false},
		{"::1", "[::1]:4444", false},
		{"[::1]", "[::1]:4444", false},
		{"[::1]:5555", "[::1]:5555", false},
		{"127.0.0.1:", "", true},
		{":4444", "", true},
		{"host:bad", "", true},
		{"host:70000", "", true},
		{"", "", true},
	}
	for _, tt := range tests {
		got, err := normalizeConnectTarget(tt.in)
		if tt.wantErr {
			if err == nil {
				t.Errorf("normalizeConnectTarget(%q) = %q, want error", tt.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("normalizeConnectTarget(%q) error: %v", tt.in, err)
			continue
		}
		if got != tt.want {
			t.Errorf("normalizeConnectTarget(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestMinimalOneLiner(t *testing.T) {
	target := formatRemoteTarget("10.0.3.4", 4444)
	if target != "10.0.3.4" {
		t.Fatalf("formatRemoteTarget default port = %q, want 10.0.3.4", target)
	}
	if got := formatRemoteTarget("10.0.3.4", 5555); got != "10.0.3.4:5555" {
		t.Fatalf("formatRemoteTarget non-default port = %q", got)
	}
	if got := formatRemoteTarget("::1", 4444); got != "[::1]:4444" {
		t.Fatalf("formatRemoteTarget ipv6 = %q", got)
	}
	line := buildOneLiner("https://example.test/socat-enc", target)
	if !strings.Contains(line, "/tmp/socat-enc 10.0.3.4") {
		t.Fatalf("one-liner does not invoke minimal target: %s", line)
	}
	for _, banned := range []string{"--fingerprint", "--token", "--shell", " connect "} {
		if strings.Contains(line, banned) {
			t.Fatalf("one-liner should not contain %q: %s", banned, line)
		}
	}
}
