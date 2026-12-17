package main

import (
	"fmt"
	"os"
	"strings"
)

const version = "1.0.0"

// defaultBinaryURL can be overridden at build time with:
//
//	-ldflags "-X main.defaultBinaryURL=https://..."
var defaultBinaryURL = "https://github.com/renz0kuken9/socat-enc/releases/latest/download/socat-enc-linux-amd64"

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "socat-enc: %v\n", err)
	}
	os.Exit(code)
}

func run(args []string) (int, error) {
	if len(args) == 0 {
		return runListen(nil)
	}
	switch args[0] {
	case "listen":
		return runListen(args[1:])
	case "connect":
		return runConnect(args[1:])
	case "version", "--version", "-version":
		fmt.Printf("socat-enc %s\n", version)
		return 0, nil
	case "help", "--help", "-h":
		printUsage()
		return 0, nil
	}
	if strings.HasPrefix(args[0], "-") {
		return runListen(args)
	}
	return 2, fmt.Errorf("unknown command %q (try 'socat-enc help')", args[0])
}

func printUsage() {
	fmt.Fprintf(os.Stdout, `socat-enc %s - encrypted interactive TTY listener and connector

Usage:
  socat-enc [listen] [flags]          Start the encrypted listener (default)
  socat-enc connect HOST:PORT --fingerprint HEX --token TOKEN [flags]
  socat-enc version
  socat-enc help

Listen flags:
  --bind ADDR        Bind address (default "0.0.0.0")
  --port PORT        Listen port (default 4444)
  --advertise HOST   Host/address to put in the generated remote one-liner
  --url URL          Binary download URL used in the one-liner
                     (default %s)

Connect flags:
  --fingerprint HEX  SHA-256 fingerprint of the listener's TLS certificate
  --token TOKEN      One-time authentication token from the listener
  --shell PATH       Shell to launch in the remote PTY (default "bash")
  --verbose          Print negotiated TLS version and cipher to stderr

The listener creates an ephemeral TLS certificate and a one-time token on
every run and prints a ready-to-paste, ropnop-style remote one-liner.
`, version, defaultBinaryURL)
}
