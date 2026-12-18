package main

import (
	"fmt"
	"os"
	"strings"
)

const version = "1.1.1"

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
	return runConnect(args)
}

func printUsage() {
	fmt.Fprintf(os.Stdout, `socat-enc %s - encrypted interactive TTY listener and connector

Usage:
  socat-enc [listen] [flags]            Start the encrypted listener (default)
  socat-enc HOST[:PORT] [flags]        Connect using the embedded pin/token
  socat-enc connect HOST[:PORT] [flags] Explicit connect form
  socat-enc version
  socat-enc help

Listen flags:
  --bind ADDR        Bind address (default "0.0.0.0")
  --port PORT        Listen port (default 4444)
  --advertise HOST   Host/address to put in the generated remote one-liner
  --url URL          Binary download URL used in the one-liner
                     (default %s)

Connect flags:
  --fingerprint HEX  Optional override of the embedded certificate pin
  --token TOKEN      Optional override of the embedded token
  --shell PATH       Shell to launch in the remote PTY (default: auto-detect
                     bash, then sh/ash/dash/zsh, including /bin and /usr/bin)
  --verbose          Print negotiated TLS version and cipher to stderr

Default connect port: 4444. The listener uses a fixed embedded TLS
certificate/fingerprint and token, and prints a minimal remote one-liner with
no credential or address flags; only HOST[:PORT] is needed remotely.
`, version, defaultBinaryURL)
}
