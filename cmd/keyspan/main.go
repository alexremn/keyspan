// SPDX-License-Identifier: Apache-2.0

// Command keyspan is a secret blast-radius graph CLI.
package main

import (
	"fmt"
	"io"
	"log"
	"os"

	"github.com/alexremn/keyspan/internal/render"
)

// version is overridden at build time via -ldflags.
var version = "dev"

func main() {
	os.Exit(run())
}

func run() int {
	stderr := messageWriter{os.Stderr}
	log.SetOutput(stderr)
	root := newRootCmd()
	root.SetErr(stderr)
	if err := executeRoot(root); err != nil {
		fmt.Fprintln(stderr, "keyspan:", err)
		return exitCodeFor(err)
	}
	return exitOK
}

// messageWriter breaks up runner commands in warnings, errors and log lines. It
// needs each message whole in one Write, as fmt, log and cobra send it.
type messageWriter struct{ w io.Writer }

func (m messageWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(m.w, render.EscapeCommands(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}
