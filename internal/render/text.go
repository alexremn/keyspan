// SPDX-License-Identifier: Apache-2.0

package render

import (
	"strconv"
	"strings"

	"github.com/alexremn/keyspan/internal/graph"
)

// Surface is where a node was found: its surface, or for a finding's secret,
// which has none, the tool that reported it.
func Surface(n graph.Node) string {
	if s := n.Attrs["surface"]; s != "" {
		return s
	}
	return n.Attrs["source"]
}

// ScopeText says where a node lives: its surface, then repo/namespace,
// repo/environment or repo/module, skipping empty parts, each through DisplayText so it is safe in a column.
func ScopeText(n graph.Node) string { return scopeText(n, DisplayText) }

// scopeText is ScopeText with each part passed through esc.
func scopeText(n graph.Node, esc func(string) string) string {
	var parts, place []string
	if s := Surface(n); s != "" {
		parts = append(parts, esc(s))
	}
	for _, p := range []string{n.Attrs["repo"], n.Attrs["module"], n.Attrs["namespace"], n.Attrs["environment"]} {
		if p != "" {
			place = append(place, esc(p))
		}
	}
	if len(place) > 0 {
		parts = append(parts, strings.Join(place, "/"))
	}
	return strings.Join(parts, " ")
}

// DisplayText returns s as written when it holds only printable ASCII other
// than space and no runner command, else quoted, so a value from a scanned file
// cannot send control characters to the terminal, blur the columns or command
// the runner.
func DisplayText(s string) string {
	if strings.Contains(s, commandPrefix) {
		return EscapeCommands(strconv.Quote(s))
	}
	for _, r := range s {
		if r <= ' ' || r > '~' {
			return strconv.Quote(s)
		}
	}
	return s
}

// escapeText returns s as written when it holds only printable ASCII
// (spaces included), else with control characters, DEL, non-ASCII and invalid
// UTF-8 escaped, so scanned text cannot drive the terminal. Runner commands are
// broken up in both.
func escapeText(s string) string {
	plain := true
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			plain = false
			break
		}
	}
	if plain {
		return EscapeCommands(s)
	}
	q := strconv.QuoteToASCII(s)
	return EscapeCommands(q[1 : len(q)-1])
}

// lineStart is escapeText for a value that starts a line. The runner also takes
// "::command::" there as a command, after any spaces.
func lineStart(s string) string {
	s = escapeText(s)
	rest := strings.TrimLeft(s, " ")
	if !strings.HasPrefix(rest, "::") {
		return s
	}
	return s[:len(s)-len(rest)] + `\x3a` + rest[1:]
}
