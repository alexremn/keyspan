// SPDX-License-Identifier: Apache-2.0

package render

import "strconv"

// DisplayText returns s as written when it holds only printable ASCII other
// than space, else quoted, so a value from a scanned file cannot send control
// characters to the terminal or blur the columns.
func DisplayText(s string) string {
	for _, r := range s {
		if r <= ' ' || r > '~' {
			return strconv.Quote(s)
		}
	}
	return s
}

// escapeText returns s as written when it holds only printable ASCII
// (spaces included), else with control characters, DEL, non-ASCII and invalid
// UTF-8 escaped, so scanned text cannot drive the terminal.
func escapeText(s string) string {
	plain := true
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	q := strconv.QuoteToASCII(s)
	return q[1 : len(q)-1]
}
