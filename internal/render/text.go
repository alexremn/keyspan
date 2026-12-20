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
