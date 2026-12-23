// SPDX-License-Identifier: Apache-2.0

package render

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

// commandPrefix starts a command of GitHub's runner anywhere in a line of the
// log. File and secret names can hold it, so no output may.
const commandPrefix = "##["

// EscapeCommands breaks up each runner command in s, with the escape that a Go
// string has for its second character.
func EscapeCommands(s string) string {
	return strings.ReplaceAll(s, commandPrefix, `#\x23[`)
}

// WriteJSON writes v as indented JSON. A runner command in it can only be in a
// string, where an escape breaks it up and leaves the value as it is.
func WriteJSON(w io.Writer, v any) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(bytes.ReplaceAll(b.Bytes(), []byte(commandPrefix), []byte(`#\u0023[`)))
	return err
}
