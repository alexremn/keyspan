// SPDX-License-Identifier: Apache-2.0

package render

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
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

// lineCommand is what starts a command at the start of a line, after any of the
// characters that the runner trims.
var lineCommand = regexp.MustCompile(`((?:^|[\r\n])[\s\v\x{85}\p{Z}]*)::`)

// EscapeLines is EscapeCommands for whole lines of text, where "::command::" is
// also a command.
func EscapeLines(s string) string {
	return lineCommand.ReplaceAllString(EscapeCommands(s), `$1\x3a:`)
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
