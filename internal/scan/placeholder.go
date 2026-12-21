// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"regexp"
	"strings"
)

// placeholderWords are values that stand in for a credential, compared with
// letters and digits only. Weak real values such as "password" or "admin" are
// left out: two places that use one of them do share it.
var placeholderWords = map[string]bool{
	"redacted": true, "removed": true, "masked": true, "hidden": true, "changeme": true,
	"replaceme": true, "placeholder": true, "todo": true, "tbd": true,
}

// templateRe matches a value that is only a template or variable: <name>,
// {{ ... }}, ${...} or $(...).
var templateRe = regexp.MustCompile(`^(?:<[^<>]*>|\{\{.*\}\}|\$\{.*\}|\$\(.*\))$`)

var notAlnum = regexp.MustCompile(`[^a-z0-9]`)

// isPlaceholder reports whether raw says nothing about the credential: empty,
// cut short, masked, a template, or a word such as REDACTED or CHANGEME. Two
// places holding the same placeholder do not share a value.
func isPlaceholder(raw string) bool {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case v == "", strings.HasSuffix(v, "..."), strings.HasSuffix(v, "…"), strings.Contains(v, "***"), templateRe.MatchString(v):
		return true
	}
	if r := []rune(v); len(r) >= 3 && strings.Count(v, string(r[0])) == len(r) {
		return true // one character repeated: xxxx, ----, ••••
	}
	return placeholderWords[notAlnum.ReplaceAllString(v, "")]
}
