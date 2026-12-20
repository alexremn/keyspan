// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/normalize"
)

// The identifier directly before the secret, with an assignment in between.
// It must start the text or follow whitespace, a quote, a bracket or a
// separator; a colon counts only at the start or after whitespace (:sym =>).
var assignRe = regexp.MustCompile("(?:^|\\s|[\"'`{(\\[,;&?=]|(?:^|\\s):)([A-Za-z][A-Za-z0-9_-]{2,63})[\"']?\\s*(?::=|=>|=|:)\\s*[\"'`]?$")
var wordRe = regexp.MustCompile(`[A-Z]+[a-z]*[0-9]*|[a-z]+[0-9]*|[0-9]+`)

// digitThenLetterRe finds a digit inside a part rather than at its end.
var digitThenLetterRe = regexp.MustCompile(`[0-9][A-Za-z]`)

// credentialWords may end a name that a secret is assigned to.
var credentialWords = map[string]bool{
	"key": true, "token": true, "secret": true, "password": true, "passwd": true,
	"pass": true, "pwd": true, "credential": true, "credentials": true, "dsn": true,
	"url": true, "uri": true, "webhook": true, "auth": true,
}

// genericNames say what kind of credential it is, not which one.
var genericNames = map[string]bool{
	"apikey": true, "accesskey": true, "secretkey": true, "accesstoken": true,
	"authtoken": true, "clientsecret": true, "privatekey": true, "secretaccesskey": true,
	"apitoken": true, "apisecret": true, "authkey": true, "userpassword": true,
}

const (
	minNameWords     = 2
	maxNameWords     = 6
	maxWordLen       = 16
	maxDigitsPerPart = 2
	redactedValue    = "REDACTED"
)

// assignedName returns the name the secret is assigned to in match, such as
// DATABASE_PASSWORD in "DATABASE_PASSWORD=...", or "" when there is none. It
// decides what may be stored, so it rejects anything that could be a credential.
func assignedName(match, secret string) string {
	if secret == "" || strings.Count(match, secret) != 1 {
		return ""
	}
	m := assignRe.FindStringSubmatch(match[:strings.Index(match, secret)])
	if m == nil || !looksLikeName(m[1]) || genericNames[normalize.NameGrade(m[1], false)] {
		return ""
	}
	return m[1]
}

// looksLikeName applies the word-shape rules: 2-6 short words, at most two
// digits per separated part and only at its end, ending in a credential word
// (or "key id").
func looksLikeName(name string) bool {
	var words []string
	for _, part := range strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' }) {
		if countDigits(part) > maxDigitsPerPart || digitThenLetterRe.MatchString(part) {
			return false
		}
		words = append(words, wordRe.FindAllString(part, -1)...)
	}
	if len(words) < minNameWords || len(words) > maxNameWords {
		return false
	}
	for _, w := range words {
		if len(w) > maxWordLen {
			return false
		}
	}
	last := strings.ToLower(words[len(words)-1])
	return credentialWords[last] || (last == "id" && strings.EqualFold(words[len(words)-2], "key"))
}

func countDigits(s string) int {
	n := 0
	for _, r := range s {
		if unicode.IsDigit(r) {
			n++
		}
	}
	return n
}

// isRedacted reports whether a report left out the value: empty, REDACTED, or
// cut short with "...".
func isRedacted(raw string) bool {
	return raw == "" || raw == redactedValue || strings.HasSuffix(raw, "...")
}

// findingSecret builds the Secret node a finding was detected as. raw is
// fingerprinted then discarded. A named secret is keyed by its value and name,
// a rule-named one by its value; a redacted one stays apart, keyed by location.
func findingSecret(salt []byte, tool, locID, raw, name, rule string) graph.Node {
	n := graph.Node{
		Type:  graph.NodeSecret,
		Name:  rule,
		Attrs: map[string]string{"source": tool, "name_source": "rule"},
	}
	if name != "" {
		n.Name = name
		n.Attrs["name_source"] = "match"
	}
	key := "finding:" + tool + ":" + locID
	if !isRedacted(raw) {
		n.Fingerprint = normalize.Fingerprint(salt, raw)
		key = "fp:" + n.Fingerprint
		if name != "" {
			key += "#" + normalize.IdentityName(name)
		}
	}
	n.ID = graph.NodeID(graph.NodeSecret, key)
	return n
}
