// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"regexp"
	"strings"
)

var (
	// exprRe matches one `${{ ... }}` expression and captures its body. A `}}`
	// inside a quoted literal does not end the expression.
	exprRe = regexp.MustCompile(`(?s)\$\{\{((?:'[^']*'|[^'])*?)\}\}`)

	// secretRefRe matches `secrets.NAME` or `secrets['NAME']` in an expression body.
	secretRefRe = regexp.MustCompile(`(?i)(?:^|[^\w.-])secrets\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_-]*)|\[\s*'([^']+)'\s*\])`)

	// literalOrEnvRe matches, left to right, a quoted literal or a use of the env
	// context, `env.NAME` or `env['NAME']`, and captures NAME.
	literalOrEnvRe = regexp.MustCompile(`'(?:[^']|'')*'|(?:^|[^\w.-])(?i:env)\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_-]*)|\[\s*'([^']+)'\s*\])`)

	// literalOrRefRe matches, left to right, a quoted literal ('' escapes a quote)
	// or a secret reference. A literal is matched first, so a reference inside one
	// is skipped, while the literal in secrets['NAME'] stays part of its reference.
	literalOrRefRe = regexp.MustCompile(`'(?:[^']|'')*'|` + secretRefRe.String())

	// secretsWordRe matches the secrets context itself, not a property or a longer name.
	secretsWordRe = regexp.MustCompile(`(?i)(?:^|[^\w.-])secrets(?:$|[^\w-])`)

	// literalRe matches a quoted literal ('' escapes a quote).
	literalRe = regexp.MustCompile(`'(?:[^']|'')*'`)

	// perJobRe matches, in an expression without its literals, a context whose
	// value differs between the jobs of one run: matrix, strategy, github.job, or
	// github used other than as github.NAME.
	perJobRe = regexp.MustCompile(`(?i)(?:^|[^\w.-])(?:(?:matrix|strategy)(?:$|[^\w-])|github\s*(?:\.\s*job(?:$|[^\w-])|[^\s.\w-]|$))`)
)

// differsPerJob reports whether an expression in text can have another value in
// each job of one run.
func differsPerJob(text string) bool {
	for _, expr := range exprRe.FindAllStringSubmatch(text, -1) {
		if perJobRe.MatchString(literalRe.ReplaceAllString(expr[1], " ")) {
			return true
		}
	}
	return false
}

// secretRefs returns the distinct secret names, as written and sorted, that the
// expressions in v's strings refer to.
func secretRefs(v any) []string {
	found := map[string]bool{}
	walkStrings(v, func(text string) {
		for _, expr := range exprRe.FindAllStringSubmatch(text, -1) {
			for _, ref := range literalOrRefRe.FindAllStringSubmatch(expr[1], -1) {
				if name := ref[1] + ref[2]; name != "" { // empty for a literal
					found[name] = true
				}
			}
		}
	})
	return sortedKeys(found)
}

// usesAllSecrets reports whether an expression in v uses the secrets context
// without a visible name, as in toJSON(secrets) or secrets[matrix.name].
func usesAllSecrets(v any) bool {
	found := false
	walkStrings(v, func(text string) {
		for _, expr := range exprRe.FindAllStringSubmatch(text, -1) {
			body := literalOrRefRe.ReplaceAllString(expr[1], " ")
			found = found || secretsWordRe.MatchString(body)
		}
	})
	return found
}

// envRefs returns the distinct secrets that the expressions in step reach through
// one hop of env.KEY, where env maps each KEY to the secrets it is built from. An
// if: is an expression without the braces too.
func envRefs(step map[string]any, env map[string][]string) []string {
	keys := map[string]bool{}
	add := func(expr string) {
		for _, ref := range literalOrEnvRe.FindAllStringSubmatch(expr, -1) {
			keys[ref[1]+ref[2]] = true
		}
	}
	walkStrings(step, func(text string) {
		for _, expr := range exprRe.FindAllStringSubmatch(text, -1) {
			add(expr[1])
		}
	})
	if cond, _ := step["if"].(string); !strings.Contains(cond, "${{") {
		add(cond)
	}
	found := map[string]bool{}
	for key := range keys {
		for _, secretName := range env[key] {
			found[secretName] = true
		}
	}
	return sortedKeys(found)
}

// walkStrings calls visit for every string value in a decoded YAML value.
func walkStrings(v any, visit func(string)) {
	switch v := v.(type) {
	case string:
		visit(v)
	case []any:
		for _, item := range v {
			walkStrings(item, visit)
		}
	case map[string]any:
		for _, item := range v {
			walkStrings(item, visit)
		}
	case map[any]any:
		for _, item := range v {
			walkStrings(item, visit)
		}
	}
}
