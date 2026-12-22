// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/alexremn/keyspan/internal/graph"
)

// maxSecretName is the longest name of a secret in AWS.
const maxSecretName = 512

// text returns the string expr stands for: a literal, or a template of literals,
// defaults of variables and locals. It is "" when a part is unknown or empty.
func (m *tfModule) text(expr hclsyntax.Expression) string { return m.textAt(expr, 0) }

func (m *tfModule) textAt(expr hclsyntax.Expression, depth int) string {
	if s, ok := literal(expr); ok && len(s) <= maxSecretName { // known without any work
		return s
	}
	if depth >= maxTerraformDepth || !m.spend(tfStepCost) {
		return ""
	}
	switch e := m.resolve(expr, depth).(type) {
	case *hclsyntax.LiteralValueExpr:
		if s, ok := literal(e); ok && len(s) <= maxSecretName {
			return s
		}
	case *hclsyntax.ScopeTraversalExpr:
		if attr, ok := nth(e.Traversal, 1).(hcl.TraverseAttr); ok && e.Traversal.RootName() == "var" {
			if value, exact := m.entry(m.defaults["var."+attr.Name], e.Traversal[2:], depth); exact {
				return m.textAt(value, depth+1)
			}
		}
	case *hclsyntax.TemplateExpr:
		var b strings.Builder
		for _, part := range e.Parts {
			s := m.textAt(part, depth+1)
			if s == "" || b.Len()+len(s) > maxSecretName {
				return ""
			}
			b.WriteString(s)
		}
		return b.String()
	}
	return ""
}

// literal returns the string that expr is.
func literal(expr hclsyntax.Expression) (string, bool) {
	if t, ok := expr.(*hclsyntax.TemplateExpr); ok && t.IsStringLiteral() {
		expr = t.Parts[0]
	}
	l, ok := expr.(*hclsyntax.LiteralValueExpr)
	if !ok || l.Val.IsNull() || l.Val.Type() != cty.String {
		return "", false
	}
	return l.Val.AsString(), true
}

// key returns the name that the key of an object is written as, or "".
func (m *tfModule) key(expr hclsyntax.Expression, depth int) string {
	if key := hcl.ExprAsKeyword(expr); key != "" {
		return key
	}
	if k, ok := expr.(*hclsyntax.ObjectConsKeyExpr); ok {
		return m.textAt(k.Wrapped, depth+1)
	}
	return ""
}

// tfLeaf is a value in data that is not a list or an object.
type tfLeaf struct {
	text    string       // "" when it is not known
	secrets []graph.Node // the secrets it refers to
	every   bool         // it is every secret, as in the resources of a policy
	readers []string     // the IAM roles and users it refers to, as a principal does
}

// tfEverySecret matches what stands for every secret, at least of one account and
// region, in the resources of an IAM policy.
var tfEverySecret = regexp.MustCompile(`^(\*|arn:[^:]*:secretsmanager:(\*|[^:]*:\*|[^:]*:[^:]*:(\*|secret:\*)))$`)

// isEverySecret reports whether a resource of an IAM policy stands for every secret.
func isEverySecret(resource string) bool {
	return len(resource) <= maxTerraformARN && tfEverySecret.MatchString(resource)
}

// data returns the lists ([]any), objects (map[string]any) and leaves (tfLeaf) that
// expr describes: HCL as in jsonencode([...]), or JSON written as a string. Both
// values of a condition are there, as a list; read lists with asList. Null is nil.
func (m *tfModule) data(expr hclsyntax.Expression) any { return m.dataAt(expr, 0) }

func (m *tfModule) dataAt(expr hclsyntax.Expression, depth int) any {
	if expr == nil {
		return nil
	}
	if depth >= maxTerraformDepth || !m.spend(tfStepCost) {
		return tfLeaf{}
	}
	leaf := tfLeaf{}
	switch e := m.resolve(expr, 0).(type) {
	case *hclsyntax.LiteralValueExpr:
		if e.Val.IsNull() {
			return nil
		}
		return tfLeaf{text: m.text(e)}
	case *hclsyntax.ConditionalExpr:
		return []any{m.dataAt(e.TrueResult, depth+1), m.dataAt(e.FalseResult, depth+1)}
	case *hclsyntax.FunctionCallExpr:
		switch {
		case e.Name == "jsonencode" && len(e.Args) == 1:
			return m.dataAt(e.Args[0], depth+1)
		case (e.Name == "sensitive" || e.Name == "nonsensitive") && len(e.Args) == 1:
			v := m.dataAt(e.Args[0], depth+1)
			if leaf, ok := v.(tfLeaf); ok {
				leaf.text = "" // it must not end up in a name
				return leaf
			}
			return v
		case e.Name == "concat" || e.Name == "flatten":
			return m.list(e.Args, depth+1)
		}
	case *hclsyntax.ForExpr:
		if e.KeyExpr == nil {
			list := []any{}
			m.eachValue(e.ValVar, e.CollExpr, func() bool {
				list = append(list, m.dataAt(e.ValExpr, depth+1))
				return true
			})
			return list
		}
	case *hclsyntax.TupleConsExpr:
		return m.list(e.Exprs, depth+1)
	case *hclsyntax.ObjectConsExpr:
		object := map[string]any{}
		for _, item := range e.Items {
			object[m.key(item.KeyExpr, 0)] = m.dataAt(item.ValueExpr, depth+1)
		}
		return object
	case *hclsyntax.TemplateExpr:
		if v, ok := m.jsonData(e, depth+1); ok {
			return v
		}
		// Its region may not be known, or its start may be in a local.
		leaf.every = isEverySecret(m.partText(e)) || isEverySecret(m.text(e))
	}
	leaf.text, leaf.secrets = m.text(expr), m.secretsIn(expr)
	leaf.readers = m.refs(expr, tfRole, tfUser)
	return leaf
}

func (m *tfModule) list(exprs []hclsyntax.Expression, depth int) []any {
	list := make([]any, 0, len(exprs))
	for _, e := range exprs {
		list = append(list, m.dataAt(e, depth))
	}
	return list
}

// asList returns the items of v, also of the lists in it, or a list of v when it is
// not a list: IAM accepts both.
func asList(v any) []any { return appendItems(nil, v) }

func appendItems(out []any, v any) []any {
	list, ok := v.([]any)
	if !ok {
		return append(out, v)
	}
	for _, item := range list {
		out = appendItems(out, item)
	}
	return out
}

// tfMark stands around the number of a ${...} in JSON. It is a private character,
// which no policy or task holds.
const tfMark = "\ue000"

var tfMarkRe = regexp.MustCompile(tfMark + `(\d+)` + tfMark)

// jsonData reads a template as JSON, such as a policy in a heredoc. Each ${...} in
// it is replaced by its marked number, in quotes where it stands for a whole value.
func (m *tfModule) jsonData(e *hclsyntax.TemplateExpr, depth int) (any, bool) {
	var b, text strings.Builder // text has no marks of ours
	quoted := false
	for i, part := range e.Parts {
		s, ok := literal(part)
		if !ok {
			quote := `"`
			if quoted {
				quote = ""
			}
			b.WriteString(quote + tfMark + strconv.Itoa(i) + tfMark + quote)
			continue
		}
		b.WriteString(s)
		text.WriteString(s)
		for j := 0; j < len(s); j++ {
			switch {
			case quoted && s[j] == '\\':
				j++
			case s[j] == '"':
				quoted = !quoted
			}
		}
	}
	if s := strings.TrimSpace(b.String()); !strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "[") {
		return nil, false
	}
	if s := strings.ToLower(text.String()); strings.Contains(s, tfMark) || strings.Contains(s, `\ue000`) {
		return nil, false
	}
	var v any
	if !m.spend(tfJSONCost*b.Len()) || json.Unmarshal([]byte(b.String()), &v) != nil {
		return nil, false
	}
	return m.fromJSON(v, e.Parts, depth), true
}

// fromJSON turns decoded JSON into data, with what the marked parts stand for.
func (m *tfModule) fromJSON(v any, parts []hclsyntax.Expression, depth int) any {
	if depth >= maxTerraformDepth {
		return tfLeaf{}
	}
	switch v := v.(type) {
	case nil:
		return nil
	case map[string]any:
		for k := range v {
			v[k] = m.fromJSON(v[k], parts, depth+1)
		}
		return v
	case []any:
		for i := range v {
			v[i] = m.fromJSON(v[i], parts, depth+1)
		}
		return v
	case string:
		return m.fromJSONString(v, parts, depth)
	}
	return tfLeaf{}
}

func (m *tfModule) fromJSONString(s string, parts []hclsyntax.Expression, depth int) any {
	leaf, arn := tfLeaf{text: s}, s
	for _, match := range tfMarkRe.FindAllStringSubmatch(s, -1) {
		i, err := strconv.Atoi(match[1])
		if err != nil || i >= len(parts) { // not one that jsonData wrote
			return tfLeaf{}
		}
		if match[0] == s {
			return m.dataAt(parts[i], depth)
		}
		leaf.secrets = append(leaf.secrets, m.secretsIn(parts[i])...)
		leaf.readers = append(leaf.readers, m.refs(parts[i], tfRole, tfUser)...)
		text := m.text(parts[i])
		if text != "" && len(leaf.text) <= maxSecretName {
			leaf.text = strings.Replace(leaf.text, match[0], text, 1)
		} else {
			leaf.text = ""
		}
		if text == "" {
			text = tfUnknown
		}
		if len(arn) <= maxTerraformARN {
			arn = strings.Replace(arn, match[0], text, 1)
		}
	}
	leaf.secrets = m.addNamed(leaf.secrets, secretInARN(arn))
	leaf.every = isEverySecret(arn)
	return leaf
}
