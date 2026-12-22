// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/alexremn/keyspan/internal/graph"
)

// Limits on how far references are followed.
const (
	// maxTerraformWork bounds what the folders of a scan share, in bytes of
	// expressions read: a local can name others many times over. A folder also has
	// tfWorkPerByte for each byte of its files, which others can't use up; what it
	// leaves goes to the shared part. Real files need less, unless a for_each repeats
	// them many times.
	maxTerraformWork = 128 << 20
	tfWorkPerByte    = 64
	// tfStepCost is what a step counts as: about the memory it can take.
	tfStepCost = 256
	// tfJSONCost is what a byte of JSON counts as, as it takes far more when decoded.
	tfJSONCost = 16
	// maxTerraformDepth bounds how deep values refer to each other or are nested.
	maxTerraformDepth = 32
)

// spend counts n bytes of work, and reports whether the folder has any left.
func (m *tfModule) spend(n int) bool {
	*m.work -= n
	return *m.work > 0
}

// refs returns the addresses of the blocks of some types that expr refers to, each
// once: "<type>.<name>", where the type of a data block starts with "data.". It
// looks into the locals and loop variables that expr names.
func (m *tfModule) refs(expr hclsyntax.Expression, kinds ...string) []string {
	var out []string
	found := map[string]bool{}
	m.follow(expr, nil, func(_ hclsyntax.Expression, t hcl.Traversal) []hclsyntax.Expression {
		for _, kind := range kinds {
			if a := blockAddress(t, kind); a != "" && !found[a] {
				found[a] = true
				out = append(out, a)
			}
		}
		return nil
	})
	return out
}

// follow calls read for expr and what the locals and loop variables in it stand for,
// and ref for each other reference in those. It also follows what ref returns.
func (m *tfModule) follow(expr hclsyntax.Expression, read func(hclsyntax.Expression), ref func(hclsyntax.Expression, hcl.Traversal) []hclsyntax.Expression) {
	seen := map[hclsyntax.Expression]bool{}
	for todo := []hclsyntax.Expression{expr}; len(todo) > 0; todo = todo[1:] {
		e := todo[0]
		if e == nil || seen[e] {
			continue
		}
		seen[e] = true
		if r := e.Range(); !m.spend(tfStepCost + r.End.Byte - r.Start.Byte) {
			return
		}
		if read != nil {
			read(e)
		}
		variables, ok := m.variables[e]
		if !ok {
			variables = e.Variables()
			m.variables[e] = variables
		}
		if !m.spend(tfStepCost * len(variables)) {
			return
		}
		for _, t := range variables {
			if value, _ := m.value(t, 0); value != nil {
				todo = append(todo, value)
				continue
			}
			todo = append(todo, ref(e, t)...)
		}
	}
}

// blockAddress returns the address of the block of a type that t refers to, or "".
func blockAddress(t hcl.Traversal, kind string) string {
	n := strings.Count(kind, ".") + 2
	if len(t) < n {
		return ""
	}
	address := t.RootName()
	for _, step := range t[1:n] {
		attr, ok := step.(hcl.TraverseAttr)
		if !ok {
			return ""
		}
		address += "." + attr.Name
	}
	if !strings.HasPrefix(address, kind+".") || len(address) > len(kind)+1+maxTerraformName {
		return ""
	}
	if strings.TrimPrefix(kind, "data.") == tfSecret || strings.TrimPrefix(kind, "data.") == tfVersion {
		for _, step := range t[n:] {
			if attr, ok := step.(hcl.TraverseAttr); ok { // the others, such as kms_key_id, name something else
				if !slices.Contains([]string{"arn", "id", "name", "secret_id"}, attr.Name) {
					return ""
				}
				break
			}
		}
	}
	return address
}

// secretsIn returns the secrets that expr refers to, also through other modules.
func (m *tfModule) secretsIn(expr hclsyntax.Expression) []graph.Node {
	out, ports := m.origins(expr)
	for _, p := range ports {
		if secrets := m.handed(p); m.spend(tfStepCost * len(secrets)) {
			out = append(out, secrets...)
		}
	}
	return out
}

// value returns what a reference to a local, a variable with a default or the
// variable of a loop stands for, or nil. When it is an entry of something that is
// not written out, value returns all of that, and exact is false.
func (m *tfModule) value(t hcl.Traversal, depth int) (expr hclsyntax.Expression, exact bool) {
	if len(t) > maxTerraformDepth || depth >= maxTerraformDepth {
		return nil, false
	}
	expr, steps := m.loop[t.RootName()], t[1:]
	if attr, ok := nth(t, 1).(hcl.TraverseAttr); ok && expr == nil {
		name := t.RootName() + "." + attr.Name
		steps = t[2:]
		if expr = m.loop[name]; expr == nil {
			expr = m.values[name]
		}
	}
	return m.entry(expr, steps, depth)
}

// entry returns what steps select in expr, as value does.
func (m *tfModule) entry(expr hclsyntax.Expression, steps hcl.Traversal, depth int) (_ hclsyntax.Expression, exact bool) {
	for i, step := range steps {
		switch e := unwrap(expr).(type) {
		case nil:
			return nil, false
		case *hclsyntax.ObjectConsExpr:
			if expr, exact = m.item(e, step, depth+1); !exact {
				return e, false
			}
		case *hclsyntax.TupleConsExpr:
			expr = element(e, step)
		case *hclsyntax.ScopeTraversalExpr: // the rest of t is about what that refers to
			if len(e.Traversal)+len(steps)-i > maxTerraformDepth {
				return nil, false
			}
			rest := slices.Concat(e.Traversal, steps[i:])
			if value, exact := m.value(rest, depth+1); value != nil {
				return value, exact
			}
			return &hclsyntax.ScopeTraversalExpr{Traversal: rest, SrcRange: e.SrcRange}, true
		default:
			return expr, false
		}
	}
	return expr, expr != nil
}

// nth returns a step of t, or nil.
func nth(t hcl.Traversal, i int) hcl.Traverser {
	if i < len(t) {
		return t[i]
	}
	return nil
}

// stepName returns the name of the entry that step selects, or "" for a number.
func stepName(step hcl.Traverser) string {
	switch step := step.(type) {
	case hcl.TraverseAttr:
		return step.Name
	case hcl.TraverseIndex:
		if step.Key.Type() == cty.String {
			return step.Key.AsString()
		}
	}
	return ""
}

// item returns the value of an object that step selects, or nil. It reports false
// when that value can be under a key that is not known.
func (m *tfModule) item(e *hclsyntax.ObjectConsExpr, step hcl.Traverser, depth int) (hclsyntax.Expression, bool) {
	name := stepName(step)
	known := name != ""
	for _, item := range e.Items {
		if !m.spend(tfStepCost) {
			return nil, false
		}
		switch m.key(item.KeyExpr, depth) {
		case "":
			known = false
		case name:
			return item.ValueExpr, true
		}
	}
	return nil, known
}

// element returns the value of a list that step selects, or nil.
func element(e *hclsyntax.TupleConsExpr, step hcl.Traverser) hclsyntax.Expression {
	index, _ := step.(hcl.TraverseIndex)
	if index.Key.Type() != cty.Number {
		return nil
	}
	i, _ := index.Key.AsBigFloat().Int64()
	if i < 0 || i >= int64(len(e.Exprs)) {
		return nil
	}
	return e.Exprs[i]
}

// unwrap removes parentheses, and the quotes of "${...}", around an expression.
func unwrap(expr hclsyntax.Expression) hclsyntax.Expression {
	for {
		switch e := expr.(type) {
		case *hclsyntax.ParenthesesExpr:
			expr = e.Expression
		case *hclsyntax.TemplateWrapExpr:
			expr = e.Wrapped
		default:
			return expr
		}
	}
}

// resolve returns what expr stands for once the locals and variables it is made of
// are followed as far as they are written out, or nil when there are too many.
func (m *tfModule) resolve(expr hclsyntax.Expression, depth int) hclsyntax.Expression {
	for ; depth < maxTerraformDepth; depth++ {
		expr = unwrap(expr)
		t, ok := expr.(*hclsyntax.ScopeTraversalExpr)
		if !ok {
			return expr
		}
		value, exact := m.value(t.Traversal, depth)
		if !exact {
			return expr
		}
		expr = value
	}
	return nil
}

// each calls do for the blocks of a type, once for each value of their for_each,
// until it returns false.
func (m *tfModule) each(kind string, do func(b *tfBlock) bool) bool {
	for _, b := range m.blocks[kind] {
		if !m.eachValue("each.value", b.attr("for_each"), func() bool { return do(b) }) {
			return false
		}
	}
	return true
}

// eachValue calls do for each value of a collection, which name stands for
// meanwhile, until it returns false. A nil collection is one round.
func (m *tfModule) eachValue(name string, collection hclsyntax.Expression, do func() bool) bool {
	if collection == nil {
		return do()
	}
	values := m.elements(collection, 0)
	if len(values) == 0 { // such as the default of a variable that is set elsewhere
		values = []hclsyntax.Expression{m.anyOf(collection)}
	}
	outer := m.loop[name]
	defer func() { m.loop[name] = outer }()
	for _, v := range values {
		m.loop[name] = v
		if !m.spend(tfStepCost) || !do() {
			return false
		}
	}
	return true
}

// anyOf returns what stands for each value of a collection that is not written out:
// an entry that is not known of what it refers to, or all of it.
func (m *tfModule) anyOf(collection hclsyntax.Expression) hclsyntax.Expression {
	t, ok := m.resolve(collection, 0).(*hclsyntax.ScopeTraversalExpr)
	if !ok {
		return collection
	}
	unknown := hcl.TraverseIndex{Key: cty.DynamicVal}
	return &hclsyntax.ScopeTraversalExpr{Traversal: append(slices.Clone(t.Traversal), unknown), SrcRange: t.SrcRange}
}

// elements returns the values of a collection, or one that stands for them when they
// are not written out.
func (m *tfModule) elements(collection hclsyntax.Expression, depth int) []hclsyntax.Expression {
	if depth >= maxTerraformDepth || !m.spend(tfStepCost) {
		return nil
	}
	var parts []hclsyntax.Expression // collections whose values are all in this one
	switch e := m.resolve(collection, depth).(type) {
	case *hclsyntax.TupleConsExpr:
		return e.Exprs
	case *hclsyntax.ObjectConsExpr:
		if !m.spend(tfStepCost * len(e.Items)) {
			return nil
		}
		out := make([]hclsyntax.Expression, 0, len(e.Items))
		for _, item := range e.Items {
			out = append(out, item.ValueExpr)
		}
		return out
	case *hclsyntax.ConditionalExpr:
		parts = []hclsyntax.Expression{e.TrueResult, e.FalseResult}
	case *hclsyntax.FunctionCallExpr:
		if slices.Contains([]string{"toset", "tolist", "tomap", "concat", "merge", "values"}, e.Name) {
			parts = e.Args
		}
	}
	if parts == nil {
		return []hclsyntax.Expression{m.anyOf(collection)}
	}
	var out []hclsyntax.Expression
	for _, p := range parts {
		values := m.elements(p, depth+1)
		if !m.spend(tfStepCost * len(values)) {
			return nil
		}
		out = append(out, values...)
	}
	return out
}
