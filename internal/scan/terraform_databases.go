// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// tfDatabases are the resources whose password RDS can keep in a secret of its own,
// which tfManagedSecret refers to.
var tfDatabases = []string{"aws_db_instance", "aws_rds_cluster"}

const tfManagedSecret = "master_user_secret"

// isSet reports whether a flag can be true: it is there, and not written as false or
// null.
func isSet(flag hclsyntax.Expression) bool {
	if flag == nil {
		return false
	}
	l, ok := unwrap(flag).(*hclsyntax.LiteralValueExpr)
	return !ok || !l.Val.IsNull() && !l.Val.RawEquals(cty.False)
}

// passwordsIn returns the addresses of the resources whose managed secret e refers
// to: it takes master_user_secret, or the secret_arn of that, from them. The other
// attributes of a database, such as its endpoint, say nothing about its password.
func (m *tfModule) passwordsIn(e hclsyntax.Expression) map[string]bool {
	if r := e.Range(); !m.spend(tfStepCost + r.End.Byte - r.Start.Byte) {
		return nil
	}
	found := map[string]bool{}
	p := tfPaths{read: map[hclsyntax.Expression]bool{}, loops: map[string]tfPath{}}
	_ = hclsyntax.VisitAll(e, func(n hclsyntax.Node) hcl.Diagnostics {
		switch n := n.(type) {
		case *hclsyntax.ForExpr:
			p.loops[n.ValVar] = p.of(n.CollExpr)
		case *hclsyntax.RelativeTraversalExpr, *hclsyntax.SplatExpr, *hclsyntax.ScopeTraversalExpr:
			x := n.(hclsyntax.Expression)
			if p.read[x] { // it is a part of a longer path
				break
			}
			path := p.of(x)
			if a := path.attrs; len(a) > 0 && a[0] == tfManagedSecret && (len(a) == 1 || a[1] == "secret_arn") {
				found[path.resource] = true
			}
		}
		return nil
	})
	return found
}

// maxPathAttrs is how many attributes of a path are kept: more say nothing about a
// secret, and copying them for each step of a long path would take too long.
const maxPathAttrs = 2

// tfPath is a resource, "" when it is something else, and the first attributes that
// an expression takes from it, one from the other. Indexes are left out.
type tfPath struct {
	resource string
	attrs    []string
}

// tfPaths finds the paths in one expression.
type tfPaths struct {
	read  map[hclsyntax.Expression]bool // the expressions that are part of a path
	loops map[string]tfPath             // what the variable of a loop stands for
}

func (p tfPaths) of(e hclsyntax.Expression) tfPath {
	p.read[e] = true
	switch e := e.(type) {
	case *hclsyntax.ScopeTraversalExpr:
		if in, ok := p.loops[e.Traversal.RootName()]; ok {
			return in.then(attrNames(e.Traversal))
		}
		if attr, ok := nth(e.Traversal, 1).(hcl.TraverseAttr); ok {
			return tfPath{e.Traversal.RootName() + "." + attr.Name, attrNames(e.Traversal[2:])}
		}
	case *hclsyntax.RelativeTraversalExpr:
		return p.of(e.Source).then(attrNames(e.Traversal))
	case *hclsyntax.SplatExpr:
		return p.of(e.Source).then(p.of(e.Each).attrs)
	case *hclsyntax.IndexExpr:
		return p.of(e.Collection)
	case *hclsyntax.ParenthesesExpr:
		return p.of(e.Expression)
	case *hclsyntax.FunctionCallExpr: // such as values(x), one(x) or element(x, 0)
		if len(e.Args) > 0 {
			return p.of(e.Args[0])
		}
	}
	return tfPath{}
}

func (p tfPath) then(attrs []string) tfPath {
	attrs = attrs[:min(len(attrs), maxPathAttrs-len(p.attrs))]
	return tfPath{p.resource, slices.Concat(p.attrs, attrs)}
}

// attrNames returns the names of the first attributes among steps.
func attrNames(steps hcl.Traversal) []string {
	var names []string
	for _, step := range steps {
		if attr, ok := step.(hcl.TraverseAttr); ok && len(names) < maxPathAttrs {
			names = append(names, attr.Name)
		}
	}
	return names
}
