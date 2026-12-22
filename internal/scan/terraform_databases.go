// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// tfDatabases are the resources whose password RDS can keep in a secret of its own,
// which tfManagedSecret refers to, and the data sources of those made elsewhere.
var tfDatabases = []string{"aws_db_instance", "aws_rds_cluster", "data.aws_db_instance", "data.aws_rds_cluster"}

const tfManagedSecret = "master_user_secret"

// isSet reports whether a flag can be true: it is there, and not written as false or
// null, here or in a local. A variable can be set to true elsewhere.
func (m *tfModule) isSet(flag hclsyntax.Expression) bool {
	for range maxTerraformDepth {
		t, ok := unwrap(flag).(*hclsyntax.ScopeTraversalExpr)
		if !ok || t.Traversal.RootName() != "local" || len(t.Traversal) != 2 {
			break
		}
		if flag = m.values["local."+stepName(t.Traversal[1])]; flag == nil {
			return true // it is not in the files that were read
		}
	}
	if flag == nil {
		return false
	}
	if s, ok := literal(unwrap(flag)); ok {
		return s != "false" && s != "0"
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
	p := tfPasswords{m: m, found: map[string]bool{}, seen: map[tfPlace]bool{}, items: map[*hclsyntax.AnonSymbolExpr]hclsyntax.Expression{}}
	p.read(e, tfWhole, nil)
	return p.found
}

// tfTaken says what is taken from a value, as far as it matters for a password.
type tfTaken int

const (
	tfWhole    tfTaken = iota // all of it
	tfARN                     // its secret_arn
	tfPassword                // its master_user_secret, or the secret_arn of that
	tfElse                    // something else
)

// from returns what is taken from a value when taken is what is taken from the value
// after steps. Indexes don't count: they select an instance or an item.
func (taken tfTaken) from(steps hcl.Traversal) tfTaken {
	for _, step := range slices.Backward(steps) {
		attr, ok := step.(hcl.TraverseAttr)
		switch {
		case !ok:
		case attr.Name == "secret_arn" && taken == tfWhole:
			taken = tfARN
		case attr.Name == tfManagedSecret && (taken == tfWhole || taken == tfARN):
			taken = tfPassword
		default:
			taken = tfElse
		}
	}
	return taken
}

// tfPasswords finds the passwords in one expression. It reads a part of it at most
// once for each kind of tfTaken, however often loops refer to it.
type tfPasswords struct {
	m     *tfModule       // whose limit the search counts towards
	found map[string]bool // the addresses of the resources
	seen  map[tfPlace]bool
	items map[*hclsyntax.AnonSymbolExpr]hclsyntax.Expression // what a splat goes over
}

type tfPlace struct {
	e     hclsyntax.Expression
	taken tfTaken
}

// tfLoop is a for expression around the one that is read.
type tfLoop struct {
	*hclsyntax.ForExpr
	outer *tfLoop
}

// What the search counts as: a part that is read, and a loop around a variable.
const (
	tfPartCost = 32
	tfLoopCost = 8
)

// read looks for passwords in e, from whose value taken is taken.
func (p tfPasswords) read(e hclsyntax.Expression, taken tfTaken, in *tfLoop) {
	if p.seen[tfPlace{e, taken}] || !p.m.spend(tfPartCost) {
		return
	}
	p.seen[tfPlace{e, taken}] = true
	switch e := e.(type) {
	case *hclsyntax.ScopeTraversalExpr:
		root := e.Traversal.RootName()
		for l := in; l != nil; l = l.outer {
			if !p.m.spend(tfLoopCost) {
				return
			}
			if root == l.ValVar {
				p.read(l.CollExpr, taken.from(e.Traversal[1:]), l.outer)
				return
			}
			if root == l.KeyVar {
				return
			}
		}
		n := 2
		if root == "data" {
			n = 3
		}
		if len(e.Traversal) >= n && taken.from(e.Traversal[n:]) == tfPassword {
			address := root
			for _, step := range e.Traversal[1:n] {
				address += "." + stepName(step)
			}
			p.found[address] = true
		}
	case *hclsyntax.RelativeTraversalExpr:
		p.read(e.Source, taken.from(e.Traversal), in)
	case *hclsyntax.SplatExpr:
		p.items[e.Item] = e.Source
		p.read(e.Each, taken, in)
	case *hclsyntax.AnonSymbolExpr:
		if source := p.items[e]; source != nil {
			p.read(source, taken, in)
		}
	case *hclsyntax.IndexExpr:
		p.read(e.Collection, taken, in)
	case *hclsyntax.ParenthesesExpr:
		p.read(e.Expression, taken, in)
	case *hclsyntax.TemplateWrapExpr:
		p.read(e.Wrapped, taken, in)
	case *hclsyntax.ConditionalExpr:
		p.read(e.TrueResult, taken, in)
		p.read(e.FalseResult, taken, in)
	case *hclsyntax.FunctionCallExpr: // such as values(x), merge(x, y) or try(x, y)
		for _, arg := range e.Args {
			p.read(arg, taken, in)
		}
	case *hclsyntax.TupleConsExpr:
		for _, item := range e.Exprs {
			p.read(item, taken, in)
		}
	case *hclsyntax.ObjectConsExpr: // the attribute can be the key of an item
		for _, item := range e.Items {
			p.read(item.ValueExpr, taken, in)
			p.read(item.ValueExpr, tfWhole, in)
		}
	case *hclsyntax.ForExpr:
		p.read(e.ValExpr, taken, &tfLoop{e, in})
	case *hclsyntax.TemplateExpr:
		for _, part := range e.Parts {
			p.read(part, tfWhole, in)
		}
	case *hclsyntax.TemplateJoinExpr:
		p.read(e.Tuple, tfWhole, in)
	}
}
