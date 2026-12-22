// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"maps"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// A permissions boundary limits what other policies allow, and allows nothing, so a
// policy that is only that reads no secret. It can be set, or attached after all, in
// another module. A reader that is missing is worse than one too many: a policy is
// left out only when each use of it is known to be a boundary.

// tfWholeModule is the name of the port that stands for all outputs of a module.
const tfWholeModule = "module"

// maxPolicyWork limits the work on policies twice: to note what all folders do with
// them, and to follow that through the modules. A large repository needs a fifth.
const maxPolicyWork = maxTerraformWork / 4

// tfPolicyUses has the policies of a scan, and the ports that policies can come from,
// by what is done with them. Each has its own limits, as nothing but the list of
// boundaries depends on it.
type tfPolicyUses struct {
	into    map[tfPort][]tfFlow // what modules hand to each other, as in tfFlows, with policies
	limits  []tfFlow            // where each boundary comes from
	grants  map[tfPort]bool     // where all other policies come from
	work    int
	handed  int             // how many policies modules hand to each other
	partial bool            // something was left out, so no policy is known to be only a boundary
	called  map[string]bool // the folders that a module outside them calls
	only    map[tfPort]bool // the policies that are only boundaries, once all folders are read
}

func newTFPolicyUses() *tfPolicyUses {
	return &tfPolicyUses{into: map[tfPort][]tfFlow{}, grants: map[tfPort]bool{}, work: maxPolicyWork, called: map[string]bool{}}
}

// tfPolicyText are the blocks that are the text of a policy. A policy that they name,
// such as in a condition on iam:PermissionsBoundary, is granted to nobody by that,
// unless its text is all or a part of theirs, which tfTextArgs have.
var (
	tfPolicyText = []string{tfDoc, tfPolicy, "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}
	tfTextArgs   = []string{"policy", "source_policy_documents", "override_policy_documents", "source_json", "override_json"}
)

func isBoundary(name string) bool { return strings.Contains(name, "boundary") }

// usePolicies notes what the module does with policies, its own and those of others.
func (m *tfModule) usePolicies(uses *tfPolicyUses) {
	for _, folder := range m.calls {
		if folder != "" && !strings.HasPrefix(m.dir, folder+"/") { // not an example of the module it is in
			uses.called[folder] = true
		}
	}
	if uses.partial {
		return
	}
	defer func(work *int) { m.work = work }(m.work)
	m.work = &uses.work
	m.useDecoded(uses)
	for _, kind := range slices.Sorted(maps.Keys(m.blocks)) {
		for _, b := range m.blocks[kind] {
			switch {
			case kind == "output": // see settle
			case slices.Contains(tfPolicyText, kind):
				m.useTexts(uses, b, func(do func(*hclsyntax.Body) bool) bool { return do(b.body) })
			case kind == tfRole || kind == tfUser || kind == "module":
				m.useArguments(uses, kind, b)
				m.useTexts(uses, b, func(do func(*hclsyntax.Body) bool) bool { return m.nested(b.body, "inline_policy", do) })
			default:
				m.useAll(uses, b.body, isBoundary(kind))
			}
		}
	}
	uses.partial = uses.partial || uses.work <= 0
}

// useArguments notes the policies in the arguments of a role, a user or a module,
// where each value of for_each can be used in another way.
func (m *tfModule) useArguments(uses *tfPolicyUses, kind string, b *tfBlock) {
	if !m.spend(tfStepCost * (1 + len(b.body.Attributes))) {
		return
	}
	_, here := m.calls[b.name]
	var limits, grants []hclsyntax.Expression
	byKey := false
	for _, name := range slices.Sorted(maps.Keys(b.body.Attributes)) {
		expr := b.attr(name)
		switch {
		case isBoundary(name):
			limits = append(limits, expr)
		case kind == tfRole && name == "managed_policy_arns", kind == "module" && !slices.Contains(tfCallArgs, name):
			byKey = byKey || m.usesKey(expr, []string{"each"})
			if !here { // what a module of the scan does with it is known
				grants = append(grants, expr)
			}
		}
	}
	if byKey {
		m.useKeys(uses, b.attr("for_each"))
	}
	if len(limits)+len(grants) == 0 {
		return
	}
	m.eachValue("each.value", b.attr("for_each"), func() bool {
		for _, expr := range limits {
			uses.limit(m, expr)
		}
		for _, expr := range grants {
			uses.grant(m, expr)
		}
		return *m.work > 0
	})
}

// useKeys notes the policies that each.key can be: the keys of an object, or anything
// in a set.
func (m *tfModule) useKeys(uses *tfPolicyUses, each hclsyntax.Expression) {
	object, ok := m.resolve(each, 0).(*hclsyntax.ObjectConsExpr)
	if !ok {
		uses.grant(m, each)
		return
	}
	for _, item := range object.Items {
		if !m.spend(tfStepCost) {
			return
		}
		uses.grant(m, item.KeyExpr)
	}
}

// useTexts notes the policies whose text is all or a part of one in b, whose policies
// are in the bodies that all goes through.
func (m *tfModule) useTexts(uses *tfPolicyUses, b *tfBlock, all func(func(*hclsyntax.Body) bool) bool) {
	loops := []string{"each", "inline_policy"}
	for _, inner := range b.body.Blocks {
		if a := inner.Body.Attributes["iterator"]; a != nil {
			loops = append(loops, hcl.ExprAsKeyword(a.Expr))
		}
	}
	byKey := false
	m.eachValue("each.value", b.attr("for_each"), func() bool {
		if !all(func(body *hclsyntax.Body) bool {
			for _, name := range tfTextArgs {
				if a := body.Attributes[name]; a != nil && !m.isWrittenOut(a.Expr) {
					byKey = byKey || m.usesKey(a.Expr, loops)
					uses.grantText(m, a.Expr)
				}
			}
			return m.spend(tfStepCost)
		}) {
			return false
		}
		if !byKey {
			return true
		}
		for _, inner := range b.body.Blocks {
			if each := inner.Body.Attributes["for_each"]; each != nil {
				m.useKeys(uses, each.Expr)
			}
		}
		return m.spend(tfStepCost * len(b.body.Blocks))
	})
	if each := b.attr("for_each"); byKey && each != nil {
		m.useKeys(uses, each)
	}
}

// isWrittenOut reports whether text is JSON that is written here, so that a policy it
// refers to is only named in it. See useDecoded for what it takes over from others.
func (m *tfModule) isWrittenOut(text hclsyntax.Expression) bool {
	switch e := m.resolve(text, 0).(type) {
	case *hclsyntax.TemplateExpr:
		return m.spend(tfPartCost*len(e.Parts)) && slices.ContainsFunc(e.Parts, func(part hclsyntax.Expression) bool {
			words, _ := literal(part)
			return strings.Contains(words, "{")
		})
	case *hclsyntax.FunctionCallExpr:
		return e.Name == "jsonencode"
	}
	return false
}

// useDecoded notes the policies in each value of the module that decodes one, as with
// jsondecode, which can take the statements out of one, to be a part of another anywhere.
func (m *tfModule) useDecoded(uses *tfPolicyUses) {
	for _, name := range slices.Sorted(maps.Keys(m.values)) {
		if m.decodes(m.values[name]) {
			uses.grantText(m, m.values[name])
		}
	}
	for _, kind := range slices.Sorted(maps.Keys(m.blocks)) {
		for _, b := range m.blocks[kind] {
			m.useDecodedIn(uses, b.body, nil)
		}
	}
}

// useDecodedIn does so for a block, which can decode a value of the loops around it.
func (m *tfModule) useDecodedIn(uses *tfPolicyUses, body *hclsyntax.Body, loops []hclsyntax.Expression) {
	if !m.spend(tfStepCost * (1 + len(body.Attributes) + len(body.Blocks))) {
		return
	}
	if a := body.Attributes["for_each"]; a != nil {
		loops = append(slices.Clone(loops), a.Expr)
	}
	for _, name := range slices.Sorted(maps.Keys(body.Attributes)) {
		if expr := body.Attributes[name].Expr; m.decodes(expr) {
			for _, from := range append(slices.Clone(loops), expr) {
				uses.grantText(m, from)
			}
		}
	}
	for _, b := range body.Blocks {
		m.useDecodedIn(uses, b.Body, loops)
	}
}

// decodes reports whether expr calls a function such as jsondecode or yamldecode.
func (m *tfModule) decodes(expr hclsyntax.Expression) bool {
	if r := expr.Range(); !m.spend(r.End.Byte - r.Start.Byte) {
		return false
	}
	found := false
	_ = hclsyntax.VisitAll(expr, func(n hclsyntax.Node) hcl.Diagnostics {
		call, ok := n.(*hclsyntax.FunctionCallExpr)
		found = found || ok && strings.HasSuffix(call.Name, "decode")
		return nil
	})
	return found
}

// usesKey reports whether expr reads the key of one of the loops.
func (m *tfModule) usesKey(expr hclsyntax.Expression, loops []string) bool {
	if r := expr.Range(); !m.spend(r.End.Byte - r.Start.Byte) {
		return false
	}
	for _, t := range expr.Variables() {
		if stepName(nth(t, 1)) == "key" && slices.Contains(loops, t.RootName()) {
			return true
		}
	}
	return false
}

// useAll notes the policies anywhere in a block. What it does with them is not known,
// so they count as granted, unless it is about a boundary.
func (m *tfModule) useAll(uses *tfPolicyUses, body *hclsyntax.Body, limits bool) {
	if !m.spend(tfStepCost * (1 + len(body.Attributes) + len(body.Blocks))) {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(body.Attributes)) {
		switch expr := body.Attributes[name].Expr; {
		case name == "depends_on" || name == "count":
		case limits || isBoundary(name):
			uses.limit(m, expr)
		default:
			uses.grant(m, expr)
		}
	}
	for _, b := range body.Blocks {
		if b.Type != "lifecycle" {
			m.useAll(uses, b.Body, limits || isBoundary(b.Type) || b.Type == "dynamic" && isBoundary(strings.Join(b.Labels, "")))
		}
	}
}

func (u *tfPolicyUses) grant(m *tfModule, expr hclsyntax.Expression) {
	_, ports, policies := m.origins(expr)
	for _, p := range slices.Concat(ports, policies) {
		if len(u.grants) == maxTerraformFlows && !u.grants[p] {
			u.partial = true
			return
		}
		u.grants[p] = true
	}
}

// grantText is grant for where only the text of a policy matters, not its name.
func (u *tfPolicyUses) grantText(m *tfModule, expr hclsyntax.Expression) {
	m.onlyTexts = true
	u.grant(m, expr)
	m.onlyTexts = false
}

// isNamed reports whether steps, which follow a policy, lead to its ARN, ID or name.
func isNamed(steps hcl.Traversal) bool {
	for _, step := range steps {
		if attr, ok := step.(hcl.TraverseAttr); ok {
			return slices.Contains([]string{"arn", "id", "name"}, attr.Name)
		}
	}
	return false
}

// namedIn returns where the block is named whose ARN, ID or name n reads, as in
// x[*].arn and x[each.key].arn. The variable in those is only x.
func namedIn(n hclsyntax.Node) (hcl.Range, bool) {
	var block hclsyntax.Expression
	var steps hcl.Traversal
	switch n := n.(type) {
	case *hclsyntax.SplatExpr:
		if each, ok := n.Each.(*hclsyntax.RelativeTraversalExpr); ok {
			block, steps = n.Source, each.Traversal
		}
	case *hclsyntax.RelativeTraversalExpr:
		if index, ok := n.Source.(*hclsyntax.IndexExpr); ok {
			block, steps = index.Collection, n.Traversal
		}
	}
	t, ok := block.(*hclsyntax.ScopeTraversalExpr)
	if !ok || !isNamed(steps) {
		return hcl.Range{}, false
	}
	return t.Traversal.SourceRange(), true
}

func (u *tfPolicyUses) limit(m *tfModule, expr hclsyntax.Expression) {
	_, ports, policies := m.origins(expr)
	switch {
	case len(ports)+len(policies) == 0:
	case len(u.limits) == maxTerraformFlows:
		u.partial = true
	default:
		u.limits = append(u.limits, tfFlow{from: ports, policies: policies})
	}
}

// settle finds the policies that are only boundaries, once all folders are read. What
// a folder that is not called returns is used outside the scan.
func (u *tfPolicyUses) settle() {
	if u.partial {
		return
	}
	outputs := map[string][]tfPort{}
	for p := range u.into {
		if strings.HasPrefix(p.name, "output.") {
			outputs[p.folder] = append(outputs[p.folder], p)
			if !u.called[p.folder] && !isBoundary(p.name) {
				u.grants[p] = true
			}
		}
	}
	u.work = maxPolicyWork
	carry := u.carriers()
	limits := map[tfPort]bool{}
	for _, f := range u.limits {
		if u.isOne(f, carry) {
			for _, p := range slices.Concat(f.from, f.policies) {
				limits[p] = true
			}
		}
	}
	granted, all := u.behind(u.grants, func(p tfPort, f tfFlow) bool {
		return f.key == "" || p.key == "" || f.key == p.key
	}, outputs)
	limited, allLimited := u.behind(limits, func(p tfPort, f tfFlow) bool {
		return (f.key == "" || f.key == p.key) && !f.unsure && u.isOne(f, carry)
	}, nil)
	if !all || !allLimited {
		u.partial = true
		return
	}
	u.only = limited
	maps.DeleteFunc(u.only, func(p tfPort, _ bool) bool { return granted[p] })
}

// carriers returns the variables and outputs that a policy can come from, whatever
// entry of them is read.
func (u *tfPolicyUses) carriers() map[tfPort]bool {
	carry, to := map[tfPort]bool{}, map[tfPort][]tfPort{}
	var todo []tfPort
	for port, into := range u.into {
		for _, f := range into {
			u.work -= tfStepCost * (1 + len(f.from))
			if len(f.policies) > 0 && !carry[port] {
				carry[port] = true
				todo = append(todo, port)
			}
			for _, from := range f.from {
				from.key = ""
				to[from] = append(to[from], port)
			}
		}
	}
	for ; len(todo) > 0; todo = todo[1:] {
		for _, port := range to[todo[0]] {
			if !carry[port] {
				carry[port] = true
				todo = append(todo, port)
			}
		}
	}
	return carry
}

// isOne reports whether at most one of the values that f can be leads to a policy.
// Otherwise it is not known which of them is the boundary.
func (u *tfPolicyUses) isOne(f tfFlow, carry map[tfPort]bool) bool {
	u.work -= tfStepCost * (1 + len(f.from) + len(f.policies))
	n := 0
	read := map[string]bool{} // the modules that an output of is read, not all of them
	for _, p := range f.from {
		p.key = ""
		if carry[p] {
			n++
			read[p.folder] = true
		}
	}
	for _, p := range f.policies {
		if p.name != tfWholeModule || !read[p.folder] {
			n++
		}
	}
	return n <= 1
}

// behind returns start and what those ports get, through all modules of the scan, from
// the flows that follow accepts, and reports whether that is all.
func (u *tfPolicyUses) behind(start map[tfPort]bool, follow func(tfPort, tfFlow) bool, outputs map[string][]tfPort) (map[tfPort]bool, bool) {
	seen := maps.Clone(start)
	todo := slices.Collect(maps.Keys(start))
	add := func(ports []tfPort) {
		for _, p := range ports {
			if !seen[p] {
				seen[p] = true
				todo = append(todo, p)
			}
		}
	}
	for ; len(todo) > 0; todo = todo[1:] {
		p := todo[0]
		if p.name == tfWholeModule {
			u.work -= tfStepCost * len(outputs[p.folder])
			add(outputs[p.folder])
		}
		for _, f := range u.into[tfPort{folder: p.folder, name: p.name}] {
			if u.work -= tfStepCost * (1 + len(f.from) + len(f.policies)); u.work <= 0 {
				return nil, false
			}
			if !follow(p, f) {
				continue
			}
			add(f.policies)
			if f.same {
				from := f.from[0]
				from.key = p.key
				add([]tfPort{from})
			} else {
				add(f.from)
			}
		}
	}
	return seen, true
}

// onlyLimits reports whether a policy of the module is a boundary and nothing else.
func (m *tfModule) onlyLimits(address string) bool {
	return !m.flows.policies.partial && m.flows.policies.only[tfPort{folder: m.dir, name: address}]
}
