// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"maps"
	"slices"
	"strings"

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
	limits, grants map[tfPort]bool
	work           int
	handed         int             // how many policies modules hand to each other
	partial        bool            // something was left out, so no policy is known to be only a boundary
	called         map[string]bool // the folders that a module calls
	only           map[tfPort]bool // the policies that are only boundaries, once all folders are read
}

func newTFPolicyUses() *tfPolicyUses {
	return &tfPolicyUses{limits: map[tfPort]bool{}, grants: map[tfPort]bool{}, work: maxPolicyWork, called: map[string]bool{}}
}

// tfPolicyText are the blocks that are the text of a policy. A policy that they name,
// such as in a condition on iam:PermissionsBoundary, is granted to nobody by that.
var tfPolicyText = []string{tfDoc, tfPolicy, "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

func isBoundary(name string) bool { return strings.Contains(name, "boundary") }

// usePolicies notes what the module does with policies, its own and those of others.
func (m *tfModule) usePolicies(uses *tfPolicyUses) {
	for _, folder := range m.calls {
		uses.called[folder] = true
	}
	if uses.partial {
		return
	}
	defer func(work *int) { m.work = work }(m.work)
	m.work = &uses.work
	for _, kind := range slices.Sorted(maps.Keys(m.blocks)) {
		if kind == "output" || slices.Contains(tfPolicyText, kind) {
			continue
		}
		for _, b := range m.blocks[kind] {
			switch kind {
			case tfRole, tfUser, "module":
				m.useArguments(uses, kind, b)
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
	byKey := false // a policy can be handed on as each.key
	for _, name := range slices.Sorted(maps.Keys(b.body.Attributes)) {
		expr := b.attr(name)
		switch {
		case isBoundary(name):
			limits = append(limits, expr)
		case kind == tfRole && name == "managed_policy_arns", kind == "module" && !slices.Contains(tfCallArgs, name):
			byKey = byKey || m.usesKey(expr)
			if !here { // what a module of the scan does with it is known
				grants = append(grants, expr)
			}
		}
	}
	each := b.attr("for_each")
	if object, ok := m.resolve(each, 0).(*hclsyntax.ObjectConsExpr); byKey && ok {
		for _, item := range object.Items {
			uses.grant(m, item.KeyExpr)
		}
	} else if byKey {
		uses.grant(m, each)
	}
	if len(limits)+len(grants) == 0 {
		return
	}
	m.eachValue("each.value", each, func() bool {
		for _, expr := range limits {
			uses.limit(m, expr)
		}
		for _, expr := range grants {
			uses.grant(m, expr)
		}
		return *m.work > 0
	})
}

// usesKey reports whether expr reads each.key.
func (m *tfModule) usesKey(expr hclsyntax.Expression) bool {
	if r := expr.Range(); !m.spend(r.End.Byte - r.Start.Byte) {
		return false
	}
	for _, t := range expr.Variables() {
		if t.RootName() == "each" && stepName(nth(t, 1)) == "key" {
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
		case name == "depends_on":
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
	u.note(u.grants, ports)
	u.note(u.grants, policies)
}

// limit notes a boundary. When it can be one of several policies, which one is not known.
func (u *tfPolicyUses) limit(m *tfModule, expr hclsyntax.Expression) {
	_, ports, policies := m.origins(expr)
	u.note(u.limits, ports)
	if len(policies) == 1 {
		u.note(u.limits, policies)
	}
}

func (u *tfPolicyUses) note(to map[tfPort]bool, ports []tfPort) {
	for _, p := range ports {
		if len(to) == maxTerraformFlows && !to[p] {
			u.partial = true
			return
		}
		to[p] = true
	}
}

// settle finds the policies that are only boundaries, once all folders are read. What
// a folder that no module calls returns is used outside the scan.
func (u *tfPolicyUses) settle(flows *tfFlows) {
	if u.partial {
		return
	}
	outputs := map[string][]tfPort{}
	for p := range flows.into {
		if strings.HasPrefix(p.name, "output.") {
			outputs[p.folder] = append(outputs[p.folder], p)
			if !u.called[p.folder] && !isBoundary(p.name) {
				u.grants[p] = true
			}
		}
	}
	u.work = maxPolicyWork
	granted, all := u.behind(flows, u.grants, func(p tfPort, f tfFlow) bool {
		return f.key == "" || p.key == "" || f.key == p.key
	}, outputs)
	limited, allLimited := u.behind(flows, u.limits, func(p tfPort, f tfFlow) bool { // it has no choice
		return (f.key == "" || f.key == p.key) && len(f.from)+len(f.policies) == 1
	}, nil)
	if !all || !allLimited {
		u.partial = true
		return
	}
	u.only = limited
	maps.DeleteFunc(u.only, func(p tfPort, _ bool) bool { return granted[p] })
}

// behind returns start and what those ports get, through all modules of the scan, from
// the flows that follow accepts, and reports whether that is all.
func (u *tfPolicyUses) behind(flows *tfFlows, start map[tfPort]bool, follow func(tfPort, tfFlow) bool, outputs map[string][]tfPort) (map[tfPort]bool, bool) {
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
		for _, f := range flows.into[tfPort{folder: p.folder, name: p.name}] {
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
