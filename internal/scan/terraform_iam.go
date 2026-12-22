// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/alexremn/keyspan/internal/graph"
)

// tfPrincipals are what an IAM policy can be attached to: aws_iam_<name>.
var tfPrincipals = []string{"role", "user", "group"}

// tfGrants is what a policy lets its holder read, or, for the policy of a secret,
// who may read that.
type tfGrants struct {
	secrets []graph.Node
	every   bool     // every secret, wherever it is made
	readers []string // the roles and users that it names as principals
}

// add adds what another policy, or a part of this one, grants.
func (g *tfGrants) add(other tfGrants) {
	g.secrets = append(g.secrets, other.secrets...)
	g.every = g.every || other.every
	g.readers = append(g.readers, other.readers...)
}

// readers links the IAM roles, users and groups of the module to the secrets their
// policies let them read, and reports whether all links were made. A policy that is
// not attached to one here is the consumer itself, and so is a policy document that
// is handed to a module or an output.
func (m *tfModule) readers(out *tfOutput) bool {
	return m.inlinePolicies(out) && m.managedPolicies(out) && m.handedDocuments(out) && m.secretPolicies(out)
}

// secretPolicies links the roles and users of the module that the policy of a secret
// lets read it. Such a policy is about that secret only, whatever resource it names.
func (m *tfModule) secretPolicies(out *tfOutput) bool {
	link := func(b *tfBlock, address string, secrets []graph.Node) bool {
		readers := m.policyGrants(b.attr("policy")).readers
		return len(readers) == 0 || m.link(out, b, address, [][]string{readers}, tfGrants{secrets: secrets})
	}
	return m.each(tfSecret, func(b *tfBlock) bool {
		address := tfSecret + "." + b.name
		return link(b, address, m.secretOf[address])
	}) && m.each(tfSecretPolicy, func(b *tfBlock) bool {
		return link(b, tfSecretPolicy+"."+b.name, m.secretsIn(b.attr("secret_arn")))
	})
}

// link links each consumer, or the policy itself when there is none, to the secrets
// it can read. The lists of consumers are not joined: hostile files can name many.
func (m *tfModule) link(out *tfOutput, b *tfBlock, policy string, consumers [][]string, grants tfGrants) bool {
	if !slices.ContainsFunc(consumers, func(c []string) bool { return len(c) > 0 }) {
		consumers = [][]string{{policy}}
	}
	if grants.every {
		for _, some := range consumers {
			for _, consumer := range some {
				if !out.readsEvery(m, consumer, policy, b.location()) {
					return false
				}
			}
		}
	}
	for _, secret := range grants.secrets {
		for _, some := range consumers {
			for _, consumer := range some {
				if !out.link(m, consumer, secret, graph.EdgeReferences, policy, b.location()) {
					return false
				}
			}
		}
	}
	return true
}

func (m *tfModule) inlinePolicies(out *tfOutput) bool {
	for _, principal := range tfPrincipals {
		kind := "aws_iam_" + principal + "_policy"
		if !m.each(kind, func(b *tfBlock) bool {
			return m.link(out, b, kind+"."+b.name, [][]string{m.principals(b)}, m.policyGrants(b.attr("policy")))
		}) {
			return false
		}
	}
	return m.each(tfRole, func(b *tfBlock) bool {
		return m.nested(b.body, "inline_policy", func(inline *hclsyntax.Body) bool {
			a := inline.Attributes["policy"]
			return a == nil || m.link(out, b, tfRole+"."+b.name, nil, m.policyGrants(a.Expr))
		})
	})
}

// tfAttachments are the resources that attach a policy to roles, users and groups.
var tfAttachments = []string{"aws_iam_policy_attachment", "aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment"}

func (m *tfModule) managedPolicies(out *tfOutput) bool {
	attached := map[string][][]string{} // policy -> roles, users and groups
	attach := func(to []string, policies hclsyntax.Expression) bool {
		for _, p := range m.refs(policies, tfPolicy) {
			attached[p] = append(attached[p], to)
		}
		return true
	}
	for _, kind := range tfAttachments {
		m.each(kind, func(b *tfBlock) bool { return attach(m.principals(b), b.attr("policy_arn")) })
	}
	m.each(tfRole, func(b *tfBlock) bool {
		return attach([]string{tfRole + "." + b.name}, b.attr("managed_policy_arns"))
	})
	return m.each(tfPolicy, func(b *tfBlock) bool {
		address := tfPolicy + "." + b.name
		if len(attached[address]) == 0 && m.onlyLimits(address) {
			return true
		}
		return m.link(out, b, address, attached[address], m.policyGrants(b.attr("policy")))
	})
}

// tfLimits and tfGranted are ports of no module: they get the policies that limit what
// others allow, and those that a role, user or group gets.
var tfLimits, tfGranted = tfPort{name: "limits"}, tfPort{name: "granted"}

// usePolicies adds what the module does with policies, its own and those that other
// modules hand to it, and reports whether there was room for all of it. What a module
// outside the scan gets can be granted there.
func (m *tfModule) usePolicies(flows *tfFlows) bool {
	limits, granted := map[tfPort]bool{}, map[tfPort]bool{}
	use := func(to map[tfPort]bool, policies hclsyntax.Expression) {
		_, ports := m.origins(policies)
		for _, p := range ports {
			to[p] = true
		}
	}
	for _, kind := range tfAttachments {
		m.each(kind, func(b *tfBlock) bool {
			use(granted, b.attr("policy_arn"))
			return true
		})
	}
	for _, kind := range []string{tfRole, tfUser, "module"} {
		m.each(kind, func(b *tfBlock) bool {
			_, here := m.calls[b.name]
			for _, name := range slices.Sorted(maps.Keys(b.body.Attributes)) {
				switch {
				case strings.Contains(name, "boundary"):
					use(limits, b.attr(name))
				case name == "managed_policy_arns", kind == "module" && !here && !slices.Contains(tfCallArgs, name):
					use(granted, b.attr(name))
				}
			}
			return true
		})
	}
	return m.addFlow(flows, tfLimits, tfFlow{from: slices.Collect(maps.Keys(limits))}) &&
		m.addFlow(flows, tfGranted, tfFlow{from: slices.Collect(maps.Keys(granted))})
}

// onlyLimits reports whether a policy of the module is a permissions boundary, in any
// module, and nothing more. In doubt it is not.
func (m *tfModule) onlyLimits(address string) bool {
	if m.flows.partial {
		return false
	}
	if m.flows.limited == nil {
		_, limited, all := m.behind(tfLimits)
		_, granted, allGranted := m.behind(tfGranted)
		if !all || !allGranted {
			return false
		}
		m.flows.limited, m.flows.granted = limited, granted
	}
	policy := tfPort{folder: m.dir, name: address}
	return m.flows.limited[policy] && !m.flows.granted[policy]
}

func (m *tfModule) handedDocuments(out *tfOutput) bool {
	handed := map[string]bool{}
	for _, kind := range []string{"module", "output"} {
		for _, b := range m.blocks[kind] {
			for _, a := range b.body.Attributes {
				for _, doc := range m.refs(a.Expr, tfDoc) {
					handed[doc] = true
				}
			}
		}
	}
	for _, b := range m.blocks[tfDoc] {
		address := tfDoc + "." + b.name
		if handed[address] && !m.link(out, b, address, nil, m.documentGrants(address)) {
			return false
		}
	}
	return true
}

// principals returns the roles, users and groups that b names.
func (m *tfModule) principals(b *tfBlock) []string {
	var out []string
	for _, p := range tfPrincipals {
		out = append(out, m.refs(b.attr(p), "aws_iam_"+p)...)
		out = append(out, m.refs(b.attr(p+"s"), "aws_iam_"+p)...)
	}
	return out
}

// policyGrants returns the secrets, each once, that a policy, or a list of them,
// lets its holder read.
func (m *tfModule) policyGrants(policies hclsyntax.Expression) tfGrants {
	var all tfGrants
	for _, policy := range asList(m.data(policies)) {
		object, _ := policy.(map[string]any)
		for _, s := range asList(object["Statement"]) {
			if statement, ok := s.(map[string]any); ok {
				all.add(statementGrants(statement))
			}
		}
	}
	for _, doc := range m.refs(policies, tfDoc) {
		if grants := m.documentGrants(doc); m.spend(tfStepCost * (len(grants.secrets) + len(grants.readers))) {
			all.add(grants)
		}
	}
	all.secrets, all.readers = unique(all.secrets), uniqueNames(all.readers)
	return all
}

func unique(secrets []graph.Node) []graph.Node {
	var out []graph.Node
	seen := map[string]bool{}
	for _, secret := range secrets {
		if !seen[secret.ID] {
			seen[secret.ID] = true
			out = append(out, secret)
		}
	}
	return out
}

func uniqueNames(names []string) []string {
	slices.Sort(names)
	return slices.Compact(names)
}

// documentGrants returns the secrets that the aws_iam_policy_document at address
// lets its holder read, also through the documents it is built from.
func (m *tfModule) documentGrants(address string) tfGrants {
	if grants, ok := m.grants[address]; ok {
		return grants
	}
	m.grants[address] = tfGrants{} // what a document built from itself gets
	b := m.documents[address]
	if b == nil {
		return tfGrants{}
	}
	var out tfGrants
	m.eachValue("each.value", b.attr("for_each"), func() bool {
		out.add(m.policyGrants(b.attr("source_policy_documents")))
		out.add(m.policyGrants(b.attr("override_policy_documents")))
		return m.nested(b.body, "statement", func(s *hclsyntax.Body) bool {
			out.add(m.documentStatementGrants(s))
			return true
		})
	})
	out.secrets, out.readers = unique(out.secrets), uniqueNames(out.readers)
	m.grants[address] = out
	return out
}

func (m *tfModule) documentStatementGrants(s *hclsyntax.Body) tfGrants {
	statement := map[string]any{"Effect": tfLeaf{text: "Allow"}} // the default
	for _, name := range [][2]string{{"effect", "Effect"}, {"actions", "Action"}, {"resources", "Resource"},
		{"not_actions", "NotAction"}, {"not_resources", "NotResource"}} {
		if a := s.Attributes[name[0]]; a != nil {
			statement[name[1]] = m.data(a.Expr)
		}
	}
	var principals []any
	m.nested(s, "principals", func(p *hclsyntax.Body) bool {
		of := map[string]any{} // as in JSON
		if kind, ids := p.Attributes["type"], p.Attributes["identifiers"]; kind != nil && ids != nil {
			of[m.text(kind.Expr)] = m.data(ids.Expr)
		}
		principals = append(principals, of)
		return true
	})
	if principals != nil {
		statement["Principal"] = principals
	}
	m.nested(s, "not_principals", func(*hclsyntax.Body) bool {
		statement["NotPrincipal"] = tfLeaf{}
		return true
	})
	return statementGrants(statement)
}

// nested calls do for the contents of the blocks of a type in body, also for those
// that a dynamic block makes, until it returns false.
func (m *tfModule) nested(body *hclsyntax.Body, kind string, do func(*hclsyntax.Body) bool) bool {
	if !m.spend(len(body.Blocks)) {
		return false
	}
	for _, b := range body.Blocks {
		if b.Type == kind && !do(b.Body) {
			return false
		}
		if b.Type != "dynamic" || len(b.Labels) != 1 || b.Labels[0] != kind || b.Body.Attributes["for_each"] == nil {
			continue
		}
		iterator := kind
		if a := b.Body.Attributes["iterator"]; a != nil {
			iterator = hcl.ExprAsKeyword(a.Expr)
		}
		if !m.eachValue(iterator+".value", b.Body.Attributes["for_each"].Expr, func() bool {
			return m.nested(b.Body, "content", do)
		}) {
			return false
		}
	}
	return true
}

// statementGrants returns the secrets that an IAM statement lets the holder of its
// policy read. A Deny, NotAction, NotResource or NotPrincipal gives none. A statement
// with principals is part of a resource's policy, and gives those that are roles or
// users of the module instead. Conditions are ignored. On
// every resource, only an action of Secrets Manager counts: an administrator, who may
// do everything, says nothing about secrets.
func statementGrants(s map[string]any) tfGrants {
	if !slices.ContainsFunc(asList(s["Effect"]), func(v any) bool {
		effect, _ := v.(tfLeaf)
		return effect.text == "Allow"
	}) {
		return tfGrants{}
	}
	for _, key := range []string{"NotAction", "NotResource", "NotPrincipal"} {
		if s[key] != nil {
			return tfGrants{}
		}
	}
	reads, named := false, false // named: by an action of Secrets Manager
	for _, action := range asList(s["Action"]) {
		if isReadAction(action) {
			reads = true
			named = named || strings.HasPrefix(strings.ToLower(action.(tfLeaf).text), "secretsmanager:")
		}
	}
	if !reads {
		return tfGrants{}
	}
	var out tfGrants
	if s["Principal"] != nil {
		for _, p := range asList(s["Principal"]) {
			of, _ := p.(map[string]any)
			for _, id := range asList(of["AWS"]) {
				reader, _ := id.(tfLeaf)
				out.readers = append(out.readers, reader.readers...)
			}
		}
		return out
	}
	for _, r := range asList(s["Resource"]) {
		resource, _ := r.(tfLeaf)
		out.secrets = append(out.secrets, resource.secrets...)
		out.every = out.every || named && resource.every
	}
	return out
}

// isReadAction reports whether an IAM action, which can hold * and ?, covers
// reading the value of a secret.
func isReadAction(action any) bool {
	leaf, _ := action.(tfLeaf)
	if strings.ContainsAny(leaf.text, `[\`) { // special to path.Match only
		return false
	}
	ok, err := path.Match(strings.ToLower(leaf.text), "secretsmanager:getsecretvalue")
	return ok && err == nil
}
