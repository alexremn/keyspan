// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/alexremn/keyspan/internal/graph"
)

// maxTerraformFlows bounds what the modules of a scan hand to each other: a
// for_each can hand a list of secrets over many times.
const maxTerraformFlows = 50000

const (
	tfDataSecret  = "data." + tfSecret
	tfDataVersion = "data." + tfVersion
)

// tfCallArgs are the arguments of a module block that are not variables of it.
var tfCallArgs = []string{"source", "version", "count", "for_each", "providers", "depends_on"}

// tfPort is a variable ("var.<name>") or an output ("output.<name>") of the module
// in a folder, or only the entry of it that is called key. A policy is one too, by its
// address, and tfWholeModule.
type tfPort struct{ folder, name, key string }

// tfFlow is what one expression hands to a port: secrets, and what other ports get.
type tfFlow struct {
	key     string // the entry it is, or "" when it can be any of them
	secrets []graph.Node
	from    []tfPort
	same    bool // it is all of from[0], so an entry of one is that entry of the other
	unsure  bool // it is an entry whose key is not known
	// policies are of the folder the expression is in, or tfWholeModule.
	policies []tfPort
}

// tfFlows has what the modules of a scan hand to each other. The first pass over
// the folders fills it, and the second reads it, as a module can get a secret from
// a folder that is read after it.
type tfFlows struct {
	into map[tfPort][]tfFlow // by the port without a key
	size int
	// called has the variables that a call hands something to.
	called map[tfPort]bool
	found  map[tfPort][]graph.Node // see handed
	// policies has what the modules do with policies.
	policies *tfPolicyUses
}

// callee returns the folder that a module block calls, when it is one of folders.
// Nothing outside the scanned files is looked at.
func (m *tfModule) callee(b *tfBlock, folders map[string]bool) (string, bool) {
	source, _ := literal(b.attr("source"))
	if !strings.HasPrefix(source, "./") && !strings.HasPrefix(source, "../") {
		return "", false
	}
	folder := path.Join(m.dir, source)
	if folder == "." {
		folder = ""
	}
	return folder, folders[folder]
}

// handOver adds what the module's outputs return, its variables have as a default and
// its calls hand to other modules, and reports whether there was room for all of it.
func (m *tfModule) handOver(flows *tfFlows) bool {
	for _, name := range slices.Sorted(maps.Keys(m.defaults)) { // it can hold an ARN
		if !m.flow(flows, tfPort{folder: m.dir, name: name}, m.defaults[name]) {
			return false
		}
	}
	for _, b := range m.blocks["output"] {
		if !m.flow(flows, tfPort{folder: m.dir, name: "output." + b.name}, b.attr("value")) {
			return false
		}
	}
	return m.each("module", func(b *tfBlock) bool {
		folder, ok := m.calls[b.name]
		if !ok {
			return true
		}
		if !m.spend(tfStepCost * len(b.body.Attributes)) {
			return false
		}
		for _, name := range slices.Sorted(maps.Keys(b.body.Attributes)) {
			if len(name) > maxTerraformName || slices.Contains(tfCallArgs, name) {
				continue
			}
			port := tfPort{folder: folder, name: "var." + name}
			before := len(flows.into[port])
			if !m.flow(flows, port, b.attr(name)) {
				return false
			}
			if len(flows.into[port]) > before {
				flows.called[port] = true
			}
		}
		return true
	})
}

// flow adds what expr hands to a port, by entry when expr is an object.
func (m *tfModule) flow(flows *tfFlows, port tfPort, expr hclsyntax.Expression) bool {
	value := m.resolve(expr, 0)
	object, ok := value.(*hclsyntax.ObjectConsExpr)
	if !ok {
		f := tfFlow{}
		f.secrets, f.from, f.policies = m.origins(expr)
		if t, ok := value.(*hclsyntax.ScopeTraversalExpr); ok && len(f.from) == 1 {
			_, whole := m.port(t.Traversal)
			f.same = whole
		}
		return m.addFlow(flows, port, f)
	}
	for _, item := range object.Items {
		f := tfFlow{key: m.key(item.KeyExpr, 0)}
		f.unsure = f.key == ""
		f.secrets, f.from, f.policies = m.origins(item.ValueExpr)
		if !m.addFlow(flows, port, f) {
			return false
		}
	}
	return true
}

func (m *tfModule) addFlow(flows *tfFlows, port tfPort, f tfFlow) bool {
	if uses := flows.policies; uses.handed+len(f.policies) > maxTerraformFlows {
		uses.partial = true
		f.policies = nil
	}
	flows.policies.handed += len(f.policies)
	n := len(f.secrets) + len(f.from)
	if n+len(f.policies) == 0 {
		return m.spend(tfStepCost)
	}
	if flows.size += n; flows.size > maxTerraformFlows {
		return false
	}
	flows.policies.into[port] = append(flows.policies.into[port], f)
	if n > 0 { // the search for secrets need not read the others
		flows.into[port] = append(flows.into[port], f)
	}
	return m.spend(tfStepCost * max(n, 1))
}

// port returns the port that t reads, and whether t is all of it. It is the zero
// port when t is something else.
func (m *tfModule) port(t hcl.Traversal) (tfPort, bool) {
	attr, _ := nth(t, 1).(hcl.TraverseAttr)
	p, next := tfPort{folder: m.dir, name: "var." + attr.Name}, 2
	switch t.RootName() {
	case "var":
	case "module":
		folder, ok := m.calls[attr.Name]
		if !ok {
			return tfPort{}, false
		}
		if _, ok := nth(t, next).(hcl.TraverseIndex); ok { // an instance of it
			next++
		}
		output, ok := nth(t, next).(hcl.TraverseAttr)
		if !ok {
			return tfPort{}, false
		}
		p, next = tfPort{folder: folder, name: "output." + output.Name}, next+1
	default:
		return tfPort{}, false
	}
	if attr.Name == "" || len(p.name) > maxTerraformName {
		return tfPort{}, false
	}
	if step := nth(t, next); step != nil {
		p.key = stepName(step)
		return p, false
	}
	return p, true
}

// origins returns the secrets that expr refers to in its module, the variables and
// outputs of modules that it reads, and the policies: those of the module, and
// tfWholeModule for each module that is not read by an output.
func (m *tfModule) origins(expr hclsyntax.Expression) (secrets []graph.Node, ports, policies []tfPort) {
	seen := map[tfPort]bool{}
	add := func(p tfPort) {
		if p.name != "" && !seen[p] && m.spend(tfStepCost) {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	addPolicy := func(p tfPort) {
		if !seen[p] { // the reference to it is paid for, and secrets need the work
			seen[p] = true
			policies = append(policies, p)
		}
	}
	found, looked := map[string]bool{}, map[string]bool{}
	// What the expression that is followed now has, however many references it holds.
	var passwords func() map[string]bool
	var names func() []string
	var whole map[string]bool     // the folders of modules that it refers to without an output
	named := map[hcl.Range]bool{} // see namedIn
	m.follow(expr, func(e hclsyntax.Expression) {
		passwords = sync.OnceValue(func() map[string]bool { return m.passwordsIn(e) })
		names = sync.OnceValue(func() []string { return m.namesIn(e) })
		whole = map[string]bool{}
		_ = hclsyntax.VisitAll(e, func(n hclsyntax.Node) hcl.Diagnostics {
			if t, ok := n.(*hclsyntax.TemplateExpr); ok { // any string in quotes is one
				secrets = m.addNamed(secrets, secretInARN(m.partText(t)))
			}
			if r, ok := namedIn(n); ok && m.onlyTexts {
				named[r] = true
			}
			return nil
		})
	}, func(t hcl.Traversal) []hclsyntax.Expression {
		for _, kind := range []string{tfSecret, tfVersion} {
			if a := blockAddress(t, kind); a != "" && !found[a] && m.spend(tfStepCost*len(m.secretOf[a])) {
				found[a] = true
				secrets = append(secrets, m.secretOf[a]...)
			}
		}
		for _, kind := range tfDatabases {
			if a := blockAddress(t, kind); m.secretOf[a] != nil && !found[a] && passwords()[a] {
				found[a] = true
				secrets = append(secrets, m.secretOf[a]...)
			}
		}
		for _, kind := range []string{tfDataSecret, tfDataVersion, tfVersion} {
			if a := blockAddress(t, kind); a != "" && !looked[a] {
				looked[a] = true
				return m.lookup(a, &secrets)
			}
		}
		if a := blockAddress(t, tfPolicy); a != "" {
			if !m.onlyTexts || !isNamed(t[2:]) && !named[t.SourceRange()] {
				addPolicy(tfPort{folder: m.dir, name: a})
			}
			return nil
		}
		if t.RootName() == "module" && !hasOutput(t) {
			call, _ := nth(t, 1).(hcl.TraverseAttr)
			folder, ok := m.calls[call.Name]
			if !ok || whole[folder] || !m.spend(tfPartCost*len(names())) {
				return nil
			}
			whole[folder] = true
			addPolicy(tfPort{folder: folder, name: tfWholeModule})
			for _, name := range names() { // as in module.x[*].arn
				if name = "output." + name; len(name) <= maxTerraformName {
					add(tfPort{folder: folder, name: name})
				}
			}
			return nil
		}
		p, _ := m.port(t)
		add(p)
		return nil
	})
	if len(secrets) > 1 { // a version can be found in two ways
		secrets = unique(secrets)
	}
	return secrets, ports, policies
}

// lookup adds the secret that a data block, or a version of a secret, names, and
// returns the expressions that can also refer to one: a name can be the default of a
// variable that a call hands a secret to.
func (m *tfModule) lookup(address string, secrets *[]graph.Node) []hclsyntax.Expression {
	b := m.lookups[address]
	if b == nil {
		return nil
	}
	for _, attr := range []string{"name", "secret_id"} { // the latter can be an ARN too
		if name := m.text(b.attr(attr)); name != "" && !strings.HasPrefix(name, "arn:") {
			*secrets = m.addNamed(*secrets, name)
		}
	}
	return []hclsyntax.Expression{b.attr("name"), b.attr("arn"), b.attr("secret_id")}
}

// hasOutput reports whether t, which starts with "module", names an output.
func hasOutput(t hcl.Traversal) bool {
	_, direct := nth(t, 2).(hcl.TraverseAttr)
	_, instance := nth(t, 3).(hcl.TraverseAttr)
	return direct || instance
}

// namesIn returns the attributes that e reads of what it loops over.
func (m *tfModule) namesIn(e hclsyntax.Expression) []string {
	if r := e.Range(); !m.spend(tfStepCost + r.End.Byte - r.Start.Byte) {
		return nil
	}
	names := map[string]bool{}
	_ = hclsyntax.VisitAll(e, func(n hclsyntax.Node) hcl.Diagnostics {
		var step hcl.Traverser
		switch n := n.(type) {
		case *hclsyntax.RelativeTraversalExpr:
			step = nth(n.Traversal, 0)
		case *hclsyntax.ScopeTraversalExpr:
			step = nth(n.Traversal, 1)
		}
		if attr, ok := step.(hcl.TraverseAttr); ok {
			names[attr.Name] = true
		}
		return nil
	})
	return slices.Sorted(maps.Keys(names))
}

// handed returns the secrets that a port gets from all modules of the scan.
func (m *tfModule) handed(port tfPort) []graph.Node {
	if m.flows == nil { // still being filled
		return nil
	}
	if found, ok := m.flows.found[port]; ok {
		return found
	}
	var out []graph.Node
	seen := map[tfPort]bool{port: true}
	for todo := []tfPort{port}; len(todo) > 0; todo = todo[1:] {
		p := todo[0]
		for _, f := range m.flows.into[tfPort{folder: p.folder, name: p.name}] {
			if !m.spend(tfStepCost * (1 + len(f.secrets) + len(f.from))) {
				return unique(out)
			}
			if f.key != "" && p.key != "" && f.key != p.key {
				continue
			}
			out = append(out, f.secrets...)
			for _, from := range f.from {
				if f.same {
					from.key = p.key
				}
				if !seen[from] {
					seen[from] = true
					todo = append(todo, from)
				}
			}
		}
	}
	m.flows.found[port] = unique(out)
	return m.flows.found[port]
}

// hideDefaults makes a variable that a call sets stand for the secrets it gets, also
// from its default, and not for the default as it is written. Before the calls are
// known, that is every variable. The default still counts in a text.
func (m *tfModule) hideDefaults() {
	for _, name := range slices.Sorted(maps.Keys(m.values)) {
		if !strings.HasPrefix(name, "var.") {
			continue
		}
		port := tfPort{folder: m.dir, name: name}
		if m.flows == nil || m.flows.called[port] && len(m.handed(port)) > 0 {
			m.defaults[name] = m.values[name]
			delete(m.values, name)
		}
	}
}

// addNamed adds the secret that the module knows only by its name in AWS, unless name
// is "". Which account it is in is not known, so it is not merged with another of that
// name.
func (m *tfModule) addNamed(secrets []graph.Node, name string) []graph.Node {
	if name == "" || !m.spend(2*tfStepCost) { // the node has a map of its own
		return secrets
	}
	return append(secrets, graph.Node{
		ID:    graph.NodeID(graph.NodeSecret, m.nodeKey("name/"+keyPart(name))),
		Type:  graph.NodeSecret,
		Name:  name,
		Attrs: map[string]string{"surface": tfSurface, "repo": m.repo, "module": m.dir},
	})
}

// tfUnknown stands for the parts of a text that are not known. It is not allowed in
// the name of a secret.
const tfUnknown = "\x00"

// maxTerraformARN is the longest ARN that is read, with the name of a secret in it.
const maxTerraformARN = 2 * maxSecretName

// partText returns the text of a string, with tfUnknown for what is not known.
func (m *tfModule) partText(t *hclsyntax.TemplateExpr) string {
	if s, ok := literal(t); ok {
		return s
	}
	if len(t.Parts) == 0 {
		return ""
	}
	if first, _ := literal(t.Parts[0]); !strings.HasPrefix(first, "arn:") {
		return ""
	}
	var b strings.Builder
	for _, part := range t.Parts {
		s := m.text(part)
		if s == "" {
			s = tfUnknown
		}
		if b.Len()+len(s) > maxTerraformARN {
			return ""
		}
		b.WriteString(s)
	}
	return b.String()
}

var (
	tfSecretARN = regexp.MustCompile(`^arn:[^:]*:secretsmanager:[^:]*:[^:]*:secret:([^:]+)(:[^:]*){0,3}$`)
	// tfARNSuffix is what AWS adds to a name in an ARN, or a pattern for it.
	tfARNSuffix = regexp.MustCompile(`-(\*|\?{6}|[a-zA-Z0-9]{6})$`)
	// tfSecretName is what AWS accepts, and the ! of tfManaged.
	tfSecretName = regexp.MustCompile(`^[a-zA-Z0-9/_+=.@!-]+$`)
	// tfManaged is how the names start that AWS gives to its own secrets: rds!db-<id>.
	tfManaged = regexp.MustCompile(`^[a-z-]+![a-z]*$`)
)

// secretInARN returns the name of the secret that an ARN is about, or "" when it is
// not known or can be more than one. Six small letters at the end are taken for a
// part of the name, as an ARN may lack the suffix that AWS adds.
func secretInARN(arn string) string {
	if !strings.HasPrefix(arn, "arn:") || len(arn) > maxTerraformARN {
		return ""
	}
	match := tfSecretARN.FindStringSubmatch(arn)
	if match == nil {
		return ""
	}
	name := match[1]
	if suffix := tfARNSuffix.FindString(name); suffix != "" && strings.Trim(suffix, "-abcdefghijklmnopqrstuvwxyz") != "" {
		name = strings.TrimSuffix(name, suffix)
	}
	if !tfSecretName.MatchString(name) || len(name) > maxSecretName || tfManaged.MatchString(name) {
		return ""
	}
	return name
}
