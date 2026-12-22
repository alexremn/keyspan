// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/alexremn/keyspan/internal/graph"
)

const (
	tfSurface = "terraform"
	tfSecret  = "aws_secretsmanager_secret"
	tfVersion = "aws_secretsmanager_secret_version"
	tfRole    = "aws_iam_role"
	tfUser    = "aws_iam_user"
	tfPolicy  = "aws_iam_policy"
	tfTask    = "aws_ecs_task_definition"
	tfDoc     = "data.aws_iam_policy_document"

	tfSecretPolicy = "aws_secretsmanager_secret_policy"
)

// Limits on untrusted Terraform.
const (
	// maxTerraformSize bounds a file, and maxModuleSize the files of a folder, which
	// are in memory together and take over 200 times their size there.
	maxTerraformSize = 64 << 10
	maxModuleSize    = 1 << 20
	// maxTerraformNesting and maxTerraformOperators bound what the parser recurses
	// into, as a stack overflow ends the process: it takes over 20,000 levels.
	maxTerraformNesting   = 200
	maxTerraformOperators = 2000
	// maxTerraformLinks bounds a scan: every policy can read every secret through
	// one shared policy document.
	maxTerraformLinks = 50000
	// maxTerraformName bounds the label of a block, which every link repeats.
	maxTerraformName = 255
	// maxVersionSecrets bounds the secrets that one version can stand for: it has
	// one, or a choice of a few.
	maxVersionSecrets = 8
)

// terraformScanner finds AWS Secrets Manager secrets in *.tf files, and the IAM
// roles, users, groups and ECS tasks that read them. It follows the references
// between the blocks of one folder, which is a Terraform module, and what the
// modules of the scan hand to each other, and evaluates nothing else. It never
// reads a secret's value.
type terraformScanner struct {
	opts ScanOptions
}

func newTerraformScanner(opts ScanOptions) *terraformScanner { return &terraformScanner{opts: opts} }

func (s *terraformScanner) Name() string { return tfSurface }

func (s *terraformScanner) Scan(ctx context.Context, root string) ([]graph.Node, []graph.Edge, error) {
	folders := map[string][]tfFile{}
	policies := newTFPolicyUses()
	walk := s.opts
	walk.Warn = func(file, reason string) { // a policy can be attached in what is skipped
		policies.partial = true
		s.opts.warn(file, reason)
	}
	err := walkFiles(ctx, root, walk, isTerraformPath, func(p, rel string) {
		folders[path.Dir(rel)] = append(folders[path.Dir(rel)], tfFile{p, rel})
	})
	if err != nil {
		return nil, nil, err
	}
	out := &tfOutput{repo: s.opts.Repo, seen: map[string]bool{}, edge: map[string]int{}, every: map[string]tfEveryReader{}, who: map[string]graph.Node{}}
	dirs := slices.Sorted(maps.Keys(folders))
	known := map[string]bool{}
	for _, dir := range dirs {
		known[moduleDir(dir)] = true
	}
	work := maxTerraformWork
	const tooMuchWork = "too many references between locals and policies in this folder; the rest are ignored"

	flows := &tfFlows{into: map[tfPort][]tfFlow{}, called: map[tfPort]bool{}, found: map[tfPort][]graph.Node{}, policies: policies}
	secrets := map[string]map[string][]graph.Node{} // tfModule.secretOf of each folder
	cut := map[string]bool{}                        // the folders that ran out of work
	full := false
	for _, dir := range dirs {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		m := s.load(dir, folders[dir], known, &work)
		m.secretNodes(out)
		secrets[dir] = m.secretOf
		m.hideDefaults()
		handed := full || m.handOver(flows)
		if full || !handed || work <= 0 || m.skipped {
			flows.policies.partial = true
		}
		m.usePolicies(flows.policies)
		switch {
		case work <= 0:
			cut[dir] = true
			s.opts.warn(dir, tooMuchWork)
		case !handed:
			full = true
			s.opts.warn(dir, fmt.Sprintf("over %d secrets handed between modules in this scan; the rest are ignored", maxTerraformFlows))
		}
	}

	flows.policies.settle()

	tooManyLinks := fmt.Sprintf("over %d readers of secrets in this scan; the rest are ignored", maxTerraformLinks)
	// A folder is parsed again, as all of them do not fit in memory.
	quiet := &terraformScanner{opts: ScanOptions{Repo: s.opts.Repo}}
	for _, dir := range dirs {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		m := quiet.load(dir, folders[dir], known, &work)
		m.secretOf = secrets[dir]
		m.flows = flows
		m.hideDefaults()
		linked := m.readers(out) && m.tasks(out)
		if work <= 0 {
			if !cut[dir] {
				s.opts.warn(dir, tooMuchWork)
			}
		} else if !linked {
			s.opts.warn(dir, tooManyLinks)
			return out.nodes, out.edges, nil
		}
	}
	if !out.linkEvery() {
		s.opts.warn(".", tooManyLinks)
	}
	return out.nodes, out.edges, nil
}

type tfFile struct{ path, rel string }

// moduleDir returns the folder of a module as names show it: "" for the root.
func moduleDir(dir string) string {
	if dir == "." {
		return ""
	}
	return dir
}

// load parses the files of a folder, and gives it its part of the work.
func (s *terraformScanner) load(dir string, files []tfFile, folders map[string]bool, work *int) *tfModule {
	m := newTFModule(s.opts.Repo, moduleDir(dir), work)
	size := 0
	for _, f := range files {
		src := s.read(f.path, f.rel)
		m.skipped = m.skipped || src == nil
		if size += len(src); size > maxModuleSize {
			m.skipped = true
			s.opts.warn(dir, fmt.Sprintf("over %d MB of Terraform in one folder; the rest are ignored", maxModuleSize>>20))
			break
		}
		if body := s.parse(src, f.rel); body == nil {
			m.skipped = true
		} else if !m.add(body, f.rel) {
			m.skipped = true
			s.opts.warn(f.rel, fmt.Sprintf("a name over %d characters; ignored", maxTerraformName))
		}
	}
	*work = min(max(*work, 0), maxTerraformWork) + size*tfWorkPerByte
	for _, b := range m.blocks["module"] {
		if folder, ok := m.callee(b, folders); ok {
			m.calls[b.name] = folder
		}
	}
	return m
}

// isTerraformPath reports whether rel is a Terraform file that is not part of a
// downloaded module.
func isTerraformPath(rel string) bool {
	return strings.HasSuffix(rel, ".tf") && !slices.Contains(strings.Split(rel, "/"), ".terraform")
}

// read returns the text of a Terraform file, or nothing after a warning.
func (s *terraformScanner) read(file, rel string) []byte {
	f, err := os.Open(file) // #nosec G304 -- a file of the folder the user scans
	if err != nil {
		s.opts.warn(rel, "cannot be read")
		return nil
	}
	defer func() { _ = f.Close() }()
	src, err := io.ReadAll(io.LimitReader(f, maxTerraformSize+1))
	if err != nil {
		s.opts.warn(rel, "cannot be read")
		return nil
	}
	if len(src) > maxTerraformSize {
		s.opts.warn(rel, fmt.Sprintf("over %d KB; not scanned", maxTerraformSize>>10))
		return nil
	}
	return src
}

// parse returns the content of a Terraform file, or nil after a warning.
func (s *terraformScanner) parse(src []byte, rel string) (body *hclsyntax.Body) {
	defer func() { // the parser panics when it finds a mistake of its own
		if recover() != nil {
			s.opts.warn(rel, "not valid Terraform")
			body = nil
		}
	}()
	deepest, operators, matched := nesting(src)
	if deepest > maxTerraformNesting || operators > maxTerraformOperators {
		s.opts.warn(rel, "nested too deeply; not scanned")
		return nil
	}
	if matched {
		if f, diags := hclsyntax.ParseConfig(src, rel, hcl.InitialPos); !diags.HasErrors() {
			return f.Body.(*hclsyntax.Body)
		}
	}
	s.opts.warn(rel, "not valid Terraform")
	return nil
}

// closers has the token that closes each token that opens something.
var closers = map[hclsyntax.TokenType]hclsyntax.TokenType{
	hclsyntax.TokenOBrace:          hclsyntax.TokenCBrace,
	hclsyntax.TokenOBrack:          hclsyntax.TokenCBrack,
	hclsyntax.TokenOParen:          hclsyntax.TokenCParen,
	hclsyntax.TokenOQuote:          hclsyntax.TokenCQuote,
	hclsyntax.TokenOHeredoc:        hclsyntax.TokenCHeredoc,
	hclsyntax.TokenTemplateInterp:  hclsyntax.TokenTemplateSeqEnd,
	hclsyntax.TokenTemplateControl: hclsyntax.TokenTemplateSeqEnd,
}

// nesting returns what the parser recurses into: the most brackets, quotes and
// templates that are open at once in src, and the number of the operators that
// nest without one. It reports false at a bracket that closes another one than the
// last, which the parser goes past as if it was not there.
func nesting(src []byte) (deepest, operators int, matched bool) {
	tokens, _ := hclsyntax.LexConfig(src, "", hcl.InitialPos) // the parser reports errors
	var open []hclsyntax.TokenType                            // what closes each
	for i, t := range tokens {
		switch t.Type {
		case hclsyntax.TokenBang, hclsyntax.TokenQuestion, hclsyntax.TokenStar, hclsyntax.TokenTemplateControl:
			operators++
		case hclsyntax.TokenMinus:
			if i+1 == len(tokens) || tokens[i+1].Type != hclsyntax.TokenNumberLit {
				operators++
			}
		case hclsyntax.TokenCBrace, hclsyntax.TokenCBrack, hclsyntax.TokenCParen,
			hclsyntax.TokenCQuote, hclsyntax.TokenCHeredoc, hclsyntax.TokenTemplateSeqEnd:
			if len(open) == 0 || open[len(open)-1] != t.Type {
				return deepest, operators, false
			}
			open = open[:len(open)-1]
		}
		if closer, ok := closers[t.Type]; ok {
			open = append(open, closer)
			deepest = max(deepest, len(open))
		}
	}
	return deepest, operators, true
}

// tfBlock is a resource or data block, and the file it is in.
type tfBlock struct {
	name string
	file string
	line int
	body *hclsyntax.Body
}

func (b *tfBlock) attr(name string) hclsyntax.Expression {
	if a := b.body.Attributes[name]; a != nil {
		return a.Expr
	}
	return nil
}

func (b *tfBlock) location() graph.Location {
	return graph.Location{File: b.file, Line: b.line, Surface: tfSurface}
}

// tfModule is what the scanner uses of the files of one folder.
type tfModule struct {
	repo   string
	dir    string
	blocks map[string][]*tfBlock           // by type; a data block's starts with "data."
	values map[string]hclsyntax.Expression // of "var.<name>" (the default) and "local.<name>"
	// defaults has the values that only count in a text; see hideDefaults.
	defaults map[string]hclsyntax.Expression
	work     *int // left for the folder; see spend
	// variables has what an expression refers to, as finding it can be slow.
	variables map[hclsyntax.Expression][]hcl.Traversal
	// loop has what "each.value", "<iterator>.value" or the variable of a for
	// stands for in the round that is being read.
	loop map[string]hclsyntax.Expression
	// secretOf has the secrets that a secret, a version of it or a database stands for,
	// by address.
	secretOf  map[string][]graph.Node
	documents map[string]*tfBlock // the policy documents, by address
	lookups   map[string]*tfBlock // the blocks that only name a secret, by address
	grants    map[string]tfGrants // see documentGrants
	calls     map[string]string   // the folders of the modules it calls, by name
	flows     *tfFlows            // nil in the first pass
	skipped   bool                // a part of its files was not read
	onlyTexts bool                // see grantText
}

func newTFModule(repo, dir string, work *int) *tfModule {
	return &tfModule{
		repo:      repo,
		dir:       dir,
		blocks:    map[string][]*tfBlock{},
		values:    map[string]hclsyntax.Expression{},
		defaults:  map[string]hclsyntax.Expression{},
		work:      work,
		variables: map[hclsyntax.Expression][]hcl.Traversal{},
		loop:      map[string]hclsyntax.Expression{},
		secretOf:  map[string][]graph.Node{},
		documents: map[string]*tfBlock{},
		lookups:   map[string]*tfBlock{},
		grants:    map[string]tfGrants{},
		calls:     map[string]string{},
	}
}

// add adds the blocks and locals of a file, and reports whether all their names
// were short enough.
func (m *tfModule) add(body *hclsyntax.Body, file string) bool {
	ok := true
	for _, b := range body.Blocks {
		kind, labels := b.Type, b.Labels
		switch {
		case b.Type == "locals":
			for name, a := range b.Body.Attributes {
				if len(name) > maxTerraformName {
					ok = false
					continue
				}
				m.values["local."+name] = a.Expr
			}
			continue
		case b.Type == "variable" && len(labels) == 1:
			if len(labels[0]) > maxTerraformName {
				ok = false
				continue
			}
			if a := b.Body.Attributes["default"]; a != nil {
				m.values["var."+labels[0]] = a.Expr
			}
			continue
		case b.Type == "resource" && len(labels) == 2:
			kind = labels[0]
		case b.Type == "data" && len(labels) == 2:
			kind = "data." + labels[0]
		case (b.Type == "module" || b.Type == "output") && len(labels) == 1:
		default:
			continue
		}
		name := labels[len(labels)-1]
		if len(name) > maxTerraformName {
			ok = false
			continue
		}
		block := &tfBlock{name: name, file: file, line: b.TypeRange.Start.Line, body: b.Body}
		m.blocks[kind] = append(m.blocks[kind], block)
		switch kind {
		case tfDoc:
			m.documents[kind+"."+name] = block
		case tfDataSecret, tfDataVersion, tfVersion:
			m.lookups[kind+"."+name] = block
		}
	}
	return ok
}

// tfOutput collects the nodes and edges of a scan, each once.
type tfOutput struct {
	repo  string
	nodes []graph.Node
	edges []graph.Edge
	seen  map[string]bool // node IDs
	edge  map[string]int  // the index of an edge, by ID
	links int
	every map[string]tfEveryReader // who may read every secret, by consumer and policy
	who   map[string]graph.Node    // the consumers of every, by ID
	cut   bool                     // there was no room for all of every
}

// tfEveryReader is a consumer that a policy lets read every secret.
type tfEveryReader struct {
	consumer string // its ID
	policy   string
	at       graph.Location
}

func (o *tfOutput) add(n graph.Node) {
	if !o.seen[n.ID] {
		o.seen[n.ID] = true
		o.nodes = append(o.nodes, n)
	}
}

// link says that the consumer called address uses a secret, and reports false
// once the scan has maxTerraformLinks links or the folder no work left.
func (o *tfOutput) link(m *tfModule, address string, secret graph.Node, et graph.EdgeType, ev string, loc graph.Location) bool {
	if o.links == maxTerraformLinks || !m.spend(tfStepCost) {
		return false
	}
	consumer := m.consumer(address)
	o.add(consumer)
	o.add(secret) // one that is known only by its name is new
	if secret.Attrs["module"] != m.dir {
		ev += ", through module calls"
	}
	if o.addEdge(structuralEdge(consumer.ID, secret.ID, et, ev, secret.Name, loc)) {
		o.links++
	}
	return true
}

// addEdge adds an edge, or only its location when the edge is there: each file can
// have other owners. It reports false when there was nothing to add, as also for a
// guess of what is known.
func (o *tfOutput) addEdge(e graph.Edge) bool {
	i, ok := o.edge[e.ID]
	if !ok {
		o.edge[e.ID] = len(o.edges)
		o.edges = append(o.edges, e)
		return true
	}
	at, loc := &o.edges[i].Provenance.Locations, e.Provenance.Locations[0]
	if o.edges[i].Confidence > e.Confidence || slices.Contains(*at, loc) {
		return false
	}
	*at = append(*at, loc)
	return true
}

// readsEvery notes that a policy lets the consumer called address read every secret.
// The secrets are known after the last folder; see linkEvery.
func (o *tfOutput) readsEvery(m *tfModule, address, policy string, loc graph.Location) bool {
	if !m.spend(tfStepCost) {
		return false
	}
	consumer := m.consumer(address)
	key := consumer.ID + policy
	if _, ok := o.every[key]; !ok && len(o.every) == maxTerraformLinks {
		o.cut = true
		return true // the other folders can still have exact links
	}
	if _, ok := o.who[consumer.ID]; !ok { // a consumer can have many policies
		o.who[consumer.ID] = consumer
	}
	o.every[key] = tfEveryReader{consumer: consumer.ID, policy: policy, at: loc}
	return true
}

// linkEvery links who may read every secret to all secrets of the scan, and reports
// whether there was room for all. Which account and region a role or a secret is in
// is not known, so these links are as unsure as those by name, and come after the
// others. Each pair counts as a link, also when there was one.
func (o *tfOutput) linkEvery() bool {
	var secrets []graph.Node
	for _, n := range o.nodes {
		if n.Type == graph.NodeSecret {
			secrets = append(secrets, n)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(o.every)) {
		r := o.every[key]
		for _, secret := range secrets {
			if o.links == maxTerraformLinks {
				return false
			}
			o.links++
			o.add(o.who[r.consumer])
			e := structuralEdge(r.consumer, secret.ID, graph.EdgeReferences, r.policy+", allows every secret", secret.Name, r.at)
			e.Confidence = graph.ConfNameMatch
			o.addEdge(e)
		}
	}
	return !o.cut
}

// consumer is the node of a block of the module that uses secrets.
func (m *tfModule) consumer(address string) graph.Node {
	return graph.Node{
		ID:    graph.NodeID(graph.NodeConsumer, m.nodeKey(address)),
		Type:  graph.NodeConsumer,
		Name:  strings.TrimPrefix(m.dir+"/"+address, "/"),
		Attrs: map[string]string{"surface": tfSurface, "repo": m.repo, "module": m.dir},
	}
}

// nodeKey is the canonical key of a block of the module.
func (m *tfModule) nodeKey(address string) string {
	return "tf:" + keyPart(m.repo) + "/" + keyPart(m.dir) + "/" + address
}

// secretNodes adds the module's secrets, also those that RDS makes for a database,
// and records what each version of one stands for. A secret whose name is not known offline is called by its address, which other
// modules use too, so name-match skips it.
func (m *tfModule) secretNodes(out *tfOutput) {
	node := func(address, name string) graph.Node {
		n := graph.Node{
			ID:    graph.NodeID(graph.NodeSecret, m.nodeKey(address)),
			Type:  graph.NodeSecret,
			Name:  name,
			Attrs: map[string]string{"surface": tfSurface, "repo": out.repo, "module": m.dir},
		}
		if n.Name == "" {
			n.Name = address
			n.Attrs["unnamed"] = "true"
		}
		return n
	}
	add := func(block string, n graph.Node) {
		out.add(n)
		m.secretOf[block] = []graph.Node{n}
	}
	for _, b := range m.blocks[tfSecret] {
		address := tfSecret + "." + b.name
		add(address, node(address, m.text(b.attr("name"))))
	}
	for _, kind := range tfDatabases {
		for _, b := range m.blocks[kind] {
			address := kind + "." + b.name
			password := node(address+"."+tfManagedSecret, "") // AWS picks its name
			if strings.HasPrefix(kind, "data.") {             // it has one if something reads that
				m.secretOf[address] = []graph.Node{password}
			} else if m.isSet(b.attr("manage_master_user_password")) {
				add(address, password)
			}
		}
	}
	m.each(tfVersion, func(b *tfBlock) bool { // its arn is the secret's
		address := tfVersion + "." + b.name
		secrets := unique(slices.Concat(m.secretOf[address], m.secretsIn(b.attr("secret_id"))))
		m.secretOf[address] = slices.Clone(secrets[:min(len(secrets), maxVersionSecrets)])
		return true
	})
}

// tasks links each container of an ECS task to the secrets it gets, and reports
// whether all links were made.
func (m *tfModule) tasks(out *tfOutput) bool {
	return m.each(tfTask, func(b *tfBlock) bool {
		for i, c := range asList(m.data(b.attr("container_definitions"))) {
			container, _ := c.(map[string]any)
			name := fmt.Sprint(i)
			if leaf, _ := container["name"].(tfLeaf); leaf.text != "" && len(leaf.text) <= maxTerraformName {
				name = leaf.text
			}
			address := fmt.Sprintf("%s.%s [%s]", tfTask, b.name, name)
			for _, s := range asList(container["secrets"]) {
				values := s // a list that is not written out here, as another module hands it over
				if entry, ok := s.(map[string]any); ok {
					values = entry["valueFrom"]
				}
				for _, from := range asList(values) {
					leaf, _ := from.(tfLeaf)
					for _, secret := range leaf.secrets {
						if !out.link(m, address, secret, graph.EdgeInjects, "container_definitions.secrets", b.location()) {
							return false
						}
					}
				}
			}
		}
		return true
	})
}
