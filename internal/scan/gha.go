// SPDX-License-Identifier: Apache-2.0

// internal/scan/gha.go
package scan

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"sort"
	"strings"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/normalize"

	yaml "gopkg.in/yaml.v3"
)

const (
	ghaSurface           = "gha"
	ghaReferenceRuleID   = "gha-reference"
	ghaEnvIndirectRuleID = "gha-env-indirection"
	ghaWorkflowsRelpath  = ".github/workflows"
)

type ghaScanner struct {
	opts ScanOptions
}

func newGHAScanner(opts ScanOptions) *ghaScanner { return &ghaScanner{opts: opts} }

func (s *ghaScanner) Name() string { return ghaSurface }

func (s *ghaScanner) Scan(ctx context.Context, root string) ([]graph.Node, []graph.Edge, error) {
	// Reads go through r so no symlink leads outside root; k8s reports a bad root.
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, nil
	}
	defer r.Close()
	entries, ok := s.readWorkflowsDir(r)
	if !ok {
		return nil, nil, nil
	}

	var nodes []graph.Node
	var edges []graph.Edge
	seenNode := map[string]bool{}
	seenEdge := map[string]bool{}

	addNode := func(n graph.Node) {
		if seenNode[n.ID] {
			return
		}
		seenNode[n.ID] = true
		nodes = append(nodes, n)
	}
	addEdge := func(e graph.Edge) {
		if seenEdge[e.ID] {
			return
		}
		seenEdge[e.ID] = true
		edges = append(edges, e)
	}

	for _, entry := range entries {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		s.scanWorkflowFile(r, entry, addNode, addEdge)
	}

	// Fold CODEOWNERS ownership into the same gha surface result.
	coNodes, coEdges := scanCodeowners(r, s.opts)
	for _, n := range coNodes {
		addNode(n)
	}
	for _, e := range coEdges {
		addEdge(e)
	}

	return nodes, edges, nil
}

// readWorkflowsDir lists the workflows directory in r without following a
// symlink at its last element. It reports false when the directory is missing,
// and warns when the path is not a directory or cannot be read, which includes
// a path that leads outside r.
func (s *ghaScanner) readWorkflowsDir(r *os.Root) ([]os.DirEntry, bool) {
	info, err := r.Lstat(ghaWorkflowsRelpath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	if err == nil && !info.IsDir() {
		s.opts.warn(ghaWorkflowsRelpath, "not a directory")
		return nil, false
	}
	var entries []os.DirEntry
	if err == nil {
		entries, err = fs.ReadDir(r.FS(), ghaWorkflowsRelpath)
	}
	if err != nil {
		s.opts.warn(ghaWorkflowsRelpath, "cannot be read")
		return nil, false
	}
	return entries, true
}

func isYAMLFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")
}

// scanWorkflowFile scans one entry of the workflows directory. Entries that are
// not YAML are ignored; a symlink, other non-regular file or unreadable file is
// skipped with a warning.
func (s *ghaScanner) scanWorkflowFile(
	r *os.Root,
	entry os.DirEntry,
	addNode func(graph.Node),
	addEdge func(graph.Edge),
) {
	if entry.IsDir() || !isYAMLFile(entry.Name()) {
		return
	}
	relpath := ghaWorkflowsRelpath + "/" + entry.Name()
	if !entry.Type().IsRegular() {
		s.opts.warn(relpath, "not a regular file")
		return
	}
	raw, err := r.ReadFile(relpath)
	if err != nil {
		s.opts.warn(relpath, "cannot be read")
		return
	}
	wf, err := decodeWorkflow(raw)
	if err != nil {
		s.opts.warn(relpath, "not valid YAML")
		return
	}
	if usesAllSecrets(wf) {
		s.opts.warn(relpath, "uses the whole secrets context")
	}

	if refs := secretRefs(without(wf, "on", "jobs")); len(refs) > 0 {
		consumerID := s.addConsumer(relpath, map[string]string{"file": relpath}, addNode)
		for _, secretName := range refs {
			s.emitSecretReference(consumerID, secretName, relpath, ghaReferenceRuleID, addNode, addEdge)
		}
	}

	wfEnv := envSecrets(wf["env"])
	jobs := asMap(wf["jobs"])
	for _, jobName := range sortedKeys(jobs) {
		s.scanJob(relpath, jobName, asMap(jobs[jobName]), wfEnv, addNode, addEdge)
	}
}

func (s *ghaScanner) scanJob(
	relpath, jobName string,
	job map[string]any,
	wfEnv map[string][]string,
	addNode func(graph.Node),
	addEdge func(graph.Edge),
) {
	uses, _ := job["uses"].(string)
	if job["secrets"] == "inherit" && uses != "" && !strings.HasPrefix(uses, "./") {
		s.opts.warn(relpath, "passes every secret to another repository's workflow")
	}

	jobRef := relpath + "#" + jobName
	if refs := secretRefs(without(job, "steps")); len(refs) > 0 {
		consumerID := s.addConsumer(jobRef, map[string]string{"file": relpath, "job": jobName}, addNode)
		for _, secretName := range refs {
			s.emitSecretReference(consumerID, secretName, relpath, ghaReferenceRuleID, addNode, addEdge)
		}
	}

	jobEnv := mergeEnv(wfEnv, envSecrets(job["env"]))
	steps, _ := job["steps"].([]any)
	for idx, rawStep := range steps {
		step := asMap(rawStep)
		stepName := stepLabel(step, idx)
		consumerID := s.addConsumer(jobRef+"."+stepName,
			map[string]string{"file": relpath, "job": jobName, "step": stepName}, addNode)

		// Indirect references go first: both rules give the same edge ID and the
		// first one wins, so a secret read through env.KEY keeps that evidence.
		for _, secretName := range envRefs(step, mergeEnv(jobEnv, envSecrets(step["env"]))) {
			s.emitSecretReference(consumerID, secretName, relpath, ghaEnvIndirectRuleID, addNode, addEdge)
		}
		for _, secretName := range secretRefs(step) {
			s.emitSecretReference(consumerID, secretName, relpath, ghaReferenceRuleID, addNode, addEdge)
		}
	}
}

// decodeWorkflow decodes a workflow with every scalar kept as written, so a step
// named 3.10 stays "3.10" and all keys are strings.
func decodeWorkflow(raw []byte) (map[string]any, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	keepScalarText(&doc)
	var wf map[string]any
	err := doc.Decode(&wf)
	return wf, err
}

func keepScalarText(n *yaml.Node) {
	if n.Kind == yaml.ScalarNode && n.Tag != "!!null" && n.Tag != "!!merge" {
		n.Tag = "!!str"
	}
	for _, child := range n.Content {
		keepScalarText(child)
	}
}

// asMap returns v as a map, or nil when the workflow has another shape there.
func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// without returns a copy of m that lacks the given keys.
func without(m map[string]any, keys ...string) map[string]any {
	out := maps.Clone(m)
	for _, k := range keys {
		delete(out, k)
	}
	return out
}

// addConsumer adds the consumer at ref, <path>[#<job>[.<step>]], keyed by the
// repo and named gha:<ref>, and returns its ID.
func (s *ghaScanner) addConsumer(ref string, attrs map[string]string, addNode func(graph.Node)) string {
	attrs["surface"] = ghaSurface
	attrs["repo"] = s.opts.Repo
	id := graph.NodeID(graph.NodeConsumer, "gha:"+keyPart(s.opts.Repo)+"/"+ref)
	addNode(graph.Node{ID: id, Type: graph.NodeConsumer, Name: "gha:" + ref, Attrs: attrs})
	return id
}

// emitSecretReference adds the repo's GitHub secret and an edge to it from the consumer.
func (s *ghaScanner) emitSecretReference(
	consumerID, secretRawName, relpath, ruleID string,
	addNode func(graph.Node),
	addEdge func(graph.Edge),
) {
	secretID := graph.NodeID(graph.NodeSecret, "gha:"+keyPart(s.opts.Repo)+"/"+keyPart(normalize.IdentityName(secretRawName)))
	addNode(graph.Node{
		ID:    secretID,
		Type:  graph.NodeSecret,
		Name:  secretRawName,
		Attrs: map[string]string{"repo": s.opts.Repo, "surface": ghaSurface},
	})
	edgeID := graph.EdgeID(consumerID, secretID, graph.EdgeReferences)
	var evidence string
	if ruleID == ghaEnvIndirectRuleID {
		evidence = fmt.Sprintf("env key resolves to secrets.%s in %s", secretRawName, relpath)
	} else {
		evidence = fmt.Sprintf("secrets.%s referenced in %s", secretRawName, relpath)
	}
	addEdge(graph.Edge{
		ID:         edgeID,
		Src:        consumerID,
		Dst:        secretID,
		Type:       graph.EdgeReferences,
		Direction:  graph.Directed,
		Confidence: 1.0,
		Provenance: graph.Provenance{
			RuleID:        ruleID,
			Evidence:      []string{evidence},
			Locations:     []graph.Location{{File: relpath, Surface: ghaSurface}},
			MatchedTokens: []string{secretRawName},
		},
	})
}

// envSecrets maps each key of an env block to the secrets in its value. Keys
// without a secret are left out, so they never hide an outer key that has one.
func envSecrets(env any) map[string][]string {
	out := map[string][]string{}
	for k, v := range asMap(env) {
		if refs := secretRefs(v); len(refs) > 0 {
			out[k] = refs
		}
	}
	return out
}

// mergeEnv layers child env over parent env (child wins), returning a new map.
func mergeEnv(parent, child map[string][]string) map[string][]string {
	out := make(map[string][]string, len(parent)+len(child))
	maps.Copy(out, parent)
	maps.Copy(out, child)
	return out
}

func stepLabel(step map[string]any, idx int) string {
	for _, key := range []string{"id", "name"} {
		if label, _ := step[key].(string); label != "" {
			return label
		}
	}
	return fmt.Sprintf("step%d", idx)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
