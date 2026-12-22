// SPDX-License-Identifier: Apache-2.0

// internal/scan/k8s.go
package scan

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/normalize"
)

// workloadKinds are the pod-spec-bearing kinds whose containers we scan.
var workloadKinds = map[string]bool{
	"Deployment":  true,
	"StatefulSet": true,
	"DaemonSet":   true,
	"CronJob":     true,
	"Job":         true,
	"Pod":         true,
	"ReplicaSet":  true,
}

// k8sScanner walks a root for *.yaml/*.yml manifests, streaming-decodes every
// document (multi-doc safe), and emits Consumer/Secret/Owner nodes plus
// injects/mounts/pulls/syncs/owned_by edges. It reads KEY NAMES ONLY and never
// decodes secret data:/stringData: values unless FingerprintInline is set.
type k8sScanner struct {
	opts       ScanOptions
	mounts     int  // mounts edges emitted by the current Scan
	overMounts bool // the current Scan has warned about maxK8sMounts
	links      int  // edges to Secrets emitted by the current Scan
}

// maxK8sMounts bounds a scan: a manifest of a few KB can multiply its containers
// by the Secrets of a volume they all mount. 111 real workloads have 15 in all.
// Past it a volume counts for one container, so that no Secret is lost.
const maxK8sMounts = 50000

// maxK8sLinks bounds all edges to Secrets in a scan, far above any real one: a YAML
// alias repeats a list of references for a few bytes.
const maxK8sLinks = 200000

// maxK8sName is the longest name Kubernetes accepts, for any object. A longer one
// would be stored again in every edge.
const maxK8sName = 253

// maxBackendKey does the same for a key in a secret store, whose limits differ. The
// longest known one is an AWS ARN of 2048 characters.
const maxBackendKey = 2048

func newK8sScanner(opts ScanOptions) *k8sScanner {
	return &k8sScanner{opts: opts}
}

func (s *k8sScanner) Name() string { return "k8s" }

func (s *k8sScanner) Scan(ctx context.Context, root string) ([]graph.Node, []graph.Edge, error) {
	var nodes []graph.Node
	var edges []graph.Edge
	s.mounts, s.overMounts, s.links = 0, false, 0

	walkErr := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			if path == root {
				return err
			}
			s.opts.warn(rel, "cannot be read")
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if path != root && (d.Name() == ".git" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !isYAMLPath(path) {
			return nil
		}
		if !d.Type().IsRegular() {
			s.opts.warn(rel, "not a regular file")
			return nil
		}
		fileNodes, fileEdges := s.scanFile(path, rel)
		nodes = append(nodes, fileNodes...)
		edges = append(edges, fileEdges...)
		return nil
	})
	if walkErr != nil {
		return nil, nil, walkErr
	}
	return nodes, edges, nil
}

// isYAMLPath reports whether path has a YAML extension. Named distinctly from
// gha.go's isYAMLFile to avoid a package-level redeclaration in package scan.
func isYAMLPath(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

// scanFile streaming-decodes every YAML document in a single file. yaml.v3's
// Decoder.Decode loop is mandatory: a single Unmarshal silently drops every
// document after the first `---`. A file that cannot be opened or parsed is
// reported through opts.Warn; what was read before the error is still returned.
func (s *k8sScanner) scanFile(path, rel string) ([]graph.Node, []graph.Edge) {
	f, err := os.Open(path)
	if err != nil {
		s.opts.warn(rel, "cannot be read")
		return nil, nil
	}
	defer f.Close()

	var nodes []graph.Node
	var edges []graph.Edge
	dec := yaml.NewDecoder(f)
	for {
		var raw any
		decErr := dec.Decode(&raw)
		if errors.Is(decErr, io.EOF) {
			break
		}
		if decErr != nil {
			s.opts.warn(rel, "not valid YAML")
			break
		}
		for _, doc := range manifests(raw, nil) {
			dn, de := s.dispatch(doc, rel)
			nodes = append(nodes, dn...)
			edges = append(edges, de...)
		}
	}
	return nodes, edges
}

// manifests appends to out the manifests in a YAML document: the document, or the
// items of a List, as kubectl get -o yaml writes them.
func manifests(raw any, out []map[string]any) []map[string]any {
	doc, ok := raw.(map[string]any)
	if !ok {
		return out
	}
	if doc["kind"] != "List" {
		return append(out, doc)
	}
	items, _ := doc["items"].([]any)
	for _, item := range items {
		out = manifests(item, out)
	}
	return out
}

// dispatch routes a single decoded manifest by its kind.
func (s *k8sScanner) dispatch(doc map[string]any, rel string) ([]graph.Node, []graph.Edge) {
	if len(s.validNames(rel, metaName(doc), metaNamespace(doc))) < 2 {
		return nil, nil
	}
	kind, _ := doc["kind"].(string)
	switch {
	case workloadKinds[kind]:
		return s.scanWorkload(doc, kind, rel)
	case kind == "Secret":
		return s.scanSecret(doc, rel)
	case kind == "ExternalSecret":
		return s.scanExternalSecret(doc, rel)
	case kind == "Namespace":
		return s.scanNamespace(doc)
	default:
		return nil, nil
	}
}

// validNames returns the names that Kubernetes would accept by their length, and
// warns when it leaves one out.
func (s *k8sScanner) validNames(rel string, names ...string) []string {
	valid := noLongerThan(maxK8sName, names)
	if len(valid) < len(names) {
		s.opts.warn(rel, fmt.Sprintf("a name over %d characters, which Kubernetes refuses; ignored", maxK8sName))
	}
	return valid
}

func noLongerThan(limit int, names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return len(n) > limit })
}

// mayLink counts an edge to a Secret, and reports false once the scan has
// maxK8sLinks of them.
func (s *k8sScanner) mayLink(rel string) bool {
	s.links++
	if s.links == maxK8sLinks+1 {
		s.opts.warn(rel, fmt.Sprintf("over %d uses of Secrets in this scan; the rest are ignored", maxK8sLinks))
	}
	return s.links <= maxK8sLinks
}

func (s *k8sScanner) scanWorkload(doc map[string]any, kind, rel string) ([]graph.Node, []graph.Edge) {
	ns := metaNamespace(doc)
	name := metaName(doc)
	spec := podSpec(doc, kind)
	containers := containerMaps(spec, "containers")
	if len(containers) == 0 {
		return nil, nil
	}
	containers = append(containers, containerMaps(spec, "initContainers")...)
	for _, c := range containers {
		cName, _ := c["name"].(string)
		if len(s.validNames(rel, cName)) == 0 {
			return nil, nil
		}
	}

	loc := graph.Location{File: rel, Surface: "k8s"}
	var nodes []graph.Node
	var edges []graph.Edge
	link := func(consumerID string, secretNames []string, et graph.EdgeType, ev string) {
		for _, secretName := range secretNames {
			if !s.mayLink(rel) {
				return
			}
			sn := s.secretNode(ns, secretName)
			nodes = append(nodes, sn)
			edges = append(edges, k8sEdge(consumerID, sn.ID, et, ev, secretName, loc))
		}
	}

	// References of the pod itself (imagePullSecrets, a volume that no container
	// mounts) attach to the first container so they always have a Consumer source.
	firstConsumerID := ""
	mountedBy := map[string][]string{} // volume name -> consumers

	for i, c := range containers {
		cName, _ := c["name"].(string)
		consumer := s.consumerNode(ns, kind, name, cName)
		nodes = append(nodes, consumer)
		if i == 0 {
			firstConsumerID = consumer.ID
		}
		for volume := range mountedVolumes(c) {
			mountedBy[volume] = append(mountedBy[volume], consumer.ID)
		}
		if ns != "" {
			owner, oe := ownerEdge(consumer.ID, ns)
			nodes = append(nodes, owner)
			edges = append(edges, oe)
		}
		link(consumer.ID, s.validNames(rel, envSecretKeyRefs(c)...), graph.EdgeInjects, "secretKeyRef")       // env[].valueFrom.secretKeyRef
		link(consumer.ID, s.validNames(rel, envFromSecretRefs(c)...), graph.EdgeInjects, "envFrom.secretRef") // envFrom[].secretRef
	}
	volumes, _ := spec["volumes"].([]any)
	for _, v := range volumes {
		volume, _ := v.(map[string]any)
		name, _ := volume["name"].(string)
		consumers := mountedBy[name]
		if len(consumers) == 0 {
			consumers = []string{firstConsumerID}
		}
		secrets := s.validNames(rel, volumeSecrets(volume)...) // volumes[].secret, volumes[].projected
		if len(consumers) > 1 && s.mounts+len(consumers)*len(secrets) > maxK8sMounts {
			consumers = consumers[:1]
			if !s.overMounts {
				s.opts.warn(rel, fmt.Sprintf("over %d mounts of Secrets in this scan; a volume that exceeds it counts only for its first container, the rest are ignored", maxK8sMounts))
			}
			s.overMounts = true
		}
		s.mounts += len(consumers) * len(secrets)
		for _, consumerID := range consumers {
			link(consumerID, secrets, graph.EdgeMounts, "volume.secret")
		}
	}
	link(firstConsumerID, s.validNames(rel, imagePullSecrets(spec)...), graph.EdgePulls, "imagePullSecret") // imagePullSecrets[].name, lower signal

	return nodes, edges
}

func (s *k8sScanner) consumerNode(ns, kind, name, container string) graph.Node {
	canonicalKey := fmt.Sprintf("k8s:%s/%s/%s/%s#%s",
		keyPart(s.opts.Repo), keyPart(ns), keyPart(kind), keyPart(name), keyPart(container))
	return graph.Node{
		ID:   graph.NodeID(graph.NodeConsumer, canonicalKey),
		Type: graph.NodeConsumer,
		Name: inNamespace(ns, fmt.Sprintf("%s/%s [%s]", kind, name, container)),
		Attrs: map[string]string{
			"surface":   "k8s",
			"kind":      kind,
			"namespace": ns,
			"container": container,
			"repo":      s.opts.Repo,
		},
	}
}

// k8sEdge is a structural edge src -> dst (directed, confidence 1.0) of type
// et, found at loc through the evidence ev and the token.
func k8sEdge(src, dst string, et graph.EdgeType, ev, token string, loc graph.Location) graph.Edge {
	return graph.Edge{
		ID:         graph.EdgeID(src, dst, et),
		Src:        src,
		Dst:        dst,
		Type:       et,
		Direction:  graph.Directed,
		Confidence: 1.0,
		Provenance: graph.Provenance{
			RuleID:        string(et),
			Evidence:      []string{ev},
			Locations:     []graph.Location{loc},
			MatchedTokens: []string{token},
		},
	}
}

// ownerEdge builds the namespace Owner node and a consumer → owner owned_by
// edge (directed, conf 1.0).
func ownerEdge(consumerID, ns string) (graph.Node, graph.Edge) {
	ownerID := graph.NodeID(graph.NodeOwner, "ns:"+ns)
	owner := graph.Node{
		ID:    ownerID,
		Type:  graph.NodeOwner,
		Name:  ns,
		Attrs: map[string]string{"kind": "namespace"},
	}
	edge := graph.Edge{
		ID:         graph.EdgeID(consumerID, ownerID, graph.EdgeOwnedBy),
		Src:        consumerID,
		Dst:        ownerID,
		Type:       graph.EdgeOwnedBy,
		Direction:  graph.Directed,
		Confidence: 1.0,
		Provenance: graph.Provenance{
			RuleID:        string(graph.EdgeOwnedBy),
			Evidence:      []string{"metadata.namespace"},
			MatchedTokens: []string{ns},
		},
	}
	return owner, edge
}

// envSecretKeyRefs returns secret names from container env[].valueFrom.secretKeyRef.
func envSecretKeyRefs(c map[string]any) []string {
	var out []string
	env, _ := c["env"].([]any)
	for _, e := range env {
		em, ok := e.(map[string]any)
		if !ok {
			continue
		}
		vf, _ := em["valueFrom"].(map[string]any)
		ref, _ := vf["secretKeyRef"].(map[string]any)
		if n, _ := ref["name"].(string); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// envFromSecretRefs returns secret names from container envFrom[].secretRef.
func envFromSecretRefs(c map[string]any) []string {
	var out []string
	envFrom, _ := c["envFrom"].([]any)
	for _, e := range envFrom {
		em, ok := e.(map[string]any)
		if !ok {
			continue
		}
		ref, _ := em["secretRef"].(map[string]any)
		if n, _ := ref["name"].(string); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// volumeSecrets returns the secrets a pod volume holds: secret.secretName and
// projected.sources[].secret.name.
func volumeSecrets(volume map[string]any) []string {
	var out []string
	if n, _ := mapAt(volume, "secret")["secretName"].(string); n != "" {
		out = append(out, n)
	}
	sources, _ := mapAt(volume, "projected")["sources"].([]any)
	for _, src := range sources {
		m, _ := src.(map[string]any)
		if n, _ := mapAt(m, "secret")["name"].(string); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// mountedVolumes returns the names of the volumes a container mounts.
func mountedVolumes(c map[string]any) map[string]bool {
	out := map[string]bool{}
	mounts, _ := c["volumeMounts"].([]any)
	for _, mount := range mounts {
		m, _ := mount.(map[string]any)
		if n, _ := m["name"].(string); n != "" {
			out[n] = true
		}
	}
	return out
}

// imagePullSecrets returns secret names from spec.imagePullSecrets[].name.
func imagePullSecrets(spec map[string]any) []string {
	var out []string
	ips, _ := spec["imagePullSecrets"].([]any)
	for _, p := range ips {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		if n, _ := pm["name"].(string); n != "" {
			out = append(out, n)
		}
	}
	return out
}

func (s *k8sScanner) scanSecret(doc map[string]any, _ string) ([]graph.Node, []graph.Edge) {
	name := metaName(doc)
	if name == "" {
		return nil, nil
	}
	node := s.secretNode(metaNamespace(doc), name)

	// KEY NAMES ONLY by default: never decode data:/stringData:. Only when
	// FingerprintInline is set do we read values, hash them, and discard the raw.
	if s.opts.FingerprintInline {
		if fp := s.fingerprintInlineSecret(doc); fp != "" {
			node.Fingerprint = fp
		}
	}
	return []graph.Node{node}, nil
}

// fingerprintInlineSecret returns the HMAC fingerprint of the Secret's
// credential, or "" when it cannot tell which value that is. stringData wins
// over data for the same key, as in Kubernetes. The credential is the value of
// the first key, by name, that names a password, secret or token, else a key
// that is not public; else the only value of a Secret with one key, unless that
// key is public or names a user or a place. A shared username, host or public key
// must not link two Secrets. Placeholders are never used. Raw values are discarded (§4.4).
func (s *k8sScanner) fingerprintInlineSecret(doc map[string]any) string {
	keys := map[string]bool{}
	values := map[string]string{}
	data, _ := doc["data"].(map[string]any)
	for k, v := range data {
		keys[k] = true
		if enc, ok := v.(string); ok {
			if raw, err := base64.StdEncoding.DecodeString(enc); err == nil {
				values[k] = string(raw)
			}
		}
	}
	stringData, _ := doc["stringData"].(map[string]any)
	for k, v := range stringData {
		keys[k] = true
		if raw, ok := v.(string); ok {
			values[k] = raw
		}
	}
	sorted := slices.Sorted(maps.Keys(values))
	for _, rank := range []int{credentialSecret, credentialKey} {
		for _, k := range sorted {
			if credentialRank(k) == rank && !isPlaceholder(values[k]) {
				return normalize.Fingerprint(s.opts.Salt, values[k])
			}
		}
	}
	if len(keys) != 1 || len(sorted) != 1 || notSecret(sorted[0]) || isPlaceholder(values[sorted[0]]) {
		return ""
	}
	return normalize.Fingerprint(s.opts.Salt, values[sorted[0]])
}

const (
	credentialNone = iota
	credentialSecret
	credentialKey
)

// secretEndings end a key that holds a secret, compared in lower case without
// separators, so that PGPASSWORD and ssh-privatekey count.
var secretEndings = []string{"password", "passwd", "passphrase", "pwd", "secret", "token",
	"privatekey", "credential", "credentials", "dsn", "webhook"}

// publicWords mark a key whose value is not secret, such as a public key, a
// reCAPTCHA site key or a KMS key ARN. publicEndings are the same for a key
// written as one word, compared as secretEndings are.
var (
	publicWords   = map[string]bool{"public": true, "pub": true, "site": true, "kms": true, "arn": true}
	publicEndings = []string{"publickey", "pubkey", "sitekey", "kmskey"}
)

// openEndings end a key that names a user or a place, or holds certificates or
// public host keys.
var openEndings = []string{"user", "name", "login", "email", "host", "url", "uri",
	"port", "endpoint", "region", "address", "crt", "cert", "certificate",
	"cabundle", "knownhosts"}

// credentialRank says whether a Secret key names a password, secret or token
// (credentialSecret), another key (credentialKey), or no credential.
func credentialRank(key string) int {
	k := strings.ToLower(nonAlnum.ReplaceAllString(key, ""))
	if hasAnySuffix(k, secretEndings) {
		return credentialSecret
	}
	if !strings.HasSuffix(k, "key") && !strings.HasSuffix(k, "auth") {
		return credentialNone
	}
	if isPublic(key) {
		return credentialNone
	}
	return credentialKey
}

// isPublic reports whether key names a public key or the ID of a key.
func isPublic(key string) bool {
	for _, w := range wordRe.FindAllString(key, -1) {
		if publicWords[strings.ToLower(w)] {
			return true
		}
	}
	return hasAnySuffix(strings.ToLower(nonAlnum.ReplaceAllString(key, "")), publicEndings)
}

// notSecret reports whether key names something other than a credential.
func notSecret(key string) bool {
	words := wordRe.FindAllString(key, -1)
	if n := len(words); n > 1 && strings.EqualFold(words[n-2], "ca") && strings.EqualFold(words[n-1], "pem") { // not replica.pem
		return true
	}
	return isPublic(key) || hasAnySuffix(strings.ToLower(nonAlnum.ReplaceAllString(key, "")), openEndings)
}

var nonAlnum = regexp.MustCompile(`[^A-Za-z0-9]`)

func hasAnySuffix(s string, suffixes []string) bool {
	return slices.ContainsFunc(suffixes, func(x string) bool { return strings.HasSuffix(s, x) })
}

// storeSecretNode builds the Secret node for a backend key in the secret store
// that scope names, keyed store:<repo>/<scope>/<key>, so an AWS/Vault scanner
// can attach to the same identity in v1.1 (§5.3).
func (s *k8sScanner) storeSecretNode(scope, key string) graph.Node {
	canonicalKey := "store:" + keyPart(s.opts.Repo) + "/" + scope + "/" + normalize.IdentityName(key)
	return graph.Node{
		ID:    graph.NodeID(graph.NodeSecret, canonicalKey),
		Type:  graph.NodeSecret,
		Name:  key,
		Attrs: map[string]string{"backend_key": key, "repo": s.opts.Repo, "surface": "store"},
	}
}

// storeScope names the secret store an ExternalSecret reads from:
// <kind>/<name>, or <kind>/<ns>/<name> for a namespaced SecretStore, each part
// escaped for a key. An empty kind is a SecretStore, as in ESO.
func storeScope(spec map[string]any, ns string) string {
	ref, _ := spec["secretStoreRef"].(map[string]any)
	kind, _ := ref["kind"].(string)
	name, _ := ref["name"].(string)
	if kind == "" {
		kind = "SecretStore"
	}
	if kind == "SecretStore" {
		return kind + "/" + keyPart(ns) + "/" + keyPart(name)
	}
	return keyPart(kind) + "/" + keyPart(name)
}

func (s *k8sScanner) scanExternalSecret(doc map[string]any, rel string) ([]graph.Node, []graph.Edge) {
	ns := metaNamespace(doc)
	spec, _ := doc["spec"].(map[string]any)
	if spec == nil {
		return nil, nil
	}
	target, _ := spec["target"].(map[string]any)
	targetName, _ := target["name"].(string)
	if targetName == "" {
		targetName = metaName(doc) // the default in ESO
	}
	if targetName == "" || len(s.validNames(rel, targetName)) == 0 {
		// No materialized Secret to pivot on; nothing structural to emit.
		return nil, nil
	}

	allKeys := externalSecretRemoteKeys(spec)
	remoteKeys := noLongerThan(maxBackendKey, allKeys)
	if len(remoteKeys) < len(allKeys) {
		s.opts.warn(rel, fmt.Sprintf("a backend key over %d characters; ignored", maxBackendKey))
	}
	consumer := s.externalSecretConsumer(ns, metaName(doc), targetName, remoteKeys)

	// Pivot: the materialized k8s Secret, keyed by target.name in the same
	// namespace — the SAME key a workload's injects/mounts edge resolves to (§6 reference-chain).
	pivot := s.secretNode(ns, targetName)
	loc := graph.Location{File: rel, Surface: "k8s"}
	nodes := []graph.Node{consumer, pivot}
	edges := []graph.Edge{k8sEdge(consumer.ID, pivot.ID, graph.EdgeSyncs, "spec.target.name", targetName, loc)}

	// Store-keyed backend node per remoteRef key + a references edge
	// ExternalSecret -> store:<key>. This edge is what the reference-chain rule
	// (§6) pivots on: store:<key> <-references- ExternalSecret -syncs-> pivot k8s
	// Secret <-injects/mounts- workload. Without it the 0.90 rule is dead against
	// real scan output (it would only fire on hand-built test graphs).
	scope := storeScope(spec, ns)
	for _, k := range remoteKeys {
		if !s.mayLink(rel) {
			break
		}
		sn := s.storeSecretNode(scope, k)
		nodes = append(nodes, sn)
		edges = append(edges, k8sEdge(consumer.ID, sn.ID, graph.EdgeReferences, "spec.data[].remoteRef.key", k, loc))
	}

	if ns != "" {
		owner, oe := ownerEdge(consumer.ID, ns)
		nodes = append(nodes, owner)
		edges = append(edges, oe)
	}

	return nodes, edges
}

// externalSecretConsumer builds the consumer node of an ExternalSecret.
func (s *k8sScanner) externalSecretConsumer(ns, name, target string, remoteKeys []string) graph.Node {
	return graph.Node{
		ID:   graph.NodeID(graph.NodeConsumer, fmt.Sprintf("k8s:%s/%s/ExternalSecret/%s", keyPart(s.opts.Repo), keyPart(ns), keyPart(name))),
		Type: graph.NodeConsumer,
		Name: inNamespace(ns, "ExternalSecret/"+name),
		Attrs: map[string]string{
			"surface":         "k8s",
			"kind":            "ExternalSecret",
			"namespace":       ns,
			"target":          target,
			"remote_ref_keys": strings.Join(remoteKeys, ","),
			"repo":            s.opts.Repo,
		},
	}
}

// externalSecretRemoteKeys collects backend keys, each once, from spec.data[].remoteRef.key
// and spec.dataFrom[].extract.key / spec.dataFrom[].find (best-effort).
func externalSecretRemoteKeys(spec map[string]any) []string {
	var out []string
	seen := map[string]bool{}
	add := func(k string) {
		if k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	data, _ := spec["data"].([]any)
	for _, d := range data {
		dm, ok := d.(map[string]any)
		if !ok {
			continue
		}
		ref, _ := dm["remoteRef"].(map[string]any)
		k, _ := ref["key"].(string)
		add(k)
	}
	dataFrom, _ := spec["dataFrom"].([]any)
	for _, d := range dataFrom {
		dm, ok := d.(map[string]any)
		if !ok {
			continue
		}
		ext, _ := dm["extract"].(map[string]any)
		k, _ := ext["key"].(string)
		add(k)
	}
	return out
}

func (s *k8sScanner) scanNamespace(doc map[string]any) ([]graph.Node, []graph.Edge) {
	name := metaName(doc)
	if name == "" {
		return nil, nil
	}
	canonicalKey := "ns:" + name
	return []graph.Node{{
		ID:    graph.NodeID(graph.NodeOwner, canonicalKey),
		Type:  graph.NodeOwner,
		Name:  name,
		Attrs: map[string]string{"kind": "namespace"},
	}}, nil
}

// metaName extracts metadata.name; "" if absent.
func metaName(doc map[string]any) string {
	meta, _ := doc["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	return name
}

// inNamespace prefixes a consumer's display name with ns/, unless ns is empty.
func inNamespace(ns, name string) string {
	if ns == "" {
		return name
	}
	return ns + "/" + name
}

// metaNamespace extracts metadata.namespace; "" if absent. The namespace a
// manifest without one lands in is decided at apply time, so none is assumed.
func metaNamespace(doc map[string]any) string {
	meta, _ := doc["metadata"].(map[string]any)
	ns, _ := meta["namespace"].(string)
	return ns
}

// secretNode builds the Secret node of the k8s Secret called name in namespace
// ns, keyed k8s:<repo>/<ns>/<identity-canonical name>.
func (s *k8sScanner) secretNode(ns, name string) graph.Node {
	return graph.Node{
		ID:    graph.NodeID(graph.NodeSecret, fmt.Sprintf("k8s:%s/%s/%s", keyPart(s.opts.Repo), keyPart(ns), keyPart(normalize.IdentityName(name)))),
		Type:  graph.NodeSecret,
		Name:  name,
		Attrs: map[string]string{"repo": s.opts.Repo, "surface": "k8s", "namespace": ns},
	}
}

// containerMaps returns the containers under key in a pod spec.
func containerMaps(spec map[string]any, key string) []map[string]any {
	raw, _ := spec[key].([]any)
	var out []map[string]any
	for _, c := range raw {
		if cm, ok := c.(map[string]any); ok {
			out = append(out, cm)
		}
	}
	return out
}

// podSpec navigates to the PodSpec map for a given workload kind.
func podSpec(doc map[string]any, kind string) map[string]any {
	spec, _ := doc["spec"].(map[string]any)
	if spec == nil {
		return nil
	}
	switch kind {
	case "Pod":
		return spec
	case "CronJob":
		jt, _ := spec["jobTemplate"].(map[string]any)
		jtSpec, _ := jt["spec"].(map[string]any)
		tmpl, _ := jtSpec["template"].(map[string]any)
		return mapAt(tmpl, "spec")
	default: // Deployment, StatefulSet, DaemonSet, ReplicaSet, Job
		tmpl, _ := spec["template"].(map[string]any)
		return mapAt(tmpl, "spec")
	}
}

func mapAt(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	v, _ := m[key].(map[string]any)
	return v
}
