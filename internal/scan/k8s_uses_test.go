// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
)

// k8sUses scans one manifest and returns its "consumer edge secret" lines,
// without the owned_by edges.
func k8sUses(t *testing.T, manifest string) []string {
	t.Helper()
	dir := t.TempDir()
	writeK8sFile(t, dir, "m.yaml", manifest)
	nodes, edges, err := newK8sScanner(ScanOptions{}).Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	names := map[string]string{}
	for _, n := range nodes {
		names[n.ID] = n.Name
	}
	var out []string
	for _, e := range edges {
		if e.Type != "owned_by" {
			out = append(out, names[e.Src]+" "+string(e.Type)+" "+names[e.Dst])
		}
	}
	slices.Sort(out)
	return out
}

func TestK8sScannerFindsEveryUseOfASecret(t *testing.T) {
	workload := func(kind, podSpec string) string {
		return "kind: " + kind + "\nmetadata: {name: api, namespace: prod}\nspec: {template: {spec: " + podSpec + "}}\n"
	}
	tests := []struct {
		name, manifest string
		want           []string
	}{
		{"init container", workload("Deployment", `{
      initContainers: [{name: migrate, env: [{name: P, valueFrom: {secretKeyRef: {name: db, key: p}}}]}],
      containers: [{name: app, envFrom: [{secretRef: {name: bulk}}]}]}`),
			[]string{"prod/Deployment/api [app] injects bulk", "prod/Deployment/api [migrate] injects db"}},
		{"replica set", workload("ReplicaSet", `{containers: [{name: app, envFrom: [{secretRef: {name: bulk}}]}]}`),
			[]string{"prod/ReplicaSet/api [app] injects bulk"}},
		{"projected volume", workload("Deployment", `{
      containers: [{name: app, volumeMounts: [{name: v, mountPath: /s}]}],
      volumes: [{name: v, projected: {sources: [{configMap: {name: c}}, {secret: {name: cert}}, {secret: {name: ca}}]}}]}`),
			[]string{"prod/Deployment/api [app] mounts ca", "prod/Deployment/api [app] mounts cert"}},
		{"volume belongs to the containers that mount it", workload("Deployment", `{
      initContainers: [{name: init, volumeMounts: [{name: v, mountPath: /s}]}],
      containers: [{name: sidecar}, {name: app, volumeMounts: [{name: v, mountPath: /s}, {name: v, mountPath: /t, subPath: x}]}],
      volumes: [{name: v, secret: {secretName: cert}}]}`),
			[]string{"prod/Deployment/api [app] mounts cert", "prod/Deployment/api [init] mounts cert"}},
		{"volume that nothing mounts stays on the first container", workload("Deployment", `{
      initContainers: [{name: init}], containers: [{name: app}, {name: sidecar}],
      volumes: [{name: v, secret: {secretName: cert}}]}`),
			[]string{"prod/Deployment/api [app] mounts cert"}},
		{"list", `
kind: List
items:
- {kind: Pod, metadata: {name: p, namespace: prod}, spec: {containers: [{name: c, envFrom: [{secretRef: {name: bulk}}]}]}}
- not a manifest
- {kind: List, items: [{kind: ExternalSecret, metadata: {name: es}, spec: {target: {name: made}}}]}
`,
			[]string{"ExternalSecret/es syncs made", "prod/Pod/p [c] injects bulk"}},
		{"external secret without a target name", `
kind: ExternalSecret
metadata: {name: db, namespace: prod}
spec: {secretStoreRef: {name: aws}, data: [{secretKey: p, remoteRef: {key: prod/db}}]}
`,
			[]string{"prod/ExternalSecret/db references prod/db", "prod/ExternalSecret/db syncs db"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := k8sUses(t, tt.manifest); !slices.Equal(got, tt.want) {
				t.Errorf("uses = %q\nwant %q", got, tt.want)
			}
		})
	}
}

// sharedVolume is a Pod whose containers all mount one volume with secrets Secrets.
func sharedVolume(name string, containers, secrets int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "---\nkind: Pod\nmetadata: {name: %s}\nspec:\n  containers:\n", name)
	for i := range containers {
		fmt.Fprintf(&b, "  - {name: c%d, volumeMounts: [{name: v}]}\n", i)
	}
	b.WriteString("  volumes:\n  - name: v\n    projected:\n      sources:\n")
	for i := range secrets {
		fmt.Fprintf(&b, "      - {secret: {name: %s-%d}}\n", name, i)
	}
	return b.String()
}

func TestK8sScannerLimitsTheMountsOfAHostileManifest(t *testing.T) {
	manyPods := ""
	for i := range 6 {
		manyPods += sharedVolume(fmt.Sprintf("p%d", i), 101, 100)
	}
	tests := []struct {
		name, manifest string
		want           int // mounts edges, with 2 of the file after it
	}{
		{"one pod", sharedVolume("p", 1000, 1000), 1000 + 2},
		{"many pods", manyPods, 5*101*100 + 100 + 2 - 100*100},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			dir := t.TempDir()
			writeK8sFile(t, dir, "a.yaml", tt.manifest)
			writeK8sFile(t, dir, "b.yaml", sharedVolume("good", 2, 1))
			var warnings []string
			s := newK8sScanner(ScanOptions{Warn: func(file, reason string) { warnings = append(warnings, file+": "+reason) }})
			for range 2 { // the limit is per scan
				warnings = nil

				// Act
				nodes, edges, err := s.Scan(context.Background(), dir)
				if err != nil {
					t.Fatalf("Scan: %v", err)
				}

				// Assert: every Secret keeps a consumer, and the Action looks for "the
				// rest are ignored" to call a report incomplete.
				if len(edges) != tt.want {
					t.Errorf("edges = %d, want %d", len(edges), tt.want)
				}
				if !slices.ContainsFunc(nodes, func(n graph.Node) bool { return n.Name == "good-0" }) {
					t.Error("the file after the hostile one was not scanned")
				}
				if len(warnings) == 0 || !strings.Contains(warnings[0], "the rest are ignored") {
					t.Errorf("warnings = %q, want one that says the rest are ignored", warnings)
				}
			}
		})
	}
}

func TestK8sScannerSkipsNamesKubernetesRefuses(t *testing.T) {
	long, longest := strings.Repeat("x", 254), strings.Repeat("y", 253)
	pod := func(name, ns, container, rest string) string {
		return "kind: Pod\nmetadata: {name: " + name + ", namespace: " + ns + "}\n" +
			"spec: {containers: [{name: " + container + ", envFrom: [{secretRef: {name: ok}}]}]" + rest + "}\n"
	}
	external := func(target, key string) string {
		return "kind: ExternalSecret\nmetadata: {name: e, namespace: n}\n" +
			"spec: {target: {name: " + target + "}, data: [{remoteRef: {key: ok}}, {remoteRef: {key: " + key + "}}]}\n"
	}
	podNodes := []string{"n", "n/Pod/p [c]", "ok"}
	tests := []struct {
		name, manifest string
		want           []string // nodes
		warnings       int
	}{
		{"longest", pod("p", "n", "c", ", imagePullSecrets: [{name: "+longest+"}]"), append([]string{longest}, podNodes...), 0},
		{"pod", pod(long, "n", "c", ""), nil, 1},
		{"namespace", pod("p", long, "c", ""), nil, 1},
		{"container", pod("p", "n", long, ""), nil, 1},
		{"pull secret", pod("p", "n", "c", ", imagePullSecrets: [{name: "+long+"}]"), podNodes, 1},
		{"volume", pod("p", "n", "c", ", volumes: [{name: v, secret: {secretName: "+long+"}}]"), podNodes, 1},
		{"env", "kind: Pod\nmetadata: {name: p, namespace: n}\nspec: {containers: [{name: c, env: [{valueFrom: {secretKeyRef: {name: " +
			long + "}}}], envFrom: [{secretRef: {name: ok}}]}]}\n", podNodes, 1},
		{"env from", "kind: Pod\nmetadata: {name: p, namespace: n}\nspec: {containers: [{name: c, envFrom: [{secretRef: {name: " +
			long + "}}, {secretRef: {name: ok}}]}]}\n", podNodes, 1},
		{"target", external(long, "k"), nil, 1},
		{"backend key", external("t", strings.Repeat("z", maxBackendKey+1)), []string{"n", "n/ExternalSecret/e", "ok", "t"}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeK8sFile(t, dir, "m.yaml", tt.manifest)
			warnings := 0
			s := newK8sScanner(ScanOptions{Warn: func(string, string) { warnings++ }})

			nodes, _, err := s.Scan(context.Background(), dir)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}

			var names []string
			for _, n := range nodes {
				names = append(names, n.Name)
			}
			slices.Sort(names)
			slices.Sort(tt.want)
			if names = slices.Compact(names); !slices.Equal(names, tt.want) {
				t.Errorf("nodes = %q, want %q", names, tt.want)
			}
			if warnings != tt.warnings {
				t.Errorf("warnings = %d, want %d", warnings, tt.warnings)
			}
		})
	}
}

func TestK8sScannerReadsARepeatedBackendKeyOnce(t *testing.T) {
	dir := t.TempDir()
	writeK8sFile(t, dir, "m.yaml", "kind: ExternalSecret\nmetadata: {name: e}\nspec:\n  data:\n  - &d {remoteRef: {key: b}}\n  - *d\n  - {remoteRef: {key: a}}\n  - *d\n")

	nodes, edges, err := newK8sScanner(ScanOptions{}).Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if len(edges) != 3 { // syncs, and references to b and a
		t.Errorf("edges = %d, want 3", len(edges))
	}
	if got := nodes[0].Attrs["remote_ref_keys"]; got != "b,a" {
		t.Errorf("remote_ref_keys = %q, want %q", got, "b,a")
	}
}

func TestK8sScannerLimitsTheLinksOfAHostileManifest(t *testing.T) {
	// Arrange: each document repeats 200 Secrets in 100 containers by an alias.
	var refs, doc strings.Builder
	for i := range 200 {
		fmt.Fprintf(&refs, "{secretRef: {name: s%d}}, ", i)
	}
	doc.WriteString("---\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n  - {name: c, envFrom: &e [" + refs.String() + "]}\n")
	for i := range 99 {
		fmt.Fprintf(&doc, "  - {name: c%d, envFrom: *e}\n", i)
	}
	dir := t.TempDir()
	writeK8sFile(t, dir, "a.yaml", strings.Repeat(doc.String(), maxK8sLinks/(100*200)+1))
	var warnings []string
	s := newK8sScanner(ScanOptions{Warn: func(file, reason string) { warnings = append(warnings, file+": "+reason) }})

	// Act
	_, edges, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	// Assert
	if len(edges) != maxK8sLinks {
		t.Errorf("edges = %d, want %d", len(edges), maxK8sLinks)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "the rest are ignored") {
		t.Errorf("warnings = %q, want one that says the rest are ignored", warnings)
	}
}
