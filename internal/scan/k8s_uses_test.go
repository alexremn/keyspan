// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"fmt"
	"maps"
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
	pod := func(name, ns, secret string) string {
		return "---\nkind: Pod\nmetadata: {name: " + name + ", namespace: " + ns + "}\n" +
			"spec: {containers: [{name: c, envFrom: [{secretRef: {name: " + secret + "}}, {secretRef: {name: ok}}]}]}\n"
	}
	dir := t.TempDir()
	writeK8sFile(t, dir, "m.yaml", pod("a", "n", long)+pod(long, "n", "s1")+pod("b", long, "s2")+pod("c", "n", longest))
	warnings := 0
	s := newK8sScanner(ScanOptions{Warn: func(string, string) { warnings++ }})

	nodes, _, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	names := map[string]bool{}
	for _, n := range nodes {
		names[n.Name] = true
	}
	want := map[string]bool{"n/Pod/a [c]": true, "n/Pod/c [c]": true, "ok": true, longest: true, "n": true}
	if !maps.Equal(names, want) {
		t.Errorf("nodes = %v, want %v", names, want)
	}
	if warnings != 3 {
		t.Errorf("warnings = %d, want 3", warnings)
	}
}
