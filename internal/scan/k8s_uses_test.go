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

func TestK8sScannerLimitsTheMountsOfAHostileManifest(t *testing.T) {
	// Arrange: 1000 containers that each mount one volume with 1000 Secrets.
	var b strings.Builder
	b.WriteString("kind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n")
	for i := range 1000 {
		fmt.Fprintf(&b, "  - {name: c%d, volumeMounts: [{name: v}]}\n", i)
	}
	b.WriteString("  volumes:\n  - name: v\n    projected:\n      sources:\n")
	for i := range 1000 {
		fmt.Fprintf(&b, "      - {secret: {name: s%d}}\n", i)
	}
	dir := t.TempDir()
	writeK8sFile(t, dir, "a.yaml", b.String())
	writeK8sFile(t, dir, "b.yaml", "kind: Pod\nmetadata: {name: q}\nspec: {containers: [{name: c, envFrom: [{secretRef: {name: kept}}]}]}\n")
	var warnings []string
	s := newK8sScanner(ScanOptions{Warn: func(file, reason string) { warnings = append(warnings, file+": "+reason) }})

	// Act
	nodes, edges, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	// Assert: the Action looks for "the rest are ignored" to call a report incomplete.
	if len(edges) != maxK8sMounts+1 {
		t.Errorf("edges = %d, want %d mounts and the other file's 1", len(edges), maxK8sMounts)
	}
	if !slices.ContainsFunc(nodes, func(n graph.Node) bool { return n.Name == "kept" }) {
		t.Error("the file after the hostile one was not scanned")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "the rest are ignored") {
		t.Errorf("warnings = %q, want one that says the rest are ignored", warnings)
	}
}
