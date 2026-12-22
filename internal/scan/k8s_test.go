// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
	"github.com/alexremn/keyspan/internal/normalize"
)

func writeK8sFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func TestK8sScannerWorkloadEmitsInjectsMountsPulls(t *testing.T) {
	dir := t.TempDir()
	writeK8sFile(t, dir, "deploy.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      imagePullSecrets:
        - name: registry-creds
      volumes:
        - name: vol
          secret:
            secretName: tls-secret
      containers:
        - name: app
          env:
            - name: TOKEN
              valueFrom:
                secretKeyRef:
                  name: api-secret
                  key: token
          envFrom:
            - secretRef:
                name: bulk-secret
`)

	s := newK8sScanner(ScanOptions{})
	nodes, edges, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan error: %v", err)
	}

	byType := map[graph.EdgeType]int{}
	for _, e := range edges {
		byType[e.Type]++
	}
	if byType[graph.EdgeInjects] != 2 {
		t.Errorf("expected 2 injects edges (secretKeyRef + envFrom secretRef), got %d", byType[graph.EdgeInjects])
	}
	if byType[graph.EdgeMounts] != 1 {
		t.Errorf("expected 1 mounts edge (volume secret), got %d", byType[graph.EdgeMounts])
	}
	if byType[graph.EdgePulls] != 1 {
		t.Errorf("expected 1 pulls edge (imagePullSecret), got %d", byType[graph.EdgePulls])
	}

	// Every structural edge is confidence 1.0 and directed.
	for _, e := range edges {
		if e.Confidence != 1.0 {
			t.Errorf("edge %s confidence = %v, want 1.0", e.Type, e.Confidence)
		}
		if e.Direction != graph.Directed {
			t.Errorf("edge %s direction = %v, want directed", e.Type, e.Direction)
		}
	}

	// The consumer is the workload container; secrets are keyed by k8s secret name.
	var consumerID string
	secretNames := map[string]bool{}
	for _, n := range nodes {
		switch n.Type {
		case graph.NodeConsumer:
			consumerID = n.ID
		case graph.NodeSecret:
			secretNames[n.Name] = true
		}
	}
	for _, want := range []string{"api-secret", "bulk-secret", "tls-secret", "registry-creds"} {
		if !secretNames[want] {
			t.Errorf("missing Secret node for %q", want)
		}
	}
	// Edges originate from the consumer (Consumer → Secret per §4.5).
	for _, e := range edges {
		if e.Src != consumerID {
			t.Errorf("edge %s src = %q, want consumer %q", e.Type, e.Src, consumerID)
		}
	}
}

func TestK8sScannerExternalSecretSyncsPivotAndStoreKey(t *testing.T) {
	dir := t.TempDir()
	writeK8sFile(t, dir, "es.yaml", `apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: api-external
  namespace: prod
spec:
  target:
    name: api-secret
  data:
    - secretKey: token
      remoteRef:
        key: prod/api/token
`)

	s := newK8sScanner(ScanOptions{Repo: "r"})
	nodes, edges, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan error: %v", err)
	}

	// Exactly one syncs edge: ExternalSecret Consumer → materialized k8s Secret.
	var syncs []graph.Edge
	for _, e := range edges {
		if e.Type == graph.EdgeSyncs {
			syncs = append(syncs, e)
		}
	}
	if len(syncs) != 1 {
		t.Fatalf("expected 1 syncs edge, got %d", len(syncs))
	}
	if syncs[0].Direction != graph.Directed || syncs[0].Confidence != 1.0 {
		t.Errorf("syncs edge direction/conf = %v/%v, want directed/1.0", syncs[0].Direction, syncs[0].Confidence)
	}

	// The pivot Secret node is keyed by repo, namespace and the target k8s secret
	// name (api-secret), matching what a workload's injects edge would point at
	// (§6 reference-chain).
	pivotID := graph.NodeID(graph.NodeSecret, "k8s:r/prod/api-secret")
	if syncs[0].Dst != pivotID {
		t.Errorf("syncs dst = %q, want pivot api-secret %q", syncs[0].Dst, pivotID)
	}

	// A store-keyed Secret node exists for v1.1 backend attachment, and the
	// ExternalSecret consumer carries the remoteRef key attr. Without a
	// secretStoreRef the store is a SecretStore in prod with no name.
	storeID := graph.NodeID(graph.NodeSecret, "store:r/SecretStore/prod//prod/api/token")
	var foundStore, foundConsumerAttr bool
	for _, n := range nodes {
		if n.ID == storeID && n.Type == graph.NodeSecret {
			foundStore = true
		}
		if n.Type == graph.NodeConsumer && n.Attrs["remote_ref_keys"] == "prod/api/token" {
			foundConsumerAttr = true
		}
	}
	if !foundStore {
		t.Errorf("missing store-keyed Secret node for remoteRef key prod/api/token")
	}
	if !foundConsumerAttr {
		t.Errorf("ExternalSecret consumer missing remote_ref_keys attr")
	}
}

func TestK8sScannerNamespaceOwnedByEdge(t *testing.T) {
	dir := t.TempDir()
	writeK8sFile(t, dir, "ns-and-deploy.yaml", `apiVersion: v1
kind: Namespace
metadata:
  name: prod
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          env:
            - name: TOKEN
              valueFrom:
                secretKeyRef:
                  name: api-secret
                  key: token
`)

	s := newK8sScanner(ScanOptions{})
	nodes, edges, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan error: %v", err)
	}

	ownerID := graph.NodeID(graph.NodeOwner, "ns:prod")
	var ownerNode bool
	for _, n := range nodes {
		if n.ID == ownerID && n.Type == graph.NodeOwner {
			ownerNode = true
		}
	}
	if !ownerNode {
		t.Fatalf("missing namespace Owner node ns:prod")
	}

	// The Deployment consumer owned_by the prod namespace Owner (directed conf 1.0).
	var found bool
	for _, e := range edges {
		if e.Type != graph.EdgeOwnedBy {
			continue
		}
		if e.Dst == ownerID && e.Direction == graph.Directed && e.Confidence == 1.0 {
			found = true
		}
	}
	if !found {
		t.Errorf("expected owned_by edge to ns:prod owner, got none")
	}
}

func TestK8sScannerLinksEveryContainerToItsNamespace(t *testing.T) {
	for _, tc := range []struct {
		name, namespace string
		want            map[string]bool
	}{
		{"namespace set", "  namespace: prod\n", map[string]bool{"prod/Deployment/api [api]": true, "prod/Deployment/api [sidecar]": true}},
		{"no namespace", "", map[string]bool{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			dir := t.TempDir()
			writeK8sFile(t, dir, "d.yaml", "kind: Deployment\nmetadata:\n  name: api\n"+tc.namespace+
				"spec:\n  template:\n    spec:\n      containers:\n        - name: api\n        - name: sidecar\n")

			// Act
			nodes, edges, err := newK8sScanner(ScanOptions{}).Scan(context.Background(), dir)
			if err != nil {
				t.Fatalf("Scan error: %v", err)
			}

			// Assert
			names := map[string]string{}
			for _, n := range nodes {
				names[n.ID] = n.Name
			}
			owned := map[string]bool{}
			for _, e := range edges {
				if e.Type == graph.EdgeOwnedBy && e.Dst == graph.NodeID(graph.NodeOwner, "ns:prod") {
					owned[names[e.Src]] = true
				}
			}
			if !reflect.DeepEqual(owned, tc.want) {
				t.Errorf("consumers owned by prod = %v, want %v", owned, tc.want)
			}
		})
	}
}

func TestK8sScannerFingerprintInlineHashesAndNeverPersistsRaw(t *testing.T) {
	dir := t.TempDir()
	// data.token base64-decodes to the raw value "supersecretvalue".
	const rawValue = "supersecretvalue"
	writeK8sFile(t, dir, "secret.yaml", `apiVersion: v1
kind: Secret
metadata:
  name: api-secret
  namespace: prod
data:
  token: c3VwZXJzZWNyZXR2YWx1ZQ==
stringData:
  plain: supersecretvalue
`)

	salt := []byte("0123456789abcdef0123456789abcdef")

	// Mode OFF (default): no fingerprint computed; only the key name is recorded.
	off := newK8sScanner(ScanOptions{FingerprintInline: false, Salt: salt})
	offNodes, _, err := off.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("off-mode scan error: %v", err)
	}
	for _, n := range offNodes {
		if n.Type == graph.NodeSecret && n.Fingerprint != "" {
			t.Errorf("FingerprintInline off: secret %q must have no fingerprint, got %q", n.Name, n.Fingerprint)
		}
	}

	// Mode ON: a fingerprint is computed from the decoded value; raw never appears.
	on := newK8sScanner(ScanOptions{FingerprintInline: true, Salt: salt})
	onNodes, _, err := on.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("on-mode scan error: %v", err)
	}
	var fingerprinted bool
	want := normalize.Fingerprint(salt, rawValue)
	for _, n := range onNodes {
		if n.Type != graph.NodeSecret {
			continue
		}
		if n.Fingerprint == want {
			fingerprinted = true
		}
		// Raw value must never land in any persisted field.
		if strings.Contains(n.Name, rawValue) || strings.Contains(n.Fingerprint, rawValue) {
			t.Errorf("raw value leaked in node %q (name=%q fp=%q)", n.ID, n.Name, n.Fingerprint)
		}
		for k, v := range n.Attrs {
			if strings.Contains(v, rawValue) {
				t.Errorf("raw value leaked in attr %s=%q", k, v)
			}
		}
	}
	if !fingerprinted {
		t.Errorf("FingerprintInline on: expected a secret fingerprinted to %q", want)
	}
}

func TestK8sScannerDecodesAllMultiDocDocuments(t *testing.T) {
	dir := t.TempDir()
	// Three documents separated by --- in one file. A single yaml.Unmarshal would
	// drop docs 2 and 3; the streaming decoder must process all three.
	writeK8sFile(t, dir, "multidoc.yaml", `apiVersion: v1
kind: Namespace
metadata:
  name: prod
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          env:
            - name: TOKEN
              valueFrom:
                secretKeyRef:
                  name: api-secret
                  key: token
---
apiVersion: v1
kind: Secret
metadata:
  name: api-secret
  namespace: prod
data:
  token: c3VwZXJzZWNyZXR2YWx1ZQ==
`)

	s := newK8sScanner(ScanOptions{})
	nodes, _, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	// All three docs decoded: a Consumer (Deployment container), a Secret node,
	// and an Owner (namespace). If only the first doc were parsed, none of these
	// would exist.
	var consumers, secrets, owners int
	for _, n := range nodes {
		switch n.Type {
		case "consumer":
			consumers++
		case "secret":
			secrets++
		case "owner":
			owners++
		}
	}
	if consumers == 0 {
		t.Errorf("expected at least 1 consumer node from doc 2, got 0")
	}
	if secrets == 0 {
		t.Errorf("expected at least 1 secret node, got 0")
	}
	if owners == 0 {
		t.Errorf("expected at least 1 owner node from doc 1 namespace, got 0")
	}
}

func TestK8sScannerSkipsUnreadableFiles(t *testing.T) {
	// Arrange
	dir := t.TempDir()
	pod := func(secret string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p-" + secret + "\nspec:\n  containers:\n    - name: app\n      envFrom:\n        - secretRef:\n            name: " + secret + "\n"
	}
	writeK8sFile(t, dir, "good.yaml", pod("good"))
	for _, d := range []string{"chart/templates", "node_modules", ".git"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	writeK8sFile(t, dir, "chart/templates/s.yaml", "name: {{ .Values.name }}\n")
	writeK8sFile(t, dir, "playbook.yml", "- hosts: all\n  tasks: []\n")
	writeK8sFile(t, dir, "partial.yaml", pod("kept")+"---\na: [\n")
	writeK8sFile(t, dir, "node_modules/x.yaml", "a: [\n")
	writeK8sFile(t, dir, ".git/x.yaml", "a: [\n")

	var warnings []string
	s := newK8sScanner(ScanOptions{Warn: func(file, reason string) {
		warnings = append(warnings, file+": "+reason)
	}})

	// Act
	nodes, _, err := s.Scan(context.Background(), dir)

	// Assert
	if err != nil {
		t.Fatalf("Scan error: %v", err)
	}
	names := map[string]bool{}
	for _, n := range nodes {
		if n.Type == graph.NodeSecret {
			names[n.Name] = true
		}
	}
	if !names["good"] || !names["kept"] {
		t.Fatalf("secrets = %v, want good and kept", names)
	}
	want := []string{"chart/templates/s.yaml: not valid YAML", "partial.yaml: not valid YAML"}
	if strings.Join(warnings, "|") != strings.Join(want, "|") {
		t.Fatalf("warnings = %v, want %v", warnings, want)
	}
}

func TestInlineFingerprintPicksTheCredential(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	tests := []struct {
		name       string
		data       map[string]string // base64-encoded as Kubernetes stores it
		stringData map[string]string
		want       string // the raw value compared, or "" for none
	}{
		{"username and password", map[string]string{"username": b64("admin"), "password": b64("pw-1")}, nil, "pw-1"},
		{"tls pair", map[string]string{"tls.crt": b64("cert"), "tls.key": b64("key-1")}, nil, "key-1"},
		{"empty password beside a token", nil, map[string]string{"password": "", "token": "tok-1"}, "tok-1"},
		{"password and token", nil, map[string]string{"token": "tok-1", "password": "pw-1"}, "pw-1"},
		{"one key", map[string]string{"value": b64("v-1")}, nil, "v-1"},
		{"no credential among several", nil, map[string]string{"host": "db", "port": "5432"}, ""},
		{"one placeholder", nil, map[string]string{"value": "CHANGEME"}, ""},
		{"invalid base64", map[string]string{"password": "%%%", "token": b64("tok-1")}, nil, "tok-1"},
		{"stringData wins", map[string]string{"password": b64("old")}, map[string]string{"password": "new"}, "new"},
		{"url is not the credential", nil, map[string]string{"database-url": "postgres://db", "api-token": "tok-1"}, "tok-1"},
		{"kms key before a password", nil, map[string]string{"kms-key": "arn:aws:kms:k", "password": "pw-1"}, "pw-1"},
		{"public key beside a secret", nil, map[string]string{"public-key": "pub", "signing-secret": "s-1"}, "s-1"},
		{"password before an api key", nil, map[string]string{"api-key": "k-1", "password": "pw-1"}, "pw-1"},
		{"only a site key", nil, map[string]string{"recaptcha-site-key": "site", "host": "h"}, ""},
		{"ssh private key", nil, map[string]string{"ssh-privatekey": "pk-1", "known_hosts": "h"}, "pk-1"},
		{"capitals", nil, map[string]string{"DBHost": "db", "PGPASSWORD": "pw-1"}, "pw-1"},
		{"camel case key", nil, map[string]string{"APIHost": "h", "APIKey": "k-1"}, "k-1"},
		{"aws pair", nil, map[string]string{"AWS_ACCESS_KEY_ID": "AKIA1", "AWS_SECRET_ACCESS_KEY": "sk-1"}, "sk-1"},
		{"only a host", nil, map[string]string{"host": "db"}, ""},
		{"only a username", nil, map[string]string{"username": "admin"}, ""},
		{"only a url", nil, map[string]string{"database-url": "postgres://db"}, ""},
		{"an empty key still counts", nil, map[string]string{"host": "", "value": "v-1"}, ""},
		{"public key in one word", nil, map[string]string{"sshpublickey": "pub", "note": "n"}, ""},
		{"pub key", nil, map[string]string{"ssh_pub_key": "pub", "note": "n"}, ""},
		{"site key in one word", nil, map[string]string{"recaptchasitekey": "s", "note": "n"}, ""},
		{"only a public key", nil, map[string]string{"ssh-publickey": "pub"}, ""},
		{"only a pub file", nil, map[string]string{"id_rsa.pub": "pub"}, ""},
		{"only a ca certificate", nil, map[string]string{"ca.crt": "cert"}, ""},
		{"kms key in one word", nil, map[string]string{"kmskey": "arn", "note": "n"}, ""},
		{"only known hosts", nil, map[string]string{"known_hosts": "github.com ssh-ed25519 A"}, ""},
		{"only a ca pem", nil, map[string]string{"ca.pem": "cert"}, ""},
		{"only a root ca pem", nil, map[string]string{"rootCA.pem": "cert"}, ""},
		{"only a ca bundle", nil, map[string]string{"ca-bundle": "cert"}, ""},
		{"only a replica pem", nil, map[string]string{"replica.pem": "k-1"}, "k-1"},
		{"only a tls pem", nil, map[string]string{"tls.pem": "k-1"}, "k-1"},
		{"only a ca key", nil, map[string]string{"ca.key": "k-1"}, "k-1"},
	}
	salt := []byte("0123456789abcdef0123456789abcdef")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := map[string]any{"data": toAny(tt.data), "stringData": toAny(tt.stringData)}
			want := ""
			if tt.want != "" {
				want = normalize.Fingerprint(salt, tt.want)
			}
			s := newK8sScanner(ScanOptions{FingerprintInline: true, Salt: salt})
			for range 50 { // map order is random
				if got := s.fingerprintInlineSecret(doc); got != want {
					t.Fatalf("fingerprint = %q, want the one of %q", got, tt.want)
				}
			}
		})
	}
}

func toAny(m map[string]string) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}
