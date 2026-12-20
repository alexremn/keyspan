// SPDX-License-Identifier: Apache-2.0

// action/entrypoint_untrusted_test.go
package action_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const externalSecret = `apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: db
  namespace: app
spec:
  secretStoreRef:
    name: vault
    kind: ClusterSecretStore
  target:
    name: db-credentials
  data:
    - secretKey: password
      remoteRef:
        key: prod/db
`

// deploymentUsing is a Deployment that reads one key of the named Secret.
func deploymentUsing(secretName string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: app
spec:
  template:
    spec:
      containers:
        - name: web
          env:
            - name: TOKEN
              valueFrom:
                secretKeyRef:
                  name: ` + secretName + `
                  key: token
`
}

// spyKeyspan wraps the real binary and logs each invocation's arguments.
func spyKeyspan(t *testing.T) (bin, log string) {
	t.Helper()
	dir := t.TempDir()
	bin, log = filepath.Join(dir, "keyspan"), filepath.Join(dir, "calls.log")
	body := "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> '" + log + "'\nexec '" + keyspanBin + "' \"$@\"\n"
	if err := os.WriteFile(bin, []byte(body), 0o755); err != nil {
		t.Fatalf("write spy: %v", err)
	}
	return bin, log
}

func TestEntrypointIgnoresExternalSecretsAPIVersion(t *testing.T) {
	// Arrange
	pr := newPR(t, nil, func(dir string) { writeFile(t, dir, "k8s/db.yaml", externalSecret) })
	bin, log := spyKeyspan(t)

	// Act
	res := runEntrypoint(t, pr, map[string]string{"KEYSPAN_BIN": bin, "KEYSPAN_REVEAL_NAMES": "true"})

	// Assert
	mustSucceed(t, res)
	calls, _ := os.ReadFile(log)
	for _, arg := range strings.Fields(string(calls)) {
		if strings.HasSuffix(arg, ":io") {
			t.Errorf("queried a secret called io: %s", arg)
		}
	}
	if strings.Contains(res.summary, "`io`") {
		t.Errorf("comment reports a secret called io:\n%s", res.summary)
	}
	if !strings.Contains(res.summary, "`db-credentials`") {
		t.Errorf("comment misses the ExternalSecret target:\n%s", res.summary)
	}
}

func TestEntrypointKeepsHostileNamesInsideOneCodeSpan(t *testing.T) {
	// Arrange: a Secret name that tries to break the table and inject HTML.
	hostile := `"evil` + "`" + `|<img src=x>\nname"`
	pr := newPR(t, nil, func(dir string) { writeFile(t, dir, "k8s/web.yaml", deploymentUsing(hostile)) })

	// Act
	res := runEntrypoint(t, pr, map[string]string{"KEYSPAN_REVEAL_NAMES": "true"})

	// Assert: the name is one code span with the breaking characters removed.
	mustSucceed(t, res)
	if !strings.Contains(res.summary, "### Secret `evil<img src=x>name` — 1 consumer(s)") {
		t.Errorf("hostile name not kept inside one code span:\n%s", res.summary)
	}
	// Assert: every table line has as many cells as the header.
	var header int
	for _, line := range strings.Split(res.summary, "\n") {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		if header == 0 {
			header = strings.Count(line, "|")
		}
		if strings.Count(line, "|") != header {
			t.Errorf("table line has %d pipes, header has %d: %q", strings.Count(line, "|"), header, line)
		}
	}
	if header == 0 {
		t.Errorf("no table in the comment:\n%s", res.summary)
	}
}

func TestEntrypointSkipsSymlinksDeletionsAndFilesOutsidePath(t *testing.T) {
	// Arrange: KEYSPAN_PATH is deploy/. The PR deletes a manifest, adds a
	// symlink in deploy/ to a manifest outside it, and changes that manifest.
	pr := newPR(t,
		func(dir string) { writeFile(t, dir, "deploy/old.yaml", deploymentUsing("old-secret")) },
		func(dir string) {
			if err := os.Remove(filepath.Join(dir, "deploy/old.yaml")); err != nil {
				t.Fatalf("remove: %v", err)
			}
			writeFile(t, dir, "outside/web.yaml", deploymentUsing("outside-secret"))
			if err := os.Symlink("../outside/web.yaml", filepath.Join(dir, "deploy/link.yaml")); err != nil {
				t.Fatalf("symlink: %v", err)
			}
		})

	// Act
	res := runEntrypoint(t, pr, map[string]string{"KEYSPAN_PATH": "deploy", "KEYSPAN_REVEAL_NAMES": "true"})

	// Assert
	mustSucceed(t, res)
	if strings.Contains(res.summary, "outside-secret") || strings.Contains(res.summary, "old-secret") {
		t.Errorf("comment reports a file it should skip:\n%s", res.summary)
	}
	if !strings.Contains(res.summary, "No secret surfaces touched") {
		t.Errorf("expected clean no-op comment:\n%s", res.summary)
	}
}
