// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/keyspan/internal/graph"
)

// tfBoundary is a role that aws_iam_policy.p limits, which may read the secret of tfDB.
const tfBoundary = tfDB + "resource \"aws_iam_role\" \"app\" {\n  permissions_boundary = aws_iam_policy.p.arn\n}\n" +
	"resource \"aws_iam_policy\" \"p\" {\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.db.arn }] })\n}\n"

func tfAttach(policy string) string {
	return "resource \"aws_iam_role_policy_attachment\" \"a\" {\n  role       = \"x\"\n  policy_arn = " + policy + "\n}\n"
}

func TestTerraformListsABoundaryWhenAPathIsSkipped(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "attach.tf")
	if err := os.WriteFile(outside, []byte(tfAttach("aws_iam_policy.p.arn")), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		add     func(t *testing.T, dir string) error
		warning string
	}{
		{"link to a file", func(_ *testing.T, dir string) error {
			return os.Symlink(outside, filepath.Join(dir, "attach.tf"))
		}, "attach.tf: not a regular file"},
		{"link to a folder", func(_ *testing.T, dir string) error {
			return os.Symlink(filepath.Dir(outside), filepath.Join(dir, "x"))
		}, "x: a link that may lead to a folder is not followed"},
		{"folder that cannot be read", func(t *testing.T, dir string) error {
			if os.Geteuid() == 0 {
				t.Skip("root can read every folder")
			}
			x := filepath.Join(dir, "x")
			t.Cleanup(func() { _ = os.Chmod(x, 0o700) }) // for TempDir to remove it
			if err := os.Mkdir(x, 0o700); err != nil {
				return err
			}
			return os.Chmod(x, 0)
		}, "x: cannot be read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(tfBoundary), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := tt.add(t, dir); err != nil {
				t.Fatal(err)
			}
			var warnings []string
			s := newTerraformScanner(ScanOptions{Repo: "r", Warn: func(file, reason string) { warnings = append(warnings, file+": "+reason) }})

			nodes, edges, err := s.Scan(context.Background(), dir)

			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			listed := slices.ContainsFunc(nodes, func(n graph.Node) bool { return n.Name == "aws_iam_policy.p" })
			if !listed || len(edges) != 1 || !slices.Equal(warnings, []string{tt.warning}) {
				t.Errorf("policy listed = %v, edges = %d, warnings = %q; want the policy and %q", listed, len(edges), warnings, tt.warning)
			}
		})
	}
}

func TestTerraformTellsTheTextOfABoundaryFromItsName(t *testing.T) {
	const listed = "aws_iam_policy.p references prod/db"
	tests := []struct {
		name, text string
		want       []string
	}{
		{"the ARN of the one there is", "one(aws_iam_policy.p[*].arn)", nil},
		{"the ARNs of all", `join("", aws_iam_policy.p.*.arn)`, nil},
		{"the ARN of an instance", "aws_iam_policy.p[each.key].arn", nil},
		{"the names of all", "aws_iam_policy.p[*].name", nil},
		{"the text of the one there is", "one(aws_iam_policy.p[*].policy)", []string{listed}},
		{"the text of an instance", "aws_iam_policy.p[each.key].policy", []string{listed}},
		{"all of each", "aws_iam_policy.p[*]", []string{listed}},
		{"all of an instance", "aws_iam_policy.p[each.key]", []string{listed}},
		{"the ARN and the text", "[aws_iam_policy.p[*].arn, aws_iam_policy.p[*].policy]", []string{listed}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, links, _ := tfScan(t, map[string]string{"main.tf": tfBoundary + "resource \"aws_iam_role_policy\" \"x\" {\n  policy = templatefile(\"dev.json\", { p = " + tt.text + " })\n}\n"})

			if !slices.Equal(links, tt.want) {
				t.Errorf("links = %q, want %q", links, tt.want)
			}
		})
	}

	t.Run("a policy that is called arn", func(t *testing.T) {
		files := map[string]string{"main.tf": strings.NewReplacer("policy.p.", "policy.arn.", `"p"`, `"arn"`).Replace(tfBoundary) +
			"resource \"aws_iam_role_policy\" \"x\" {\n  policy = templatefile(\"dev.json\", { p = aws_iam_policy.arn })\n}\n"}

		_, links, _ := tfScan(t, files)

		if !slices.Equal(links, []string{"aws_iam_policy.arn references prod/db"}) {
			t.Errorf("links = %q, want the policy, as the template gets all of it", links)
		}
	})

	t.Run("an ARN beside values that are decoded in a block", func(t *testing.T) {
		_, links, _ := tfScan(t, map[string]string{"main.tf": tfBoundary + "module \"x\" {\n  source = \"a/b/c\"\n  permissions_boundary = merge(jsondecode(var.x), { b = aws_iam_policy.p.arn }).b\n}\n"})

		if len(links) > 0 {
			t.Errorf("links = %q, want none", links)
		}
	})
}

func TestTerraformFollowsAPolicyInAnObject(t *testing.T) {
	files := map[string]string{
		"main.tf":     tfBoundary + tfCall("app", "./app", "in = { a = aws_iam_policy.p.arn }"),
		"app/main.tf": "variable \"in\" {}\nresource \"aws_iam_role_policy_attachment\" \"a\" {\n  for_each   = var.in\n  policy_arn = each.value\n}\n",
	}

	_, links, _ := tfScan(t, files)

	if !slices.Equal(links, []string{"aws_iam_policy.p references prod/db"}) {
		t.Errorf("links = %q, want the policy, as the module attaches all of the object", links)
	}
}

// Past a limit, the attachment in the last folder is not seen.
func TestTerraformListsABoundaryPastALimit(t *testing.T) {
	const loop = "locals {\n  l = [%s]\n}\n"
	attached := tfCall("p", "../a") + tfAttach("module.p.arn")
	a := tfBoundary + "output \"arn\" {\n  value = aws_iam_policy.p.arn\n}\n"
	list := func(n int, format string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format, i)
		}
		return b.String()
	}

	work := map[string]string{"a/main.tf": a, "z/main.tf": attached, "b/l.tf": fmt.Sprintf(loop, strings.Repeat("1,", 30000))}
	work["b/main.tf"] = list(20, "resource \"aws_iam_role\" \"r%d\" {\n  for_each             = local.l\n  permissions_boundary = each.value\n}\n")

	grants := map[string]string{"a/main.tf": a, "z/main.tf": attached}
	for i := range 9 {
		grants[fmt.Sprintf("b%d/main.tf", i)] = "resource \"terraform_data\" \"d\" {\n  input = [" + list(6000, "var.v%d,") + "]\n}\n"
	}

	// As many as fit, so that the one after them does not.
	handed := map[string]string{"m/main.tf": "variable \"in\" {}\n",
		"b/main.tf": list(maxTerraformFlows/200, "resource \"aws_iam_policy\" \"p%d\" {}\n") + fmt.Sprintf(loop, list(maxTerraformFlows/200, "aws_iam_policy.p%d.arn,")),
		"b/c.tf":    list(200, "module \"m%d\" {\n  source = \"../m\"\n  in     = local.l\n}\n"),
		"c/main.tf": tfBoundary + tfCall("m", "../n", "in = aws_iam_policy.p.arn"),
		"n/main.tf": "variable \"in\" {}\n" + tfAttach("var.in"),
	}

	big := map[string]string{"a/main.tf": a, "y/main.tf": tfCall("p", "../a"), "z/z.tf": attached}
	for i := range maxModuleSize/maxTerraformSize + 1 {
		big[fmt.Sprintf("z/%02d.tf", i)] = "#" + strings.Repeat("x", maxTerraformSize-2)
	}

	long := map[string]string{"a/main.tf": a, "z/main.tf": strings.Replace(attached, `"a"`, `"`+strings.Repeat("a", maxTerraformName+1)+`"`, 1)}

	// Attachments that each ask for another entry, over a long chain of modules.
	const hops = 600
	chain := map[string]string{"a/main.tf": a, "z/main.tf": attached,
		"b/main.tf":                      tfCall("c", "../c0") + list(300, "resource \"aws_iam_role_policy_attachment\" \"a%[1]d\" {\n  policy_arn = module.c.o.k%[1]d\n}\n"),
		fmt.Sprintf("c%d/main.tf", hops): "output \"o\" {\n  value = {}\n}\n",
	}
	for i := range hops {
		chain[fmt.Sprintf("c%d/main.tf", i)] = tfCall("c", fmt.Sprintf("../c%d", i+1)) + "output \"o\" {\n  value = module.c.o\n}\n"
	}

	const listed = "a/aws_iam_policy.p references prod/db"
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"work on policies", work, listed},
		{"policies that are granted", grants, listed},
		{"policies between modules", handed, "c/aws_iam_policy.p references prod/db"},
		{"work on what modules hand on", chain, listed},
		{"size of a folder", big, listed},
		{"length of a name", long, listed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, links, _ := tfScan(t, tt.files)

			if !slices.Contains(links, tt.want) {
				t.Errorf("links = %q, want %q", links, tt.want)
			}
		})
	}
}
