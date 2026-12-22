// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/keyspan/internal/graph"
)

// tfScan scans files and returns the secrets by name, each with its module and
// whether it is unnamed, the edges as "consumer type secret" with a confidence that is
// not 1, and the warnings.
func tfScan(t *testing.T, files map[string]string) (secrets, links, warnings []string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := newTerraformScanner(ScanOptions{Repo: "r", Warn: func(file, reason string) {
		warnings = append(warnings, file+": "+reason)
	}})
	nodes, edges, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	names := map[string]string{}
	for _, n := range nodes {
		names[n.ID] = n.Name
		if n.Type == graph.NodeSecret {
			secrets = append(secrets, strings.TrimSpace(n.Attrs["module"]+" "+n.Name+strings.Repeat(" unnamed", len(n.Attrs["unnamed"])/len("true"))))
		}
	}
	for _, e := range edges {
		for _, l := range e.Provenance.Locations {
			if files[l.File] == "" || l.Line == 0 {
				t.Errorf("edge location = %v, want a line of a scanned file", l)
			}
		}
		link := names[e.Src] + " " + string(e.Type) + " " + names[e.Dst]
		if e.Confidence != 1 {
			link += fmt.Sprintf(" %.2f", e.Confidence)
		}
		links = append(links, link)
	}
	slices.Sort(secrets)
	slices.Sort(links)
	return secrets, links, warnings
}

const tfDB = "resource \"aws_secretsmanager_secret\" \"db\" {\n  name = \"prod/db\"\n}\n"

// tfDatabase is a database whose password RDS keeps in Secrets Manager.
const tfDatabase = "resource \"aws_db_instance\" \"main\" {\n  manage_master_user_password = true\n}\n"

func TestTerraformSecrets(t *testing.T) {
	secret := func(attrs string) string {
		return "resource \"aws_secretsmanager_secret\" \"x\" {\n" + attrs + "\n}\n"
	}
	const address = "aws_secretsmanager_secret.x unnamed"
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"literal name", map[string]string{"a.tf": secret(`name = "prod/db"`)}, []string{"prod/db"}},
		{"counted", map[string]string{"a.tf": secret("count = 1\nname = \"prod/db\"")}, []string{"prod/db"}},
		{"variable with a default", map[string]string{"a.tf": secret(`name = "${var.env}/db"`), "v.tf": "variable \"env\" {\n  default = \"prod\"\n}\n"}, []string{"prod/db"}},
		{"only a variable", map[string]string{"a.tf": secret(`name = var.n`) + "variable \"n\" {\n  default = \"db\"\n}\n"}, []string{"db"}},
		{"local of a local", map[string]string{"a.tf": secret(`name = "${local.p}-db"`) + "locals {\n  e = \"prod\"\n  p = \"app-${local.e}\"\n}\n"}, []string{"app-prod-db"}},
		{"long chain of locals", map[string]string{"a.tf": secret(`name = local.l0`) + "locals {\n  l0 = local.l1\n" + strings.Repeat("  # x\n", 3) + "  l1 = local.l2\n  l2 = local.l3\n  l3 = local.l4\n  l4 = local.l5\n  l5 = \"db\"\n}\n"}, []string{"db"}},
		{"template around a local", map[string]string{"a.tf": secret(`name = "${local.n}"`) + "locals {\n  n = (\"db\")\n}\n"}, []string{"db"}},
		{"entry of a local", map[string]string{"a.tf": secret(`name = "${local.names.db}-${local.list[1]}"`) + "locals {\n  names = { api = \"a\", \"db\" = \"prod\" }\n  list = [\"x\", \"y\"]\n}\n"}, []string{"prod-y"}},
		{"missing entry of a local", map[string]string{"a.tf": secret(`name = local.list[2]`) + "locals {\n  list = [\"x\", \"y\"]\n}\n"}, []string{address}},
		{"longest name", map[string]string{"a.tf": secret(`name = "${local.a}${local.a}"`) + "locals {\n  a = \"" + strings.Repeat("n", 256) + "\"\n}\n"}, []string{strings.Repeat("n", 512)}},
		{"parts over the longest name", map[string]string{"a.tf": secret(`name = "${local.a}${local.a}n"`) + "locals {\n  a = \"" + strings.Repeat("n", 256) + "\"\n}\n"}, []string{address}},
		{"values and state", map[string]string{"a.tfvars": secret(""), "a.tfstate": secret("")}, nil},
		{"locals in a circle", map[string]string{"a.tf": secret(`name = local.a`) + "locals {\n  a = local.b\n  b = local.a\n}\n"}, []string{address}},
		{"variable without a default", map[string]string{"a.tf": secret(`name = "${var.env}/db"`) + "variable \"env\" {}\n"}, []string{address}},
		{"variable with an empty default", map[string]string{"a.tf": secret(`name = "${var.env}/db"`) + "variable \"env\" {\n  default = \"\"\n}\n"}, []string{address}},
		{"variable of another folder", map[string]string{"a.tf": secret(`name = var.n`), "m/v.tf": "variable \"n\" {\n  default = \"db\"\n}\n"}, []string{address}},
		{"name prefix", map[string]string{"a.tf": secret(`name_prefix = "db"`)}, []string{address}},
		{"function call", map[string]string{"a.tf": secret(`name = lower("DB")`)}, []string{address}},
		{"for each", map[string]string{"a.tf": secret("for_each = toset([\"a\"])\nname = each.key")}, []string{address}},
		{"name AWS refuses", map[string]string{"a.tf": secret(`name = "` + strings.Repeat("n", 513) + `"`)}, []string{address}},
		{"two folders", map[string]string{"a/a.tf": secret(""), "b/a.tf": secret("")}, []string{"a " + address, "b " + address}},
		{"hidden folder of the same name", map[string]string{"prod/a.tf": secret(""), ".prod/a.tf": secret("")}, []string{".prod " + address, "prod " + address}},
		{"other resources", map[string]string{"a.tf": "resource \"aws_secretsmanager_secret_version\" \"x\" {\n  secret_string = \"s\"\n}\n"}, nil},
		{"password that RDS manages", map[string]string{"a.tf": tfDatabase}, []string{"aws_db_instance.main.master_user_secret unnamed"}},
		{"password that RDS manages for a cluster", map[string]string{"a.tf": strings.Replace(tfDatabase, "aws_db_instance", "aws_rds_cluster", 1)}, []string{"aws_rds_cluster.main.master_user_secret unnamed"}},
		{"password that RDS may manage", map[string]string{"a.tf": strings.Replace(tfDatabase, "= true", "= var.managed", 1)}, []string{"aws_db_instance.main.master_user_secret unnamed"}},
		{"password that RDS does not manage", map[string]string{"a.tf": strings.Replace(tfDatabase, "= true", "= false", 1)}, nil},
		{"password that RDS does not manage, by a text", map[string]string{"a.tf": strings.Replace(tfDatabase, "= true", `= "false"`, 1)}, nil},
		{"password that RDS does not manage, by the text of a number", map[string]string{"a.tf": strings.Replace(tfDatabase, "= true", `= "0"`, 1)}, nil},
		{"password that RDS does not manage, by a local", map[string]string{"a.tf": strings.Replace(tfDatabase, "= true", "= local.managed", 1) + "locals {\n  managed = local.no\n  no = false\n}\n"}, nil},
		{"password that RDS manages, by a local", map[string]string{"a.tf": strings.Replace(tfDatabase, "= true", "= local.managed", 1) + "locals {\n  managed = true\n}\n"}, []string{"aws_db_instance.main.master_user_secret unnamed"}},
		{"password that RDS manages when a local of a variable says so", map[string]string{"a.tf": strings.Replace(tfDatabase, "= true", "= local.managed", 1) + "locals {\n  managed = var.managed\n}\nvariable \"managed\" {\n  default = false\n}\n"}, []string{"aws_db_instance.main.master_user_secret unnamed"}},
		{"password by a local that is not here", map[string]string{"a.tf": strings.Replace(tfDatabase, "= true", "= local.managed", 1)}, []string{"aws_db_instance.main.master_user_secret unnamed"}},
		{"password by a local that is itself", map[string]string{"a.tf": strings.Replace(tfDatabase, "= true", "= local.managed", 1) + "locals {\n  managed = local.managed\n}\n"}, []string{"aws_db_instance.main.master_user_secret unnamed"}},
		{"password of a database made elsewhere that nothing reads", map[string]string{"a.tf": "data \"aws_db_instance\" \"x\" {}\n"}, nil},
		{"password that RDS is not told to manage", map[string]string{"a.tf": strings.Replace(tfDatabase, "= true", "= null", 1)}, nil},
		{"database with a password of its own", map[string]string{"a.tf": "resource \"aws_db_instance\" \"main\" {\n  password = \"x\"\n}\n"}, nil},
		{"vendored module", map[string]string{".terraform/modules/m/a.tf": secret(""), "x/.terraform/a.tf": secret("")}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secrets, _, warnings := tfScan(t, tt.files)
			if !slices.Equal(secrets, tt.want) {
				t.Errorf("secrets = %q, want %q", secrets, tt.want)
			}
			if len(warnings) > 0 {
				t.Errorf("warnings = %q", warnings)
			}
		})
	}
}

func TestTerraformSkipsFilesItCannotParse(t *testing.T) {
	const (
		reason = "over 64 KB; not scanned"
		deep   = "nested too deeply; not scanned"
	)
	tests := []struct {
		name, content, want string
	}{
		{"not Terraform", "resource {{{", "not valid Terraform"},
		{"many nots", "x = " + strings.Repeat("!", 1<<20), reason},
		{"many brackets", "x = " + strings.Repeat("[", 1<<20), reason},
		{"many templates", "x = " + strings.Repeat(`"${`, 1<<18), reason},
		{"most brackets", "x = " + strings.Repeat("[", maxTerraformSize-4), deep},
		{"most braces", "a=" + strings.Repeat("{", maxTerraformSize-2), deep},
		{"brackets and braces", "a=" + strings.Repeat("[{", maxTerraformSize/2-1), deep},
		{"most nots", "x = " + strings.Repeat("!", maxTerraformSize-5) + "1", deep},
		{"most minuses", "x = " + strings.Repeat("-", maxTerraformSize-5) + "1", deep},
		{"most templates", "x = " + strings.Repeat("\"${", maxTerraformSize/3-2), deep},
		{"most conditions", "x = " + strings.Repeat("a?b:", maxTerraformSize/4-2) + "c", deep},
		{"most splats", "x = a" + strings.Repeat("[*]", maxTerraformSize/3-2), deep},
		{"most template conditions", "x = \"" + strings.Repeat("%{if a}", maxTerraformSize/7-2) + "\"", deep},
		{"brackets that do not match", "a=[" + strings.Repeat("][{[)}", 10000), "not valid Terraform"},
		{"a bracket too many", "a = []]", "not valid Terraform"},
		{"every kind of bracket", "x = [{ a = (\"b${c}%{ if d }e%{ endif }\") }, <<E\n${f}\nE\n]", ""},
		{"many negative numbers", "x = [" + strings.Repeat("-1,", 2*maxTerraformOperators) + "]", ""},
		{"many operators", "x = [" + strings.Repeat("!a,", maxTerraformOperators) + "]", ""},
		{"too many operators", "x = [" + strings.Repeat("!a,", maxTerraformOperators+1) + "]", deep},
		{"nesting at the limit", "x = " + strings.Repeat("[", maxTerraformNesting) + strings.Repeat("]", maxTerraformNesting), ""},
		{"nesting over the limit", "x = " + strings.Repeat("[", maxTerraformNesting+1) + strings.Repeat("]", maxTerraformNesting+1), deep},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secrets, _, warnings := tfScan(t, map[string]string{"bad.tf": tt.content, "good.tf": tfDB})
			if !slices.Equal(secrets, []string{"prod/db"}) {
				t.Errorf("secrets = %q, want the one of the other file", secrets)
			}
			want := []string{"bad.tf: " + tt.want}
			if tt.want == "" {
				want = nil
			}
			if !slices.Equal(warnings, want) {
				t.Errorf("warnings = %q, want %q", warnings, want)
			}
		})
	}
}

func TestTerraformReaders(t *testing.T) {
	const (
		doc    = "data \"aws_iam_policy_document\" \"d\" {\n  statement {\n    actions   = [\"secretsmanager:GetSecretValue\"]\n    resources = [aws_secretsmanager_secret.db.arn]\n  }\n}\n"
		policy = "resource \"aws_iam_policy\" \"p\" {\n  policy = data.aws_iam_policy_document.d.json\n}\n"
	)
	// role is a role with an inline policy, whose body is body.
	role := func(body string) string {
		return "resource \"aws_iam_role_policy\" \"p\" {\n  role = aws_iam_role.app.id\n  policy = " + body + "\n}\n"
	}
	statement := func(s string) string {
		return role("jsonencode({ Version = \"2012-10-17\", Statement = [" + s + "] })")
	}
	document := func(s string) string {
		return role("data.aws_iam_policy_document.d.json") + "data \"aws_iam_policy_document\" \"d\" {\n" + s + "}\n"
	}
	task := func(definitions string) string {
		return "resource \"aws_ecs_task_definition\" \"t\" {\n  container_definitions = " + definitions + "\n}\n"
	}
	const (
		appReads  = "aws_iam_role.app references prod/db"
		allowRead = `Effect = "Allow", Action = "secretsmanager:GetSecretValue"`
		arn       = `aws_secretsmanager_secret.db.arn`
	)
	tests := []struct {
		name, content string
		want          []string
	}{
		{"document on a role", doc + role("data.aws_iam_policy_document.d.json"), []string{appReads}},
		{"counted document and role", doc + "resource \"aws_iam_role_policy\" \"p\" {\n  role = aws_iam_role.app[0].name\n  policy = data.aws_iam_policy_document.d[0].json\n}\n", []string{appReads}},
		{"document on a user", doc + "resource \"aws_iam_user_policy\" \"p\" {\n  user = aws_iam_user.bot.name\n  policy = data.aws_iam_policy_document.d.json\n}\n", []string{"aws_iam_user.bot references prod/db"}},
		{"document on a group", doc + "resource \"aws_iam_group_policy\" \"p\" {\n  group = aws_iam_group.ops.name\n  policy = data.aws_iam_policy_document.d.json\n}\n", []string{"aws_iam_group.ops references prod/db"}},
		{"document inside a role", doc + "resource \"aws_iam_role\" \"app\" {\n  inline_policy {\n    policy = data.aws_iam_policy_document.d.json\n  }\n}\n", []string{appReads}},
		{"policy attached to a role", doc + policy + "resource \"aws_iam_role_policy_attachment\" \"a\" {\n  role = aws_iam_role.app.name\n  policy_arn = aws_iam_policy.p.arn\n}\n", []string{appReads}},
		{"policy attached to many", doc + policy + "resource \"aws_iam_policy_attachment\" \"a\" {\n  name = \"a\"\n  roles = [aws_iam_role.app.name]\n  users = [aws_iam_user.bot.name]\n  policy_arn = aws_iam_policy.p.arn\n}\n", []string{appReads, "aws_iam_user.bot references prod/db"}},
		{"policy not attached here", doc + policy, []string{"aws_iam_policy.p references prod/db"}},
		{"policy on a role of a variable", doc + "resource \"aws_iam_role_policy\" \"p\" {\n  role = var.role\n  policy = data.aws_iam_policy_document.d.json\n}\n", []string{"aws_iam_role_policy.p references prod/db"}},
		{"policy attached to a user", doc + policy + "resource \"aws_iam_user_policy_attachment\" \"a\" {\n  user = aws_iam_user.bot.name\n  policy_arn = aws_iam_policy.p.arn\n}\n", []string{"aws_iam_user.bot references prod/db"}},
		{"policy attached to a group", doc + policy + "resource \"aws_iam_group_policy_attachment\" \"a\" {\n  group = aws_iam_group.ops.name\n  policy_arn = aws_iam_policy.p.arn\n}\n", []string{"aws_iam_group.ops references prod/db"}},
		{"policy among those of a role", doc + policy + "resource \"aws_iam_role\" \"app\" {\n  managed_policy_arns = [\"arn:aws:iam::aws:policy/X\", aws_iam_policy.p.arn]\n}\n", []string{appReads}},
		{"policy attached from a list", doc + policy + "resource \"aws_iam_role_policy_attachment\" \"a\" {\n  for_each = toset([aws_iam_policy.p.arn])\n  role = aws_iam_role.app.name\n  policy_arn = each.value\n}\n", []string{appReads}},
		{"policy that only limits a role", doc + policy + "resource \"aws_iam_role\" \"app\" {\n  permissions_boundary = aws_iam_policy.p.arn\n}\n", nil},
		{"policy that limits one role and is attached to another", doc + policy + "resource \"aws_iam_role\" \"x\" {\n  permissions_boundary = aws_iam_policy.p.arn\n}\nresource \"aws_iam_role_policy_attachment\" \"a\" {\n  role = aws_iam_role.app.name\n  policy_arn = aws_iam_policy.p.arn\n}\n", []string{appReads}},
		{"policy that limits the roles of a module", doc + policy + "module \"m\" {\n  permissions_boundary_arn = aws_iam_policy.p.arn\n}\n", nil},
		{"policy that limits a user", doc + policy + "resource \"aws_iam_user\" \"bot\" {\n  permissions_boundary = aws_iam_policy.p.arn\n}\n", nil},
		{"policies for each role", doc + "resource \"aws_iam_role_policy\" \"p\" {\n  for_each = {\n    a = { role = aws_iam_role.app.id, policy = data.aws_iam_policy_document.d.json }\n    b = { role = aws_iam_role.other.id, policy = \"{}\" }\n  }\n  role = each.value.role\n  policy = each.value.policy\n}\n", []string{appReads}},
		{"policy for each of a list that is empty by default", doc + "resource \"aws_iam_role_policy\" \"p\" {\n  for_each = toset(var.roles)\n  role = each.value\n  policy = data.aws_iam_policy_document.d.json\n}\nvariable \"roles\" {\n  default = []\n}\n", []string{"aws_iam_role_policy.p references prod/db"}},
		{"secret for each policy", "resource \"aws_iam_role_policy\" \"p\" {\n  for_each = { a = " + arn + " }\n  role = aws_iam_role.app.id\n  policy = jsonencode({ Statement = [{ " + allowRead + ", Resource = each.value }] })\n}\n", []string{appReads}},
		{"key of what a policy is repeated for", "resource \"aws_iam_role_policy\" \"p\" {\n  for_each = { a = " + arn + " }\n  role = aws_iam_role.app.id\n  policy = jsonencode({ Statement = [{ " + allowRead + ", Resource = each.key }] })\n}\n", nil},
		{"document that replaces parts of another", doc + role("data.aws_iam_policy_document.all.json") + "data \"aws_iam_policy_document\" \"all\" {\n  override_policy_documents = [data.aws_iam_policy_document.d.json]\n}\n", []string{appReads}},
		{"document with principals left out", document("  statement {\n    not_principals {\n      type = \"AWS\"\n      identifiers = [\"*\"]\n    }\n    actions = [\"secretsmanager:*\"]\n    resources = [" + arn + "]\n  }\n"), nil},
		{"document with a statement for each secret", document("  dynamic \"statement\" {\n    for_each = [aws_secretsmanager_secret.db]\n    content {\n      actions = [\"secretsmanager:*\"]\n      resources = [statement.value.arn]\n    }\n  }\n"), []string{appReads}},
		{"document with a named iterator", document("  dynamic \"statement\" {\n    for_each = { a = { arn = " + arn + ", action = \"s3:*\" }, b = { arn = \"x\", action = \"*\" } }\n    iterator = it\n    content {\n      actions = [it.value.action]\n      resources = [it.value.arn]\n    }\n  }\n"), nil},
		{"policy that limits each role", doc + policy + "resource \"aws_iam_role\" \"app\" {\n  for_each = { a = aws_iam_policy.p.arn }\n  permissions_boundary = each.value\n}\n", nil},
		{"policy handed to a module", doc + policy + "module \"m\" {\n  policies = [aws_iam_policy.p.arn]\n}\n", []string{"aws_iam_policy.p references prod/db"}},
		{"document for each secret", role("data.aws_iam_policy_document.d[\"a\"].json") + "data \"aws_iam_policy_document\" \"d\" {\n  for_each = { a = " + arn + " }\n  statement {\n    actions = [\"*\"]\n    resources = [each.value]\n  }\n}\n", []string{appReads}},
		{"document with a named iterator that reads", document("  dynamic \"statement\" {\n    for_each = [" + arn + "]\n    iterator = it\n    content {\n      actions = [\"*\"]\n      resources = [it.value]\n    }\n  }\n"), []string{appReads}},
		{"document that nothing uses", doc, nil},
		{"document of an endpoint", doc + "resource \"aws_vpc_endpoint\" \"e\" {\n  policy = data.aws_iam_policy_document.d.json\n}\n", nil},
		{"document of an output", doc + "output \"o\" {\n  value = data.aws_iam_policy_document.d.json\n}\n", []string{"data.aws_iam_policy_document.d references prod/db"}},
		{"document with principals", "module \"m\" {\n  policy = data.aws_iam_policy_document.d.json\n}\n" + document("  statement {\n    principals {\n      type = \"AWS\"\n      identifiers = [\"*\"]\n    }\n    actions = [\"secretsmanager:*\"]\n    resources = ["+arn+"]\n  }\n"), nil},
		{"policy of the secret itself", "module \"m\" {\n  policy = local.p\n}\nlocals {\n  p = jsonencode({ Statement = [{ Principal = \"*\", " + allowRead + ", Resource = " + arn + " }] })\n}\n" + role("local.p"), nil},
		{"document built from another", doc + role("data.aws_iam_policy_document.all.json") + "data \"aws_iam_policy_document\" \"all\" {\n  source_policy_documents = [data.aws_iam_policy_document.d.json]\n}\n", []string{appReads}},
		{"documents built from each other", role("data.aws_iam_policy_document.a.json") + "data \"aws_iam_policy_document\" \"a\" {\n  source_policy_documents = [data.aws_iam_policy_document.a.json, data.aws_iam_policy_document.b.json]\n}\ndata \"aws_iam_policy_document\" \"b\" {\n  source_policy_documents = [data.aws_iam_policy_document.a.json]\n  statement {\n    actions = [\"*\"]\n    resources = [" + arn + "]\n  }\n}\n", []string{appReads}},
		{"document with a dynamic statement", document("  dynamic \"statement\" {\n    for_each = [1]\n    content {\n      actions = [\"secretsmanager:*\"]\n      resources = [" + arn + "]\n    }\n  }\n"), []string{appReads}},
		{"document named by a local", doc + role("local.p") + "locals {\n  p = data.aws_iam_policy_document.d.json\n}\n", []string{appReads}},
		{"document handed to a module", doc + "module \"m\" {\n  source = \"./m\"\n  policy = data.aws_iam_policy_document.d.json\n}\n", []string{"data.aws_iam_policy_document.d references prod/db"}},
		{"either of two documents", doc + role("var.x ? null : data.aws_iam_policy_document.d.json"), []string{appReads}},

		{"jsonencode", statement("{ " + allowRead + ", Resource = " + arn + " }"), []string{appReads}},
		{"jsonencode with quoted keys", statement(`{ "Effect" : "Allow", "Action" : ["secretsmanager:GetSecretValue"], "Resource" : ["${` + arn + `}*"] }`), []string{appReads}},
		{"jsonencode with one statement", role("jsonencode({ Statement = { " + allowRead + ", Resource = [" + arn + "] } })"), []string{appReads}},
		{"jsonencode in either branch", role("var.x ? null : jsonencode({ Statement = [{ " + allowRead + ", Resource = " + arn + " }] })"), []string{appReads}},
		{"heredoc", role("<<EOF\n{\"Statement\": [{\"Effect\": \"Allow\", \"Action\": [\"secretsmanager:GetSecretValue\"], \"Resource\": \"${" + arn + "}\"}]}\nEOF"), []string{appReads}},
		{"heredoc with a list", role("<<EOF\n{\"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"${local.a}:GetSecretValue\", \"Resource\": ${jsonencode(["+arn+"])}}]}\nEOF") + "locals {\n  a = \"secretsmanager\"\n}\n", []string{appReads}},
		{"heredoc with text that looks like a number", role("<<EOF\n{\"Statement\": [{\"Sid\": \"$${1} $${99}\", \"Effect\": \"Allow\", \"Action\": \"secretsmanager:GetSecretValue\", \"Resource\": \"${" + arn + "}\"}]}\nEOF"), []string{appReads}},
		{"heredoc with the mark of a value", role("<<EOF\n{\"Statement\": [{\"Sid\": \"\\uE0009\\uE000\", \"Effect\": \"Allow\", \"Action\": \"*\", \"Resource\": \"${" + arn + "}\"}]}\nEOF"), nil},
		{"heredoc with the mark of a value in pieces", role("<<EOF\n{\"Statement\": [{\"Sid\": \"\\ue0${\"009\"}\\uE0${\"00\"}\", \"Effect\": \"Allow\", \"Action\": \"*\", \"Resource\": \"${" + arn + "}\"}]}\nEOF"), nil},
		{"heredoc with a quote in a value", role("<<EOF\n{\"Statement\": [{\"Sid\": \"a\\\"b\", \"Effect\": \"Allow\", \"Action\": \"*\", \"Resource\": \"${" + arn + "}\"}]}\nEOF"), []string{appReads}},
		{"heredoc with the read denied", role("<<EOF\n{\"Statement\": [{\"Effect\": \"Deny\", \"Action\": \"secretsmanager:GetSecretValue\", \"Resource\": \"${" + arn + "}\"}, {\"Effect\": \"Allow\", \"Action\": \"secretsmanager:DescribeSecret\", \"Resource\": \"${" + arn + "}\"}]}\nEOF"), nil},
		{"heredoc that is not JSON", role("<<EOF\n{\"Statement\": %{ if var.x }{\"Resource\": \"${" + arn + "}\"}%{ endif }\nEOF"), nil},
		{"secret by its index", statement("{ " + allowRead + ", Resource = aws_secretsmanager_secret.db[0].arn }"), []string{appReads}},
		{"secret by its key", statement("{ " + allowRead + `, Resource = aws_secretsmanager_secret.db["k"].id }`), []string{appReads}},
		{"all secrets of a resource", statement("{ " + allowRead + ", Resource = aws_secretsmanager_secret.db[*].arn }"), []string{appReads}},
		{"secret by its version", statement("{ "+allowRead+", Resource = aws_secretsmanager_secret_version.v.arn }") + "resource \"aws_secretsmanager_secret_version\" \"v\" {\n  secret_id = aws_secretsmanager_secret.db.id\n}\n", []string{appReads}},

		{"secret by a local", statement("{ "+allowRead+", Resource = local.arns.db }") + "locals {\n  arns = { db = " + arn + ", api = \"x\" }\n}\n", []string{appReads}},
		{"another entry of a local", statement("{ "+allowRead+", Resource = local.arns.api }") + "locals {\n  arns = { db = " + arn + ", api = \"x\" }\n}\n", nil},
		{"any entry of a local", statement("{ "+allowRead+", Resource = local.arns[each.key] }") + "locals {\n  arns = { db = " + arn + ", api = \"x\" }\n}\n", []string{appReads}},
		{"attribute of a local", statement("{ "+allowRead+", Resource = local.s.arn }") + "locals {\n  s = aws_secretsmanager_secret.db\n}\n", []string{appReads}},
		{"name of the secret in an ARN", statement("{ " + allowRead + ", Resource = \"arn:aws:secretsmanager:*:*:secret:${aws_secretsmanager_secret.db.name}-*\" }"), []string{appReads}},
		{"key of the secret", statement("{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.db.kms_key_id }"), nil},
		{"statements in a local", role("jsonencode({ Statement = concat(local.s, []) })") + "locals {\n  s = [{ " + allowRead + ", Resource = " + arn + " }]\n}\n", []string{appReads}},
		{"statement for each secret", role("jsonencode({ Statement = [for s in [aws_secretsmanager_secret.db] : { " + allowRead + ", Resource = s.arn }] })"), []string{appReads}},
		{"ARN for each secret of a resource", statement("{ " + allowRead + ", Resource = [for s in aws_secretsmanager_secret.db : \"${s.arn}*\"] }"), []string{appReads}},
		{"key for each secret of a resource", statement("{ Effect = \"Allow\", Action = \"*\", Resource = [for s in aws_secretsmanager_secret.db : s.kms_key_id] }"), nil},
		{"object for each item", role("jsonencode({ Statement = { for s in [1] : s => { " + allowRead + ", Resource = " + arn + " } } })"), nil},
		{"loops with one variable name", statement("{ " + allowRead + ", Resource = [for s in [" + arn + "] : [[for s in [\"x\"] : s], s]] }"), []string{appReads}},
		{"last of the collections in a loop", statement("{ " + allowRead + ", Resource = [for s in concat([\"x\"], var.x ? [\"y\"] : [" + arn + "]) : s] }"), []string{appReads}},
		{"entry of a local with a key that is not known", statement("{ "+allowRead+", Resource = local.arns.db }") + "locals {\n  arns = { (var.k) = " + arn + " }\n}\n", []string{appReads}},
		{"entry of a made local", statement("{ "+allowRead+", Resource = local.arns.db }") + "locals {\n  arns = { for k in [\"db\"] : k => " + arn + " }\n}\n", []string{appReads}},
		{"entry of a merged local", statement("{ "+allowRead+", Resource = local.cfg.a }") + "locals {\n  cfg = merge({ a = " + arn + " }, {})\n}\n", []string{appReads}},
		{"entry of a local on a condition", statement("{ "+allowRead+", Resource = local.cfg.a }") + "locals {\n  cfg = var.x ? { a = " + arn + " } : { a = \"z\" }\n}\n", []string{appReads}},
		{"flattened statements", role("jsonencode({ Statement = flatten([[{ " + allowRead + ", Resource = " + arn + " }]]) })"), []string{appReads}},
		{"allowed on a condition", statement("{ Effect = var.x ? \"Allow\" : \"Deny\", Action = \"*\", Resource = " + arn + " }"), []string{appReads}},
		{"action with an unknown part", statement("{ Effect = \"Allow\", Action = \"${var.x}*\", Resource = " + arn + " }"), nil},
		{"heredoc with an action with an unknown part", role("<<EOF\n{\"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"*${var.x}\", \"Resource\": \"${" + arn + "}\"}]}\nEOF"), nil},
		{"version for each of two secrets", statement("{ "+allowRead+", Resource = aws_secretsmanager_secret_version.v[\"a\"].arn }") + "resource \"aws_secretsmanager_secret_version\" \"v\" {\n  for_each = { a = " + arn + ", b = \"x\" }\n  secret_id = each.value\n}\n", []string{appReads}},
		{"version for each secret", statement("{ "+allowRead+", Resource = aws_secretsmanager_secret_version.v[\"a\"].arn }") + "resource \"aws_secretsmanager_secret_version\" \"v\" {\n  for_each = aws_secretsmanager_secret.db\n  secret_id = each.value.id\n}\n", []string{appReads}},
		{"statement on a condition", statement("var.x ? { " + allowRead + ", Resource = " + arn + " } : null"), []string{appReads}},
		{"statement for each item", role("jsonencode({ Statement = [for a in [1] : { " + allowRead + ", Resource = " + arn + " }] })"), []string{appReads}},
		{"policy on a condition in parentheses", role("(var.x ? null : jsonencode({ Statement = [{ " + allowRead + ", Resource = " + arn + " }] }))"), []string{appReads}},
		{"no other actions", statement("{ " + allowRead + ", NotAction = null, Resource = " + arn + " }"), []string{appReads}},
		{"locals in a circle", statement("{ "+allowRead+", Resource = local.a }") + "locals {\n  a = [local.b, local.a.x]\n  b = [local.a]\n}\n", nil},
		{"another function", role("upper({ Statement = [{ " + allowRead + ", Resource = " + arn + " }] })"), nil},

		{"any action", statement(`{ Effect = "Allow", Action = "*", Resource = ` + arn + ` }`), []string{appReads}},
		{"any action of the service", statement(`{ Effect = "Allow", Action = "secretsmanager:*", Resource = ` + arn + ` }`), []string{appReads}},
		{"some actions of the service", statement(`{ Effect = "Allow", Action = ["SecretsManager:Get*"], Resource = ` + arn + ` }`), []string{appReads}},
		{"another action", statement(`{ Effect = "Allow", Action = ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValu"], Resource = ` + arn + ` }`), nil},
		{"denied beside another action", statement(`{ Effect = "Deny", Action = "secretsmanager:GetSecretValue", Resource = ` + arn + ` }, { Effect = "Allow", Action = "secretsmanager:TagResource", Resource = ` + arn + ` }`), nil},
		{"all other actions", statement(`{ Effect = "Allow", NotAction = "iam:*", Resource = ` + arn + ` }`), nil},
		{"all other resources", statement("{ " + allowRead + ", NotResource = " + arn + " }"), nil},
		{"any resource", statement("{ " + allowRead + ` , Resource = "*" }`), []string{appReads + " 0.55"}},
		{"a secret that is not here", statement("{ " + allowRead + ", Resource = aws_secretsmanager_secret.other.arn }"), nil},
		{"secret in a condition only", statement("{ " + allowRead + ", Resource = \"arn:aws:s3:::b\", Condition = { StringEquals = { a = " + arn + " } } }"), nil},
		{"document that denies", document("  statement {\n    effect = \"Deny\"\n    actions = [\"secretsmanager:*\"]\n    resources = [" + arn + "]\n  }\n"), nil},
		{"document with an unknown effect", document("  statement {\n    effect = var.e\n    actions = [\"secretsmanager:*\"]\n    resources = [" + arn + "]\n  }\n"), nil},
		{"document with other actions", document("  statement {\n    not_actions = [\"iam:*\"]\n    resources = [" + arn + "]\n  }\n"), nil},
		{"document with other resources", document("  statement {\n    actions = [\"secretsmanager:*\"]\n    not_resources = [" + arn + "]\n  }\n"), nil},

		{"task", task(`jsonencode([{ name = "app", secrets = [{ name = "DB", valueFrom = ` + arn + ` }] }, { name = "log" }])`), []string{"aws_ecs_task_definition.t [app] injects prod/db"}},
		{"task with one field of a secret", task(`jsonencode([{ "name" : "app", "secrets" : [{ "name" : "DB", "valueFrom" : "${` + arn + `}:password::" }] }])`), []string{"aws_ecs_task_definition.t [app] injects prod/db"}},
		{"task as a heredoc", task("<<EOF\n[{\"name\": \"app\", \"cpu\": 1, \"secrets\": [{\"name\": \"DB\", \"valueFrom\": \"${" + arn + "}\"}]}]\nEOF"), []string{"aws_ecs_task_definition.t [app] injects prod/db"}},
		{"task with an unknown container name", task(`jsonencode([{ name = var.n, secrets = [{ name = "DB", valueFrom = ` + arn + ` }] }])`), []string{"aws_ecs_task_definition.t [0] injects prod/db"}},
		{"task as a heredoc with a number", task("<<EOF\n[{\"name\": \"app\", \"cpu\": ${var.cpu}, \"secrets\": [{\"name\": \"DB\", \"valueFrom\": \"${" + arn + "}\"}]}]\nEOF"), []string{"aws_ecs_task_definition.t [app] injects prod/db"}},
		{"task from a local", task("jsonencode(local.c)") + "locals {\n  c = [{ name = \"app\", secrets = [{ name = \"DB\", valueFrom = " + arn + " }] }]\n}\n", []string{"aws_ecs_task_definition.t [app] injects prod/db"}},
		{"task with a container name that is too long", task(`jsonencode([{ name = "` + strings.Repeat("n", 256) + `", secrets = [{ name = "DB", valueFrom = ` + arn + ` }] }])`), []string{"aws_ecs_task_definition.t [0] injects prod/db"}},
		{"task with secrets for each item", task("jsonencode([{ name = \"app\", secrets = [for k, s in { db = aws_secretsmanager_secret.db } : { name = k, valueFrom = s.arn }] }])"), []string{"aws_ecs_task_definition.t [app] injects prod/db"}},
		{"task that is not sensitive", task(`nonsensitive(jsonencode([{ name = "app", secrets = [{ name = "DB", valueFrom = ` + arn + ` }] }]))`), []string{"aws_ecs_task_definition.t [app] injects prod/db"}},
		{"task that is sensitive", task(`sensitive(jsonencode([{ name = "app", secrets = [{ name = "DB", valueFrom = ` + arn + ` }] }]))`), []string{"aws_ecs_task_definition.t [app] injects prod/db"}},
		{"task with a container name that is sensitive", task(`jsonencode([{ name = sensitive("app"), secrets = [{ name = "DB", valueFrom = sensitive(` + arn + `) }] }])`), []string{"aws_ecs_task_definition.t [0] injects prod/db"}},
		{"task from a file", task(`file("t.json")`), nil},
		{"task from a template", task(`templatefile("t.json", { arn = ` + arn + ` })`), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, links, warnings := tfScan(t, map[string]string{"secret.tf": tfDB, "use.tf": tt.content})
			if !slices.Equal(links, tt.want) {
				t.Errorf("links = %q, want %q", links, tt.want)
			}
			if len(warnings) > 0 {
				t.Errorf("warnings = %q", warnings)
			}
		})
	}
}

func TestTerraformReadersOfAPasswordThatRDSManages(t *testing.T) {
	const managed = "aws_db_instance.main.master_user_secret"
	role := func(resource string) string {
		return "resource \"aws_iam_role_policy\" \"p\" {\n  role = aws_iam_role.app.id\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"secretsmanager:GetSecretValue\", Resource = " + resource + " }] })\n}\n"
	}
	reads := []string{"aws_iam_role.app references " + managed}
	const looked = "data \"aws_db_instance\" \"x\" {\n  db_instance_identifier = \"prod\"\n}\n"
	readsLooked := []string{"aws_iam_role.app references data.aws_db_instance.x.master_user_secret"}
	tests := []struct {
		name, content string
		want          []string
	}{
		{"by its ARN", role(managed + "[0].secret_arn"), reads},
		{"of a counted database", role("aws_db_instance.main[0].master_user_secret[0].secret_arn"), reads},
		{"of one database of many", role(`aws_db_instance.main["a"].master_user_secret[0].secret_arn`), reads},
		{"by the ARNs of a splat", role(managed + "[*].secret_arn"), reads},
		{"by an old splat", role(managed + ".0.secret_arn"), reads},
		{"of all databases of a resource", role("aws_db_instance.main[*].master_user_secret[0].secret_arn"), reads},
		{"in a function", role("one(" + managed + "[*].secret_arn)"), reads},
		{"by a pattern after its ARN", role("\"${" + managed + "[0].secret_arn}*\""), reads},
		{"by a local", role("local.db.arn") + "locals {\n  db = { arn = " + managed + "[0].secret_arn }\n}\n", reads},
		{"by a data source", role("data.aws_secretsmanager_secret_version.v.arn") + "data \"aws_secretsmanager_secret_version\" \"v\" {\n  secret_id = " + managed + "[0].secret_arn\n}\n", reads},
		{"container", "resource \"aws_ecs_task_definition\" \"t\" {\n  container_definitions = jsonencode([{ name = \"app\", secrets = [{ name = \"P\", valueFrom = \"${" + managed + "[0].secret_arn}:password::\" }] }])\n}\n",
			[]string{"aws_ecs_task_definition.t [app] injects " + managed}},
		{"of the database for each key", role("aws_db_instance.main[each.key].master_user_secret[0].secret_arn"), reads},
		{"by an index that is not known", role("aws_db_instance.main[each.key].master_user_secret[count.index].secret_arn"), reads},
		{"by two splats", role("flatten(aws_db_instance.main[*].master_user_secret[*].secret_arn)"), reads},
		{"by two old splats", role("aws_db_instance.main.*.master_user_secret.0.secret_arn"), reads},
		{"of the values of a resource", role("values(aws_db_instance.main)[*].master_user_secret[0].secret_arn"), reads},
		{"in a loop", role("[for d in aws_db_instance.main : d.master_user_secret[0].secret_arn]"), reads},
		{"in a loop inside a function", role("compact([for k, d in aws_db_instance.main : d.master_user_secret[0].secret_arn])"), reads},
		{"in a loop over a splat", role("compact([for u in aws_db_instance.main[*].master_user_secret[0] : u.secret_arn])"), reads},
		{"of either database", role("(var.x ? aws_db_instance.main[\"a\"] : aws_db_instance.other[\"a\"]).master_user_secret[0].secret_arn"), reads},
		{"of the first that there is", role("try(var.x, aws_db_instance.main[\"a\"]).master_user_secret[0].secret_arn"), reads},
		{"of databases put together", role("concat(var.x, aws_db_instance.main[*])[*].master_user_secret[0].secret_arn"), reads},
		{"of databases in a list", role("flatten([var.x, aws_db_instance.main[*]])[*].master_user_secret[0].secret_arn"), reads},
		{"of databases in an object", role("{ a = aws_db_instance.main[each.key] }[var.k].master_user_secret[0].secret_arn"), reads},
		{"in a loop over merged databases", role("compact([for d in merge(var.x, aws_db_instance.main) : d.master_user_secret[0].secret_arn])"), reads},
		{"in a loop over a loop", role("distinct([for x in [for d in aws_db_instance.main : d if d.x] : x.master_user_secret[0].secret_arn])"), reads},
		{"in a loop around one with the same variable", role("distinct([for d in aws_db_instance.main : join(\"\", concat([for d in aws_db_instance.other : d.endpoint], [d.master_user_secret[0].secret_arn]))])") + strings.Replace(tfDatabase, "main", "other", 1), reads},
		{"of the key of either database", role("(var.x ? aws_db_instance.main[\"a\"] : aws_db_instance.other[\"a\"]).master_user_secret[0].kms_key_id"), nil},
		{"of the key in a loop over a loop", role("distinct([for x in [for d in aws_db_instance.main : d] : x.master_user_secret[0].kms_key_id])"), nil},
		{"of the keys of a loop", role("distinct([for d, x in aws_db_instance.main : d.master_user_secret[0].secret_arn])"), nil},
		{"beside the endpoint of another", role(`format("%s%s", aws_db_instance.other[each.key].endpoint, aws_db_instance.main[each.key].master_user_secret[0].secret_arn)`) + strings.Replace(tfDatabase, "main", "other", 1), reads},
		{"of the key for each key", role("aws_db_instance.main[each.key].master_user_secret[0].kms_key_id"), nil},
		{"of the key by an index that is not known", role("aws_db_instance.main[each.key].master_user_secret[count.index].kms_key_id"), nil},
		{"of the keys of a splat", role("aws_db_instance.main[*].master_user_secret[0].kms_key_id"), nil},
		{"of the keys of two splats", role("flatten(aws_db_instance.main[*].master_user_secret[*].kms_key_id)"), nil},
		{"of the keys in a loop", role("compact([for d in aws_db_instance.main : d.master_user_secret[0].kms_key_id])"), nil},
		{"of the status", role("aws_db_instance.main[*].master_user_secret[0].secret_status"), nil},
		{"of the endpoint for each key", role("aws_db_instance.main[each.key].endpoint"), nil},
		{"of the key only", role(managed + "[0].kms_key_id"), nil},
		{"of the database", role("aws_db_instance.main.arn"), nil},
		{"of the endpoint", role("aws_db_instance.main[0].endpoint"), nil},
		{"of the endpoints", role("aws_db_instance.main[*].endpoint"), nil},
		{"of another database", role("aws_db_instance.other.master_user_secret[0].secret_arn"), nil},
		{"of a database made elsewhere", looked + role("data.aws_db_instance.x.master_user_secret[0].secret_arn"), readsLooked},
		{"of a cluster made elsewhere", strings.Replace(looked, "aws_db_instance", "aws_rds_cluster", 1) + role("data.aws_rds_cluster.x.master_user_secret[0].secret_arn"), []string{"aws_iam_role.app references data.aws_rds_cluster.x.master_user_secret"}},
		{"of databases made elsewhere", looked + role("flatten(data.aws_db_instance.x[*].master_user_secret[*].secret_arn)"), readsLooked},
		{"in a loop over databases made elsewhere", looked + role("compact([for d in data.aws_db_instance.x : d.master_user_secret[0].secret_arn])"), readsLooked},
		{"of the key of a database made elsewhere", looked + role("data.aws_db_instance.x.master_user_secret[0].kms_key_id"), nil},
		{"of the endpoint of a database made elsewhere", looked + role("data.aws_db_instance.x.endpoint"), nil},
		{"of a data source that is not there", role("data.aws_db_instance.x.master_user_secret[0].secret_arn"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, links, warnings := tfScan(t, map[string]string{"db.tf": tfDatabase, "use.tf": tt.content})
			if !slices.Equal(links, tt.want) {
				t.Errorf("links = %q, want %q", links, tt.want)
			}
			if len(warnings) > 0 {
				t.Errorf("warnings = %q", warnings)
			}
		})
	}
}

func TestTerraformReadersOfEverySecret(t *testing.T) {
	const allowRead = `Effect = "Allow", Action = "secretsmanager:GetSecretValue"`
	role := func(policy string) string {
		return "resource \"aws_iam_role_policy\" \"p\" {\n  role = aws_iam_role.app.id\n  policy = " + policy + "\n}\n"
	}
	statement := func(s string) string { return role("jsonencode({ Statement = [" + s + "] })") }
	resource := func(r string) string { return statement("{ " + allowRead + ", Resource = " + r + " }") }
	heredoc := func(r string) string {
		return role("<<EOF\n{\"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"secretsmanager:*\", \"Resource\": \"" + r + "\"}]}\nEOF")
	}
	document := func(s string) string {
		return role("data.aws_iam_policy_document.d.json") + "data \"aws_iam_policy_document\" \"d\" {\n  statement {\n" + s + "  }\n}\n"
	}
	const read = "    actions = [\"secretsmanager:GetSecretValue\"]\n"
	const app = "iam/aws_iam_role.app references "
	every := []string{app + "aws_db_instance.main.master_user_secret 0.55", app + "prod/db 0.55"}
	tests := []struct {
		name, content string
		want          []string
	}{
		{"star", resource(`"*"`), every},
		{"star in a list", resource(`["arn:aws:s3:::b", "*"]`), every},
		{"star in a document", document(read + "    resources = [\"*\"]\n"), every},
		{"star in a heredoc", heredoc("*"), every},
		{"star of a local", resource("local.r") + "locals {\n  r = [\"*\"]\n}\n", every},
		{"star of a default", resource("var.r") + "variable \"r\" {\n  default = \"*\"\n}\n", every},
		{"all of the service", resource(`"arn:aws:secretsmanager:*"`), every},
		{"all of a region", resource(`"arn:aws:secretsmanager:eu-west-1:*"`), every},
		{"all of an account", resource(`"arn:aws:secretsmanager:eu-west-1:1:*"`), every},
		{"all secrets", resource(`"arn:aws:secretsmanager:*:*:secret:*"`), every},
		{"all secrets of a region that is not known", resource(`"arn:${var.p}:secretsmanager:${var.region}:${var.account}:secret:*"`), every},
		{"all secrets in a heredoc", heredoc("arn:aws:secretsmanager:${var.region}:${var.account}:secret:*"), every},
		{"all secrets after a prefix in a local", resource(`"${local.p}:secret:*"`) + "locals {\n  p = \"arn:aws:secretsmanager:eu-west-1:1\"\n}\n", every},
		{"all of the service after a prefix with a default", resource(`"${var.p}:secretsmanager:*"`) + "variable \"p\" {\n  default = \"arn:aws\"\n}\n", every},
		{"any action of the service", statement(`{ Effect = "Allow", Action = "SecretsManager:*", Resource = "*" }`), every},
		{"an action among others", statement(`{ Effect = "Allow", Action = ["*", "secretsmanager:Get*"], Resource = "*" }`), every},
		{"policy that is not attached", "resource \"aws_iam_policy\" \"p\" {\n  policy = jsonencode({ Statement = [{ " + allowRead + ", Resource = \"*\" }] })\n}\n",
			[]string{"iam/aws_iam_policy.p references aws_db_instance.main.master_user_secret 0.55", "iam/aws_iam_policy.p references prod/db 0.55"}},

		{"administrator", statement(`{ Effect = "Allow", Action = "*", Resource = "*" }`), nil},
		{"administrator with a colon", statement(`{ Effect = "Allow", Action = "*:*", Resource = "*" }`), nil},
		{"another action", statement(`{ Effect = "Allow", Action = "secretsmanager:ListSecrets", Resource = "*" }`), nil},
		{"denied", statement(`{ Effect = "Deny", Action = "secretsmanager:GetSecretValue", Resource = "*" }`), nil},
		{"with a principal", statement("{ Principal = \"*\", " + allowRead + ", Resource = \"*\" }"), nil},
		{"pattern in the name", resource(`"arn:aws:secretsmanager:*:*:secret:prod/*"`), nil},
		{"secrets that RDS manages", resource(`"arn:aws:secretsmanager:*:*:secret:rds!*"`), nil},
		{"another service", resource(`"arn:aws:s3:::*"`), nil},
		{"any service", resource(`"arn:aws:ssm:*:*:*"`), nil},
		{"text that is too long for an ARN", resource(`"arn:aws:secretsmanager:` + strings.Repeat("a", maxTerraformARN) + `:*"`), nil},
		{"part that is not known", resource(`"${var.x}*"`), nil},
		{"policy that only limits a role", "resource \"aws_iam_role\" \"app\" {\n  permissions_boundary = aws_iam_policy.p.arn\n}\nresource \"aws_iam_policy\" \"p\" {\n  policy = jsonencode({ Statement = [{ " + allowRead + ", Resource = \"*\" }] })\n}\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, links, warnings := tfScan(t, map[string]string{"db/main.tf": tfDB, "rds/main.tf": tfDatabase, "iam/main.tf": tt.content})
			if !slices.Equal(links, tt.want) {
				t.Errorf("links = %q, want %q", links, tt.want)
			}
			if len(warnings) > 0 {
				t.Errorf("warnings = %q", warnings)
			}
		})
	}
}

func TestTerraformReadersThatThePolicyOfASecretNames(t *testing.T) {
	const (
		app    = "aws_iam_role.app references prod/db"
		bot    = "aws_iam_user.bot references prod/db"
		read   = `Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "*"`
		roleID = "aws_iam_role.app.arn"
	)
	on := func(policy string) string {
		return "resource \"aws_secretsmanager_secret_policy\" \"p\" {\n  secret_arn = aws_secretsmanager_secret.db.arn\n  policy = " + policy + "\n}\n"
	}
	statement := func(s string) string { return on("jsonencode({ Statement = [" + s + "] })") }
	principal := func(p string) string { return statement("{ Principal = " + p + ", " + read + " }") }
	heredoc := func(p string) string {
		return on("<<EOF\n{\"Statement\": [{\"Effect\": \"Allow\", \"Principal\": " + p + ", \"Action\": \"secretsmanager:*\", \"Resource\": \"*\"}]}\nEOF")
	}
	block := func(kind, identifiers string) string {
		return "    principals {\n      type = \"" + kind + "\"\n      identifiers = [" + identifiers + "]\n    }\n"
	}
	document := func(s string) string {
		return "data \"aws_iam_policy_document\" \"d\" {\n  statement {\n    actions = [\"secretsmanager:GetSecretValue\"]\n    resources = [\"*\"]\n" + s + "  }\n}\n"
	}
	const d = "data.aws_iam_policy_document.d.json"
	tests := []struct {
		name, content string
		want          []string
	}{
		{"role", principal("{ AWS = " + roleID + " }"), []string{app}},
		{"user", principal("{ AWS = aws_iam_user.bot.arn }"), []string{bot}},
		{"both", principal("{ AWS = [" + roleID + ", aws_iam_user.bot.arn] }"), []string{app, bot}},
		{"role by its name in an ARN", principal(`{ AWS = "arn:aws:iam::1:role/${aws_iam_role.app.name}" }`), []string{app}},
		{"each of a list", principal("{ AWS = [for r in [aws_iam_role.app] : r.arn] }"), []string{app}},
		{"heredoc", heredoc(`{"AWS": "${` + roleID + `}"}`), []string{app}},
		{"heredoc with a name in an ARN", heredoc(`{"AWS": ["arn:aws:iam::1:role/${aws_iam_role.app.name}"]}`), []string{app}},
		{"document", on(d) + document(block("AWS", roleID)), []string{app}},
		{"document with two kinds of principals", on(d) + document(block("Service", `"ecs.amazonaws.com"`)+block("AWS", roleID)), []string{app}},
		{"document with a dynamic principal", on(d) + document("    dynamic \"principals\" {\n      for_each = ["+roleID+"]\n      content {\n        type = \"AWS\"\n        identifiers = [principals.value]\n      }\n    }\n"), []string{app}},
		{"document built from another", on("data.aws_iam_policy_document.all.json") + "data \"aws_iam_policy_document\" \"all\" {\n  source_policy_documents = [" + d + "]\n}\n" + document(block("AWS", roleID)), []string{app}},
		{"beside an exact grant", principal("{ AWS = "+roleID+" }") + "resource \"aws_iam_role_policy\" \"r\" {\n  role = aws_iam_role.app.id\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.db.arn }] })\n}\n", []string{app}},

		{"another action", statement("{ Principal = { AWS = " + roleID + " }, Effect = \"Allow\", Action = \"secretsmanager:DescribeSecret\", Resource = \"*\" }"), nil},
		{"denied", statement("{ Principal = { AWS = " + roleID + " }, Effect = \"Deny\", Action = \"*\", Resource = \"*\" }"), nil},
		{"all but the role", statement("{ NotPrincipal = { AWS = " + roleID + " }, " + read + " }"), nil},
		{"document for all but the role", on(d) + document(strings.Replace(block("AWS", roleID), "principals", "not_principals", 1)), nil},
		{"all other actions", statement("{ Principal = { AWS = " + roleID + " }, Effect = \"Allow\", NotAction = \"iam:*\", Resource = \"*\" }"), nil},
		{"role in a condition", statement("{ Principal = \"*\", " + read + ", Condition = { ArnEquals = { \"aws:PrincipalArn\" = " + roleID + " } } }"), nil},
		{"everyone", principal(`"*"`), nil},
		{"everyone in AWS", principal(`{ AWS = "*" }`), nil},
		{"account", principal(`{ AWS = "arn:aws:iam::1:root" }`), nil},
		{"service", principal(`{ Service = "ecs.amazonaws.com" }`), nil},
		{"role that is only text", principal(`{ AWS = "arn:aws:iam::1:role/app" }`), nil},
		{"no principal", statement("{ " + read + " }"), nil},
		{"trust policy of a role", "resource \"aws_iam_role\" \"x\" {\n  assume_role_policy = jsonencode({ Statement = [{ Principal = { AWS = " + roleID + " }, " + read + " }] })\n}\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, links, warnings := tfScan(t, map[string]string{"db.tf": tfDB + tfOther, "use.tf": tt.content})
			if !slices.Equal(links, tt.want) {
				t.Errorf("links = %q, want %q", links, tt.want)
			}
			if len(warnings) > 0 {
				t.Errorf("warnings = %q", warnings)
			}
		})
	}
	for name, policy := range map[string]string{
		"jsonencode": "jsonencode({ Statement = [{ Principal = { AWS = " + roleID + " }, " + read + " }] })",
		"document":   d,
		"heredoc":    "<<EOF\n{\"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"AWS\": \"${" + roleID + "}\"}, \"Action\": \"*\", \"Resource\": \"*\"}]}\nEOF",
	} {
		t.Run("argument of the secret as "+name, func(t *testing.T) {
			_, links, _ := tfScan(t, map[string]string{"db.tf": tfOther + strings.Replace(tfDB, "}\n", "  policy = "+policy+"\n}\n", 1), "d.tf": document(block("AWS", roleID))})
			if !slices.Equal(links, []string{app}) {
				t.Errorf("links = %q, want %q", links, app)
			}
		})
	}
}

func TestTerraformADefaultOfEverySecretEndsWhereACallerHandsOverOne(t *testing.T) {
	for _, def := range []string{`"*"`, `["*"]`} {
		_, links, _ := tfScan(t, map[string]string{
			"main.tf":     tfDB + tfOther + tfCall("app", "./app", "arn = aws_secretsmanager_secret.db.arn"),
			"app/main.tf": strings.Replace(tfReader, `default = ""`, "default = "+def, 1),
		})
		if want := []string{"app/aws_iam_role.app references prod/db"}; !slices.Equal(links, want) {
			t.Errorf("default %s: links = %q, want %q", def, links, want)
		}
	}
}

func TestTerraformAnExactGrantBeatsOneOnEverySecret(t *testing.T) {
	policy := func(name, resource string) string {
		return "resource \"aws_iam_role_policy\" \"" + name + "\" {\n  role = aws_iam_role.app.id\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"secretsmanager:*\", Resource = " + resource + " }] })\n}\n"
	}
	want := []string{"aws_iam_role.app references prod/db", "aws_iam_role.app references prod/other 0.55"}
	for _, names := range [][2]string{{"a", "b"}, {"b", "a"}} { // whichever is read first
		_, links, _ := tfScan(t, map[string]string{
			"s.tf":           tfDB + tfOther,
			names[0] + ".tf": policy(names[0], "aws_secretsmanager_secret.db.arn"),
			names[1] + ".tf": policy(names[1], `"*"`),
		})
		if !slices.Equal(links, want) {
			t.Errorf("links = %q, want %q", links, want)
		}
	}
}

func TestTerraformLimitsTheReadersOfEverySecret(t *testing.T) {
	// Arrange: over 50,000 pairs, and one exact grant in the folder that is read last.
	files := map[string]string{"z/main.tf": tfOther + "resource \"aws_iam_policy\" \"exact\" {\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.other.arn }] })\n}\n"}
	for i := range 300 {
		files[fmt.Sprintf("a/f%d.tf", i%6)] += fmt.Sprintf("resource \"aws_secretsmanager_secret\" \"s%d\" {}\nresource \"aws_iam_policy\" \"p%d\" {\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"secretsmanager:*\", Resource = \"*\" }] })\n}\n", i, i)
	}

	// Act
	_, links, warnings := tfScan(t, files)

	// Assert
	if len(links) != maxTerraformLinks {
		t.Errorf("links = %d, want %d", len(links), maxTerraformLinks)
	}
	if !slices.Contains(links, "z/aws_iam_policy.exact references prod/other") {
		t.Error("the exact grant is gone")
	}
	if want := []string{".: over 50000 readers of secrets in this scan; the rest are ignored"}; !slices.Equal(warnings, want) {
		t.Errorf("warnings = %q, want %q", warnings, want)
	}
}

func TestTerraformReferencesStayInTheirFolder(t *testing.T) {
	use := "resource \"aws_iam_role_policy\" \"p\" {\n  role = aws_iam_role.app.id\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.db.arn }] })\n}\n"
	_, links, _ := tfScan(t, map[string]string{"a/s.tf": tfDB, "a/u.tf": use, "b/u.tf": use})
	if want := []string{"a/aws_iam_role.app references prod/db"}; !slices.Equal(links, want) {
		t.Errorf("links = %q, want %q", links, want)
	}
}

func TestTerraformLimitsTheLinksOfHostileFiles(t *testing.T) {
	// Arrange: every policy reads every secret through one document.
	var secrets, refs, policies strings.Builder
	files := map[string]string{}
	const n = 300
	for i := range n {
		name := strings.Repeat("s", 1+i)
		secrets.WriteString("resource \"aws_secretsmanager_secret\" \"" + name + "\" {}\n")
		refs.WriteString("aws_secretsmanager_secret." + name + ".arn,")
		policies.WriteString("resource \"aws_iam_policy\" \"" + name + "\" {\n  policy = data.aws_iam_policy_document.d.json\n}\n")
	}
	half := func(s string) []string { // files stay below the size limit
		i := strings.Index(s[len(s)/3:], "resource") + len(s)/3
		j := strings.Index(s[2*len(s)/3:], "resource") + 2*len(s)/3
		return []string{s[:i], s[i:j], s[j:]}
	}
	for i, part := range append(half(secrets.String()), half(policies.String())...) {
		files["f"+strings.Repeat("x", i)+".tf"] = part
	}
	files["d.tf"] = "data \"aws_iam_policy_document\" \"d\" {\n  statement {\n    actions = [\"*\"]\n    resources = [" + refs.String() + "]\n  }\n}\n"

	// Act
	_, links, warnings := tfScan(t, files)

	// Assert: names over 255 characters are left out, as no real one is that long.
	if len(links) != maxTerraformLinks {
		t.Errorf("links = %d, want %d", len(links), maxTerraformLinks)
	}
	if !slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, "the rest are ignored") }) {
		t.Errorf("warnings = %q, want one that says the rest are ignored", warnings)
	}
}

func TestTerraformLimitsTheSizeOfAFolder(t *testing.T) {
	// Arrange: one folder over the limit, and one that comes after it.
	files := map[string]string{"small/main.tf": tfDB}
	padding := "#" + strings.Repeat("x", maxTerraformSize-1000) + "\n"
	for i := range maxModuleSize/maxTerraformSize + 2 {
		files["big/"+strings.Repeat("f", i+1)+".tf"] = padding + "resource \"aws_secretsmanager_secret\" \"s\" {\n  name = \"big/" + strings.Repeat("f", i+1) + "\"\n}\n"
	}

	// Act
	secrets, _, warnings := tfScan(t, files)

	// Assert
	if !slices.Contains(secrets, "big big/f") || !slices.Contains(secrets, "small prod/db") {
		t.Errorf("secrets = %q, want the first of the big folder and the one of the small", secrets)
	}
	if want := []string{"big: over 1 MB of Terraform in one folder; the rest are ignored"}; !slices.Equal(warnings, want) {
		t.Errorf("warnings = %q, want %q", warnings, want)
	}
}

func TestTerraformNamesShowTheWholeAddress(t *testing.T) {
	policy := func(name string) string {
		return "resource \"aws_iam_role_policy\" \"" + name + "\" {\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.db.arn }] })\n}\n"
	}
	_, links, _ := tfScan(t, map[string]string{"a/main.tf": tfDB + policy("p/../../b/aws_iam_role.admin")})
	if want := []string{"a/aws_iam_role_policy.p/../../b/aws_iam_role.admin references prod/db"}; !slices.Equal(links, want) {
		t.Errorf("links = %q, want %q", links, want)
	}
}

func TestTerraformLimitsTheWorkOfHostileFiles(t *testing.T) {
	// Arrange: each local names the one before many times, as a value and in a list.
	var locals strings.Builder
	locals.WriteString("locals {\n  l0 = aws_secretsmanager_secret.db.arn\n")
	for i := range 30 {
		prev := fmt.Sprintf("local.l%d", i)
		fmt.Fprintf(&locals, "  l%d = [%s]\n", i+1, strings.Repeat(prev+", ", 8)+prev)
	}
	locals.WriteString("}\n")
	policy := "resource \"aws_iam_policy\" \"p\" {\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = local.l30 }] })\n}\n"

	reader := strings.Replace(policy, "local.l30", "aws_secretsmanager_secret.db.arn", 1)

	// Act
	secrets, links, warnings := tfScan(t, map[string]string{"a/main.tf": tfDB + locals.String() + policy, "b/main.tf": tfDB + reader})

	// Assert: names written out are known all the same.
	if !slices.Equal(secrets, []string{"a prod/db", "b prod/db"}) {
		t.Errorf("secrets = %q, want both", secrets)
	}
	if want := []string{"b/aws_iam_policy.p references prod/db"}; !slices.Equal(links, want) {
		t.Errorf("links = %q, want %q: the other folder is not cut", links, want)
	}
	if want := []string{"a: too many references between locals and policies in this folder; the rest are ignored"}; !slices.Equal(warnings, want) {
		t.Errorf("warnings = %q, want %q", warnings, want)
	}
}

func TestTerraformStaysWithinItsLimits(t *testing.T) {
	const output = "output \"o\" {\n  value = data.aws_iam_policy_document.d.json\n}\n"
	document := func(resources string) string {
		return "data \"aws_iam_policy_document\" \"d\" {\n  statement {\n    actions = [\"*\"]\n    resources = [" + resources + "]\n  }\n}\n" + output
	}
	var versions, names strings.Builder
	for i := range 400 {
		fmt.Fprintf(&versions, "resource \"aws_secretsmanager_secret_version\" \"v%d\" {\n  secret_id = [%s]\n}\n", i, strings.Repeat("aws_secretsmanager_secret.db,", 3))
		fmt.Fprintf(&names, "aws_secretsmanager_secret_version.v%d,", i)
	}
	chain := map[string]string{"o.tf": "locals {\n  o = {" + strings.Repeat("a=1,", 16000) + "}\n}\noutput \"o\" {\n  value = data.aws_iam_policy_document.d0\n}\n"}
	for i := range 6000 {
		chain[fmt.Sprintf("d%d.tf", i/400)] += fmt.Sprintf("data \"aws_iam_policy_document\" \"d%d\" {\n  for_each = local.o\n  source_policy_documents = [data.aws_iam_policy_document.d%d.json]\n}\n", i, i+1)
	}
	var attrs strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&attrs, "x.a%d,", i)
	}
	modules := map[string]string{}
	calls, called := "", ""
	for i := range 1000 {
		modules[fmt.Sprintf("f%d/a.tf", i)] = "#"
		calls += fmt.Sprintf("module \"m%d\" {\n  source = \"./f%d\"\n}\n", i, i)
		called += fmt.Sprintf("module.m%d,", i)
	}
	modules["calls.tf"] = calls
	modules["r.tf"] = document("f([" + called + attrs.String() + "])")
	manyNames := strings.Join(strings.SplitAfter(attrs.String(), ",")[:3500], "")
	oneModule := "locals {\n  x = [" + strings.Repeat("module.m0,", 3000) + manyNames + "]\n}\n"
	list := " = [" + strings.Join(strings.SplitAfter(called, ",")[:200], "") + manyNames[:2500] + "]\n"
	lists := map[string]string{"calls.tf": calls}
	var all strings.Builder
	for i := range 100 {
		lists[fmt.Sprintf("l%d.tf", i)] = fmt.Sprintf("locals {\n  l%d%s}\n", i, list)
		fmt.Fprintf(&all, "local.l%d,", i)
	}
	for i := range 200 {
		lists[fmt.Sprintf("f%d/a.tf", i)] = "#"
	}
	lists["d.tf"] = document("f([" + all.String() + "])")
	var manyAttributes []string
	for i := range 5000 {
		manyAttributes = append(manyAttributes, fmt.Sprintf("  a%d = 1\n", i))
	}
	manyLists := map[string]string{}
	var listed, extra, locals strings.Builder
	for i := range 200 {
		manyLists[fmt.Sprintf("n%d/a.tf", i)] = "#"
		manyLists["calls.tf"] += fmt.Sprintf("module \"m%d\" {\n  source = \"./n%d\"\n}\n", i, i)
		fmt.Fprintf(&listed, "module.m%d,", i)
		fmt.Fprintf(&locals, "local.l%d,", i)
	}
	for i := range 330 {
		fmt.Fprintf(&extra, "x.a%d,", i)
	}
	for i := range 200 {
		manyLists[fmt.Sprintf("l%d.tf", i)] = fmt.Sprintf("locals {\n  l%d = [%s%s]\n}\n", i, listed.String(), extra.String())
	}
	for i := range 6 {
		manyLists[fmt.Sprintf("p%d.tf", i)] = fmt.Sprintf("resource \"aws_iam_role_policy\" \"p%d\" {\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = f([%s]) }] })\n}\n", i, locals.String())
	}
	// everyKind reads loop four times: each attribute asks something else of its items.
	everyKind := func(loop string) map[string]string {
		return map[string]string{
			"r.tf": tfDatabase,
			"l.tf": "locals {\n  x = [aws_db_instance.main, [for v in " + loop + " : [v, v.secret_arn, v.master_user_secret, v.z]]]\n}\n",
			"d.tf": document(strings.Repeat("f(local.x),", 5000)),
		}
	}
	var nested strings.Builder
	for i := range 180 {
		fmt.Fprintf(&nested, "[for a%d in [1] : ", i)
	}
	tests := []struct {
		name  string
		files map[string]string
		quiet bool // the files are too small for a limit
	}{
		{"a long list beside a database", everyKind("[" + strings.Repeat("1,", 30000) + "]"), false},
		{"the variable of the outermost loop, read many times", everyKind(nested.String() + "[" + strings.Repeat("a0,", 19000) + "]" + strings.Repeat("]", 180)), false},
		{"loops in each other, read many times", map[string]string{
			"l.tf": "locals {\n  x = " + strings.Repeat("[for a in x:", 190) + "[" + strings.Repeat("b,", 20000) + "]" + strings.Repeat("]", 190) + "\n}\n",
			"d.tf": document(strings.Repeat("f(local.x),", 4000)),
		}, false},
		{"one secret many times", map[string]string{
			"v.tf": versions.String(),
			"d.tf": "locals {\n  x = [" + names.String() + "]\n}\n" + document(strings.Repeat("f(local.x),", 4000)),
		}, false},
		{"a key that needs its own object", map[string]string{"l.tf": "locals {\n  o = { (local.o.x) = 1 }\n}\nresource \"aws_secretsmanager_secret\" \"x\" {\n  name = local.o.x\n}\n"}, true},
		{"lists in lists in JSON", map[string]string{
			"j.tf": "locals {\n  j = <<E\n" + strings.Repeat("[", 9000) + strings.Repeat("1,", 20000) + "1" + strings.Repeat("]", 9000) + "\nE\n}\n",
			"t.tf": "resource \"aws_ecs_task_definition\" \"t\" {\n  for_each = [" + strings.Repeat("1,", 2000) + "]\n  container_definitions = local.j\n}\n",
		}, false},
		{"a long path into a local", map[string]string{
			"a.tf": "locals {\n  a = local.z" + strings.Repeat(".x", 32000) + "\n}\n",
			"b.tf": "locals {\n  b = [" + strings.Repeat("local.a.y,", 6400) + "]\n}\nresource \"aws_iam_role_policy\" \"p\" {\n  policy = f(local.b)\n}\n",
		}, false},
		{"numbers", map[string]string{"t.tf": "resource \"aws_ecs_task_definition\" \"t\" {\n  container_definitions = jsonencode([" + strings.Repeat("1,", 30000) + "])\n}\n"}, true},
		{"many copies of JSON", map[string]string{
			"j.tf": "locals {\n  l = [" + strings.Repeat("1,", 30000) + "]\n}\n",
			"k.tf": "locals {\n  j = <<E\n[" + strings.Repeat("{\"a\":1},", 7000) + "1]\nE\n}\n",
			"t.tf": "resource \"aws_ecs_task_definition\" \"t\" {\n  container_definitions = [for x in local.l : local.j]\n}\n",
		}, false},
		{"documents in a chain, each for a large object", chain, false},
		{"many copies of ARNs", map[string]string{
			"l.tf": "locals {\n  l = [" + strings.Repeat("1,", 30000) + "]\n}\n",
			"j.tf": "locals {\n  j = f([" + strings.Repeat("\"arn::secretsmanager:::secret:a\",", 1500) + "])\n}\n",
			"t.tf": "resource \"aws_ecs_task_definition\" \"t\" {\n  container_definitions = [for x in local.l : local.j]\n}\n",
		}, false},
		{"many modules beside many names", modules, false},
		{"a role of many attributes, many times", map[string]string{
			"l.tf": "locals {\n  l = [" + strings.Repeat("1,", 30000) + "]\n}\n",
			"r.tf": "resource \"aws_iam_role\" \"r\" {\n  for_each = local.l\n" + strings.Join(manyAttributes, "") + "}\n",
		}, true},
		{"one module many times beside many names", map[string]string{"l.tf": oneModule, "calls.tf": calls, "f0/a.tf": "#", "d.tf": document("f(local.x)")}, true},
		{"one module many times beside many names, read many times", map[string]string{"l.tf": oneModule, "calls.tf": calls, "f0/a.tf": "#", "d.tf": document(strings.Repeat("f(local.x),", 5000))}, false},
		{"many lists of the same modules beside many names", lists, false},
		{"many lists of modules in many folders beside many names", manyLists, false},
		{"a long path into a database", map[string]string{
			"r.tf": tfDatabase,
			"l.tf": "locals {\n  x = [aws_db_instance.main, q" + strings.Repeat("[(0)].a", 9000) + "]\n}\n",
			"d.tf": document(strings.Repeat("f(local.x),", 100)),
		}, true},
		{"loops that read the one around them twice", map[string]string{
			"r.tf": tfDatabase,
			"d.tf": document("f(" + strings.Repeat("[for a in [", 60) + "aws_db_instance.main" + strings.Repeat("] : [a, a]]", 60) + ")"),
		}, true},
		{"loops over loops", map[string]string{"l.tf": "resource \"aws_iam_policy\" \"x\" {\n  policy = jsonencode({ Statement = " + strings.Repeat("[for a in ["+strings.Repeat("1,", 50)+"] : ", 20) + "{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.db.arn }" + strings.Repeat("]", 20) + " })\n}\n"}, false},
		{"a local that is itself", map[string]string{"l.tf": "locals {\n  s = local.s\n}\nresource \"aws_secretsmanager_secret\" \"x\" {\n  name = local.s.a.b\n}\n"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.files["db.tf"] = tfDB
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()

			secrets, _, warnings := tfScan(t, tt.files)

			runtime.ReadMemStats(&after)
			if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 1200 { // each folder is parsed twice
				t.Errorf("allocated %d MB", used)
			}
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("took %v", took)
			}
			if !slices.Contains(secrets, "prod/db") {
				t.Errorf("secrets = %q, want prod/db", secrets)
			}
			if tt.quiet && len(warnings) > 0 {
				t.Errorf("warnings = %q, want none", warnings)
			}
		})
	}
}

func TestTerraformLimitsNames(t *testing.T) {
	long := strings.Repeat("n", maxTerraformName+1)
	files := map[string]string{
		"local.tf":     "locals {\n  " + long + " = 1\n}\nvariable \"" + long + "\" {\n  default = 1\n}\n",
		"block.tf":     "resource \"aws_secretsmanager_secret\" \"" + long + "\" {}\n",
		"reference.tf": tfDB + "resource \"aws_iam_role_policy\" \"p\" {\n  role = aws_iam_role." + long + ".id\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.db.arn }] })\n}\n",
	}
	secrets, links, warnings := tfScan(t, files)
	if !slices.Equal(secrets, []string{"prod/db"}) || !slices.Equal(links, []string{"aws_iam_role_policy.p references prod/db"}) {
		t.Errorf("secrets = %q, links = %q; want no name over the limit", secrets, links)
	}
	if want := []string{"block.tf: a name over 255 characters; ignored", "local.tf: a name over 255 characters; ignored"}; !slices.Equal(warnings, want) {
		t.Errorf("warnings = %q, want %q", warnings, want)
	}
}

func TestTerraformKeepsEveryPlaceThatGivesAccess(t *testing.T) {
	policy := func(name string) string {
		return "resource \"aws_iam_role_policy\" \"" + name + "\" {\n  role = aws_iam_role.app.id\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.db.arn }] })\n}\n"
	}
	dir := t.TempDir()
	for name, content := range map[string]string{"a.tf": tfDB + policy("a"), "b.tf": policy("b")} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, edges, err := newTerraformScanner(ScanOptions{Repo: "r"}).Scan(context.Background(), dir)
	if err != nil || len(edges) != 1 {
		t.Fatalf("edges = %v, err = %v; want one edge", edges, err)
	}
	var files []string
	for _, l := range edges[0].Provenance.Locations {
		files = append(files, l.File)
	}
	if !slices.Equal(files, []string{"a.tf", "b.tf"}) {
		t.Errorf("files = %q, want both, as each can have other owners", files)
	}
}

func TestScannersReadASingleFile(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"main.tf":  tfDB,
		"app.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: [{name: c, envFrom: [{secretRef: {name: db}}]}]\n",
	} {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, s := range Scanners(ScanOptions{Repo: "r"}) {
			nodes, _, err := s.Scan(context.Background(), file)
			if err != nil {
				t.Fatalf("%s: %v", s.Name(), err)
			}
			for _, n := range nodes {
				if n.Type == graph.NodeSecret {
					found++
				}
			}
		}
		if found != 1 {
			t.Errorf("%s: %d secrets, want 1", name, found)
		}
	}
}
