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
)

const (
	tfOther = "resource \"aws_secretsmanager_secret\" \"other\" {\n  name = \"prod/other\"\n}\n"
	// tfReader is a role that may read var.arn.
	tfReader = "variable \"arn\" {\n  default = \"\"\n}\n" +
		"resource \"aws_iam_role\" \"app\" {\n  name = \"app\"\n}\n" +
		"resource \"aws_iam_role_policy\" \"p\" {\n  role   = aws_iam_role.app.name\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"secretsmanager:GetSecretValue\", Resource = var.arn }] })\n}\n"
	// tfCreator makes two secrets and returns them in several forms.
	tfCreator = tfDB + tfOther +
		"output \"arn\" {\n  value = aws_secretsmanager_secret.db.arn\n}\n" +
		"output \"other_arn\" {\n  value = aws_secretsmanager_secret.other.arn\n}\n" +
		"output \"arns\" {\n  value = {\n    db    = aws_secretsmanager_secret.db.arn\n    other = aws_secretsmanager_secret.other.arn\n  }\n}\n"
)

// tfCall is a call of a module.
func tfCall(name, source string, args ...string) string {
	return fmt.Sprintf("module %q {\n  source = %q\n  %s\n}\n", name, source, strings.Join(args, "\n  "))
}

func TestTerraformFollowsSecretsThroughModules(t *testing.T) {
	const (
		app      = "app/aws_iam_role.app references prod/db"
		appOther = "app/aws_iam_role.app references prod/other"
	)
	task := func(secrets string) string {
		return "variable \"secrets\" {}\nresource \"aws_ecs_task_definition\" \"t\" {\n  container_definitions = jsonencode([{ name = \"web\", secrets = " + secrets + " }])\n}\n"
	}
	const web = "app/aws_ecs_task_definition.t [web] injects prod/db"
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"handed to a role", map[string]string{
			"main.tf": tfDB + tfCall("app", "./app", "arn = aws_secretsmanager_secret.db.arn"), "app/main.tf": tfReader}, []string{app}},
		{"from an output of a module", map[string]string{
			"s/main.tf": tfCreator, "app/main.tf": tfCall("s", "../s") + strings.Replace(tfReader, "var.arn", "module.s.arn", 1)}, []string{app}},
		{"from one module to another", map[string]string{
			"main.tf": tfCall("s", "./s") + tfCall("app", "./app", "arn = module.s.arn"), "s/main.tf": tfCreator, "app/main.tf": tfReader}, []string{app}},
		{"password that RDS manages", map[string]string{
			"main.tf":     tfCall("s", "./s") + tfCall("app", "./app", "arn = module.s.arn"),
			"s/main.tf":   tfDatabase + "output \"arn\" {\n  value = aws_db_instance.main.master_user_secret[0].secret_arn\n}\n",
			"app/main.tf": tfReader}, []string{"app/aws_iam_role.app references aws_db_instance.main.master_user_secret"}},
		{"through two levels", map[string]string{
			"main.tf":     tfCall("s", "./s") + tfCall("mid", "./mid", "secret = module.s.arn"),
			"s/main.tf":   tfCreator,
			"mid/main.tf": "variable \"secret\" {}\n" + tfCall("app", "../app", "arn = var.secret"),
			"app/main.tf": tfReader}, []string{app}},
		{"through a local on each side", map[string]string{
			"main.tf":     tfDB + "locals {\n  a = aws_secretsmanager_secret.db.arn\n}\n" + tfCall("app", "./app", "arn = local.a"),
			"app/main.tf": strings.Replace(tfReader, "Resource = var.arn", "Resource = local.r", 1) + "locals {\n  r = [var.arn]\n}\n"}, []string{app}},
		{"two callers", map[string]string{
			"a/main.tf": tfDB + tfCall("app", "../app", "arn = aws_secretsmanager_secret.db.arn"), "b/main.tf": tfOther + tfCall("app", "../app", "arn = aws_secretsmanager_secret.other.arn"),
			"app/main.tf": tfReader}, []string{app, appOther}},
		{"an entry of an object", map[string]string{
			"main.tf": tfCall("s", "./s") + tfCall("app", "./app", `arn = module.s.arns["db"]`), "s/main.tf": tfCreator, "app/main.tf": tfReader}, []string{app}},
		{"an entry of an object handed on", map[string]string{
			"main.tf": tfCall("s", "./s") + tfCall("mid", "./mid", "all = module.s.arns"), "s/main.tf": tfCreator,
			"mid/main.tf": "variable \"all\" {}\n" + tfCall("app", "../app", "arn = var.all.db"), "app/main.tf": tfReader}, []string{app}},
		{"all entries of an object", map[string]string{
			"main.tf": tfCall("s", "./s") + tfCall("app", "./app", "arn = values(module.s.arns)"), "s/main.tf": tfCreator, "app/main.tf": tfReader}, []string{app, appOther}},
		{"a call with for_each", map[string]string{
			"main.tf": tfDB + tfCall("app", "./app", "for_each = { a = aws_secretsmanager_secret.db.arn }", "arn = each.value"), "app/main.tf": tfReader}, []string{app}},
		{"one instance of a module", map[string]string{
			"main.tf": tfCall("s", "./s", "count = 1") + tfCall("app", "./app", "arn = module.s[0].arn"), "s/main.tf": tfCreator, "app/main.tf": tfReader}, []string{app}},
		{"all instances of a module", map[string]string{
			"main.tf": tfCall("s", "./s", "count = 1") + tfCall("app", "./app", "arn = module.s[*].arn"), "s/main.tf": tfCreator, "app/main.tf": tfReader}, []string{app}},
		{"a module that is also named like a list", map[string]string{
			"main.tf": tfCall("s", "./s", "count = 1") + tfCall("app", "./app", "arn = f(module[\"s\"], module.s[*].arn)"), "s/main.tf": tfCreator, "app/main.tf": tfReader}, []string{app}},
		{"a loop over the instances of a module", map[string]string{
			"main.tf": tfCall("s", "./s", "count = 1") + tfCall("app", "./app", "arn = [for s in module.s : s.arn]"), "s/main.tf": tfCreator, "app/main.tf": tfReader}, []string{app}},
		{"a module used twice in a row", map[string]string{
			"main.tf":      tfDB + tfCall("x", "./pass", "in = aws_secretsmanager_secret.db.arn") + tfCall("y", "./pass", "in = module.x.out") + tfCall("app", "./app", "arn = module.y.out"),
			"pass/main.tf": "variable \"in\" {}\noutput \"out\" {\n  value = var.in\n}\n", "app/main.tf": tfReader}, []string{app}},
		{"to a container", map[string]string{
			"main.tf":     tfCall("s", "./s") + tfCall("app", "./app", "secrets = { DB = module.s.arn }"),
			"s/main.tf":   tfCreator,
			"app/main.tf": task("[for k, v in var.secrets : { name = k, valueFrom = v }]")}, []string{web}},
		{"to a container as its whole list", map[string]string{
			"main.tf":     tfCall("s", "./s") + tfCall("app", "./app", "secrets = [{ name = \"DB\", valueFrom = module.s.arn }]"),
			"s/main.tf":   tfCreator,
			"app/main.tf": task("var.secrets")}, []string{web}},
		{"to the scanned folder itself, as a path", map[string]string{
			"main.tf": tfReader, "example/main.tf": tfDB + tfCall("root", "../", "arn = aws_secretsmanager_secret.db.arn")}, []string{"aws_iam_role.app references prod/db"}},
		{"an object in a local", map[string]string{
			"main.tf":     tfDB + tfOther + "locals {\n  s = { db = aws_secretsmanager_secret.db.arn, other = aws_secretsmanager_secret.other.arn }\n}\n" + tfCall("app", "./app", "s = local.s"),
			"app/main.tf": "variable \"s\" {}\n" + strings.Replace(tfReader, "var.arn", "var.s.db", 1)}, []string{app}},
		{"a version of a secret that is handed over", map[string]string{
			"main.tf":     tfDB + tfCall("app", "./app", "id = aws_secretsmanager_secret.db.id"),
			"app/main.tf": "variable \"id\" {}\nresource \"aws_secretsmanager_secret_version\" \"v\" {\n  secret_id = var.id\n}\n" + strings.Replace(tfReader, "var.arn", "aws_secretsmanager_secret_version.v.arn", 1)}, []string{app}},
		{"modules that call each other", map[string]string{
			"a/main.tf": "variable \"x\" {}\n" + tfCall("b", "../b", "x = var.x"), "b/main.tf": "variable \"x\" {}\n" + tfCall("a", "../a", "x = var.x")}, nil},
		{"a module that calls itself", map[string]string{
			"app/main.tf": tfReader + tfCall("app", "../app", "arn = var.arn")}, nil},
		{"a source outside the scanned folder", map[string]string{
			"main.tf": tfDB + tfCall("app", "../../../../etc", "arn = aws_secretsmanager_secret.db.arn"), "etc/main.tf": tfReader}, nil},
		{"a source that is not local", map[string]string{
			"main.tf": tfDB + tfCall("app", "app", "arn = aws_secretsmanager_secret.db.arn"), "app/main.tf": tfReader}, nil},
		{"another argument", map[string]string{
			"main.tf": tfDB + tfCall("app", "./app", "kms = aws_secretsmanager_secret.db.arn"), "app/main.tf": tfReader}, nil},
		{"only depends on it", map[string]string{
			"main.tf": tfDB + tfCall("app", "./app", "depends_on = [aws_secretsmanager_secret.db]"), "app/main.tf": tfReader + "variable \"depends_on\" {}\n"}, nil},
		{"another output", map[string]string{
			"main.tf": tfCall("s", "./s") + tfCall("app", "./app", "arn = module.s.none"), "s/main.tf": tfCreator, "app/main.tf": tfReader}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, links, warnings := tfScan(t, tt.files)

			if !slices.Equal(links, tt.want) {
				t.Errorf("links = %q, want %q", links, tt.want)
			}
			if len(warnings) > 0 {
				t.Errorf("warnings = %q", warnings)
			}
		})
	}
}

func TestTerraformLoopsOverWhatAModuleHandsOver(t *testing.T) {
	// arn is the name of an attribute and, in the second module, of another entry.
	const entries = "{ db = { arn = aws_secretsmanager_secret.db.arn } }"
	const app = "app/aws_iam_role.app references prod/db"
	role := func(resource string) string {
		return strings.Replace(tfReader, "var.arn", resource, 1) + "variable \"s\" {}\n"
	}
	caller := tfDB + tfCall("app", "./app", "s = "+entries)
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"in a policy", map[string]string{"main.tf": caller, "app/main.tf": role("[for v in var.s : v.arn]")}, []string{app}},
		{"through a local", map[string]string{"main.tf": caller, "app/main.tf": role("[for v in local.s : v.arn]") + "locals {\n  s = var.s\n}\n"}, []string{app}},
		{"over its values", map[string]string{"main.tf": caller, "app/main.tf": role("[for v in values(var.s) : v.arn]")}, []string{app}},
		{"of a policy", map[string]string{"main.tf": caller, "app/main.tf": strings.Replace(role("each.value.arn"), "  role   =", "  for_each = var.s\n  role   =", 1)}, []string{app}},
		{"of a statement", map[string]string{"main.tf": caller, "app/main.tf": "variable \"s\" {}\ndata \"aws_iam_policy_document\" \"d\" {\n  dynamic \"statement\" {\n    for_each = var.s\n    content {\n      actions   = [\"*\"]\n      resources = [statement.value.arn]\n    }\n  }\n}\nresource \"aws_iam_role_policy\" \"p\" {\n  role   = aws_iam_role.app.name\n  policy = data.aws_iam_policy_document.d.json\n}\n"}, []string{app}},
		{"in a task", map[string]string{"main.tf": caller, "app/main.tf": "variable \"s\" {}\nresource \"aws_ecs_task_definition\" \"t\" {\n  container_definitions = jsonencode([{ name = \"web\", secrets = [for k, v in var.s : { name = k, valueFrom = v.arn }] }])\n}\n"},
			[]string{"app/aws_ecs_task_definition.t [web] injects prod/db"}},
		{"over an output", map[string]string{"s/main.tf": tfDB + "output \"o\" {\n  value = " + entries + "\n}\n", "app/main.tf": tfCall("s", "../s") + role("[for v in module.s.o : v.arn]")}, []string{app}},
		{"of a call", map[string]string{"main.tf": caller, "app/main.tf": "variable \"s\" {}\n" + tfCall("in", "../in", "for_each = var.s", "arn = each.value.arn"), "in/main.tf": tfReader}, []string{"in/aws_iam_role.app references prod/db"}},
		{"with an entry called like an attribute", map[string]string{"main.tf": tfDB + tfOther + tfCall("app", "./app", "s = { db = { arn = aws_secretsmanager_secret.db.arn }, arn = { x = aws_secretsmanager_secret.other.arn } }"),
			"app/main.tf": role("[for v in var.s : v.arn]")}, []string{app, "app/aws_iam_role.app references prod/other"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, links, _ := tfScan(t, tt.files)

			if !slices.Equal(links, tt.want) {
				t.Errorf("links = %q, want %q", links, tt.want)
			}
		})
	}
}

func TestTerraformPermissionsBoundariesOfOtherModules(t *testing.T) {
	const (
		limits   = "resource \"aws_iam_role\" \"app\" {\n  permissions_boundary = module.p.arn\n}\n"
		attached = "resource \"aws_iam_role_policy_attachment\" \"a\" {\n  role = aws_iam_role.app.name\n  policy_arn = module.p.arn\n}\n"
		listed   = "p/aws_iam_policy.p references prod/db"
	)
	policy := func(name string) string {
		return "resource \"aws_iam_policy\" \"" + name + "\" {\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"secretsmanager:GetSecretValue\", Resource = aws_secretsmanager_secret.db.arn }] })\n}\n"
	}
	output := func(value string) string { return "output \"arn\" {\n  value = " + value + "\n}\n" }
	module := tfDB + policy("p") + output("aws_iam_policy.p.arn")
	call := tfCall("p", "./p")
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"only limits a role", map[string]string{"main.tf": call + limits, "p/main.tf": module}, nil},
		{"limits a role and is attached to another", map[string]string{"main.tf": call + limits + attached, "p/main.tf": module}, []string{listed}},
		{"limits a role of its module and is attached elsewhere", map[string]string{"main.tf": call + attached,
			"p/main.tf": module + "resource \"aws_iam_role\" \"x\" {\n  permissions_boundary = aws_iam_policy.p.arn\n}\n"}, []string{listed}},
		{"limits a role and is among the policies of another", map[string]string{"main.tf": call + limits + "resource \"aws_iam_role\" \"x\" {\n  managed_policy_arns = [module.p.arn]\n}\n", "p/main.tf": module}, []string{listed}},
		{"is handed on by an output that nothing reads", map[string]string{"main.tf": call, "p/main.tf": module}, []string{listed}},
		{"limits a role of a third module", map[string]string{"main.tf": call + tfCall("app", "./app", "limit = module.p.arn"), "p/main.tf": module,
			"app/main.tf": "variable \"limit\" {}\nresource \"aws_iam_role\" \"app\" {\n  permissions_boundary = var.limit\n}\n"}, nil},
		{"limits a role of a third module, which attaches it too", map[string]string{"main.tf": call + tfCall("app", "./app", "limit = module.p.arn"), "p/main.tf": module,
			"app/main.tf": "variable \"limit\" {}\nresource \"aws_iam_role\" \"app\" {\n  permissions_boundary = var.limit\n}\nresource \"aws_iam_role_policy_attachment\" \"a\" {\n  role = \"x\"\n  policy_arn = var.limit\n}\n"}, []string{listed}},
		{"limits a role of a module that is not here", map[string]string{"main.tf": call + tfCall("app", "acme/role/aws", "permissions_boundary_arn = module.p.arn"), "p/main.tf": module}, nil},
		{"limits a role and is handed to a module that is not here", map[string]string{"main.tf": call + limits + tfCall("app", "acme/role/aws", "policies = [module.p.arn]"), "p/main.tf": module}, []string{listed}},
		{"limits a role by an entry of an output", map[string]string{"main.tf": call + strings.Replace(limits, "p.arn", "p.arn.limit", 1),
			"p/main.tf": tfDB + policy("p") + policy("q") + output("{\n    limit = aws_iam_policy.q.arn\n    app   = aws_iam_policy.p.arn\n  }")}, []string{listed}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, links, warnings := tfScan(t, tt.files)

			if !slices.Equal(links, tt.want) {
				t.Errorf("links = %q, want %q", links, tt.want)
			}
			if len(warnings) > 0 {
				t.Errorf("warnings = %q", warnings)
			}
		})
	}
}

func TestTerraformListsABoundaryWhenNotAllUsesOfPoliciesAreKnown(t *testing.T) {
	files := map[string]string{
		"a/main.tf":   tfCall("p", "../a/p") + "resource \"aws_iam_role\" \"app\" {\n  permissions_boundary = module.p.arn\n}\n",
		"a/p/main.tf": tfDB + "resource \"aws_iam_policy\" \"p\" {\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.db.arn }] })\n}\noutput \"arn\" {\n  value = aws_iam_policy.p.arn\n}\n",
		// The attachment comes after more than a scan can hand over.
		"b/main.tf": "locals {\n  l = [" + strings.Repeat("1,", 2000) + "]\n}\nmodule \"m\" {\n  source = \"./m\"\n  for_each = local.l\n  x = [" + func() (all string) {
			for i := range 30 {
				all += fmt.Sprintf("var.v%d,", i)
			}
			return all
		}() + "]\n}\n" + tfCall("p", "../a/p") + "resource \"aws_iam_role_policy_attachment\" \"a\" {\n  role = \"x\"\n  policy_arn = module.p.arn\n}\n",
		"b/m/main.tf": "variable \"x\" {}\n",
	}

	_, links, warnings := tfScan(t, files)

	if !slices.Equal(links, []string{"a/p/aws_iam_policy.p references prod/db"}) || len(warnings) == 0 {
		t.Errorf("links = %q, warnings = %q; want the policy and a warning", links, warnings)
	}
}

func TestTerraformFollowsAListOfManyModules(t *testing.T) {
	const uses = 100
	for _, tt := range []struct {
		name           string
		folders, roles int
	}{
		{"of one folder", 1, 100},
		{"of a folder each", uses, 15},
	} {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{}
			var main strings.Builder
			for i := range uses {
				folder := fmt.Sprintf("m%d", i%tt.folders)
				main.WriteString(tfCall(fmt.Sprintf("s%d", i), "./"+folder))
				files[folder+"/main.tf"] = "output \"arn\" {\n  value = \"\"\n}\n"
			}
			files["m0/main.tf"] = tfCreator
			main.WriteString("locals {\n  all = merge({\n")
			for i := range uses {
				fmt.Fprintf(&main, "    s%d = { for k, v in module.s%d : k => { arn = v.arn, name%d = v.name, url = v.url%d } }\n", i, i, i, i)
			}
			main.WriteString("  }, {})\n}\n")
			for i := range tt.roles {
				fmt.Fprintf(&main, "resource \"aws_iam_role_policy\" \"p%d\" {\n  role = \"r%d\"\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"secretsmanager:GetSecretValue\", Resource = distinct(values(local.all)) }] })\n}\n", i, i)
			}
			files["main.tf"] = main.String()

			_, links, warnings := tfScan(t, files)

			if len(links) != tt.roles || len(warnings) > 0 {
				t.Errorf("links = %d, warnings = %q; want %d and none", len(links), warnings, tt.roles)
			}
		})
	}
}

func TestTerraformKeepsSecretsOfOneNameApart(t *testing.T) {
	reader := strings.Replace(tfReader, "var.arn", "\"arn:aws:secretsmanager:r:1:secret:db-*\"", 1)

	secrets, _, _ := tfScan(t, map[string]string{"a/main.tf": reader, "b/main.tf": reader})

	if want := []string{"a db", "b db"}; !slices.Equal(secrets, want) {
		t.Errorf("secrets = %q, want %q: the folders can be of two accounts", secrets, want)
	}
}

func TestTerraformCallsOfManyInstancesHandOverOnlyArguments(t *testing.T) {
	secrets := strings.Repeat("aws_secretsmanager_secret.db.arn,", 300)
	_, links, warnings := tfScan(t, map[string]string{
		"main.tf":     tfDB + "locals {\n  s = { " + strings.ReplaceAll(secrets, "aws_", "x = aws_") + " }\n}\n" + tfCall("app", "./app", "for_each = local.s", "arn = each.value"),
		"app/main.tf": tfReader})

	if len(links) != 1 || len(warnings) > 0 {
		t.Errorf("links = %q, warnings = %q, want one link", links, warnings)
	}
}

func TestTerraformHandsOverWhatDefaultsName(t *testing.T) {
	const (
		app   = "app/aws_iam_role.app references "
		arn   = "arn:aws:secretsmanager:r:1:secret:"
		value = "variable \"v\" {\n  default = "
	)
	call := tfCall("app", "./app", "arn = var.v")
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"an ARN", map[string]string{"main.tf": value + "\"" + arn + "db-*\"\n}\n" + call, "app/main.tf": tfReader}, []string{app + "db"}},
		{"a list of ARNs", map[string]string{"main.tf": value + "[\"" + arn + "db-*\", \"" + arn + "api-*\"]\n}\n" + call, "app/main.tf": tfReader}, []string{app + "api", app + "db"}},
		{"a list of ARNs in the call", map[string]string{"main.tf": tfCall("app", "./app", "arn = [\""+arn+"db-*\", \""+arn+"api-*\"]"), "app/main.tf": tfReader}, []string{app + "api", app + "db"}},
		{"a part of an ARN", map[string]string{"main.tf": value + "\"prod\"\n}\n" + tfCall("app", "./app", "arn = \""+arn+"${var.v}/db-*\""), "app/main.tf": tfReader}, []string{app + "prod/db"}},
		{"an entry with a part of an ARN", map[string]string{"main.tf": value + "{ env = \"prod\" }\n}\n" + tfCall("app", "./app", "arn = \""+arn+"${var.v.env}/db-*\""), "app/main.tf": tfReader}, []string{app + "prod/db"}},
		{"the name of a data block", map[string]string{"main.tf": value + "\"db\"\n}\ndata \"aws_secretsmanager_secret\" \"d\" {\n  name = var.v\n}\n" + tfCall("app", "./app", "arn = data.aws_secretsmanager_secret.d.arn"), "app/main.tf": tfReader}, []string{app + "db"}},
		{"beside what a caller hands over", map[string]string{"main.tf": tfOther + tfCall("app", "./app", "arn = aws_secretsmanager_secret.other.arn"),
			"app/main.tf": strings.Replace(tfReader, `default = ""`, "default = \""+arn+"db-*\"", 1)}, []string{app + "db", app + "prod/other"}},
		{"nothing, for an object handed on", map[string]string{"main.tf": tfDB + tfCall("mid", "./mid", "all = { db = aws_secretsmanager_secret.db.arn }"),
			"mid/main.tf": "variable \"all\" {\n  default = { db = null }\n}\nlocals {\n  a = var.all\n}\n" + tfCall("app", "../app", "arn = local.a.db"), "app/main.tf": tfReader}, []string{app + "prod/db"}},
	}
	handed := tfOther + tfCall("app", "./app", "id = aws_secretsmanager_secret.other.arn")
	for _, block := range []string{"data \"aws_secretsmanager_secret_version\"", "resource \"aws_secretsmanager_secret_version\"", "data \"aws_secretsmanager_secret\""} {
		attr, ref := "secret_id", "aws_secretsmanager_secret_version.v.arn"
		if !strings.HasSuffix(block, "version\"") {
			attr, ref = "arn", "aws_secretsmanager_secret.v.arn"
		}
		if strings.HasPrefix(block, "data") {
			ref = "data." + ref
		}
		for _, id := range []string{"db", arn + "db-*"} {
			if attr == "arn" && id == "db" {
				continue
			}
			tests = append(tests, struct {
				name  string
				files map[string]string
				want  []string
			}{block + " by a default " + id + " beside what a caller hands over", map[string]string{"main.tf": handed,
				"app/main.tf": "variable \"id\" {\n  default = \"" + id + "\"\n}\n" + block + " \"v\" {\n  " + attr + " = var.id\n}\n" + strings.Replace(tfReader, "var.arn", ref, 1)},
				[]string{app + "db", app + "prod/other"}})
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, links, _ := tfScan(t, tt.files)

			if !slices.Equal(links, tt.want) {
				t.Errorf("links = %q, want %q", links, tt.want)
			}
		})
	}
}

func TestTerraformReadsADefaultWhenACallerHandsOverNoSecret(t *testing.T) {
	_, links, _ := tfScan(t, map[string]string{
		"main.tf": tfCall("app", "./app", "st = []"),
		"app/main.tf": "variable \"st\" {\n  default = [{ Effect = \"Allow\", Action = \"*\", Resource = \"arn:aws:secretsmanager:r:1:secret:db-*\" }]\n}\n" +
			"resource \"aws_iam_policy\" \"p\" {\n  policy = jsonencode({ Statement = var.st })\n}\n"})

	if want := []string{"app/aws_iam_policy.p references db"}; !slices.Equal(links, want) {
		t.Errorf("links = %q, want %q", links, want)
	}
}

func TestTerraformSaysThatASecretCameThroughAModule(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"main.tf": tfDB + tfCall("app", "./app", "arn = aws_secretsmanager_secret.db.arn"), "app/main.tf": tfReader} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	_, edges, err := newTerraformScanner(ScanOptions{Repo: "r"}).Scan(context.Background(), dir)

	if err != nil || len(edges) != 1 {
		t.Fatalf("edges = %v, %v, want one", edges, err)
	}
	if got, want := edges[0].Provenance.Evidence, []string{"aws_iam_role_policy.p, through module calls"}; !slices.Equal(got, want) {
		t.Errorf("evidence = %q, want %q", got, want)
	}
	if got := edges[0].Provenance.Locations; len(got) != 1 || got[0].File != "app/main.tf" {
		t.Errorf("locations = %v, want the reader's file", got)
	}
}

func TestTerraformLimitsWhatModulesHandOver(t *testing.T) {
	// Arrange: a loop hands a list of secrets over again and again.
	var list strings.Builder
	secrets := ""
	for i := range 200 {
		secrets += fmt.Sprintf("resource \"aws_secretsmanager_secret\" \"s%d\" {}\n", i)
		fmt.Fprintf(&list, "aws_secretsmanager_secret.s%d.arn,", i)
	}
	files := map[string]string{
		"a/main.tf":   secrets + "locals {\n  s = [" + list.String() + "]\n}\n" + tfCall("app", "../app", "for_each = ["+strings.Repeat("1,", 1000)+"]", "arn = local.s"),
		"app/main.tf": tfReader,
		"b/main.tf":   tfDB + strings.Replace(tfReader, "var.arn", "aws_secretsmanager_secret.db.arn", 1),
	}

	// Act
	_, links, warnings := tfScan(t, files)

	// Assert: what was handed over before is kept, and so is what needs no module.
	if want := []string{"a: over 50000 secrets handed between modules in this scan; the rest are ignored"}; !slices.Equal(warnings, want) {
		t.Errorf("warnings = %q, want %q", warnings, want)
	}
	if !slices.Contains(links, "b/aws_iam_role.app references prod/db") || !slices.Contains(links, "app/aws_iam_role.app references aws_secretsmanager_secret.s0") {
		t.Errorf("links = %q, want the reader in b and those of app", links)
	}
}

func TestTerraformWarnsOnceForAFileItReadsTwice(t *testing.T) {
	_, _, warnings := tfScan(t, map[string]string{"bad.tf": "resource {", "main.tf": tfDB + tfCall("app", "./app", "arn = aws_secretsmanager_secret.db.arn"), "app/main.tf": tfReader})

	if len(warnings) != 1 {
		t.Errorf("warnings = %q, want one", warnings)
	}
}

func TestTerraformLinksASecretThatIsNamedByItsARN(t *testing.T) {
	reader := func(resource string) map[string]string {
		return map[string]string{"main.tf": strings.Replace(tfReader, "var.arn", resource, 1) + "variable \"env\" {\n  default = \"prod\"\n}\ndata \"aws_region\" \"r\" {}\n"}
	}
	const prefix = `"arn:aws:secretsmanager:${data.aws_region.r.name}:123456789012:secret:`
	named := func(name string) []string { return []string{"aws_iam_role.app references " + name} }
	data := func(attr string) map[string]string {
		files := reader("data.aws_secretsmanager_secret.x.arn")
		files["data.tf"] = "data \"aws_secretsmanager_secret\" \"x\" {\n  " + attr + "\n}\n"
		return files
	}
	versionData := func(attr string) map[string]string {
		files := reader("data.aws_secretsmanager_secret_version.x.arn")
		files["data.tf"] = "data \"aws_secretsmanager_secret_version\" \"x\" {\n  " + attr + "\n}\n"
		return files
	}
	heredoc := map[string]string{"main.tf": "resource \"aws_iam_role\" \"app\" {}\nresource \"aws_iam_role_policy\" \"p\" {\n  role   = aws_iam_role.app.name\n  policy = <<EOF\n{\"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"secretsmanager:GetSecretValue\", \"Resource\": " + prefix + "prod/db-*\"}]}\nEOF\n}\n"}
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"any suffix", reader(prefix + `prod/db-*"`), named("prod/db")},
		{"six unknown characters", reader(prefix + `prod/db-??????"`), named("prod/db")},
		{"its own suffix", reader(prefix + `prod/db-lTGHdX"`), named("prod/db")},
		{"no suffix", reader(prefix + `prod/db-secret"`), named("prod/db-secret")},
		{"one JSON key of it", reader(prefix + `prod/db-lTGHdX:password::"`), named("prod/db")},
		{"a variable with a default", reader(prefix + `${var.env}/db-*"`), named("prod/db")},
		{"in a heredoc", heredoc, named("prod/db")},
		{"a prefix", reader(prefix + `prod/*"`), nil},
		{"a prefix that ends in a word", reader(prefix + `prod*"`), nil},
		{"every secret", reader(prefix + `*"`), nil},
		{"a part that is not known", reader(prefix + `${var.none}/db-*"`), nil},
		{"another service", reader(`"arn:aws:ssm:eu-west-1:123456789012:parameter:secret:db"`), nil},
		{"data by name", data(`name = "prod/db"`), named("prod/db")},
		{"data by ARN", data("arn = " + prefix + `prod/db-lTGHdX"`), named("prod/db")},
		{"data by an ARN in its secret_id", versionData("secret_id = " + prefix + `prod/db-lTGHdX"`), named("prod/db")},
		{"data by a name in its secret_id", versionData(`secret_id = "prod/db"`), named("prod/db")},
		{"data of data", versionData("secret_id = data.aws_secretsmanager_secret.y.id\n}\ndata \"aws_secretsmanager_secret\" \"y\" {\n  name = \"prod/db\""), named("prod/db")},
		{"data by the name of a resource", data("name = aws_secretsmanager_secret.z.name\n}\nresource \"aws_secretsmanager_secret\" \"z\" {\n  name = \"prod/db\""), named("prod/db")},
		{"a name with a character that AWS refuses", reader(`format(` + prefix + `prod/%s-*", "db")`), nil},
		{"what AWS calls its own secrets", reader(prefix + `rds!db-*"`), nil},
		{"one of AWS's own secrets", reader(prefix + `rds!db-1234-lTGHdX"`), named("rds!db-1234")},
		{"data by a name that is not known", data("name = var.none"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, links, warnings := tfScan(t, tt.files)

			if !slices.Equal(links, tt.want) {
				t.Errorf("links = %q, want %q", links, tt.want)
			}
			if len(warnings) > 0 {
				t.Errorf("warnings = %q", warnings)
			}
		})
	}
}
