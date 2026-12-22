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

func TestTerraformReadsAModuleInALocalAfterItIsNamedWithoutAnOutput(t *testing.T) {
	files := map[string]string{
		"main.tf":     tfCall("s", "./s", "count = 1") + "locals {\n  x = [for v in module.s : v.arn]\n}\n" + tfCall("app", "./app", "arn = [length(module.s), local.x]"),
		"s/main.tf":   tfCreator,
		"app/main.tf": tfReader,
	}

	_, links, _ := tfScan(t, files)

	if !slices.Equal(links, []string{"app/aws_iam_role.app references prod/db"}) {
		t.Errorf("links = %q, want the role", links)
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
	used := func(more string) map[string]string {
		return map[string]string{"main.tf": call + limits + more + "\n", "p/main.tf": module}
	}
	own := strings.Replace(limits, "module.p", "aws_iam_policy.p", 1)
	text := func(more string) map[string]string {
		files := used(more)
		files["p/main.tf"] += "output \"text\" {\n  value = aws_iam_policy.p.policy\n}\n"
		return files
	}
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
		{"limits a role and is attached with others", used(`resource "aws_iam_role_policy_attachments_exclusive" "a" {
  policy_arns = [module.p.arn]
}`), []string{listed}},
		{"limits a role and is part of a permission set", used(`resource "aws_ssoadmin_customer_managed_policy_attachment" "a" {
  customer_managed_policy_reference {
    name = module.p.arn
  }
}`), []string{listed}},
		{"limits a role and is looked up", used(`data "aws_iam_policy" "d" {
  arn = module.p.arn
}`), []string{listed}},
		{"limits a role and goes through another resource", used(`resource "terraform_data" "d" {
  for_each = { a = module.p.arn }
  input    = each.value
}`), []string{listed}},
		{"limits a role and is attached by a key", used(`resource "aws_iam_role_policy_attachment" "a" {
  for_each   = toset([module.p.arn])
  policy_arn = each.key
}`), []string{listed}},
		{"limits a role and is among the policies of another by a key", used(`resource "aws_iam_role" "x" {
  for_each            = toset([module.p.arn])
  managed_policy_arns = [each.key]
}`), []string{listed}},
		{"limits a role and is handed on by a key", map[string]string{"main.tf": call + limits + tfCall("app", "./app", "for_each = toset([module.p.arn])", "in = each.key"), "p/main.tf": module,
			"app/main.tf": "variable \"in\" {}\nresource \"aws_iam_role_policy_attachment\" \"a\" {\n  policy_arn = var.in\n}\n"}, []string{listed}},
		{"limits a role and is handed on with its module", map[string]string{"main.tf": call + limits + tfCall("app", "./app", "in = local.p") + "locals {\n  p = module.p\n}\n", "p/main.tf": module,
			"app/main.tf": "variable \"in\" {}\nresource \"aws_iam_role_policy_attachment\" \"a\" {\n  policy_arn = var.in.arn\n}\n"}, []string{listed}},
		{"limits a role and is handed on with its module in a list", map[string]string{"main.tf": call + limits + tfCall("app", "./app", "in = [module.p, var.x]"), "p/main.tf": module,
			"app/main.tf": "variable \"in\" {}\nresource \"aws_iam_role_policy_attachment\" \"a\" {\n  policy_arn = var.in[0].arn\n}\n"}, []string{listed}},
		{"limits a role and is a key of a map", used(`resource "aws_iam_role" "x" {
  for_each            = { (module.p.arn) = 1 }
  managed_policy_arns = [each.key]
}`), []string{listed}},
		{"limits a role by an entry of the merged outputs of two modules", map[string]string{"p/main.tf": module, "q/main.tf": tfDB + policy("q") + output("aws_iam_policy.q.arn"), "main.tf": call + tfCall("q", "./q") + "locals {\n  x = merge({ limit = module.q.arn }, { app = module.p.arn })\n}\n" + "resource \"aws_iam_role\" \"app\" {\n  permissions_boundary = local.x[\"limit\"]\n}\n"}, []string{listed, "q/aws_iam_policy.q references prod/db"}},
		{"limits a role by an element of the outputs of two modules", map[string]string{"p/main.tf": module, "q/main.tf": tfDB + policy("q") + output("aws_iam_policy.q.arn"), "main.tf": call + tfCall("q", "./q") + "resource \"aws_iam_role\" \"app\" {\n  permissions_boundary = element([module.p.arn, module.q.arn], 1)\n}\n"}, []string{listed, "q/aws_iam_policy.q references prod/db"}},
		{"limits a role by a merged variable", map[string]string{"p/main.tf": module, "q/main.tf": tfDB + policy("q") + output("aws_iam_policy.q.arn"), "main.tf": call + tfCall("q", "./q") + tfCall("app", "./app", "in = merge({ limit = module.q.arn }, { app = module.p.arn })"),
			"app/main.tf": "variable \"in\" {}\n" + "resource \"aws_iam_role\" \"app\" {\n  permissions_boundary = var.in.limit\n}\n"}, []string{listed, "q/aws_iam_policy.q references prod/db"}},
		{"limits a role by an entry beside one whose key is not known", map[string]string{"p/main.tf": module, "q/main.tf": tfDB + policy("q") + output("aws_iam_policy.q.arn"), "main.tf": call + tfCall("q", "./q") + tfCall("app", "./app", "in = { limit = module.q.arn, (var.k) = module.p.arn }"),
			"app/main.tf": "variable \"in\" {}\n" + "resource \"aws_iam_role\" \"app\" {\n  permissions_boundary = var.in.limit\n}\n"}, []string{listed}},
		{"limits a role by an entry that goes through two modules", map[string]string{"p/main.tf": module, "main.tf": call + tfCall("a", "./a", "in = { limit = module.p.arn }"),
			"a/main.tf": "variable \"in\" {}\n" + tfCall("b", "../b", "in = var.in"), "b/main.tf": "variable \"in\" {}\n" + "resource \"aws_iam_role\" \"app\" {\n  permissions_boundary = var.in.limit\n}\n"}, nil},
		{"limits a role by an entry of an output whose keys are not known", map[string]string{"main.tf": call + strings.Replace(limits, "p.arn", "p.arn.limit", 1),
			"p/main.tf": tfDB + policy("p") + policy("q") + output("{\n    (var.a) = aws_iam_policy.p.arn\n    (var.b) = aws_iam_policy.q.arn\n  }")}, []string{listed, "p/aws_iam_policy.q references prod/db"}},
		{"limits a role and leaves a module that its own example calls", map[string]string{"main.tf": call + limits + "output \"policy\" {\n  value = module.p.arn\n}\n", "p/main.tf": module,
			"examples/basic/main.tf": tfCall("x", "../..")}, []string{listed}},
		{"limits a role and leaves a module in a folder that its own example calls", map[string]string{"m/main.tf": call + limits + "output \"policy\" {\n  value = module.p.arn\n}\n", "m/p/main.tf": module,
			"m/examples/basic/main.tf": tfCall("x", "../..")}, []string{"m/" + listed}},
		{"limits a role and gives another its text", text(`resource "aws_iam_role_policy" "x" {
  policy = module.p.text
}`), []string{listed}},
		{"limits a role and is a part of another", text(`data "aws_iam_policy_document" "x" {
  source_policy_documents = [module.p.text]
}`), []string{listed}},
		{"limits a role and gives another its text in a block", text(`resource "aws_iam_role" "x" {
  dynamic "inline_policy" {
    for_each = [module.p.text]
    content {
      policy = inline_policy.value
    }
  }
}`), []string{listed}},
		{"limits a role and has its statements in another", text(`resource "aws_iam_role_policy" "x" {
  policy = jsonencode({ Statement = jsondecode(module.p.text).Statement })
}`), []string{listed}},
		{"is a boundary that a template names", map[string]string{"main.tf": tfDB + policy("p") + own + `resource "aws_iam_role_policy" "x" {
  policy = templatefile("dev.json", { arn = aws_iam_policy.p.arn })
}`}, nil},
		{"is a boundary beside values from a file", map[string]string{"main.tf": tfDB + policy("p") + own + `locals {
  roles = { for k, v in yamldecode(file("r.yaml")) : k => merge(v, { boundary = aws_iam_policy.p.arn }) }
}
resource "aws_iam_role" "x" {
  for_each             = local.roles
  permissions_boundary = each.value.boundary
}`}, nil},
		{"is a boundary that a choice of texts names", map[string]string{"main.tf": tfDB + policy("p") + own + `resource "aws_iam_role_policy" "x" {
  policy = var.x ? jsonencode({ C = aws_iam_policy.p[0].arn }) : jsonencode({ D = aws_iam_policy.p.id })
}`}, nil},
		{"is a boundary that a template with a condition names", map[string]string{"main.tf": tfDB + policy("p") + own + `resource "aws_iam_role_policy" "x" {
  policy = <<EOF
%{ if var.x }{ "Statement": [{ "Resource": "${aws_iam_policy.p.arn}" }] }%{ endif }
EOF
}`}, nil},
		{"is a boundary whose text a template has", map[string]string{"main.tf": tfDB + policy("p") + own + `resource "aws_iam_role_policy" "x" {
  policy = templatefile("dev.json", { arn = aws_iam_policy.p.arn, text = aws_iam_policy.p.policy })
}`}, []string{"aws_iam_policy.p references prod/db"}},
		{"is a boundary that is decoded in a block", map[string]string{"main.tf": tfDB + policy("p") + own + `resource "terraform_data" "x" {
}
data "aws_iam_policy_document" "x" {
  dynamic "statement" {
    for_each = yamldecode(aws_iam_policy.p.policy).Statement
    content {
      actions = statement.value.Action
    }
  }
}`}, []string{"aws_iam_policy.p references prod/db"}},
		{"limits a role beside a resource called key", used(`module "x" {
  source               = "a/b/c"
  for_each             = toset([module.p.arn])
  permissions_boundary = each.value
  kms                  = aws_kms_key.key.arn
}`), nil},
		{"limits a role and gives its text by a key of a block in a loop", text(`resource "aws_iam_role" "x" {
  for_each = { a = { t = [module.p.text] } }
  dynamic "inline_policy" {
    for_each = toset(each.value.t)
    content {
      policy = inline_policy.key
    }
  }
}`), []string{listed}},
		{"limits a role and leaves a module that one with a longer name calls", map[string]string{"m/main.tf": call + limits + "output \"policy\" {\n  value = module.p.arn\n}\n", "m/p/main.tf": module,
			"m-live/main.tf": tfCall("x", "../m")}, nil},
		{"limits a role and has its statements in a local", text(`locals {
  base = merge({ Statement = [] }, jsondecode(module.p.text))
}
resource "aws_iam_role_policy" "x" {
  policy = jsonencode({ Statement = local.base.Statement })
}`), []string{listed}},
		{"limits a role and has its statements in a loop", text(`resource "aws_iam_role_policy" "x" {
  policy = jsonencode({ Statement = flatten([for t in [module.p.text] : jsondecode(t).Statement]) })
}`), []string{listed}},
		{"limits a role and has its statements in values", text(`resource "aws_iam_role_policy" "x" {
  for_each = { a = module.p.text }
  policy   = jsonencode({ Statement = jsondecode(each.value).Statement })
}`), []string{listed}},
		{"limits a role and returns its statements", map[string]string{"p/main.tf": module + "output \"statements\" {\n  value = jsondecode(aws_iam_policy.p.policy).Statement\n}\n",
			"main.tf": call + limits + "resource \"aws_iam_role_policy\" \"x\" {\n  policy = jsonencode({ Statement = module.p.statements })\n}\n"}, []string{listed}},
		{"limits a role and hands its statements on", map[string]string{"p/main.tf": module + "output \"text\" {\n  value = aws_iam_policy.p.policy\n}\n",
			"main.tf":     call + limits + tfCall("app", "./app", "statements = jsondecode(module.p.text).Statement"),
			"app/main.tf": "variable \"statements\" {}\nresource \"aws_iam_role_policy\" \"x\" {\n  policy = jsonencode({ Statement = var.statements })\n}\n"}, []string{listed}},
		{"limits a role beside a text that is itself", used(`locals {
  a = local.b
  b = local.a
}
resource "aws_iam_role_policy" "x" {
  for_each = local.a
  policy   = local.a
}
resource "aws_iam_role" "x" {
  for_each             = local.b
  permissions_boundary = local.b
  inline_policy {
    policy = each.key
  }
}`), nil},
		{"limits a role and is the text of another between lines", text(`resource "aws_iam_role_policy" "x" {
  policy = <<EOF
${module.p.text}
EOF
}`), []string{listed}},
		{"limits a role and gives its text by a value of a role", text(`resource "aws_iam_role" "x" {
  for_each = { a = module.p.text }
  inline_policy {
    policy = each.value
  }
}`), []string{listed}},
		{"limits a role and gives its text by a key", text(`resource "aws_iam_role_policy" "x" {
  for_each = toset([module.p.text])
  policy   = each.key
}`), []string{listed}},
		{"limits a role and gives its text by a key of a role", text(`resource "aws_iam_role" "x" {
  for_each = toset([module.p.text])
  inline_policy {
    policy = each.key
  }
}`), []string{listed}},
		{"limits a role and gives its text by a key of a block", text(`resource "aws_iam_role" "x" {
  dynamic "inline_policy" {
    for_each = toset([module.p.text])
    iterator = it
    content {
      policy = it.key
    }
  }
}`), []string{listed}},
		{"limits a role and must limit others by a template", used(`resource "aws_iam_role_policy" "x" {
  policy = <<EOF
{ "Statement": [{ "Effect": "Allow", "Action": "iam:CreateRole", "Resource": "*", "Condition": { "StringEquals": { "iam:PermissionsBoundary": "${module.p.arn}" } } }] }
EOF
}`), nil},
		{"limits a role and must limit others by JSON", used(`resource "aws_iam_role_policy" "x" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "iam:CreateRole", Resource = "*", Condition = { StringEquals = { "iam:PermissionsBoundary" = module.p.arn } } }] })
}`), nil},
		{"limits a role that others are counted by", used(`resource "terraform_data" "d" {
  count = module.p.arn == null ? 1 : 0
}`), nil},
		{"limits the roles of a map, which also has another", map[string]string{"main.tf": tfDB + policy("limit") + policy("p") + tfCall("roles", "./roles", "roles = { api = { boundary = aws_iam_policy.limit.arn, policies = [aws_iam_policy.p.arn] } }"),
			"roles/main.tf": "variable \"roles\" {}\nresource \"aws_iam_role\" \"r\" {\n  for_each = var.roles\n  permissions_boundary = each.value.boundary\n}\n"}, []string{"aws_iam_policy.limit references prod/db", "aws_iam_policy.p references prod/db"}},
		{"limits a role by an entry that is not known", map[string]string{"main.tf": call + strings.Replace(limits, "p.arn", "p.arn[var.k]", 1),
			"p/main.tf": tfDB + policy("p") + policy("q") + output("{\n    limit = aws_iam_policy.q.arn\n    app   = aws_iam_policy.p.arn\n  }")}, []string{listed, "p/aws_iam_policy.q references prod/db"}},
		{"limits a role by an entry of a merged output", map[string]string{"main.tf": call + strings.Replace(limits, "p.arn", "p.arn.limit", 1),
			"p/main.tf": tfDB + policy("p") + policy("q") + output("merge({ limit = aws_iam_policy.q.arn }, { app = aws_iam_policy.p.arn })")}, []string{listed, "p/aws_iam_policy.q references prod/db"}},
		{"limits a role unless another is given", map[string]string{"main.tf": call + strings.Replace(limits, "module.p.arn", "coalesce(var.limit, one(module.p[*].arn))", 1), "p/main.tf": module}, nil},
		{"limits the roles of a module that is called twice", map[string]string{"main.tf": tfDB + policy("p") + policy("q") + tfCall("a", "./app", "limit = aws_iam_policy.p.arn") + tfCall("b", "./app", "limit = aws_iam_policy.q.arn"),
			"app/main.tf": "variable \"limit\" {}\nresource \"aws_iam_role\" \"app\" {\n  permissions_boundary = var.limit\n}\n"}, nil},
		{"limits a role and leaves the scan", used(`output "policy" {
  value = module.p.arn
}`), []string{listed}},
		{"limits a role and leaves the scan as a boundary", used(`output "boundary_arn" {
  value = module.p.arn
}`), nil},
		{"limits a role and a permission set", used(`resource "aws_ssoadmin_permissions_boundary_attachment" "a" {
  permissions_boundary {
    managed_policy_arn = module.p.arn
  }
}`), nil},
		{"limits a role and must limit others", used(`data "aws_iam_policy_document" "d" {
  statement {
    actions = ["iam:CreateRole"]
    condition {
      variable = "iam:PermissionsBoundary"
      values   = [module.p.arn]
    }
  }
}`), nil},
		{"limits a role that waits for it", used(`resource "terraform_data" "d" {
  depends_on = [module.p.arn]
  lifecycle {
    replace_triggered_by = [module.p.arn]
  }
}`), nil},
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

func TestTerraformPoliciesLeaveWorkForSecrets(t *testing.T) {
	var main, policies strings.Builder
	for i := range 120 {
		fmt.Fprintf(&main, "resource \"aws_iam_policy\" \"p%d\" {}\n", i)
		fmt.Fprintf(&policies, "aws_iam_policy.p%d.arn,", i)
		main.WriteString(tfCall(fmt.Sprintf("m%d", i), "../m", "for_each = local.each", "policies = local.all"))
	}
	files := map[string]string{
		"a/main.tf": tfDB + main.String() + tfCall("z", "../z", "arn = aws_secretsmanager_secret.db.arn"),
		"a/l.tf":    "locals {\n  all  = [" + policies.String() + "]\n  each = [" + strings.Repeat("1,", 20) + "]\n}\n",
		"m/main.tf": "variable \"policies\" {}\n", "z/main.tf": tfReader,
	}

	_, links, warnings := tfScan(t, files)

	if !slices.Equal(links, []string{"z/aws_iam_role.app references prod/db"}) || len(warnings) > 0 {
		t.Errorf("links = %q, warnings = %q; want the reader and none", links, warnings)
	}
}

func TestTerraformPoliciesLeaveWorkForTheSecretsOfAModule(t *testing.T) {
	var main, entries, reads strings.Builder
	for i := range 49 {
		fmt.Fprintf(&main, "resource \"aws_iam_policy\" \"p%d\" {}\n", i)
		fmt.Fprintf(&entries, "k%d = aws_iam_policy.p%d.arn,", i, i)
	}
	for i := range 50 {
		main.WriteString(tfCall(fmt.Sprintf("m%d", i), "../m", "for_each = local.each", "policies = local.all", "arn = aws_secretsmanager_secret.db.arn"))
	}
	for i := range 12 {
		fmt.Fprintf(&reads, "var.policies.k%d,", i)
	}
	files := map[string]string{
		"a/main.tf": tfDB + main.String(),
		"a/l.tf":    "locals {\n  all  = {" + entries.String() + "}\n  each = [" + strings.Repeat("1,", 20) + "]\n}\n",
		"m/main.tf": "variable \"policies\" {}\nvariable \"arn\" {}\nresource \"aws_iam_role_policy\" \"r\" {\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"secretsmanager:GetSecretValue\", Resource = [" + reads.String() + "var.arn] }] })\n}\n",
	}

	_, links, warnings := tfScan(t, files)

	if !slices.Equal(links, []string{"m/aws_iam_role_policy.r references prod/db"}) || len(warnings) > 0 {
		t.Errorf("links = %q, warnings = %q; want the reader and none", links, warnings)
	}
}

func TestTerraformPoliciesLeaveRoomForSecrets(t *testing.T) {
	var main, policies strings.Builder
	policies.WriteString("locals {\n  all = [")
	for i := range 230 {
		fmt.Fprintf(&main, "resource \"aws_iam_policy\" \"p%d\" {}\n", i)
		fmt.Fprintf(&policies, "aws_iam_policy.p%d.arn,", i)
	}
	policies.WriteString("]\n}\n")
	for i := range 230 {
		main.WriteString(tfCall(fmt.Sprintf("m%d", i), "../m", "policies = local.all"))
	}
	files := map[string]string{"a/main.tf": main.String() + policies.String(), "m/main.tf": "variable \"policies\" {}\n",
		"s/main.tf": tfDB + tfCall("app", "../z", "arn = aws_secretsmanager_secret.db.arn"), "z/main.tf": tfReader}

	_, links, warnings := tfScan(t, files)

	if !slices.Equal(links, []string{"z/aws_iam_role.app references prod/db"}) || len(warnings) > 0 {
		t.Errorf("links = %q, warnings = %q; want the reader and none", links, warnings)
	}
}

func TestTerraformListsABoundaryWhenAFileIsSkipped(t *testing.T) {
	const boundary = "resource \"aws_iam_role\" \"app\" {\n  permissions_boundary = aws_iam_policy.p.arn\n}\n" +
		"resource \"aws_iam_policy\" \"p\" {\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.db.arn }] })\n}\n"
	for name, content := range map[string]string{"too large": "#" + strings.Repeat("x", maxTerraformSize), "not valid": "resource {"} {
		t.Run(name, func(t *testing.T) {
			_, links, warnings := tfScan(t, map[string]string{"main.tf": tfDB + boundary, "x/more.tf": content})

			if !slices.Equal(links, []string{"aws_iam_policy.p references prod/db"}) || len(warnings) != 1 {
				t.Errorf("links = %q, warnings = %q; want the policy, as the file can attach it", links, warnings)
			}
		})
	}
}

func TestTerraformAFolderKeepsItsReadersBesideOneThatUsesUpTheWork(t *testing.T) {
	const reader = "resource \"aws_iam_policy\" \"p\" {\n  policy = jsonencode({ Statement = [{ Effect = \"Allow\", Action = \"*\", Resource = aws_secretsmanager_secret.db.arn }] })\n}\n"
	files := map[string]string{
		// Boundaries that each ask for another key, over a long chain of modules.
		"a/main.tf": tfCall("c", "../c0"),
	}
	var ask strings.Builder
	for i := range 1400 {
		fmt.Fprintf(&ask, "resource \"aws_iam_role\" \"r%d\" {\n  permissions_boundary = module.c.o.k%d\n}\n", i, i)
	}
	files["a/main.tf"] += ask.String()[:maxTerraformSize-200-strings.Index(ask.String(), "}\n")]
	files["a/main.tf"] = files["a/main.tf"][:strings.LastIndex(files["a/main.tf"], "}\n")+2]
	for i := range 600 {
		files[fmt.Sprintf("c%d/main.tf", i)] = tfCall("c", fmt.Sprintf("../c%d", i+1)) + "output \"o\" {\n  value = module.c.o\n}\n"
	}
	files["c600/main.tf"] = "output \"o\" {\n  value = {}\n}\n"
	const ordinary = 20
	for i := range ordinary {
		files[fmt.Sprintf("z%d/main.tf", i)] = tfDB + reader
	}

	_, links, warnings := tfScan(t, files)

	if len(links) != ordinary {
		t.Errorf("links = %d, warnings = %q; want %d links", len(links), warnings, ordinary)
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
