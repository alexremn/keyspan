// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"slices"
	"testing"
)

func TestSecretRefs(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want []string
	}{
		{"both sides of an or", `${{ secrets.A || secrets.B }}`, []string{"A", "B"}},
		{"function arguments and index syntax", `${{ format('{0}{1}',secrets.A,secrets['B-c']) }}`, []string{"A", "B-c"}},
		{"text around the expression", `Bearer ${{secrets.A}}`, []string{"A"}},
		{"expression over several lines", "${{ secrets.A ||\n  secrets.B }}", []string{"A", "B"}},
		{"repeated and unsorted", `${{ secrets.B }} ${{ secrets.A }} ${{ secrets.B }}`, []string{"A", "B"}},
		{"nested values", map[string]any{
			"list": []any{`${{ secrets.A }}`, 3, nil},
			"map":  map[any]any{1: `${{ secrets.B }}`},
		}, []string{"A", "B"}},
		{"step output named secrets", `${{ steps.secrets.outputs.x }}`, nil},
		{"longer context name", `${{ my-secrets.A }}`, nil},
		{"API group", `external-secrets.io/v1`, nil},
		{"shell text outside an expression", `echo $secrets.A`, nil},
		{"closing braces inside a literal", `${{ format('{{"token":"{0}"}}', secrets.A) }}`, []string{"A"}},
		{"reference inside a literal", `${{ contains(x, 'secrets.A') }}`, nil},
		{"not a string", 42, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := secretRefs(tc.in); !slices.Equal(got, tc.want) {
				t.Fatalf("secretRefs(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestUsesAllSecrets(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want bool
	}{
		{"whole context", `${{ toJSON(secrets) }}`, true},
		{"computed lookup", `${{ secrets[matrix.name] }}`, true},
		{"lookup computed from a literal", `${{ secrets[format('{0}_KEY', matrix.env)] }}`, true},
		{"wildcard", `${{ join(secrets.*, ',') }}`, true},
		{"whole context next to a named secret", `${{ secrets.A || toJSON(secrets) }}`, true},
		{"nested value", map[string]any{"run": []any{`${{ toJSON(secrets) }}`}}, true},
		{"closing braces inside a literal", `${{ format('{{"a":{0}}}', toJSON(secrets)) }}`, true},
		{"named secrets only", `${{ secrets.A || secrets['B-c'] }}`, false},
		{"word in a string literal", `${{ contains(github.ref, 'secrets') }}`, false},
		{"word in a literal with an escaped quote", `${{ contains(github.ref, 'it''s secrets') }}`, false},
		{"literals around a reference", `${{ contains('secrets.A', 'secrets') }}`, false},
		{"step output named secrets", `${{ steps.secrets.outputs.x }}`, false},
		{"text outside an expression", `cat secrets`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := usesAllSecrets(tc.in); got != tc.want {
				t.Fatalf("usesAllSecrets(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestEnvRefs(t *testing.T) {
	env := map[string][]string{"TOK": {"MY_TOK"}, "MY-KEY": {"OTHER"}}
	tests := []struct {
		name string
		step map[string]any
		want []string
	}{
		{"alone", map[string]any{"run": "x ${{ env.TOK }}"}, []string{"MY_TOK"}},
		{"with a fallback", map[string]any{"run": "x ${{ env.TOK || 'none' }}"}, []string{"MY_TOK"}},
		{"in a function", map[string]any{"with": map[string]any{"t": "${{ format('{0}', env.TOK) }}"}}, []string{"MY_TOK"}},
		{"by index", map[string]any{"run": "x ${{ env['MY-KEY'] }}"}, []string{"OTHER"}},
		{"condition without braces", map[string]any{"if": "env.TOK != ''"}, []string{"MY_TOK"}},
		{"condition with braces", map[string]any{"if": "${{ env.TOK != '' }}"}, []string{"MY_TOK"}},
		{"context in capitals", map[string]any{"run": "x ${{ ENV.TOK }}"}, []string{"MY_TOK"}},
		{"many times", map[string]any{"run": "${{ env.TOK }} ${{ env.TOK && env.MY-KEY }}"}, []string{"MY_TOK", "OTHER"}},
		{"inside a literal", map[string]any{"run": "x ${{ 'env.TOK' }}"}, []string{}},
		{"text outside an expression", map[string]any{"run": "echo env.TOK"}, []string{}},
		{"another context", map[string]any{"run": "x ${{ steps.env.TOK }} ${{ matrix.env.TOK }}"}, []string{}},
		{"names differ in case", map[string]any{"run": "x ${{ env.tok }}"}, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := envRefs(tt.step, env); !slices.Equal(got, tt.want) {
				t.Errorf("envRefs = %q, want %q", got, tt.want)
			}
		})
	}
}
