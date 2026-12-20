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
