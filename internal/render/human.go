// SPDX-License-Identifier: Apache-2.0

package render

import (
	"fmt"
	"io"
	"strings"

	"github.com/alexremn/keyspan/internal/graph"
)

// ANSI color codes; applied only when Options.Color is set.
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiRed    = "\x1b[31m"
	ansiYellow = "\x1b[33m"
	ansiGreen  = "\x1b[32m"
)

type humanRenderer struct{}

// Render writes an indented tree: the start identity, then each consumer with
// its confidence band, its repo when the consumers span several, and a one-line
// provenance. Locations are omitted unless opts.IncludeLocations (redaction-safe default).
func (h *humanRenderer) Render(w io.Writer, r graph.QueryResult, opts Options) error {
	title := h.color(opts, ansiBold, EscapeLines(escapeText(r.Start.Name)))
	if environment := r.Start.Attrs["environment"]; environment != "" {
		title += " (environment " + escapeText(environment) + ")"
	}
	if _, err := fmt.Fprintln(w, title); err != nil {
		return err
	}
	if len(r.Cluster) > 1 {
		if _, err := fmt.Fprintf(w, "  identity cluster: %d correlated secrets\n", len(r.Cluster)); err != nil {
			return err
		}
	}
	if len(r.Consumers) == 0 {
		_, err := fmt.Fprintln(w, "  (no consumers)")
		return err
	}
	showRepo := spansRepos(r.Consumers)
	secrets := clusterSecrets(r)
	for _, c := range r.Consumers {
		if err := h.writeConsumer(w, c, opts, showRepo, h.chainLines(c, r.Start.ID, secrets, opts)); err != nil {
			return err
		}
	}
	return nil
}

func (h *humanRenderer) writeConsumer(w io.Writer, c graph.ConsumerHit, opts Options, showRepo bool, chain []string) error {
	band := h.color(opts, h.bandColor(c.Band), string(c.Band))
	if _, err := fmt.Fprintf(w, "  ├─ %s  [%s %.2f]\n", escapeText(c.Node.Name), band, c.Confidence); err != nil {
		return err
	}
	if repo := c.Node.Attrs["repo"]; showRepo && repo != "" {
		if _, err := fmt.Fprintf(w, "  │    repo: %s\n", escapeText(repo)); err != nil {
			return err
		}
	}
	for _, line := range chain {
		if _, err := fmt.Fprintf(w, "  │    %s\n", line); err != nil {
			return err
		}
	}
	if len(c.Owners) > 0 {
		names := make([]string, 0, len(c.Owners))
		for _, o := range c.Owners {
			names = append(names, escapeText(o.Name))
		}
		if _, err := fmt.Fprintf(w, "  │    owners: %s\n", strings.Join(names, ", ")); err != nil {
			return err
		}
	}
	return nil
}

// clusterSecrets maps the ID of each secret in the result to its node.
func clusterSecrets(r graph.QueryResult) map[string]graph.Node {
	secrets := map[string]graph.Node{r.Start.ID: r.Start}
	for _, n := range r.Cluster {
		secrets[n.ID] = n
	}
	return secrets
}

// linkEnd names a secret at one end of a "linked by" line: its name, then its
// scope in parentheses when it has one.
func linkEnd(n graph.Node) string {
	if scope := scopeText(n, escapeText); scope != "" {
		return escapeText(n.Name) + " (" + scope + ")"
	}
	return escapeText(n.Name)
}

// chainLines returns one line per chain edge, walking from the start secret: a
// "linked by" line naming the two secrets each correlates hop joins, with their
// scopes, and the
// provenance line for the structural edge. Correlates tokens are never shown,
// as fingerprint-match tokens are fingerprints.
func (h *humanRenderer) chainLines(c graph.ConsumerHit, startID string, secrets map[string]graph.Node, opts Options) []string {
	lines := make([]string, 0, len(c.Chain))
	at := startID
	for _, e := range c.Chain {
		if e.Type != graph.EdgeCorrelates {
			lines = append(lines, h.provenanceLine(e, opts))
			continue
		}
		next := e.Dst
		if next == at {
			next = e.Src
		}
		lines = append(lines, fmt.Sprintf("linked by %s (%.2f): %s ~ %s",
			escapeText(e.Provenance.RuleID), e.Confidence, linkEnd(secrets[at]), linkEnd(secrets[next])))
		at = next
	}
	return lines
}

// spansRepos reports whether the consumers come from more than one repo.
func spansRepos(consumers []graph.ConsumerHit) bool {
	repos := map[string]bool{}
	for _, c := range consumers {
		if repo := c.Node.Attrs["repo"]; repo != "" {
			repos[repo] = true
		}
	}
	return len(repos) > 1
}

// provenanceLine is the one-line "why": ruleID, joined evidence, and (only when
// IncludeLocations) the File:Line locations.
func (h *humanRenderer) provenanceLine(e graph.Edge, opts Options) string {
	parts := []string{escapeText(string(e.Type)), escapeText(e.Provenance.RuleID)}
	if len(e.Provenance.Evidence) > 0 {
		parts = append(parts, escapeText(strings.Join(e.Provenance.Evidence, "; ")))
	}
	if opts.IncludeLocations {
		for _, loc := range e.Provenance.Locations {
			parts = append(parts, fmt.Sprintf("%s:%d", escapeText(loc.File), loc.Line))
		}
	}
	return strings.Join(parts, " — ")
}

func (h *humanRenderer) bandColor(b graph.Band) string {
	switch b {
	case graph.BandHigh:
		return ansiGreen
	case graph.BandMedium:
		return ansiYellow
	default:
		return ansiRed
	}
}

func (h *humanRenderer) color(opts Options, code, s string) string {
	if !opts.Color {
		return s
	}
	return code + s + ansiReset
}
