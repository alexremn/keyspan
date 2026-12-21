// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"container/heap"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/alexremn/keyspan/internal/normalize"
)

// consumerEdgeTypes are the structural edges that point Consumer/Finding -> Secret.
var consumerEdgeTypes = map[EdgeType]bool{
	EdgeReferences: true,
	EdgeInjects:    true,
	EdgeMounts:     true,
	EdgePulls:      true,
	EdgeSyncs:      true,
	EdgeDetectedAs: true,
}

// ResolveRef maps a ref to a secret node id. Grammar: name:<n> | fp:<h> |
// finding:<id> (the secret the finding was detected as) | id:<id> | bare (tried
// as name then fp). Returns candidates when a name is ambiguous.
func (g *Graph) ResolveRef(ref string) (string, []Node, error) {
	switch {
	case strings.HasPrefix(ref, "name:"):
		return g.resolveByName(strings.TrimPrefix(ref, "name:"))
	case strings.HasPrefix(ref, "fp:"):
		return g.resolveByFingerprint(strings.TrimPrefix(ref, "fp:"))
	case strings.HasPrefix(ref, "id:"):
		id := strings.TrimPrefix(ref, "id:")
		if n, ok := g.nodes[id]; ok && n.Type == NodeSecret {
			return id, nil, nil
		}
		return "", nil, fmt.Errorf("no secret node with id %q", id)
	case strings.HasPrefix(ref, "finding:"):
		return g.resolveFinding(strings.TrimPrefix(ref, "finding:"))
	default:
		id, cands, err := g.resolveByName(ref)
		if err == nil {
			return id, cands, nil
		}
		if len(cands) > 0 {
			return "", cands, err
		}
		return g.resolveByFingerprint(ref)
	}
}

// resolveByName picks the first non-empty set of: scanned secrets with the
// exact name, scanned secrets equal under normalize.IdentityName, then the same
// two over all secrets. A name usually means the secret that is used, so a
// finding's secret (name_source set) never wins over a scanned one.
func (g *Graph) resolveByName(name string) (string, []Node, error) {
	var scannedExact, scannedFolded, exact, folded []Node
	identity := normalize.IdentityName(name)
	for _, n := range g.nodes {
		if n.Type != NodeSecret || normalize.IdentityName(n.Name) != identity {
			continue
		}
		scanned := n.Attrs["name_source"] == ""
		folded = append(folded, n)
		if scanned {
			scannedFolded = append(scannedFolded, n)
		}
		if n.Name != name {
			continue
		}
		exact = append(exact, n)
		if scanned {
			scannedExact = append(scannedExact, n)
		}
	}
	what := fmt.Sprintf("name %q", name)
	for _, set := range [][]Node{scannedExact, scannedFolded, exact} {
		if len(set) > 0 {
			return pickOne(set, what)
		}
	}
	return pickOne(folded, what)
}

// resolveFinding returns the secret the finding id was detected as.
func (g *Graph) resolveFinding(id string) (string, []Node, error) {
	if n, ok := g.nodes[id]; !ok || n.Type != NodeFinding {
		return "", nil, fmt.Errorf("no finding node with id %q", id)
	}
	for _, e := range g.OutEdges(id) {
		if e.Type == EdgeDetectedAs {
			return e.Dst, nil, nil
		}
	}
	return "", nil, fmt.Errorf("finding %q has no detected secret", id)
}

func (g *Graph) resolveByFingerprint(fp string) (string, []Node, error) {
	var matches []Node
	for _, n := range g.nodes {
		if n.Type == NodeSecret && n.Fingerprint == fp {
			matches = append(matches, n)
		}
	}
	return pickOne(matches, fmt.Sprintf("fingerprint %q", fp))
}

func pickOne(matches []Node, what string) (string, []Node, error) {
	switch len(matches) {
	case 0:
		return "", nil, fmt.Errorf("no secret matching %s", what)
	case 1:
		return matches[0].ID, nil, nil
	default:
		sort.Slice(matches, func(i, j int) bool { return matches[i].ID < matches[j].ID })
		return "", matches, fmt.Errorf("multiple secrets match %s (%d candidates)", what, len(matches))
	}
}

// pathItem is a heap entry for the widest-path (maximin) search.
type pathItem struct {
	node       Node
	bottleneck float64
	index      int
}

// maxHeap orders by bottleneck descending (widest path first), then by
// RanksBefore, so that equal paths are expanded in the same order whatever the
// insertion order, scanned secrets before findings' secrets.
type maxHeap []*pathItem

func (h maxHeap) Len() int { return len(h) }
func (h maxHeap) Less(i, j int) bool {
	if h[i].bottleneck != h[j].bottleneck {
		return h[i].bottleneck > h[j].bottleneck
	}
	return RanksBefore(h[i].node, h[j].node)
}
func (h maxHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }
func (h *maxHeap) Push(x any)   { it := x.(*pathItem); it.index = len(*h); *h = append(*h, it) }
func (h *maxHeap) Pop() any {
	old := *h
	n := len(old)
	it := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return it
}

// BlastRadius builds the identity cluster via undirected correlates (widest-path),
// then collects consumers (incoming structural edges) and owners (outgoing owned_by).
// minConfidence filters cluster membership by path bottleneck (inclusive).
func (g *Graph) BlastRadius(startID string, minConfidence float64) QueryResult {
	start, ok := g.nodes[startID]
	if !ok {
		return QueryResult{}
	}

	best := g.widestPaths(startID, minConfidence)

	cluster := make([]Node, 0, len(best))
	for id := range best {
		cluster = append(cluster, g.nodes[id])
	}
	sort.Slice(cluster, func(i, j int) bool { return RanksBefore(cluster[i], cluster[j]) })

	consumers := g.collectConsumers(best)

	return QueryResult{Start: start, Cluster: cluster, Consumers: consumers}
}

// reach is how the widest-path search reached a secret: the path bottleneck and
// the correlates edge of the last hop (zero for the start).
type reach struct {
	bottleneck float64
	via        Edge
}

// wider reports whether r is a better way than o to reach id: a higher
// bottleneck, then the predecessor that ranks first (RanksBefore), then a lower
// edge ID.
func (g *Graph) wider(r, o reach, id string) bool {
	if r.bottleneck != o.bottleneck {
		return r.bottleneck > o.bottleneck
	}
	if p, q := otherEnd(r.via, id), otherEnd(o.via, id); p != q {
		return RanksBefore(g.nodes[p], g.nodes[q])
	}
	return r.via.ID < o.via.ID
}

// widestPaths returns how each reachable secret is best reached from startID,
// keeping only nodes whose bottleneck >= minConfidence. A finalized node is never
// re-linked, so the via edges form a tree rooted at startID.
func (g *Graph) widestPaths(startID string, minConfidence float64) map[string]reach {
	best := map[string]reach{startID: {bottleneck: 1.0}}
	finalized := map[string]bool{}

	h := &maxHeap{}
	heap.Push(h, &pathItem{node: g.nodes[startID], bottleneck: 1.0})

	for h.Len() > 0 {
		cur := heap.Pop(h).(*pathItem)
		if finalized[cur.node.ID] {
			continue
		}
		finalized[cur.node.ID] = true

		for _, e := range g.correlateNeighbors(cur.node.ID) {
			nbr := otherEnd(e, cur.node.ID)
			cand := reach{bottleneck: minF(cur.bottleneck, e.Confidence), via: e}
			if finalized[nbr] || cand.bottleneck < minConfidence {
				continue
			}
			if known, seen := best[nbr]; seen && !g.wider(cand, known, nbr) {
				continue
			}
			best[nbr] = cand
			heap.Push(h, &pathItem{node: g.nodes[nbr], bottleneck: cand.bottleneck})
		}
	}
	return best
}

// pathTo returns the correlates edges from the start to id, in path order.
func pathTo(best map[string]reach, id string) []Edge {
	var path []Edge
	for r := best[id]; r.via.ID != ""; r = best[id] {
		path = append(path, r.via)
		id = otherEnd(r.via, id)
	}
	slices.Reverse(path)
	return path
}

// correlateNeighbors returns undirected correlate edges touching id (either end).
func (g *Graph) correlateNeighbors(id string) []Edge {
	var out []Edge
	for _, eid := range g.out[id] {
		if e := g.edges[eid]; e.Type == EdgeCorrelates {
			out = append(out, e)
		}
	}
	for _, eid := range g.in[id] {
		if e := g.edges[eid]; e.Type == EdgeCorrelates {
			out = append(out, e)
		}
	}
	return out
}

func otherEnd(e Edge, id string) string {
	if e.Src == id {
		return e.Dst
	}
	return e.Src
}

// collectConsumers walks incoming structural edges of every cluster secret to reach
// Consumer/Finding nodes, attaching the cluster bottleneck as path confidence and
// the path from the start, then the structural edge, as the chain.
func (g *Graph) collectConsumers(cluster map[string]reach) []ConsumerHit {
	hits := map[string]*ConsumerHit{}

	for secretID, r := range cluster {
		for _, e := range g.InEdges(secretID) {
			if !consumerEdgeTypes[e.Type] {
				continue
			}
			cnode, ok := g.nodes[e.Src]
			if !ok {
				continue
			}
			if kept, seen := hits[cnode.ID]; seen && !beats(r.bottleneck, e, kept) {
				continue
			}
			hits[cnode.ID] = &ConsumerHit{
				Node:       cnode,
				Confidence: r.bottleneck,
				Band:       BandOf(r.bottleneck),
				Chain:      append(pathTo(cluster, secretID), e),
				Owners:     g.ownersOf(cnode.ID),
			}
		}
	}

	out := make([]ConsumerHit, 0, len(hits))
	for _, h := range hits {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		if out[i].Node.Name != out[j].Node.Name {
			return out[i].Node.Name < out[j].Node.Name
		}
		return out[i].Node.ID < out[j].Node.ID
	})
	return out
}

// beats reports whether reaching a consumer by structural edge e at confidence
// conf is better than the hit kept so far: a higher confidence, then a lower
// secret ID, then a lower edge ID.
func beats(conf float64, e Edge, kept *ConsumerHit) bool {
	if conf != kept.Confidence {
		return conf > kept.Confidence
	}
	last := kept.Chain[len(kept.Chain)-1]
	if e.Dst != last.Dst {
		return e.Dst < last.Dst
	}
	return e.ID < last.ID
}

// ownersOf follows outgoing owned_by edges from id to Owner nodes.
func (g *Graph) ownersOf(id string) []Node {
	var owners []Node
	for _, e := range g.OutEdges(id) {
		if e.Type != EdgeOwnedBy {
			continue
		}
		if o, ok := g.nodes[e.Dst]; ok {
			owners = append(owners, o)
		}
	}
	sort.Slice(owners, func(i, j int) bool {
		if owners[i].Name != owners[j].Name {
			return owners[i].Name < owners[j].Name
		}
		return owners[i].ID < owners[j].ID
	})
	return owners
}

func minF(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
