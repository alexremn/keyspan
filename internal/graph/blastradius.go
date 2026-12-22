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

// place is a secret in the widest-path search, and which reference-chain edges,
// between a backend key and a Kubernetes Secret built from it, the path to it has
// taken. A lower stage may go on to every secret that a higher one may (see
// BlastRadius).
type place struct {
	id    string
	stage int
}

const (
	stageNone = iota // no reference-chain edge
	stageKey         // from a Secret to one of its keys
	stageDown        // from a key to a Secret built from it
)

// pathItem is a heap entry for the widest-path (maximin) search.
type pathItem struct {
	node       Node
	at         place
	bottleneck float64
	index      int
}

// maxHeap orders by bottleneck descending (widest path first), then by
// RanksBefore, so that equal paths are expanded in the same order whatever the
// insertion order, scanned secrets before findings' secrets. Of two equal paths
// to one secret, the one that may go on to more secrets comes first.
type maxHeap []*pathItem

func (h maxHeap) Len() int { return len(h) }
func (h maxHeap) Less(i, j int) bool {
	if h[i].bottleneck != h[j].bottleneck {
		return h[i].bottleneck > h[j].bottleneck
	}
	if h[i].at.id == h[j].at.id {
		return h[i].at.stage < h[j].at.stage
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
//
// A Kubernetes Secret can hold several backend keys, and one of them says nothing
// about the others. So a path goes from a key to every Secret built from it, and
// then enters no backend key again, by any edge. It goes from a Secret to its keys
// only while it still means the Secret itself: it has taken no reference-chain
// edge, and no key of that Secret is the start, or linked to it by name or value,
// at least as strongly as the Secret is.
func (g *Graph) BlastRadius(startID string, minConfidence float64) QueryResult {
	start, ok := g.nodes[startID]
	if !ok {
		return QueryResult{}
	}

	same := g.widestPaths(startID, minConfidence, func(at place, e Edge) (place, bool) {
		return place{id: otherEnd(e, at.id)}, e.Provenance.RuleID != RuleReferenceChain
	})
	best := g.widestPaths(startID, minConfidence, func(at place, e Edge) (place, bool) {
		next := place{id: otherEnd(e, at.id), stage: at.stage}
		switch {
		case at.stage == stageDown && IsBackendKey(g.nodes[next.id]):
			return next, false
		case e.Provenance.RuleID != RuleReferenceChain:
			return next, true
		case e.Src == at.id:
			next.stage = stageDown
			return next, true
		default:
			next.stage = stageKey
			return next, at.stage == stageNone && !g.isOneOfItsKeys(at.id, same)
		}
	})

	cluster := make([]Node, 0, len(best))
	for id := range best {
		cluster = append(cluster, g.nodes[id])
	}
	sort.Slice(cluster, func(i, j int) bool { return RanksBefore(cluster[i], cluster[j]) })

	consumers := g.collectConsumers(best, minConfidence)

	return QueryResult{Start: start, Cluster: cluster, Consumers: consumers}
}

// reach is how the widest-path search reached a secret: the path bottleneck, the
// correlates edge of the last hop and the reach before it (nil for the start).
type reach struct {
	bottleneck float64
	via        Edge
	prev       *reach
	links      int // how many edges the path has
}

// wider reports whether r is a better way than o to reach id: a higher
// bottleneck, then the predecessor that ranks first (RanksBefore), then a lower
// edge ID.
func (g *Graph) wider(r, o *reach, id string) bool {
	if r.bottleneck != o.bottleneck {
		return r.bottleneck > o.bottleneck
	}
	if p, q := otherEnd(r.via, id), otherEnd(o.via, id); p != q {
		return RanksBefore(g.nodes[p], g.nodes[q])
	}
	return r.via.ID < o.via.ID
}

// widestPaths returns how each reachable secret is best reached from startID,
// keeping only nodes whose bottleneck >= minConfidence. follow returns the place an
// edge leads to, or false if the path must not take it. A place is finalized once,
// and one that can lead nowhere new is skipped, so no path visits a secret twice.
func (g *Graph) widestPaths(startID string, minConfidence float64, follow func(place, Edge) (place, bool)) map[string]*reach {
	best := map[string]*reach{}
	start := place{id: startID}
	known := map[place]*reach{start: {bottleneck: 1.0}}
	finalized := map[place]bool{}
	isDone := func(at place) bool { // at this stage or a lower one, which leads to as much
		for ; at.stage >= stageNone; at.stage-- {
			if finalized[at] {
				return true
			}
		}
		return false
	}

	h := &maxHeap{}
	heap.Push(h, &pathItem{node: g.nodes[startID], at: start, bottleneck: 1.0})

	for h.Len() > 0 {
		cur := heap.Pop(h).(*pathItem)
		if isDone(cur.at) {
			continue
		}
		finalized[cur.at] = true
		here := known[cur.at]
		if best[cur.at.id] == nil {
			best[cur.at.id] = here
		}

		for _, e := range g.correlateNeighbors(cur.at.id) {
			next, ok := follow(cur.at, e)
			cand := &reach{bottleneck: minF(here.bottleneck, e.Confidence), via: e, prev: here, links: here.links + 1}
			if !ok || isDone(next) || cand.bottleneck < minConfidence {
				continue
			}
			if old := known[next]; old != nil && !g.wider(cand, old, next.id) {
				continue
			}
			known[next] = cand
			heap.Push(h, &pathItem{node: g.nodes[next.id], at: next, bottleneck: cand.bottleneck})
		}
	}
	return best
}

// isOneOfItsKeys reports whether what the start stands for is a backend key of the
// Kubernetes Secret id rather than the Secret: same, the secrets linked to the
// start by name or value, reaches a key of it at least as strongly.
func (g *Graph) isOneOfItsKeys(id string, same map[string]*reach) bool {
	return slices.ContainsFunc(g.InEdges(id), func(e Edge) bool {
		key := same[e.Src]
		return e.Provenance.RuleID == RuleReferenceChain && key != nil && key.bottleneck >= same[id].bottleneck
	})
}

// path returns the correlates edges from the start to the secret r reaches, in
// path order.
func (r *reach) path() []Edge {
	var path []Edge
	for ; r.prev != nil; r = r.prev {
		path = append(path, r.via)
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
// Consumer/Finding nodes, attaching the path from the start, then the structural
// edge, as the chain. The confidence is the lowest of the chain, which has to reach
// minConfidence: a structural edge can be a guess too.
func (g *Graph) collectConsumers(cluster map[string]*reach, minConfidence float64) []ConsumerHit {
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
			conf := minF(r.bottleneck, e.Confidence)
			if conf < minConfidence {
				continue
			}
			if kept, seen := hits[cnode.ID]; seen && !beats(conf, r, e, kept) {
				continue
			}
			hits[cnode.ID] = &ConsumerHit{
				Node:       cnode,
				Confidence: conf,
				Band:       BandOf(conf),
				Chain:      append(r.path(), e),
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

// beats reports whether reaching a consumer through r and structural edge e, at
// confidence conf, is better than the hit kept so far: a higher confidence, then an
// edge that is surer itself, then fewer links, then a lower secret ID, then a lower
// edge ID. The IDs come last, as they change with the label of a repository.
func beats(conf float64, r *reach, e Edge, kept *ConsumerHit) bool {
	if conf != kept.Confidence {
		return conf > kept.Confidence
	}
	last := kept.Chain[len(kept.Chain)-1]
	if e.Confidence != last.Confidence {
		return e.Confidence > last.Confidence
	}
	if r.links != len(kept.Chain)-1 {
		return r.links < len(kept.Chain)-1
	}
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
