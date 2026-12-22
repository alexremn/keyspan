// SPDX-License-Identifier: Apache-2.0

// internal/graph/blastradius_test.go
package graph

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"testing"
)

// brSecret builds a secret node carrying an optional fingerprint attr.
func brSecret(name, fp string) Node {
	return Node{
		ID:          NodeID(NodeSecret, name),
		Type:        NodeSecret,
		Name:        name,
		Fingerprint: fp,
		Attrs:       map[string]string{},
	}
}

func brConsumer(key string) Node {
	return Node{ID: NodeID(NodeConsumer, key), Type: NodeConsumer, Name: key, Attrs: map[string]string{}}
}

func brOwner(key string) Node {
	return Node{ID: NodeID(NodeOwner, key), Type: NodeOwner, Name: key, Attrs: map[string]string{}}
}

func brCorrelate(a, b Node, conf float64) Edge {
	return Edge{
		ID:         EdgeID(a.ID, b.ID, EdgeCorrelates),
		Src:        a.ID,
		Dst:        b.ID,
		Type:       EdgeCorrelates,
		Direction:  Undirected,
		Confidence: conf,
	}
}

func brStructural(consumer, secret Node, t EdgeType) Edge {
	return Edge{
		ID:         EdgeID(consumer.ID, secret.ID, t),
		Src:        consumer.ID,
		Dst:        secret.ID,
		Type:       t,
		Direction:  Directed,
		Confidence: 1.0,
	}
}

func brOwnedBy(res, owner Node) Edge {
	return Edge{
		ID:         EdgeID(res.ID, owner.ID, EdgeOwnedBy),
		Src:        res.ID,
		Dst:        owner.ID,
		Type:       EdgeOwnedBy,
		Direction:  Directed,
		Confidence: 1.0,
	}
}

func brConsumerIDs(r QueryResult) map[string]ConsumerHit {
	m := map[string]ConsumerHit{}
	for _, c := range r.Consumers {
		m[c.Node.ID] = c
	}
	return m
}

func brClusterHas(r QueryResult, id string) bool {
	for _, n := range r.Cluster {
		if n.ID == id {
			return true
		}
	}
	return false
}

// TestGraphResolveRefByNameFpFinding covers the four ref grammars.
func TestGraphResolveRefByNameFpFinding(t *testing.T) {
	g := New()
	s := brSecret("aws_key", "deadbeef")
	g.AddNode(s)
	f := Node{ID: NodeID(NodeFinding, "gitleaks:loc1"), Type: NodeFinding, Name: "gitleaks:loc1", Attrs: map[string]string{}}
	g.AddNode(f)

	id, cands, err := g.ResolveRef("name:aws_key")
	if err != nil || id != s.ID || len(cands) != 0 {
		t.Fatalf("name ref: id=%q cands=%d err=%v", id, len(cands), err)
	}

	id, _, err = g.ResolveRef("fp:deadbeef")
	if err != nil || id != s.ID {
		t.Fatalf("fp ref: id=%q err=%v", id, err)
	}

	g.AddEdge(brStructural(f, s, EdgeDetectedAs))
	id, _, err = g.ResolveRef("finding:" + f.ID)
	if err != nil || id != s.ID {
		t.Fatalf("finding ref: id=%q err=%v", id, err)
	}
}

func TestResolveFindingRef(t *testing.T) {
	// Arrange: a finding detected as a secret that a workflow uses by name.
	g := New()
	f := Node{ID: NodeID(NodeFinding, "gitleaks:loc1"), Type: NodeFinding, Name: "generic-api-key", Attrs: map[string]string{}}
	detected := brSecret("finding:gitleaks:loc1", "")
	used := brSecret("gha:shop/DATABASE_PASSWORD", "")
	wf := brConsumer("gha:ci")
	g.AddNode(f)
	g.AddNode(detected)
	g.AddNode(used)
	g.AddNode(wf)
	g.AddEdge(brStructural(f, detected, EdgeDetectedAs))
	g.AddEdge(brStructural(wf, used, EdgeReferences))
	g.AddEdge(brCorrelate(detected, used, 0.55))

	// Act
	id, _, err := g.ResolveRef("finding:" + f.ID)

	// Assert: the query starts from the detected secret and reaches the workflow.
	if err != nil || id != detected.ID {
		t.Fatalf("finding ref: id=%q err=%v, want %q", id, err, detected.ID)
	}
	if c, ok := brConsumerIDs(g.BlastRadius(id, 0.5))[wf.ID]; !ok || c.Confidence != 0.55 {
		t.Errorf("workflow consumer = %+v (found %v), want confidence 0.55", c, ok)
	}
	if _, _, err := g.ResolveRef("finding:" + detected.ID); err == nil {
		t.Error("finding ref to a secret id: expected error")
	}
}

func TestNameRefPrefersUsedSecretOverFinding(t *testing.T) {
	// Arrange: a workflow secret DATABASE_PASSWORD, and findings named
	// DATABASE_PASSWORD and database_password.
	g := New()
	for id, name := range map[string]string{"id-finding": "DATABASE_PASSWORD", "id-finding-lower": "database_password"} {
		g.AddNode(Node{ID: id, Type: NodeSecret, Name: name, Attrs: map[string]string{"name_source": "match"}})
	}
	used := Node{ID: "id-used", Type: NodeSecret, Name: "DATABASE_PASSWORD", Attrs: map[string]string{"surface": "gha"}}
	g.AddNode(used)

	refs := []string{"name:DATABASE_PASSWORD", "name:database_password", "DATABASE_PASSWORD", "database_password"}
	for _, ref := range refs {
		// Act
		id, cands, err := g.ResolveRef(ref)

		// Assert
		if err != nil || id != used.ID || len(cands) != 0 {
			t.Errorf("%s: id=%q cands=%d err=%v, want %q", ref, id, len(cands), err, used.ID)
		}
	}
}

func TestNameRefResolvesFindingSecretWhenOnlyFindingsMatch(t *testing.T) {
	// Arrange: two findings name DATABASE_PASSWORD and no scanned secret does.
	g := New()
	for _, id := range []string{"id-a", "id-b"} {
		g.AddNode(Node{ID: id, Type: NodeSecret, Name: "DATABASE_PASSWORD", Attrs: map[string]string{"name_source": "match"}})
	}

	// Act
	_, cands, err := g.ResolveRef("name:DATABASE_PASSWORD")

	// Assert: ambiguity is judged among the findings.
	if err == nil || len(cands) != 2 {
		t.Fatalf("cands=%d err=%v, want 2 candidates", len(cands), err)
	}
}

// TestGraphResolveRefBareFallsBackNameThenFp covers bare refs.
func TestGraphResolveRefBareFallsBackNameThenFp(t *testing.T) {
	g := New()
	named := brSecret("token", "")
	fpOnly := brSecret("other", "cafef00d")
	g.AddNode(named)
	g.AddNode(fpOnly)

	id, _, err := g.ResolveRef("token")
	if err != nil || id != named.ID {
		t.Fatalf("bare name: id=%q err=%v", id, err)
	}
	id, _, err = g.ResolveRef("cafef00d")
	if err != nil || id != fpOnly.ID {
		t.Fatalf("bare fp fallback: id=%q err=%v", id, err)
	}
}

// TestGraphResolveRefMultiMatchReturnsCandidates: same name across two surfaces.
func TestGraphResolveRefMultiMatchReturnsCandidates(t *testing.T) {
	g := New()
	// Two secret nodes that share the same name -> deliberately distinct ids.
	a := Node{ID: "id-a", Type: NodeSecret, Name: "dup", Attrs: map[string]string{}}
	b := Node{ID: "id-b", Type: NodeSecret, Name: "dup", Attrs: map[string]string{}}
	g.AddNode(a)
	g.AddNode(b)

	id, cands, err := g.ResolveRef("name:dup")
	if err == nil {
		t.Fatalf("expected multi-match error, got id=%q", id)
	}
	if len(cands) != 2 {
		t.Fatalf("candidates = %d, want 2", len(cands))
	}
}

func TestGraphResolveRefNameIgnoresCase(t *testing.T) {
	g := New()
	db := brSecret("DATABASE_PASSWORD", "")
	g.AddNode(db)
	if id, _, err := g.ResolveRef("name:database_password"); err != nil || id != db.ID {
		t.Fatalf("case-insensitive name: id=%q err=%v", id, err)
	}

	upper := Node{ID: "id-upper", Type: NodeSecret, Name: "TOKEN", Attrs: map[string]string{}}
	lower := Node{ID: "id-lower", Type: NodeSecret, Name: "token", Attrs: map[string]string{}}
	g.AddNode(upper)
	g.AddNode(lower)
	if id, _, err := g.ResolveRef("name:TOKEN"); err != nil || id != upper.ID {
		t.Fatalf("exact TOKEN: id=%q err=%v", id, err)
	}
	if id, _, err := g.ResolveRef("name:token"); err != nil || id != lower.ID {
		t.Fatalf("exact token: id=%q err=%v", id, err)
	}
	if _, cands, err := g.ResolveRef("name:Token"); err == nil || len(cands) != 2 {
		t.Fatalf("name:Token: cands=%d err=%v, want 2 candidates", len(cands), err)
	}
}

func TestGraphResolveRefByID(t *testing.T) {
	g := New()
	s := brSecret("aws_key", "")
	c := brConsumer("gha:ci")
	g.AddNode(s)
	g.AddNode(c)

	if id, _, err := g.ResolveRef("id:" + s.ID); err != nil || id != s.ID {
		t.Fatalf("id ref: id=%q err=%v", id, err)
	}
	if _, _, err := g.ResolveRef("id:unknown"); err == nil {
		t.Fatal("unknown id: expected error")
	}
	if _, _, err := g.ResolveRef("id:" + c.ID); err == nil {
		t.Fatal("consumer id: expected error")
	}
}

func TestGraphResolveRefNoMatch(t *testing.T) {
	g := New()
	if _, _, err := g.ResolveRef("name:nope"); err == nil {
		t.Fatal("expected no-match error")
	}
}

// TestGraphBlastRadiusMaximinPicksHigherBottleneck:
// start - 0.9 - mid - 0.9 - far  vs  start - 0.95 - far (direct).
// The widest path to far has bottleneck 0.95, not 0.9.
func TestGraphBlastRadiusMaximinPicksHigherBottleneck(t *testing.T) {
	g := New()
	start := brSecret("start", "")
	mid := brSecret("mid", "")
	far := brSecret("far", "")
	g.AddNode(start)
	g.AddNode(mid)
	g.AddNode(far)
	g.AddEdge(brCorrelate(start, mid, 0.90))
	g.AddEdge(brCorrelate(mid, far, 0.90))
	g.AddEdge(brCorrelate(start, far, 0.95))

	// A consumer hangs off far so we can read its path confidence.
	c := brConsumer("gha:wf.yml#job.step")
	g.AddNode(c)
	g.AddEdge(brStructural(c, far, EdgeReferences))

	r := g.BlastRadius(start.ID, 0.50)
	hits := brConsumerIDs(r)
	hit, ok := hits[c.ID]
	if !ok {
		t.Fatalf("consumer off far not reached; hits=%v", hits)
	}
	if hit.Confidence != 0.95 {
		t.Errorf("path confidence = %v, want 0.95 (widest path)", hit.Confidence)
	}
}

// TestGraphBlastRadiusThresholdFilters drops a low-confidence branch.
func TestGraphBlastRadiusThresholdFilters(t *testing.T) {
	g := New()
	start := brSecret("start", "")
	weak := brSecret("weak", "")
	g.AddNode(start)
	g.AddNode(weak)
	g.AddEdge(brCorrelate(start, weak, 0.55))

	c := brConsumer("gha:wf.yml#job.weak")
	g.AddNode(c)
	g.AddEdge(brStructural(c, weak, EdgeReferences))

	r := g.BlastRadius(start.ID, 0.60)
	if brClusterHas(r, weak.ID) {
		t.Error("weak node (0.55 < 0.60) should be filtered from cluster")
	}
	if _, ok := brConsumerIDs(r)[c.ID]; ok {
		t.Error("consumer off filtered node must not appear")
	}
}

// TestGraphBlastRadiusCycleSafe: a correlate cycle must terminate.
func TestGraphBlastRadiusCycleSafe(t *testing.T) {
	g := New()
	a := brSecret("a", "")
	b := brSecret("b", "")
	cN := brSecret("c", "")
	g.AddNode(a)
	g.AddNode(b)
	g.AddNode(cN)
	g.AddEdge(brCorrelate(a, b, 0.90))
	g.AddEdge(brCorrelate(b, cN, 0.90))
	g.AddEdge(brCorrelate(cN, a, 0.90))

	r := g.BlastRadius(a.ID, 0.50)
	if len(r.Cluster) != 3 {
		t.Errorf("cluster len = %d, want 3 (cycle visited once each)", len(r.Cluster))
	}
}

// TestGraphBlastRadiusMultiHopBottleneck: far reached only via 0.90/0.70 chain.
func TestGraphBlastRadiusMultiHopBottleneck(t *testing.T) {
	g := New()
	start := brSecret("start", "")
	mid := brSecret("mid", "")
	far := brSecret("far", "")
	g.AddNode(start)
	g.AddNode(mid)
	g.AddNode(far)
	g.AddEdge(brCorrelate(start, mid, 0.90))
	g.AddEdge(brCorrelate(mid, far, 0.70))

	c := brConsumer("gha:wf.yml#job.far")
	g.AddNode(c)
	g.AddEdge(brStructural(c, far, EdgeInjects))

	r := g.BlastRadius(start.ID, 0.50)
	hit, ok := brConsumerIDs(r)[c.ID]
	if !ok {
		t.Fatal("consumer off far not reached")
	}
	if hit.Confidence != 0.70 {
		t.Errorf("bottleneck = %v, want 0.70", hit.Confidence)
	}
	if hit.Band != BandMedium {
		t.Errorf("band = %q, want medium for 0.70", hit.Band)
	}
}

// TestAConsumerIsNoSurerThanItsOwnEdge: a reader that is itself a guess, such as a
// role that may read every secret, lowers the confidence of the path to it.
func TestAConsumerIsNoSurerThanItsOwnEdge(t *testing.T) {
	tests := []struct {
		name         string
		link, reader float64 // of the link from the start to the secret, if any, and of the reader's edge
		min, want    float64 // want is 0 when the reader is left out
	}{
		{"guessed reader of the start", 0, 0.55, 0.50, 0.55},
		{"known reader of the start", 0, 1, 0.50, 1},
		{"guessed reader behind a surer link", 0.90, 0.55, 0.50, 0.55},
		{"guessed reader behind an equal link", 0.55, 0.55, 0.50, 0.55},
		{"surer reader behind a weaker link", 0.55, 0.90, 0.50, 0.55},
		{"known reader behind a link", 0.90, 1, 0.50, 0.90},
		{"at the threshold", 0, 0.55, 0.55, 0.55},
		{"just under the threshold", 0, 0.55, 0.56, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := New()
			start, far, c := brSecret("start", ""), brSecret("far", ""), brConsumer("tf:role")
			g.AddNode(start)
			g.AddNode(far)
			g.AddNode(c)
			e := brStructural(c, start, EdgeReferences)
			if tt.link > 0 {
				g.AddEdge(brCorrelate(start, far, tt.link))
				e = brStructural(c, far, EdgeReferences)
			}
			e.Confidence = tt.reader
			g.AddEdge(e)

			hit, ok := brConsumerIDs(g.BlastRadius(start.ID, tt.min))[c.ID]

			if ok != (tt.want > 0) || hit.Confidence != tt.want {
				t.Fatalf("confidence = %v (listed: %v), want %v", hit.Confidence, ok, tt.want)
			}
			if ok && hit.Band != BandOf(tt.want) {
				t.Errorf("band = %q, want %q", hit.Band, BandOf(tt.want))
			}
		})
	}
}

// TestAKnownReaderBeatsAGuessedOne: a consumer is listed once, by its surest way.
func TestAKnownReaderBeatsAGuessedOne(t *testing.T) {
	g := New()
	start, far, c := brSecret("start", ""), brSecret("far", ""), brConsumer("tf:role")
	g.AddNode(start)
	g.AddNode(far)
	g.AddNode(c)
	g.AddEdge(brCorrelate(start, far, 0.90))
	guess := brStructural(c, start, EdgeReferences)
	guess.Confidence = 0.55
	g.AddEdge(guess)
	g.AddEdge(brStructural(c, far, EdgeReferences))

	hits := g.BlastRadius(start.ID, 0.50).Consumers

	if len(hits) != 1 || hits[0].Confidence != 0.90 || len(hits[0].Chain) != 2 {
		t.Errorf("hits = %+v, want one at 0.90 through the link", hits)
	}
}

// TestTheExplanationOfAGuessDoesNotDependOnIDs: IDs change with the label of a repo.
// Of equally sure ways, one that ends in a known edge wins, then the shortest.
func TestTheExplanationOfAGuessDoesNotDependOnIDs(t *testing.T) {
	for i := range 8 { // the order of the two IDs differs between rounds
		label := string(rune('a' + i))
		g := New()
		start, named := brSecret(label+"/start", ""), brSecret(label+"/named", "")
		both, every := brConsumer(label+"/both"), brConsumer(label+"/every")
		for _, n := range []Node{start, named, both, every} {
			g.AddNode(n)
		}
		g.AddEdge(brCorrelate(start, named, 0.55))
		g.AddEdge(brStructural(both, named, EdgeReferences))
		for _, e := range []Edge{brStructural(both, start, EdgeReferences), brStructural(every, start, EdgeReferences), brStructural(every, named, EdgeReferences)} {
			e.Confidence = 0.55
			g.AddEdge(e)
		}

		hits := brConsumerIDs(g.BlastRadius(start.ID, 0.50))

		if chain := hits[both.ID].Chain; len(chain) != 2 || chain[1].Confidence != 1 {
			t.Errorf("%s: chain of a reader with an exact grant = %v, want the link and that grant", label, chain)
		}
		if chain := hits[every.ID].Chain; len(chain) != 1 {
			t.Errorf("%s: chain of a reader of every secret = %v, want the direct edge", label, chain)
		}
	}
}

// TestGraphBlastRadiusCollectsOwners follows owned_by from consumer and secret.
func TestGraphBlastRadiusCollectsOwners(t *testing.T) {
	g := New()
	start := brSecret("start", "")
	g.AddNode(start)
	c := brConsumer("gha:wf.yml#job.step")
	g.AddNode(c)
	g.AddEdge(brStructural(c, start, EdgeReferences))

	owner := brOwner("team:@org/sre")
	g.AddNode(owner)
	g.AddEdge(brOwnedBy(c, owner))

	r := g.BlastRadius(start.ID, 0.50)
	hit := brConsumerIDs(r)[c.ID]
	if len(hit.Owners) != 1 || hit.Owners[0].ID != owner.ID {
		t.Errorf("owners = %+v, want one sre owner", hit.Owners)
	}
}

func brChainIDs(chain []Edge) []string {
	ids := make([]string, 0, len(chain))
	for _, e := range chain {
		ids = append(ids, e.ID)
	}
	return ids
}

func TestBlastRadiusChainExplainsLink(t *testing.T) {
	// Arrange: start ~ hub ~ far, as correlation links a group to its lowest-ID
	// member; one consumer uses far, another uses start directly.
	g := New()
	start, hub, far := brSecret("start", ""), brSecret("hub", ""), brSecret("far", "")
	viaFar, direct := brConsumer("gha:far"), brConsumer("gha:direct")
	for _, n := range []Node{start, hub, far, viaFar, direct} {
		g.AddNode(n)
	}
	startHub, hubFar := brCorrelate(hub, start, 0.55), brCorrelate(hub, far, 0.95)
	useFar, useStart := brStructural(viaFar, far, EdgeReferences), brStructural(direct, start, EdgeReferences)
	for _, e := range []Edge{startHub, hubFar, useFar, useStart} {
		g.AddEdge(e)
	}

	// Act
	hits := brConsumerIDs(g.BlastRadius(start.ID, 0.50))

	// Assert: the chain is the correlates hops from start in order, then the structural edge.
	want := []string{startHub.ID, hubFar.ID, useFar.ID}
	if got := brChainIDs(hits[viaFar.ID].Chain); !slices.Equal(got, want) {
		t.Errorf("two-hop chain = %v, want %v", got, want)
	}
	if got := brChainIDs(hits[direct.ID].Chain); !slices.Equal(got, []string{useStart.ID}) {
		t.Errorf("direct chain = %v, want only the structural edge %s", got, useStart.ID)
	}
}

// brTiedGraph builds start ~ a ~ end and start ~ b ~ end, every link 0.90,
// with a second a ~ end link, a consumer of end and a consumer of both a and b,
// inserting nodes and edges in an order drawn from rng.
func brTiedGraph(rng *rand.Rand) (*Graph, Node, []Node) {
	start, a, b, end := brSecret("start", ""), brSecret("a", ""), brSecret("b", ""), brSecret("end", "")
	useEnd, useBoth := brConsumer("gha:end"), brConsumer("gha:both")
	nodes := []Node{start, a, b, end, useEnd, useBoth}
	edges := []Edge{
		brCorrelate(start, a, 0.90), brCorrelate(start, b, 0.90),
		brCorrelate(a, end, 0.90), brCorrelate(end, a, 0.90), brCorrelate(b, end, 0.90),
		brStructural(useEnd, end, EdgeReferences),
		brStructural(useBoth, a, EdgeReferences), brStructural(useBoth, b, EdgeReferences),
	}
	rng.Shuffle(len(nodes), func(i, j int) { nodes[i], nodes[j] = nodes[j], nodes[i] })
	rng.Shuffle(len(edges), func(i, j int) { edges[i], edges[j] = edges[j], edges[i] })
	g := New()
	for _, n := range nodes {
		g.AddNode(n)
	}
	for _, e := range edges {
		g.AddEdge(e)
	}
	return g, start, []Node{useEnd, useBoth}
}

func TestBlastRadiusIsDeterministic(t *testing.T) {
	// Arrange
	rng := rand.New(rand.NewPCG(1, 2))
	first := map[string][]string{}

	for i := 0; i < 50; i++ {
		g, start, consumers := brTiedGraph(rng)

		// Act
		hits := brConsumerIDs(g.BlastRadius(start.ID, 0.50))

		// Assert: equal-confidence paths resolve to the same chain every time.
		for _, c := range consumers {
			got := brChainIDs(hits[c.ID].Chain)
			if len(got) < 2 {
				t.Fatalf("run %d: %s chain = %v, want correlates hops and the structural edge", i, c.Name, got)
			}
			if i == 0 {
				first[c.ID] = got
			} else if !slices.Equal(got, first[c.ID]) {
				t.Fatalf("run %d: %s chain = %v, want %v", i, c.Name, got, first[c.ID])
			}
		}
	}
}

// brFinding builds a finding's secret (name_source set) with the given id.
func brFinding(id string) Node {
	return Node{ID: id, Type: NodeSecret, Name: id, Attrs: map[string]string{"name_source": "match"}}
}

// brScanned builds a scanned secret with the given id.
func brScanned(id string) Node {
	return Node{ID: id, Type: NodeSecret, Name: id, Attrs: map[string]string{}}
}

// brGraph adds nodes and edges to a new graph.
func brGraph(nodes []Node, edges []Edge) *Graph {
	g := New()
	for _, n := range nodes {
		g.AddNode(n)
	}
	for _, e := range edges {
		g.AddEdge(e)
	}
	return g
}

func TestClusterListsScannedSecretsBeforeFindings(t *testing.T) {
	// Arrange: the finding's secret has the lowest ID.
	start, other, finding := brScanned("m"), brScanned("z"), brFinding("a")
	g := brGraph([]Node{start, other, finding},
		[]Edge{brCorrelate(start, other, 0.55), brCorrelate(start, finding, 0.55)})

	// Act
	r := g.BlastRadius(start.ID, 0.50)

	// Assert
	var got []string
	for _, n := range r.Cluster {
		got = append(got, n.ID)
	}
	if want := []string{"m", "z", "a"}; !slices.Equal(got, want) {
		t.Errorf("cluster = %v, want %v", got, want)
	}
}

func TestEqualPathsPreferAScannedPredecessor(t *testing.T) {
	// Arrange: end is reached at 0.55 through the finding f (whose ID sorts
	// first) or through the scanned x; f is expanded first, at 0.95.
	start, f, x, end := brScanned("s"), brFinding("a"), brScanned("b"), brScanned("c")
	use := brConsumer("gha:end")
	g := brGraph([]Node{start, f, x, end, use}, []Edge{
		brCorrelate(start, f, 0.95), brCorrelate(f, end, 0.55),
		brCorrelate(start, x, 0.55), brCorrelate(x, end, 0.95),
		brStructural(use, end, EdgeReferences),
	})

	// Act
	chain := brConsumerIDs(g.BlastRadius(start.ID, 0.50))[use.ID].Chain

	// Assert
	if len(chain) != 3 || otherEnd(chain[0], start.ID) != x.ID {
		t.Errorf("chain = %v, want start ~ x ~ end", brChainIDs(chain))
	}
}

func TestEqualBottlenecksExpandScannedSecretsFirst(t *testing.T) {
	// Arrange: start reaches the finding f and the scanned x at 0.55, and both
	// reach end (whose ID sorts before x's) at 0.55.
	start, f, x, end := brScanned("s"), brFinding("a"), brScanned("c"), brScanned("b")
	use := brConsumer("gha:end")
	g := brGraph([]Node{start, f, x, end, use}, []Edge{
		brCorrelate(start, f, 0.55), brCorrelate(f, end, 0.55),
		brCorrelate(start, x, 0.55), brCorrelate(x, end, 0.55),
		brStructural(use, end, EdgeReferences),
	})

	// Act
	chain := brConsumerIDs(g.BlastRadius(start.ID, 0.50))[use.ID].Chain

	// Assert
	if len(chain) != 3 || otherEnd(chain[0], start.ID) != x.ID {
		t.Errorf("chain = %v, want start ~ x ~ end", brChainIDs(chain))
	}
}

// brChain links the backend key part to the Kubernetes Secret whole built from it.
func brChain(part, whole Node) Edge {
	e := brCorrelate(part, whole, ConfReferenceChain)
	e.Provenance.RuleID = RuleReferenceChain
	return e
}

func TestBlastRadiusOfOneBackendKeyLeavesOutTheOtherKeysOfItsSecret(t *testing.T) {
	// Arrange: secret one is built from keys a and b, secret two from b only.
	a, b, one, two := brSecret("a", ""), brSecret("b", ""), brSecret("one", ""), brSecret("two", "")
	useOne, useTwo := brConsumer("use-one"), brConsumer("use-two")
	g := brGraph([]Node{a, b, one, two, useOne, useTwo}, []Edge{
		brChain(a, one), brChain(b, one), brChain(b, two),
		brStructural(useOne, one, EdgeInjects), brStructural(useTwo, two, EdgeInjects),
	})
	tests := []struct {
		name  string
		start Node
		want  []Node
	}{
		{"a key of one secret", a, []Node{useOne}},
		{"a key of both secrets", b, []Node{useOne, useTwo}},
		{"a secret, and what shares any of its keys", one, []Node{useOne, useTwo}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Act
			got := brConsumerIDs(g.BlastRadius(tt.start.ID, DefaultMinConfidence))

			// Assert
			if len(got) != len(tt.want) {
				t.Errorf("got %d consumers, want %d", len(got), len(tt.want))
			}
			for _, c := range tt.want {
				if _, ok := got[c.ID]; !ok {
					t.Errorf("missing consumer %s", c.Name)
				}
			}
		})
	}
}

func TestAKeyReachedInTwoWaysStillLeadsToItsOtherSecrets(t *testing.T) {
	// Arrange: a reaches key b through their secret at 0.90, which must not go
	// on to secret two, and by an equal name at 0.55, which must.
	a, b, one, two := brSecret("a", ""), brSecret("b", ""), brSecret("one", ""), brSecret("two", "")
	useOne, useTwo := brConsumer("use-one"), brConsumer("use-two")
	named := brCorrelate(a, b, ConfNameMatch)
	named.Provenance.RuleID = RuleNameMatch
	g := brGraph([]Node{a, b, one, two, useOne, useTwo}, []Edge{
		brChain(a, one), brChain(b, one), brChain(b, two), named,
		brStructural(useOne, one, EdgeInjects), brStructural(useTwo, two, EdgeInjects),
	})

	// Act
	hits := brConsumerIDs(g.BlastRadius(a.ID, DefaultMinConfidence))

	// Assert
	if got := hits[useOne.ID].Confidence; got != ConfReferenceChain {
		t.Errorf("use-one confidence = %v, want %v", got, ConfReferenceChain)
	}
	hit := hits[useTwo.ID]
	if hit.Confidence != ConfNameMatch {
		t.Errorf("use-two confidence = %v, want %v", hit.Confidence, ConfNameMatch)
	}
	want := []string{named.ID, EdgeID(b.ID, two.ID, EdgeCorrelates), EdgeID(useTwo.ID, two.ID, EdgeInjects)}
	if got := brChainIDs(hit.Chain); !slices.Equal(got, want) {
		t.Errorf("use-two chain = %v, want %v", got, want)
	}
}

func TestAKeyNamedLikeItsSecretDoesNotLeadToItsOtherKeys(t *testing.T) {
	// Arrange: secret db is built from keys db and other. The key and the secret
	// have one name, linked directly or through a third secret of that name.
	key, other, whole, third := brSecret("key-db", ""), brSecret("other", ""), brSecret("db", ""), brSecret("third-db", "")
	useDB, useOther := brConsumer("use-db"), brConsumer("use-other")
	unrelated := brSecret("only-other", "")
	links := map[string][]Edge{
		"secret is the hub": {brCorrelate(whole, key, ConfNameMatch), brCorrelate(whole, third, ConfNameMatch)},
		"key is the hub":    {brCorrelate(key, third, ConfNameMatch)},
		"third is the hub":  {brCorrelate(third, key, ConfNameMatch), brCorrelate(third, whole, ConfNameMatch)},
	}
	for name, named := range links {
		g := brGraph([]Node{key, other, whole, third, unrelated, useDB, useOther}, append([]Edge{
			brChain(key, whole), brChain(other, whole), brChain(other, unrelated),
			brStructural(useDB, whole, EdgeInjects), brStructural(useOther, unrelated, EdgeInjects),
		}, named...))
		for _, tt := range []struct {
			start     Node
			wantDB    float64
			wantOther float64 // 0 for not reached
		}{
			{key, ConfReferenceChain, 0},
			{third, ConfNameMatch, 0},
			{whole, 1, ConfReferenceChain},
		} {
			t.Run(name+" from "+tt.start.Name, func(t *testing.T) {
				hits := brConsumerIDs(g.BlastRadius(tt.start.ID, 0))
				if got := hits[useDB.ID].Confidence; got != tt.wantDB {
					t.Errorf("use-db confidence = %v, want %v", got, tt.wantDB)
				}
				if got := hits[useOther.ID].Confidence; got != tt.wantOther {
					t.Errorf("use-other confidence = %v, want %v", got, tt.wantOther)
				}
			})
		}
	}
}

func TestAKeyDoesNotLeadToTheKeysOfANamesakeOfItsSecret(t *testing.T) {
	// Arrange: prod is built from a; its namesake staging from b.
	a, b, prod, staging := brSecret("a", ""), brSecret("b", ""), brSecret("prod", ""), brSecret("staging", "")
	useB := brConsumer("use-b")
	g := brGraph([]Node{a, b, prod, staging, useB}, []Edge{
		brChain(a, prod), brChain(b, staging), brCorrelate(prod, staging, ConfNameMatch),
		brStructural(useB, b, EdgeReferences),
	})

	// Act
	fromKey, fromSecret := g.BlastRadius(a.ID, 0), g.BlastRadius(prod.ID, 0)

	// Assert: staging is a guess for both; only the secret itself goes on to b.
	if !brClusterHas(fromKey, staging.ID) || brClusterHas(fromKey, b.ID) {
		t.Errorf("cluster of a has staging %v, b %v; want true, false", brClusterHas(fromKey, staging.ID), brClusterHas(fromKey, b.ID))
	}
	if got := brConsumerIDs(fromSecret)[useB.ID].Confidence; got != ConfNameMatch {
		t.Errorf("use-b confidence from prod = %v, want %v", got, ConfNameMatch)
	}
}

// brKey is a backend key, as a scan of an ExternalSecret stores it.
func brKey(name string) Node {
	n := brSecret(name, "")
	n.Attrs["surface"] = "store"
	return n
}

func TestAKeyDoesNotReachItsSiblingByName(t *testing.T) {
	// Arrange: Secret whole is built from keys other and sibling, and sibling has
	// its name. Secret second is built from sibling only.
	other, sibling, namesake := brKey("other"), brKey("sibling"), brKey("namesake")
	terraform := brKey("terraform")
	terraform.Attrs["surface"] = "terraform"
	useTerraform := brConsumer("use-terraform")
	whole, second, third := brSecret("whole", ""), brSecret("second", ""), brSecret("third", "")
	useSecond, useNamesake := brConsumer("use-second"), brConsumer("use-namesake")
	for name, named := range map[string][]Edge{
		"linked directly":        {brCorrelate(whole, sibling, ConfNameMatch), brCorrelate(whole, namesake, ConfNameMatch), brCorrelate(whole, terraform, ConfNameMatch)},
		"through another secret": {brCorrelate(third, whole, ConfNameMatch), brCorrelate(third, sibling, ConfNameMatch), brCorrelate(third, namesake, ConfNameMatch), brCorrelate(third, terraform, ConfNameMatch)},
	} {
		g := brGraph([]Node{other, sibling, namesake, whole, second, third, useSecond, useNamesake, terraform, useTerraform}, append([]Edge{
			brChain(other, whole), brChain(sibling, whole), brChain(sibling, second),
			brStructural(useSecond, second, EdgeInjects), brStructural(useNamesake, namesake, EdgeReferences),
			brStructural(useTerraform, terraform, EdgeReferences),
		}, named...))
		for _, tt := range []struct {
			start                    Node
			wantSecond, wantNamesake float64 // 0 for not reached
		}{
			{other, 0, 0},
			{sibling, ConfReferenceChain, ConfNameMatch}, // a key of the same name elsewhere stays a guess
			{whole, ConfReferenceChain, ConfNameMatch},
		} {
			t.Run(name+" from "+tt.start.Name, func(t *testing.T) {
				hits := brConsumerIDs(g.BlastRadius(tt.start.ID, 0))
				if got := hits[useSecond.ID].Confidence; got != tt.wantSecond {
					t.Errorf("use-second confidence = %v, want %v", got, tt.wantSecond)
				}
				for _, use := range []Node{useNamesake, useTerraform} {
					if got := hits[use.ID].Confidence; got != tt.wantNamesake {
						t.Errorf("%s confidence = %v, want %v", use.Name, got, tt.wantNamesake)
					}
				}
			})
		}
	}
}

func TestASecretLeadsToItsKeyInAnotherRepo(t *testing.T) {
	// Arrange: two repos read one backend key, which is a node in each. In the
	// other repo a Secret also shares the key's name, and is built from its own key.
	here, there, own := brKey("here-key"), brKey("there-key"), brKey("own-key")
	start, whole, namesake := brSecret("start", ""), brSecret("whole", ""), brSecret("namesake", "")
	useWhole, useOwn := brConsumer("use-whole"), brConsumer("use-own")
	g := brGraph([]Node{here, there, own, start, whole, namesake, useWhole, useOwn}, []Edge{
		brChain(here, start), brChain(there, whole), brChain(own, namesake),
		brCorrelate(here, there, ConfNameMatch), brCorrelate(here, namesake, ConfNameMatch),
		brStructural(useWhole, whole, EdgeInjects), brStructural(useOwn, own, EdgeReferences),
	})

	// Act
	hits := brConsumerIDs(g.BlastRadius(start.ID, 0))

	// Assert: a path goes up from a Secret to its keys only once.
	if got := hits[useWhole.ID].Confidence; got != ConfNameMatch {
		t.Errorf("use-whole confidence = %v, want %v", got, ConfNameMatch)
	}
	if _, ok := hits[useOwn.ID]; ok {
		t.Error("the search went from a namesake of the key up to that Secret's own key")
	}
}

func TestManyEquallySureWaysOverALongPathStayCheap(t *testing.T) {
	g := New()
	last := brSecret("s0", "")
	g.AddNode(last)
	for i := 1; i < 1000; i++ {
		s := brSecret(fmt.Sprintf("s%d", i), "")
		g.AddNode(s)
		g.AddEdge(brCorrelate(last, s, 0.55))
		last = s
	}
	for i := range 2000 {
		s := brSecret(fmt.Sprintf("m%d", i), "")
		g.AddNode(s)
		g.AddEdge(brCorrelate(last, s, 0.55))
		for j := range 10 {
			c := brConsumer(fmt.Sprintf("c%d", j))
			g.AddNode(c)
			g.AddEdge(brStructural(c, s, EdgeReferences))
		}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	r := g.BlastRadius(NodeID(NodeSecret, "s0"), 0.5)

	runtime.ReadMemStats(&after)
	if len(r.Consumers) != 10 {
		t.Errorf("consumers = %d, want 10", len(r.Consumers))
	}
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 500 {
		t.Errorf("allocated %d MB", used)
	}
}
