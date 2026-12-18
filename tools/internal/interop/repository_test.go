package interop

import (
	"path/filepath"
	"testing"
)

// TestDKIM2WGReviewedDraft binds the peer claim to its source, independently of our target draft.
func TestDKIM2WGReviewedDraft(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	registry, _, err := ReadRegistry(root)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := ReadCandidateCatalog(root, registry)
	if err != nil {
		t.Fatal(err)
	}

	// Upstream b5a3576d20bb0014dadaf0707ddf9e073b5f114b implements draft-05
	// signature-count checks. The pinned archive includes the matching IETF text
	// at spec/draft-ietf-dkim-dkim2-spec-05.txt. Recheck both on a peer upgrade.
	peer := candidateByID(catalog.Candidates, "dkim2wg-interop")
	const revision = "567bb60119a5f045d15f4672a5b0019e09951505"
	const draft = "draft-ietf-dkim-dkim2-spec-05"
	if peer.Revision != revision || peer.ClaimedDraft != draft {
		t.Fatalf("DKIM2WG revision %q claims %q, reviewed %s for %s", peer.Revision, peer.ClaimedDraft, revision, draft)
	}
}
