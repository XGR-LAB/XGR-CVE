package diff

import "testing"

func TestClassifyResponse(t *testing.T) {
	if got := ClassifyResponse(403, nil, "Attention Required! | Cloudflare"); got.Class != EdgeWAFChallenge {
		t.Fatalf("expected WAF_CHALLENGE, got %+v", got)
	}
	if got := ClassifyResponse(200, nil, "404 Not Found"); got.Class != EdgeSoftNotFound {
		t.Fatalf("expected SOFT_404, got %+v", got)
	}
	if got := ClassifyResponse(200, nil, `{"ok":true}`); got.Class != EdgeClean {
		t.Fatalf("expected CLEAN, got %+v", got)
	}
}
