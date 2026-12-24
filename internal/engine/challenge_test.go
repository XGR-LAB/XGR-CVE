package engine

import (
	"net/http"
	"testing"
)

func TestDetectChallenge_XGRLabJSInterstitial(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Server", "nginx/1.31.9")
	hdr.Set("Content-Type", "text/html")
	hdr.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-abc123='")
	hdr.Set("Cf-Edge-Cache", "no-cache")

	body := []byte(`<!DOCTYPE html><html><head><title>One moment, please...</title></head><body><script nonce="abc123=">setTimeout(function(){ window.location.reload(); }, 5000);</script></body></html>`)

	got := DetectChallenge(http.StatusOK, hdr, body)
	if !got.Detected {
		t.Fatalf("expected challenge to be detected, got %+v", got)
	}
	if got.Kind != "nginx_edge_js_challenge" {
		t.Fatalf("unexpected kind: %s", got.Kind)
	}
}

func TestDetectChallenge_NormalJSONResponse(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Server", "LiteSpeed")
	hdr.Set("Content-Type", "application/json")

	body := []byte(`{"name":"xgr-lab/app","require":{"php":"^8.4"}}`)

	got := DetectChallenge(http.StatusOK, hdr, body)
	if got.Detected {
		t.Fatalf("expected no challenge for composer.json payload, got %+v", got)
	}
}
