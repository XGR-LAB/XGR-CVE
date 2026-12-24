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

func TestDetectChallenge_Normal403ForbiddenNotFalsePositive(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Server", "nginx")
	hdr.Set("Content-Type", "text/html")

	body := []byte(`<html><body><h1>403 Forbidden</h1><p>Access denied.</p></body></html>`)

	got := DetectChallenge(http.StatusForbidden, hdr, body)
	if got.Detected {
		t.Fatalf("expected plain 403 not to be flagged as challenge, got %+v", got)
	}
}

func TestDetectChallenge_CFMitigatedHeader(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Server", "cloudflare")
	hdr.Set("Cf-Mitigated", "challenge")
	hdr.Set("Content-Type", "text/html")

	got := DetectChallenge(http.StatusForbidden, hdr, []byte(`<html></html>`))
	if !got.Detected || got.Kind != "cloudflare_challenge" {
		t.Fatalf("expected cloudflare_challenge, got %+v", got)
	}
}
