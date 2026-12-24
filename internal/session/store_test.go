package session

import (
	"net/http"
	"net/url"
	"testing"
)

func TestStoreDefaultHeadersAndCookies(t *testing.T) {
	st, err := NewStore(true, map[string]string{"Authorization": "Bearer test-token"})
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}
	u, _ := url.Parse("https://example.test/api")
	st.Jar().SetCookies(u, []*http.Cookie{{Name: "sid", Value: "abc123", Path: "/"}})

	req, _ := http.NewRequest(http.MethodGet, "https://example.test/api/me", nil)
	st.ApplyDefaultHeaders(req)
	if got := req.Header.Get("Authorization"); got != "Bearer test-token" {
		t.Fatalf("expected Authorization header, got %q", got)
	}
	if cookies := st.Jar().Cookies(u); len(cookies) != 1 || cookies[0].Value != "abc123" {
		t.Fatalf("expected cookie sid=abc123, got %+v", cookies)
	}
}
