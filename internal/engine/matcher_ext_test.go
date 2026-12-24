package engine

import (
	"net/http"
	"testing"

	"github.com/XGR-LAB/xgr-cve/internal/model"
)

func TestExtendedMatchersAndDSLLite(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Server", "LiteSpeed")
	hdr.Set("X-Powered-By", "PHP/8.4.28")

	body := "production.ERROR: SQLSTATE[HY000] connection refused"

	ok, _ := matchAll(200, hdr, body, "and", []model.Matcher{
		{Type: "word-all", Values: []string{"production.ERROR", "SQLSTATE"}},
		{Type: "regex-all", Values: []string{`production\.ERROR`, `HY000`}},
		{Type: "header", Values: []string{`LiteSpeed`}},
		{Type: "dsl", Values: []string{`status==200 && contains(body, "SQLSTATE") && contains(header, "php/8.4.28") && len>10`}},
	}, len(body))
	if !ok {
		t.Fatalf("expected extended matchers and DSL-lite to match")
	}

	okNeg, _ := matchAll(404, hdr, body, "and", []model.Matcher{
		{Type: "dsl", Values: []string{`status==200`}},
	}, len(body))
	if okNeg {
		t.Fatalf("expected status==200 not to match 404")
	}
}
