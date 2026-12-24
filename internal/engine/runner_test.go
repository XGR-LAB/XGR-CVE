package engine

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/XGR-LAB/xgr-cve/internal/guard"
	"github.com/XGR-LAB/xgr-cve/internal/model"
)

func TestChainAndExtractor(t *testing.T) {
	var seenHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/step1":
			w.Header().Set("X-Session-Tag", "abc123")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/step2":
			seenHeader = r.Header.Get("X-Chain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("chained"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tpl := model.Template{
		ID:       "CHAIN-001",
		Name:     "Two-step chain test",
		Severity: "info",
		Mode:     "safe_check",
		Requests: []model.Req{
			{
				Method: "GET",
				Path:   "/step1",
				Extractors: []model.Extractor{
					{Name: "tag", Part: "header", Regex: `(?i)X-Session-Tag:\s*(\S+)`, Group: 1},
				},
				Matchers: []model.Matcher{{Type: "status", Values: []string{"200"}}},
			},
			{
				Method:   "GET",
				Path:     "/step2",
				Headers:  map[string]string{"X-Chain": "{{tag}}"},
				Matchers: []model.Matcher{{Type: "word", Values: []string{"chained"}}},
			},
		},
	}

	runner := NewRunner(5*time.Second, 1, guard.Policy{SafeOnly: true, AllowUnrestricted: true}, nil, 0)
	findings := runner.Scan(context.Background(), []string{srv.URL}, []model.Template{tpl})

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if seenHeader != "abc123" {
		t.Fatalf("expected chained header abc123, got %q", seenHeader)
	}
}

func TestTCPBody(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatalf("parse port: %v", err)
	}

	done := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- ""
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		done <- string(buf[:n])
		_, _ = conn.Write([]byte("+PONG\r\n"))
	}()

	pol := guard.Policy{
		AllowActive: true,
		Allowlist:   []string{"127.0.0.1"},
	}
	r := NewRunner(2*time.Second, 1, pol, nil, 0)
	tpl := model.Template{
		ID:       "XGR-TEST-TCP-BODY",
		Name:     "TCP Body Probe Test",
		Severity: "info",
		Mode:     "active_check",
		Requests: []model.Req{{
			Protocol:          "tcp",
			Port:              port,
			Body:              "PING\r\n",
			MatchersCondition: "and",
			Matchers: []model.Matcher{{
				Type:   "word",
				Values: []string{"+PONG"},
			}},
		}},
	}

	findings := r.Scan(context.Background(), []string{"http://127.0.0.1"}, []model.Template{tpl})
	if got := <-done; got != "PING\r\n" {
		t.Fatalf("expected PING payload, got %q", got)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
}
