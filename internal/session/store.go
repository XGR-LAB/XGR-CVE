package session

import (
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync"
)

type Store struct {
	mu      sync.RWMutex
	jar     *cookiejar.Jar
	headers map[string]string
}

func NewStore(enableCookies bool, defaultHeaders map[string]string) (*Store, error) {
	var jar *cookiejar.Jar
	if enableCookies {
		j, err := cookiejar.New(nil)
		if err != nil {
			return nil, err
		}
		jar = j
	}
	hdrs := make(map[string]string)
	for k, v := range defaultHeaders {
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if key != "" && val != "" {
			hdrs[key] = val
		}
	}
	return &Store{
		jar:     jar,
		headers: hdrs,
	}, nil
}

func (s *Store) Jar() *cookiejar.Jar {
	if s == nil {
		return nil
	}
	return s.jar
}

func (s *Store) ApplyDefaultHeaders(req *http.Request) {
	if s == nil || req == nil {
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for k, v := range s.headers {
		if req.Header.Get(k) == "" {
			req.Header.Set(k, v)
		}
	}
}
