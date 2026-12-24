package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Checkpoint struct {
	mu        sync.Mutex
	path      string
	Completed map[string]string `json:"completed"`
}

func LoadCheckpoint(path string) (*Checkpoint, error) {
	cp := &Checkpoint{
		path:      path,
		Completed: make(map[string]string),
	}
	if path == "" {
		return cp, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cp, nil
		}
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, cp); err != nil {
			return nil, err
		}
		if cp.Completed == nil {
			cp.Completed = make(map[string]string)
		}
	}
	cp.path = path
	return cp, nil
}

func (c *Checkpoint) Has(target string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.Completed[target]
	return ok
}

func (c *Checkpoint) MarkDone(target string) error {
	if c == nil || c.path == "" {
		return nil
	}
	c.mu.Lock()
	c.Completed[target] = time.Now().UTC().Format(time.RFC3339)
	snap := struct {
		Completed map[string]string `json:"completed"`
	}{Completed: make(map[string]string, len(c.Completed))}
	for k, v := range c.Completed {
		snap.Completed[k] = v
	}
	path := c.path
	c.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, byte('\n'))
	return os.WriteFile(path, raw, 0o644)
}
