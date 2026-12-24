package engine

import "time"

type ChallengeRecord struct {
	TemplateID string    `json:"template_id"`
	Target     string    `json:"target"`
	URL        string    `json:"url"`
	StatusCode int       `json:"status_code"`
	Kind       string    `json:"kind"`
	Reasons    []string  `json:"reasons,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

func (r *Runner) RecordChallenge(rec ChallengeRecord) {
	if r == nil {
		return
	}
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	}
	r.challengeMu.Lock()
	r.challenges = append(r.challenges, rec)
	r.challengeMu.Unlock()
}

func (r *Runner) DrainChallenges() []ChallengeRecord {
	if r == nil {
		return nil
	}
	r.challengeMu.Lock()
	out := make([]ChallengeRecord, len(r.challenges))
	copy(out, r.challenges)
	r.challenges = nil
	r.challengeMu.Unlock()
	return out
}
