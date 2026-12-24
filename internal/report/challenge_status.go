package report

import "strings"

type ChallengeRecord struct {
	URL     string   `json:"url"`
	Kind    string   `json:"kind"`
	Reasons []string `json:"reasons,omitempty"`
}

type TriageSummary struct {
	ConfirmedFindings int               `json:"confirmed_findings"`
	ChallengedTargets int               `json:"challenged_targets"`
	Status            string            `json:"status"`
	Challenges        []ChallengeRecord `json:"challenges,omitempty"`
}

// BuildTriageSummary separates confirmed findings from edge-challenged probes
// so a soft-200 WAF interstitial is never misread as "0 HIGH findings".
func BuildTriageSummary(confirmedCount int, challenges []ChallengeRecord) TriageSummary {
	status := "COMPLETE"
	if len(challenges) > 0 {
		status = "INCONCLUSIVE_CHALLENGED"
	}
	return TriageSummary{
		ConfirmedFindings: confirmedCount,
		ChallengedTargets: len(challenges),
		Status:            status,
		Challenges:        challenges,
	}
}

func RenderChallengeSectionMarkdown(summary TriageSummary) string {
	if len(summary.Challenges) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Status Verifikasi (Edge Challenge)\n\n")
	b.WriteString("- **Status:** `" + summary.Status + "`\n")
	b.WriteString("- **Catatan:** Sebagian endpoint mengembalikan halaman challenge/soft-200; hasil scan tidak boleh dibaca sebagai bebas celah HIGH.\n\n")
	b.WriteString("| No | URL | Kind | Reasons |\n")
	b.WriteString("| :---: | :--- | :--- | :--- |\n")
	for i, c := range summary.Challenges {
		reasons := strings.Join(c.Reasons, ", ")
		b.WriteString("| " + itoa(i+1) + " | " + c.URL + " | `" + c.Kind + "` | " + reasons + " |\n")
	}
	return b.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + (n % 10))
		n /= 10
	}
	return string(buf[i:])
}
