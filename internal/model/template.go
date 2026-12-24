package model

type Remediation struct {
	Label        string   `yaml:"label,omitempty" json:"label,omitempty"`
	Summary      string   `yaml:"summary,omitempty" json:"summary,omitempty"`
	Impact       string   `yaml:"impact,omitempty" json:"impact,omitempty"`
	Verify       string   `yaml:"verify,omitempty" json:"verify,omitempty"`
	Steps        []string `yaml:"steps,omitempty" json:"steps,omitempty"`
	ConfigLang   string   `yaml:"config_lang,omitempty" json:"config_lang,omitempty"`
	ConfigSample string   `yaml:"config_sample,omitempty" json:"config_sample,omitempty"`
}

type Template struct {
	ID          string       `yaml:"id"`
	CVE         string       `yaml:"cve,omitempty"`
	Name        string       `yaml:"name"`
	Severity    string       `yaml:"severity"`
	Tags        []string     `yaml:"tags,omitempty" json:"tags,omitempty"`
	Confidence  string       `yaml:"confidence,omitempty"`
	Mode        string       `yaml:"mode"`
	Description string       `yaml:"description,omitempty"`
	Requests    []Req        `yaml:"requests"`
	References  []string     `yaml:"references,omitempty"`
	Remediation *Remediation `yaml:"remediation,omitempty" json:"remediation,omitempty"`
}

type Extractor struct {
	Name  string `yaml:"name"`
	Part  string `yaml:"part,omitempty"` // body | header | banner
	Regex string `yaml:"regex"`
	Group int    `yaml:"group,omitempty"` // default 1 (fallback 0)
}

type Req struct {
	Protocol          string            `yaml:"protocol,omitempty"` // http (default) | tcp | tns-probe
	Port              int               `yaml:"port,omitempty"`     // dipakai saat protocol: tcp / tns-probe
	Method            string            `yaml:"method,omitempty"`
	Path              string            `yaml:"path,omitempty"`
	Headers           map[string]string `yaml:"headers,omitempty"`
	NoRedirect        bool              `yaml:"no_redirect,omitempty"`
	TimeoutSec        int               `yaml:"timeout_sec,omitempty"`
	Body              string            `yaml:"body,omitempty"`
	Extractors        []Extractor       `yaml:"extractors,omitempty"`
	MatchersCondition string            `yaml:"matchers_condition,omitempty"` // and (default) | or
	StopAtFirstMatch bool      `yaml:"stop_at_first_match,omitempty" json:"stop_at_first_match,omitempty"`
	Matchers          []Matcher         `yaml:"matchers"`
}

type Matcher struct {
	Type     string   `yaml:"type"`
	Part     string   `yaml:"part,omitempty"`
	Negative bool     `yaml:"negative,omitempty"`
	Values   []string `yaml:"values"`
	JSONPath string   `yaml:"json_path,omitempty" json:"json_path,omitempty"`
	HashAlgo string   `yaml:"hash_algo,omitempty" json:"hash_algo,omitempty"`
}

type Finding struct {
	TemplateID   string            `json:"template_id"`
	CVE          string            `json:"cve,omitempty"`
	Severity     string            `json:"severity"`
	Confidence   string            `json:"confidence,omitempty"`
	Target       string            `json:"target"`
	URL          string            `json:"url"`
	StatusCode   int               `json:"status_code"`
	Evidence     string            `json:"evidence"`
	Extracted    map[string]string `json:"extracted,omitempty"`
	ProxySignals map[string]string `json:"proxy_signals,omitempty"`
}
