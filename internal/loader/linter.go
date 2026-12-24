package loader

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/XGR-LAB/xgr-cve/internal/model"
	"gopkg.in/yaml.v3"
)

type LintIssue struct {
	File    string
	Message string
}

func LintDir(dir string) ([]LintIssue, error) {
	var issues []LintIssue

	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}

		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			issues = append(issues, LintIssue{File: path, Message: readErr.Error()})
			return nil
		}

		var tpl model.Template
		if unmarshalErr := yaml.Unmarshal(raw, &tpl); unmarshalErr != nil {
			issues = append(issues, LintIssue{File: path, Message: "yaml syntax: " + unmarshalErr.Error()})
			return nil
		}

		if strings.TrimSpace(tpl.ID) == "" {
			issues = append(issues, LintIssue{File: path, Message: "missing id"})
		}
		if strings.TrimSpace(tpl.Name) == "" {
			issues = append(issues, LintIssue{File: path, Message: "missing name"})
		}
		switch strings.ToLower(strings.TrimSpace(tpl.Severity)) {
		case "info", "low", "medium", "high", "critical":
		default:
			issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("invalid severity %q", tpl.Severity)})
		}

		mode := strings.ToLower(strings.TrimSpace(tpl.Mode))
		if mode == "" {
			mode = "safe_check"
		}
		if mode != "safe_check" && mode != "version_only" && mode != "active_check" {
			issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("invalid mode %q", tpl.Mode)})
		}

		if len(tpl.Requests) == 0 {
			issues = append(issues, LintIssue{File: path, Message: "requests must not be empty"})
		}

		for i, rq := range tpl.Requests {
			proto := strings.ToLower(strings.TrimSpace(rq.Protocol))
			if proto == "" {
				proto = "http"
			}
			switch proto {
			case "http":
				if strings.TrimSpace(rq.Path) == "" || !strings.HasPrefix(rq.Path, "/") {
					issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("requests[%d].path must start with '/'", i)})
				}
			case "tcp", "tns-probe":
				if rq.Port < 1 || rq.Port > 65535 {
					issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("requests[%d].port must be between 1 and 65535", i)})
				}
			default:
				issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("requests[%d].protocol unsupported %q", i, rq.Protocol)})
			}

			cond := strings.ToLower(strings.TrimSpace(rq.MatchersCondition))
			if cond != "" && cond != "and" && cond != "or" {
				issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("requests[%d].matchers_condition invalid %q", i, rq.MatchersCondition)})
			}

			for k, ex := range rq.Extractors {
				if strings.TrimSpace(ex.Name) == "" {
					issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("requests[%d].extractors[%d] missing name", i, k)})
				}
				if strings.TrimSpace(ex.Regex) == "" {
					issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("requests[%d].extractors[%d] missing regex", i, k)})
				} else if _, err := regexp.Compile(ex.Regex); err != nil {
					issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("requests[%d].extractors[%d] invalid regex %q: %v", i, k, ex.Regex, err)})
				}
				if ex.Group < 0 {
					issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("requests[%d].extractors[%d] group must be >= 0", i, k)})
				}
			}
			for j, m := range rq.Matchers {
				mType := strings.ToLower(strings.TrimSpace(m.Type))
				if mType != "status" && mType != "word" && mType != "regex" {
					issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("requests[%d].matchers[%d] unknown type %q", i, j, m.Type)})
				}
				if len(m.Values) == 0 {
					issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("requests[%d].matchers[%d] values empty", i, j)})
				}
				if mType == "regex" {
					for _, expr := range m.Values {
						if _, err := regexp.Compile(expr); err != nil {
							issues = append(issues, LintIssue{File: path, Message: fmt.Sprintf("requests[%d].matchers[%d] invalid regex %q: %v", i, j, expr, err)})
						}
					}
				}
			}
		}
		return nil
	})

	return issues, err
}
