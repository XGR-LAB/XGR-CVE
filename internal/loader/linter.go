package loader

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/XGR-LAB/xgr-cve/internal/model"
	"gopkg.in/yaml.v3"
)

type LintIssue struct {
	File    string
	Field   string
	Message string
}

func LintTemplate(path string, tpl model.Template) []LintIssue {
	var issues []LintIssue

	if strings.TrimSpace(tpl.ID) == "" {
		issues = append(issues, LintIssue{File: path, Field: "id", Message: "missing template id"})
	}
	if strings.TrimSpace(tpl.Name) == "" {
		issues = append(issues, LintIssue{File: path, Field: "name", Message: "missing template name"})
	}

	switch strings.ToLower(strings.TrimSpace(tpl.Severity)) {
	case "", "info", "low", "medium", "high", "critical":
	default:
		issues = append(issues, LintIssue{File: path, Field: "severity", Message: fmt.Sprintf("invalid severity %q", tpl.Severity)})
	}

	switch strings.ToLower(strings.TrimSpace(tpl.Mode)) {
	case "", "safe_check", "version_only", "active_check":
	default:
		issues = append(issues, LintIssue{File: path, Field: "mode", Message: fmt.Sprintf("invalid mode %q", tpl.Mode)})
	}

	if len(tpl.Requests) == 0 {
		issues = append(issues, LintIssue{File: path, Field: "requests", Message: "at least one request is required"})
	}

	for i, req := range tpl.Requests {
		prefix := fmt.Sprintf("requests[%d]", i)
		proto := strings.ToLower(strings.TrimSpace(req.Protocol))
		if proto == "" {
			proto = "http"
		}
		switch proto {
		case "http", "tcp", "tns-probe":
		default:
			issues = append(issues, LintIssue{File: path, Field: prefix + ".protocol", Message: fmt.Sprintf("unsupported protocol %q", req.Protocol)})
		}

		if proto == "http" {
			if strings.TrimSpace(req.Method) == "" {
				issues = append(issues, LintIssue{File: path, Field: prefix + ".method", Message: "missing HTTP method"})
			}
			if p := strings.TrimSpace(req.Path); p != "" && !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "http://") && !strings.HasPrefix(p, "https://") {
				issues = append(issues, LintIssue{File: path, Field: prefix + ".path", Message: fmt.Sprintf("path %q should start with '/'", req.Path)})
			}
		}

		for j, m := range req.Matchers {
			mPrefix := fmt.Sprintf("%s.matchers[%d]", prefix, j)
			mType := strings.ToLower(strings.TrimSpace(m.Type))
			switch mType {
			case "status":
				if len(m.Values) == 0 {
					issues = append(issues, LintIssue{File: path, Field: mPrefix + ".values", Message: "status matcher requires values"})
				}
				for k, v := range m.Values {
					if _, err := strconv.Atoi(strings.TrimSpace(v)); err != nil {
						issues = append(issues, LintIssue{File: path, Field: fmt.Sprintf("%s.values[%d]", mPrefix, k), Message: fmt.Sprintf("invalid status code %q", v)})
					}
				}
			case "word", "word-all", "contains-any", "header":
				if len(m.Values) == 0 {
					issues = append(issues, LintIssue{File: path, Field: mPrefix + ".values", Message: mType + " matcher requires values"})
				}
			case "regex", "regex-all":
				if len(m.Values) == 0 {
					issues = append(issues, LintIssue{File: path, Field: mPrefix + ".values", Message: mType + " matcher requires regex values"})
				}
				for k, pat := range m.Values {
					if _, err := regexp.Compile(pat); err != nil {
						issues = append(issues, LintIssue{File: path, Field: fmt.Sprintf("%s.values[%d]", mPrefix, k), Message: fmt.Sprintf("invalid regex: %v", err)})
					}
				}
			case "dsl":
				if len(m.Values) == 0 {
					issues = append(issues, LintIssue{File: path, Field: mPrefix + ".values", Message: "dsl matcher requires values"})
				}
			case "body_hash":
				if len(m.Values) == 0 {
					issues = append(issues, LintIssue{File: path, Field: mPrefix + ".values", Message: "body_hash matcher requires values"})
				}
				algo := strings.ToLower(strings.TrimSpace(m.HashAlgo))
				if algo != "" && algo != "md5" && algo != "sha256" {
					issues = append(issues, LintIssue{File: path, Field: mPrefix + ".hash_algo", Message: fmt.Sprintf("unsupported hash_algo %q", m.HashAlgo)})
				}
			case "json_field":
				if strings.TrimSpace(m.JSONPath) == "" {
					issues = append(issues, LintIssue{File: path, Field: mPrefix + ".json_path", Message: "json_field matcher requires json_path"})
				}
				if len(m.Values) == 0 {
					issues = append(issues, LintIssue{File: path, Field: mPrefix + ".values", Message: "json_field matcher requires values"})
				}
			case "status_range":
				if len(m.Values) == 0 {
					issues = append(issues, LintIssue{File: path, Field: mPrefix + ".values", Message: "status_range matcher requires values"})
				}
				for k, v := range m.Values {
					parts := strings.SplitN(strings.TrimSpace(v), "-", 2)
					if len(parts) != 2 {
						issues = append(issues, LintIssue{File: path, Field: fmt.Sprintf("%s.values[%d]", mPrefix, k), Message: fmt.Sprintf("invalid status range %q", v)})
						continue
					}
					lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
					hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
					if err1 != nil || err2 != nil || lo > hi {
						issues = append(issues, LintIssue{File: path, Field: fmt.Sprintf("%s.values[%d]", mPrefix, k), Message: fmt.Sprintf("invalid status range %q", v)})
					}
				}
			case "header_contains":
				if len(m.Values) == 0 {
					issues = append(issues, LintIssue{File: path, Field: mPrefix + ".values", Message: "header_contains matcher requires values"})
				}
			default:
				issues = append(issues, LintIssue{File: path, Field: mPrefix + ".type", Message: fmt.Sprintf("unsupported matcher type %q", m.Type)})
			}
		}

		for j, ext := range req.Extractors {
			ePrefix := fmt.Sprintf("%s.extractors[%d]", prefix, j)
			if strings.TrimSpace(ext.Name) == "" {
				issues = append(issues, LintIssue{File: path, Field: ePrefix + ".name", Message: "extractor name is required"})
			}
			if strings.TrimSpace(ext.Regex) == "" {
				issues = append(issues, LintIssue{File: path, Field: ePrefix + ".regex", Message: "extractor regex is required"})
			} else if _, err := regexp.Compile(ext.Regex); err != nil {
				issues = append(issues, LintIssue{File: path, Field: ePrefix + ".regex", Message: fmt.Sprintf("invalid extractor regex: %v", err)})
			}
		}
	}

	return issues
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
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var tpl model.Template
		if err := yaml.Unmarshal(data, &tpl); err != nil {
			issues = append(issues, LintIssue{File: path, Field: "yaml", Message: fmt.Sprintf("parse error: %v", err)})
			return nil
		}
		issues = append(issues, LintTemplate(path, tpl)...)
		return nil
	})
	return issues, err
}
