package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type ReportEntry struct {
	RelPath    string    `json:"rel_path"`
	Kind       string    `json:"kind"`
	SizeBytes  int64     `json:"size_bytes"`
	ModifiedAt time.Time `json:"modified_at"`
}

type Server struct {
	ReportsDir string
	Addr       string
}

func (s *Server) ListenAndServe() error {
	addr := s.Addr
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/reports", s.handleList)
	mux.HandleFunc("/api/view", s.handleView)

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return srv.ListenAndServe()
}

func (s *Server) collectReports() ([]ReportEntry, error) {
	var out []ReportEntry
	root := filepath.Clean(s.ReportsDir)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext != ".json" && ext != ".md" {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		kind := "md"
		if ext == ".json" {
			kind = "json"
		}
		out = append(out, ReportEntry{
			RelPath:    filepath.ToSlash(rel),
			Kind:       kind,
			SizeBytes:  info.Size(),
			ModifiedAt: info.ModTime().UTC(),
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		return out[i].ModifiedAt.After(out[j].ModifiedAt)
	})
	return out, err
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	items, err := s.collectReports()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(items)
}

func (s *Server) handleView(w http.ResponseWriter, r *http.Request) {
	rel := filepath.Clean(r.URL.Query().Get("file"))
	if rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	root, err := filepath.Abs(s.ReportsDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	full := filepath.Join(root, rel)
	if !strings.HasPrefix(full, root+string(filepath.Separator)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data, err := os.ReadFile(full)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	page := strings.Join([]string{
		"<!doctype html><html lang=\"id\"><head><meta charset=\"utf-8\"><title>xgr-cve Dashboard</title>",
		"<style>",
		"body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;margin:0;display:flex;height:100vh}",
		"aside{width:340px;border-right:1px solid #30363d;padding:16px;overflow:auto}",
		"main{flex:1;padding:20px;overflow:auto}",
		".item{padding:8px 10px;border-radius:6px;cursor:pointer;margin-bottom:6px;background:#161b22;font-size:13px}",
		".item:hover{background:#21262d}",
		".badge{font-size:11px;padding:2px 6px;border-radius:4px;background:#1f6feb;color:#fff;margin-right:6px}",
		"input,select{background:#161b22;color:#e6edf3;border:1px solid #30363d;padding:6px 8px;border-radius:6px;width:100%;box-sizing:border-box;margin-bottom:10px}",
		"pre{white-space:pre-wrap;background:#161b22;padding:16px;border-radius:8px;border:1px solid #30363d;line-height:1.5}",
		".md-view{background:#161b22;padding:20px;border-radius:8px;border:1px solid #30363d;line-height:1.6}",
		".md-view table{width:100%;border-collapse:collapse;margin:12px 0;font-size:13px}",
		".md-view th,.md-view td{border:1px solid #30363d;padding:8px 10px;text-align:left}",
		".md-view th{background:#21262d;color:#f0f6fc;font-weight:600}",
		".md-view tr:nth-child(even){background:#0d1117}",
		".md-view code{background:#0d1117;border:1px solid #30363d;padding:1px 5px;border-radius:4px;font-size:12px}",
		".md-view pre.codebox{background:#0d1117;border:1px solid #30363d;border-left:3px solid #58a6ff;padding:12px 14px;border-radius:6px;margin:10px 0 18px;font-size:12.5px;color:#c9d1d9}",
		".md-view ul{margin:8px 0 14px;padding-left:22px}",
		".md-view li{margin:4px 0}",
		".sev{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}",
		".sev-info{background:#1f6feb33;color:#79c0ff;border:1px solid #1f6feb}",
		".sev-low{background:#2ea04333;color:#56d364;border:1px solid #2ea043}",
		".sev-medium{background:#d2992233;color:#e3b341;border:1px solid #d29922}",
		".sev-high,.sev-critical{background:#f8514933;color:#ff7b72;border:1px solid #f85149}",
		"</style></head><body>",
		"<aside><h3>xgr-cve Reports</h3>",
		"<input id=\"q\" placeholder=\"Filter nama file...\">",
		"<select id=\"kind\"><option value=\"\">Semua format</option><option value=\"md\">Markdown (.md)</option><option value=\"json\">JSON (.json)</option></select>",
		"<div id=\"list\"></div></aside>",
		"<main><h3 id=\"title\">Pilih laporan di panel kiri</h3><div id=\"preview\" class=\"md-view\">Siap menampilkan hasil audit...</div></main>",
		"<script>",
		"let all=[];",
		"function esc(s){return String(s).replace(/&/g,\"\\&amp;\").replace(/</g,\"\\&lt;\").replace(/>/g,\"\\&gt;\");}",
		"function sevBadge(c){const m=String(c).match(/\\*\\*(CRITICAL|HIGH|MEDIUM|LOW|INFO|UNKNOWN)\\*\\*/i);if(!m)return formatInline(c);const s=m[1].toLowerCase();return \"<span class=\\\"sev sev-\"+s+\"\\\">\"+m[1].toUpperCase()+\"</span>\";}",
		"function formatInline(s){let out=esc(s);out=out.replace(/\\*\\*(.+?)\\*\\*/g,\"<strong>$1</strong>\");out=out.replace(/(^|[^*])\\*([^\\*\\n]+?)\\*(?!\\*)/g,function(_,p,t){return p+\"<em>\"+t+\"</em>\";});out=out.replace(/`([^`]+)`/g,\"<code>$1</code>\");return out;}",
		"function renderMarkdown(md){const lines=md.split(/\\r?\\n/);let html=\"\",i=0;while(i<lines.length){const line=lines[i];const trim=line.trim();",
		"if(trim.startsWith(\"```\")){const lang=trim.slice(3).trim();i++;const buf=[];while(i<lines.length&&!lines[i].trim().startsWith(\"```\")){buf.push(lines[i]);i++;}if(i<lines.length)i++;const body=buf.join(\"\\n\").trim();if(!body)continue;const label=lang?\"<div style=\\\"font-size:11px;color:#8b949e;margin-bottom:4px\\\">\"+esc(lang)+\"</div>\":\"\";html+=\"<pre class=\\\"codebox\\\">\"+label+esc(body)+\"</pre>\";continue;}",
		"if(line.startsWith(\"### \")){html+=\"<h4>\"+formatInline(line.slice(4))+\"</h4>\";i++;continue;}",
		"if(line.startsWith(\"## \")){html+=\"<h3>\"+formatInline(line.slice(3))+\"</h3>\";i++;continue;}",
		"if(line.startsWith(\"# \")){html+=\"<h2>\"+formatInline(line.slice(2))+\"</h2>\";i++;continue;}",
		"if(trim.startsWith(\"|\")&&i+1<lines.length&&/^\\s*\\|[:\\-\\s|]+\\|\\s*$/.test(lines[i+1])){",
		"const headers=trim.slice(1,-1).split(\"|\").map(c=>formatInline(c.trim()));i+=2;",
		"html+=\"<table><thead><tr>\"+headers.map(h=>\"<th>\"+h+\"</th>\").join(\"\")+\"</tr></thead><tbody>\";",
		"while(i<lines.length&&lines[i].trim().startsWith(\"|\")){const cols=lines[i].trim().slice(1,-1).split(\"|\").map(c=>c.trim());",
		"html+=\"<tr>\"+cols.map((c,idx)=>\"<td>\"+(idx===1?sevBadge(c):formatInline(c))+\"</td>\").join(\"\")+\"</tr>\";i++;}",
		"html+=\"</tbody></table>\";continue;}",
		"if(trim.startsWith(\"- \")){html+=\"<ul>\";while(i<lines.length&&lines[i].trim().startsWith(\"- \")){html+=\"<li>\"+formatInline(lines[i].trim().slice(2))+\"</li>\";i++;}html+=\"</ul>\";continue;}",
		"if(trim==\"\"||trim===\"---\"){i++;continue;}",
		"html+=\"<p>\"+formatInline(line)+\"</p>\";i++;}return html;}",
		"async function load(){const r=await fetch(\"/api/reports\");all=await r.json();render();}",
		"function render(){const q=document.getElementById(\"q\").value.toLowerCase();const k=document.getElementById(\"kind\").value;const box=document.getElementById(\"list\");box.innerHTML=\"\";",
		"all.filter(x=>(!k||x.kind===k)&&(!q||x.rel_path.toLowerCase().includes(q))).forEach(x=>{const d=document.createElement(\"div\");d.className=\"item\";",
		"d.innerHTML=\"<span class=\\\"badge\\\">\"+x.kind.toUpperCase()+\"</span>\"+esc(x.rel_path);",
		"d.onclick=async()=>{document.getElementById(\"title\").textContent=x.rel_path;const r=await fetch(\"/api/view?file=\"+encodeURIComponent(x.rel_path));const raw=await r.text();",
		"const prev=document.getElementById(\"preview\");prev.innerHTML=(x.kind===\"md\")?renderMarkdown(raw):\"<pre>\"+esc(raw)+\"</pre>\";};box.appendChild(d);});}",
		"document.getElementById(\"q\").oninput=render;document.getElementById(\"kind\").onchange=render;load();",
		"</script></body></html>",
	}, "\n")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprint(w, page)
}
