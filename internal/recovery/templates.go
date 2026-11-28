package recovery

import (
	"fmt"
	"html/template"
)

const baseTmpl = `{{define "base"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} - csd recovery</title><link rel="stylesheet" href="/style.css"></head>
<body><header><strong>csd recovery</strong>{{if .Mode}} <span class="badge bad">RECOVERY MODE</span>{{end}}
<nav>{{range navItems}}<a href="{{.Href}}"{{if eq .Key $.Active}} class="on"{{end}}>{{.Label}}</a>{{end}}</nav></header>
<main><h1>{{.Title}}</h1>
{{if .Error}}<p class="msg bad">{{.Error}}</p>{{end}}{{if .Flash}}<p class="msg ok">{{.Flash}}</p>{{end}}
{{template "content" .}}</main>
<footer>Minimal recovery UI (no login). Every action is recorded in /var/lib/csd/recovery/audit.log.</footer></body></html>{{end}}
{{define "button"}}<form method="post" action="/action" class="inline"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="{{.Action}}">{{range $k, $v := .Params}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}<button{{if .Danger}} class="danger"{{end}}>{{.Label}}</button></form>{{end}}`

var pageTmpls = map[string]string{
	"status": `{{define "content"}}{{with .Data}}
{{if .RecoveryFlag}}<p class="msg bad">Recovery mode: {{.RecoveryFlag}}</p>{{end}}
{{if .Maintenance}}<p class="msg">Installer running (maintenance flag: {{.Maintenance}})</p>{{end}}
<h2>Services</h2>{{if .UnitsErr}}<p class="msg bad">{{.UnitsErr}}</p>{{end}}
<table><tr><th>Unit</th><th>State</th><th>Result</th><th>Restarts</th><th>Since</th><th></th></tr>
{{range .Units}}<tr><td>{{.Name}}</td><td class="{{if .OK}}ok{{else}}bad{{end}}">{{.Active}} ({{.Sub}})</td><td>{{.Result}}</td><td>{{.Restarts}}</td><td>{{.Since}}</td><td><a href="/logs?unit={{.Name}}">logs</a></td></tr>{{end}}</table>
<p>Host agent: {{if .AgentPort}}<span class="ok">running</span>{{else}}<span class="bad">not running</span>{{end}} &middot;
Version: {{if .Current}}{{.Current}}{{else}}unknown{{end}}{{if .Previous}} (previous {{.Previous}}){{end}}</p>
<h2>System</h2><table>
<tr><th>Memory</th><td>{{bytes .MemAvail}} available of {{bytes .MemTotal}}</td></tr>
{{range .Disks}}<tr><th>Disk {{.Path}}</th><td>{{bytes .Free}} free of {{bytes .Total}} ({{.UsedPct}}% used)</td></tr>{{end}}
<tr><th>Time</th><td>{{.Time.UTC.Format "2006-01-02 15:04:05"}} UTC</td></tr></table>
<h2>Watchdog history</h2>{{if .History}}<table><tr><th>Time</th><th>Unit</th><th>Level</th><th>Action</th><th>Result</th><th>Detail</th></tr>
{{range .History}}<tr><td>{{.TS}}</td><td>{{.Unit}}</td><td>{{.Level}}</td><td>{{.Action}}</td><td>{{.Result}}</td><td>{{.Detail}}</td></tr>{{end}}</table>{{else}}<p>No escalations recorded.</p>{{end}}
<h2>Recent warnings and errors</h2><pre>{{.Errors}}</pre>{{end}}{{end}}`,

	"logs": `{{define "content"}}{{with .Data}}<form method="get" action="/logs"><select name="unit">{{range .Units}}<option{{if eq . $.Data.Unit}} selected{{end}}>{{.}}</option>{{end}}</select> <button>Show</button></form>
<pre>{{.Log}}</pre>{{end}}{{end}}`,

	"backups": `{{define "content"}}<p>Installer backups (tar.gz of /etc/csd and the database) from /var/lib/csd/backups replace both; restoring stops csd-app and csd-broker. App configuration backups (ZIP) from /var/lib/csd/app/backups and /var/lib/csd/updates/backups are validated and handed to csd-app, which imports them on restart; sealed secrets in them are not restored. The current state is saved first in both cases.</p>
{{if .Data}}<table><tr><th>Source</th><th>Backup</th><th>Format</th><th>Size</th><th>Created</th><th></th></tr>{{range .Data}}<tr><td>{{.Source}}</td><td>{{.Name}}</td><td>{{.Format}}</td><td>{{bytes .Size}}</td><td>{{.ModTime.UTC.Format "2006-01-02 15:04"}}</td>
<td>{{template "button" (btn $.CSRF "restore" "Restore" true "backup" .ID)}}</td></tr>{{end}}</table>{{else}}<p>No backups found.</p>{{end}}{{end}}`,

	"update": `{{define "content"}}{{with .Data}}<table><tr><th>Current</th><td>{{.Current}}</td></tr><tr><th>Previous</th><td>{{if .Previous}}{{.Previous}}{{else}}none{{end}}</td></tr>
{{if .LastUpgrade}}<tr><th>Last upgrade</th><td><pre>{{.LastUpgrade}}</pre></td></tr>{{end}}</table>
{{if .Previous}}{{template "button" (btn $.CSRF "rollback" "Roll back to previous" true)}}{{else}}<p>No previous version to roll back to.</p>{{end}}{{end}}{{end}}`,

	"network": `{{define "content"}}{{with .Data}}{{if .Pending}}<div class="msg bad">Pending change on {{.Pending.Req.Iface}} ({{.Pending.Req.Mode}} {{.Pending.Req.Address}}) is reverted at {{.Pending.Deadline.UTC.Format "15:04:05"}} UTC unless confirmed.
{{template "button" (btn $.CSRF "net-confirm" "Keep change" false)}} {{template "button" (btn $.CSRF "net-revert" "Revert now" true)}}</div>{{end}}
<h2>Interfaces</h2><pre>{{.Raw}}</pre>
<h2>Set IPv4 configuration</h2><p>Applied at runtime only (a reboot restores the persistent configuration). Reverted automatically after {{.RevertAfter}} unless confirmed.</p>
<form method="post" action="/action"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="action" value="net-apply">
<label>Interface <select name="iface">{{range .Ifaces}}<option>{{.}}</option>{{end}}</select></label>
<label>Mode <select name="mode"><option value="static">static</option><option value="dhcp">DHCP</option></select></label>
<label>Address/prefix <input name="address" placeholder="192.0.2.10/24"></label>
<label>Gateway <input name="gateway" placeholder="192.0.2.1"></label>
<button class="danger">Apply</button></form>{{end}}{{end}}`,

	"power": `{{define "content"}}{{with .Data}}<h2>Restart services</h2><p>{{range .Units}}{{template "button" (btn $.CSRF "restart" (printf "Restart %s" .) true "unit" .)}} {{end}}</p>
<h2>Recovery mode</h2>{{if .Recovery}}<p class="msg bad">{{.Recovery}}</p>{{template "button" (btn $.CSRF "clear-recovery" "Leave recovery mode" true)}}{{else}}<p>Not in recovery mode.</p>{{end}}
<h2>Power</h2><p>{{template "button" (btn $.CSRF "reboot" "Reboot" true)}} {{template "button" (btn $.CSRF "shutdown" "Shut down" true)}}</p>{{end}}{{end}}`,

	"confirm": `{{define "content"}}{{with .Data}}<p class="msg bad">{{.Warn}}</p>{{if .Keys}}<table>{{range .Keys}}<tr><th>{{.}}</th><td>{{index $.Data.Params .}}</td></tr>{{end}}</table>{{end}}
<form method="post" action="/action"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="action" value="{{.Action}}"><input type="hidden" name="confirm" value="yes">
{{range $k, $v := .Params}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}<button class="danger">Yes, {{.Title}}</button> <a href="/">Cancel</a></form>{{end}}{{end}}`,

	"result": `{{define "content"}}<p><a href="/">Back to status</a></p>{{end}}`,
}

type navItem struct{ Key, Href, Label string }

type button struct {
	CSRF, Action, Label string
	Danger              bool
	Params              map[string]string
}

func btn(csrf, action, label string, danger bool, kv ...string) button {
	b := button{CSRF: csrf, Action: action, Label: label, Danger: danger, Params: map[string]string{}}
	for i := 0; i+1 < len(kv); i += 2 {
		b.Params[kv[i]] = kv[i+1]
	}
	return b
}

func humanBytes(v any) string {
	var n float64
	switch x := v.(type) {
	case uint64:
		n = float64(x)
	case int64:
		n = float64(x)
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	i := 0
	for n >= 1024 && i < len(units)-1 {
		n /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f B", n)
	}
	return fmt.Sprintf("%.1f %s", n, units[i])
}

var funcs = template.FuncMap{
	"bytes": humanBytes,
	"btn":   btn,
	"navItems": func() []navItem {
		return []navItem{{"status", "/", "Status"}, {"logs", "/logs", "Logs"}, {"backups", "/backups", "Restore backup"},
			{"update", "/update", "Rollback"}, {"network", "/network", "Network"}, {"power", "/power", "Services & power"}}
	},
}

func parsePages() (map[string]*template.Template, error) {
	out := make(map[string]*template.Template, len(pageTmpls))
	for name, body := range pageTmpls {
		t, err := template.New(name).Funcs(funcs).Parse(baseTmpl)
		if err == nil {
			_, err = t.Parse(body)
		}
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", name, err)
		}
		out[name] = t
	}
	return out, nil
}

const css = `:root{color-scheme:light dark;--fg:#1b1f24;--bg:#fafafa;--mut:#667;--line:#d0d4da;--ok:#17703a;--bad:#b3261e;--acc:#1d4ed8}
@media (prefers-color-scheme:dark){:root{--fg:#e6e8eb;--bg:#16181c;--mut:#99a;--line:#333840;--ok:#4ade80;--bad:#f87171;--acc:#93c5fd}}
body{font:15px/1.45 system-ui,sans-serif;margin:0;color:var(--fg);background:var(--bg)}
header{display:flex;flex-wrap:wrap;gap:1rem;align-items:center;padding:.6rem 1rem;border-bottom:1px solid var(--line)}
nav a{margin-right:.8rem;color:var(--acc);text-decoration:none}nav a.on{font-weight:600;text-decoration:underline}
main{padding:0 1rem 2rem;max-width:72rem}h1{font-size:1.3rem}h2{font-size:1.05rem;margin-top:1.6rem}
table{border-collapse:collapse;width:100%;margin:.4rem 0}th,td{text-align:left;padding:.25rem .5rem;border-bottom:1px solid var(--line);vertical-align:top}
pre{background:rgba(127,127,127,.12);padding:.6rem;overflow:auto;max-height:28rem;white-space:pre-wrap;word-break:break-all}
.ok{color:var(--ok)}.bad{color:var(--bad)}.msg{padding:.5rem .7rem;border:1px solid var(--line);border-radius:4px}
.badge{font-size:.75rem;border:1px solid currentColor;border-radius:3px;padding:0 .3rem}
form.inline{display:inline}label{display:inline-block;margin:.3rem 1rem .3rem 0}input,select,button{font:inherit;padding:.2rem .4rem}
button{cursor:pointer}button.danger{border:1px solid var(--bad);color:var(--bad);background:transparent}
footer{color:var(--mut);font-size:.8rem;padding:1rem}`
