package main

// Self-contained HTML for the report bundle. Design tokens,
// severity palette (colour + shape + label), sticky TOC,
// search/filter JS contract and print CSS are ported from
// wave4-report-design/index-prototype.html. All target-derived
// strings go through html/template auto-escaping; locations are
// <code> text, never hrefs built from target data. Zero external
// references: inline CSS/JS only, system font stack.

const bundleHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>SHIKARI Security Report — {{.Target}}</title>
<style>
:root{--bg:#f4f6f9;--surface:#ffffff;--surface-2:#eef2f7;--surface-3:#e3eaf2;--text:#17202b;--muted:#3f5064;--faint:#52667c;--border:#c3cfdc;--border-strong:#8fa3ba;--accent:#0b4f9c;--accent-hover:#083d7a;--on-accent:#ffffff;--focus:#0b4f9c;--code-bg:#101927;--code-text:#e6eef7;--radius:10px;--radius-s:6px;--shadow:0 1px 2px rgba(23,32,43,.06),0 4px 16px rgba(23,32,43,.06)}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#0d131c;--surface:#161f2c;--surface-2:#1c2838;--surface-3:#243349;--text:#e9eff6;--muted:#b9c7d8;--faint:#a3b5c9;--border:#33465e;--border-strong:#526b88;--accent:#8ac2ff;--on-accent:#0a1c33;--focus:#8ac2ff;--code-bg:#0a0f16;--shadow:none}}
:root[data-theme="dark"]{--bg:#0d131c;--surface:#161f2c;--surface-2:#1c2838;--surface-3:#243349;--text:#e9eff6;--muted:#b9c7d8;--faint:#a3b5c9;--border:#33465e;--border-strong:#526b88;--accent:#8ac2ff;--on-accent:#0a1c33;--focus:#8ac2ff;--code-bg:#0a0f16;--shadow:none}
*{box-sizing:border-box}html{scroll-behavior:smooth}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{transition:none!important;animation:none!important}}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"Noto Sans",sans-serif}
code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
a{color:var(--accent)}:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
.skip{position:absolute;left:-9999px}.skip:focus{left:1rem;top:1rem;background:var(--surface);padding:.5rem 1rem;z-index:9}
.layout{display:grid;grid-template-columns:264px minmax(0,880px);gap:2rem;max-width:1220px;margin:0 auto;padding:1.5rem}
nav.toc{position:sticky;top:1.5rem;align-self:start;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:1rem;box-shadow:var(--shadow)}
nav.toc h2{font-size:.85rem;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin:.2rem 0 .6rem}
nav.toc ul{list-style:none;margin:0;padding:0}nav.toc li{margin:.25rem 0}nav.toc a{text-decoration:none}
main{min-width:0}.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow);padding:1.6rem 1.8rem;margin-bottom:1.4rem}
.eyebrow{text-transform:uppercase;letter-spacing:.08em;font-size:.8rem;color:var(--accent);font-weight:700}
h1{font-size:2rem;line-height:1.2;margin:.3rem 0}h2{font-size:1.45rem;margin:.2rem 0 1rem}h3{font-size:1.12rem}
.lede{max-width:65ch}.muted{color:var(--muted)}.small{font-size:.88rem}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:.8rem;margin:1rem 0}
.tile{background:var(--surface-2);border:1px solid var(--border);border-top:4px solid var(--border-strong);border-radius:var(--radius-s);padding:.8rem}
.tile .n{font-size:1.9rem;font-weight:800;font-variant-numeric:tabular-nums;line-height:1.1}
.tile.critical{border-top-color:#b42318}.tile.high{border-top-color:#c2570a}.tile.medium{border-top-color:#9a7b00}.tile.low{border-top-color:#2f66b3}.tile.info{border-top-color:#5b7189}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{border-bottom:1px solid var(--border);padding:.5rem .6rem;text-align:left;vertical-align:top}
th{color:var(--muted);font-size:.85rem;text-transform:uppercase;letter-spacing:.05em}
.table-wrap{overflow-x:auto}
.pill{display:inline-block;padding:.1rem .6rem;border-radius:999px;border:1px solid;font-weight:700;font-size:.85rem;white-space:nowrap}
.pill.critical{background:#fde8e8;color:#7a0c0c;border-color:#b42318}.pill.high{background:#ffefe0;color:#7a2e00;border-color:#c2570a}
.pill.medium{background:#fff6c9;color:#574100;border-color:#9a7b00}.pill.low{background:#e3edff;color:#123f7b;border-color:#2f66b3}
.pill.info{background:#e8edf2;color:#2e3d4f;border-color:#5b7189}
.finding{border-left:6px solid var(--border-strong)}
.finding.critical{border-left-color:#b42318}.finding.high{border-left-color:#c2570a}.finding.medium{border-left-color:#9a7b00}
.finding.low{border-left-color:#2f66b3}.finding.info{border-left-color:#5b7189}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:.6rem;background:var(--surface-2);border:1px solid var(--border);border-radius:var(--radius-s);padding:.8rem;margin:.8rem 0}
.meta dt{font-size:.78rem;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)} .meta dd{margin:0;word-break:break-all}
details{margin:.8rem 0}summary{cursor:pointer;font-weight:700;min-height:40px}
pre{background:var(--code-bg);color:var(--code-text);padding:1rem;border-radius:var(--radius-s);overflow-x:auto;white-space:pre-wrap;word-break:break-word}
.controls{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin:1rem 0}
button,input[type="search"]{font:inherit;min-height:44px;border:1px solid var(--border-strong);border-radius:var(--radius-s);background:var(--surface);color:var(--text);padding:.45rem .9rem}
button[aria-pressed="true"]{background:var(--accent);color:var(--on-accent);border-color:var(--accent)}
.ai{border:1px dashed var(--accent);border-radius:var(--radius-s);padding:1rem;background:var(--surface-2)}
footer{color:var(--muted);font-size:.88rem;padding:1rem 0 2rem}
@media (max-width:1020px){.layout{grid-template-columns:1fr}nav.toc{position:static}}
@media (max-width:560px){body{font-size:15.5px}.card{padding:1.1rem}h1{font-size:1.6rem}}
@media print{@page{size:A4;margin:18mm 16mm 20mm}nav.toc,.controls,.skip{display:none!important}body{background:#fff;color:#000;font-size:11pt}.layout{display:block;padding:0}.card{box-shadow:none;border-color:#999;break-inside:avoid}thead{display:table-header-group}pre{white-space:pre-wrap}}
</style>
</head>
<body>
<a class="skip" href="#main">Skip to report</a>
<div class="layout">
<nav class="toc" aria-label="Contents">
<h2>Contents</h2>
<ul>
<li><a href="#exec">1 Executive summary</a></li>
<li><a href="#scope">2 Scope &amp; methodology</a></li>
<li><a href="#summary">3 Findings summary</a></li>
<li><a href="#findings">4 Detailed findings</a></li>
<li><a href="#candidates">5 Candidates</a></li>
<li><a href="#scorecard">6 Hunter scorecard</a></li>
<li><a href="#roadmap">7 Remediation roadmap</a></li>
<li><a href="#appendix">Appendix A</a></li>
</ul>
<div class="controls">
<button type="button" id="themeBtn" aria-pressed="false">Dark mode</button>
<button type="button" id="expandBtn">Expand evidence</button>
<button type="button" id="printBtn">Print</button>
</div>
</nav>
<main id="main">
<section class="card">
<p class="eyebrow">SHIKARI security report</p>
<h1>{{.Target}}</h1>
<p class="lede">{{.Narrative}}</p>
<dl class="meta">
<div><dt>Run</dt><dd class="mono">{{.RunID}}</dd></div>
<div><dt>Generated</dt><dd>{{.Generated}}</dd></div>
<div><dt>SHIKARI</dt><dd>{{.Version}}</dd></div>
<div><dt>Coverage</dt><dd>{{.Coverage}}</dd></div>
<div><dt>AI</dt><dd>{{if .AIEnabled}}ON{{if .AIModel}} — {{.AIModel}}{{end}}{{else}}OFF (deterministic){{end}}</dd></div>
<div><dt>Classification</dt><dd>Authorised-scope testing record</dd></div>
</dl>
</section>

<section class="card" id="exec">
<h2>1 Executive summary</h2>
<div class="tiles">
<div class="tile critical"><div class="n">{{index .Sev "Critical"}}</div><div>▲ Critical</div></div>
<div class="tile high"><div class="n">{{index .Sev "High"}}</div><div>◆ High</div></div>
<div class="tile medium"><div class="n">{{index .Sev "Medium"}}</div><div>● Medium</div></div>
<div class="tile low"><div class="n">{{index .Sev "Low"}}</div><div>■ Low</div></div>
<div class="tile info"><div class="n">{{index .Sev "Info"}}</div><div>ℹ Info</div></div>
<div class="tile"><div class="n">{{len .Candidates}}</div><div>Candidates</div></div>
</div>
{{if .AINarrative}}<div class="ai"><p><strong>AI-assisted summary — verify against findings below.</strong></p><p class="muted small">{{.AINote}}</p><pre>{{.AINarrative}}</pre></div>
{{else}}<p class="muted">{{.AINote}}</p>{{end}}
</section>

<section class="card" id="scope">
<h2>2 Scope &amp; methodology</h2>
<p>Testing stayed inside the authorised scope for <code>{{.Target}}</code>. Hunters produced candidates; validation confirmed or rejected them; only confirmed distinct findings are claimed. Severity is deterministic from validated evidence, never set by AI. Authenticated checks use the operator's own test accounts only; no real-user data was accessed. Exploitation beyond detection probes is approve-gated.</p>
</section>

<section class="card" id="summary">
<h2>3 Findings summary</h2>
<div class="controls" role="group" aria-label="Filter findings">
<label for="q">Search</label><input type="search" id="q" placeholder="ID, title, CWE, location">
<button type="button" class="chip" data-sev="all" aria-pressed="true">All</button>
<button type="button" class="chip" data-sev="critical" aria-pressed="false">▲ Critical</button>
<button type="button" class="chip" data-sev="high" aria-pressed="false">◆ High</button>
<button type="button" class="chip" data-sev="medium" aria-pressed="false">● Medium</button>
<button type="button" class="chip" data-sev="low" aria-pressed="false">■ Low</button>
<button type="button" class="chip" data-sev="info" aria-pressed="false">ℹ Info</button>
<span id="filterStatus" aria-live="polite"></span>
</div>
{{if .Findings}}<div class="table-wrap"><table>
<caption class="muted">Confirmed distinct findings, severity order</caption>
<thead><tr><th scope="col">ID</th><th scope="col">Finding</th><th scope="col">Severity</th><th scope="col">Confidence</th><th scope="col">Location</th><th scope="col">CWE</th></tr></thead>
<tbody>
{{range .Findings}}<tr data-severity="{{sevClass .Severity}}" data-search="{{.ID}} {{.Title}} {{.CWE}} {{.URL}} confirmed"><td class="mono"><a href="#f-{{.ID}}">{{.ID}}</a></td><td>{{.Title}}</td><td><span class="pill {{sevClass .Severity}}">{{shape .Severity}} {{.Severity}}</span></td><td>{{.Confidence}}</td><td><code>{{.URL}}</code></td><td>{{.CWE}}</td></tr>
{{end}}</tbody></table></div>
{{else}}<p>No confirmed findings in this run.</p>{{end}}
<p id="noResults" hidden>No findings match the current filter.</p>
</section>

<section id="findings">
{{range .Findings}}<article class="card finding {{sevClass .Severity}}" id="f-{{.ID}}" data-status="confirmed" data-severity="{{sevClass .Severity}}" data-search="{{.ID}} {{.Title}} {{.CWE}} {{.URL}} confirmed">
<p><span class="pill {{sevClass .Severity}}">{{shape .Severity}} {{.Severity}}</span> <span class="muted">Confidence {{.Confidence}} · confirmed · {{.Module}}</span></p>
<h3>{{.ID}} — {{.Title}}</h3>
<dl class="meta">
<div><dt>Location</dt><dd><code>{{.URL}}</code></dd></div>
<div><dt>CWE / OWASP</dt><dd>{{.CWE}} {{.OWASP}}</dd></div>
<div><dt>Fingerprint</dt><dd class="mono">{{.Fingerprint}}</dd></div>
</dl>
{{if .Signals}}<h4>Signals</h4><ul>{{range .Signals}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
{{if .Param}}<p>Param/context: <code>{{.Param}}</code> {{.Context}} {{if .Rung}}| rung {{.Rung}}{{end}} {{if .Control}}| control {{.Control}}{{end}}</p>{{end}}
{{if .Proof}}<h4>Evidence (redacted)</h4><details><summary>Show evidence</summary><pre>{{.Proof}}</pre></details>{{end}}
<h4>Reproduction</h4>
<p>Send the request described in the evidence to the location above with your own test accounts; the confirmed effect is the one named in the evidence. Re-run <code>shikari validate</code> to re-confirm before filing.</p>
<h4>Remediation</h4>
<p>{{remediation .}}</p>
</article>
{{end}}
</section>

<section class="card" id="candidates">
<h2>5 Unconfirmed candidates (not findings)</h2>
{{if .Candidates}}<div class="table-wrap"><table>
<thead><tr><th scope="col">ID</th><th scope="col">Candidate</th><th scope="col">Severity</th><th scope="col">Module</th><th scope="col">Location</th></tr></thead>
<tbody>{{range .Candidates}}<tr><td class="mono">{{.ID}}</td><td>{{.Title}}</td><td><span class="pill {{sevClass .Severity}}">{{shape .Severity}} {{.Severity}}</span></td><td>{{.Module}}</td><td><code>{{.URL}}</code></td></tr>
{{end}}</tbody></table></div>
<p class="muted">Candidates must pass validation before anything is filed.</p>
{{else}}<p>No unconfirmed candidates remain.</p>{{end}}
</section>

<section class="card" id="needs-review">
<h2>5b Needs review (parked by validation)</h2>
{{if .NeedsReview}}<div class="table-wrap"><table>
<thead><tr><th scope="col">ID</th><th scope="col">Row</th><th scope="col">Severity</th><th scope="col">Module</th><th scope="col">Location</th><th scope="col">Reason</th></tr></thead>
<tbody>{{range .NeedsReview}}<tr><td class="mono">{{.ID}}</td><td>{{.Title}}</td><td><span class="pill {{sevClass .Severity}}">{{shape .Severity}} {{.Severity}}</span></td><td>{{.Module}}</td><td><code>{{.URL}}</code></td><td>{{.Reason}}</td></tr>
{{end}}</tbody></table></div>
{{else}}<p>No needs-review rows.</p>{{end}}
<p class="muted">Full drill-down (all tools/hunters/endpoints/exchanges) is in the session-book index; this page is the --no-session-book view.</p>
</section>

<section class="card" id="scorecard">
<h2>6 Hunter scorecard</h2>
<div class="table-wrap"><table>
<thead><tr><th scope="col">Hunter</th><th scope="col">Status</th><th scope="col">Cand.</th><th scope="col">Conf.</th><th scope="col">Rej.</th><th scope="col">Evaluation</th></tr></thead>
<tbody>{{range .Scorecard}}<tr><td class="mono">{{.Module}}</td><td>{{.Status}}</td><td>{{.Candidates}}</td><td>{{.Confirmed}}</td><td>{{.Rejected}}</td><td>{{.Evaluation}}{{if .Reason}}<br><span class="muted">Reason: {{.Reason}}</span>{{end}}{{if .Fix}}<br><span class="muted">Fix: {{.Fix}}</span>{{end}}</td></tr>
{{end}}</tbody></table></div>
</section>

<section class="card" id="roadmap">
<h2>7 Remediation roadmap</h2>
{{if .Findings}}<ol>{{range .Findings}}<li><strong>{{.ID}}</strong> ({{.Severity}}): {{remediation .}} <em>Verify:</em> re-run <code>shikari validate</code> after the fix.</li>{{end}}</ol>
{{else}}<p>No remediation owed from this run. Keep scorecard coverage gaps on the retest list.</p>{{end}}
</section>

<section class="card" id="appendix">
<h2>Appendix A — verification</h2>
<p>Counts agree across this HTML, main-report.pdf, findings.json and findings.sarif (asserted at generation). Verify hashes with manifest.json / SHA256SUMS. Evidence was redacted before rendering and canary-scanned; OAST collaborator URLs are reduced to host only. Regenerate with <code>shikari report --dir &lt;run-dir&gt;</code>.</p>
</section>
<footer>SHIKARI {{.Version}} · run {{.RunID}} · {{.Generated}} · authorised scope only</footer>
</main>
</div>
<script>
(function(){
var root=document.documentElement;
var themeBtn=document.getElementById('themeBtn');
themeBtn.addEventListener('click',function(){
  var dark=root.getAttribute('data-theme')==='dark';
  root.setAttribute('data-theme',dark?'light':'dark');
  themeBtn.setAttribute('aria-pressed',String(!dark));
});
var expanded=false;
document.getElementById('expandBtn').addEventListener('click',function(){
  expanded=!expanded;
  document.querySelectorAll('details').forEach(function(d){d.open=expanded;});
  this.textContent=expanded?'Collapse evidence':'Expand evidence';
});
document.getElementById('printBtn').addEventListener('click',function(){window.print();});
var prior=[];
window.addEventListener('beforeprint',function(){
  prior=[];document.querySelectorAll('details').forEach(function(d){prior.push(d.open);d.open=true;});
});
window.addEventListener('afterprint',function(){
  document.querySelectorAll('details').forEach(function(d,i){d.open=!!prior[i];});
});
var sev='all',q=document.getElementById('q'),status=document.getElementById('filterStatus'),noRes=document.getElementById('noResults');
function apply(){
  var needle=(q.value||'').toLowerCase(),shown=0,total=0;
  document.querySelectorAll('[data-severity]').forEach(function(el){
    total++;
    var ok=(sev==='all'||el.getAttribute('data-severity')===sev)&&
      (needle===''||(el.getAttribute('data-search')||'').toLowerCase().indexOf(needle)>=0);
    el.style.display=ok?'':'none';
    if(ok&&el.tagName==='ARTICLE')shown++;
  });
  status.textContent=shown+' finding(s) shown';
  noRes.hidden=shown!==0;
}
document.querySelectorAll('.chip').forEach(function(chip){
  chip.addEventListener('click',function(){
    sev=chip.getAttribute('data-sev');
    document.querySelectorAll('.chip').forEach(function(c){c.setAttribute('aria-pressed',String(c===chip));});
    apply();
  });
});
q.addEventListener('input',apply);
apply();
})();
</script>
</body>
</html>
`
