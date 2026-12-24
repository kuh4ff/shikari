package main

// Single-file session-book export (design section 1E, lane F
// 17 Dec 2026): explicit opt-in via --book-single-file, never the
// default. Chapters + URL/exchange datasets are gzip+base64
// embedded in one HTML file and opened with DecompressionStream
// (Chrome/Edge/Firefox current). The folder book stays the
// canonical artefact: raw/ + evidence/ files are NOT embedded
// (chapter links to them say so), and a static summary renders
// with JS disabled. Size cap: above singleFileCapBytes the
// export is skipped with the reason recorded in the manifest --
// never a silent half-export, never a failed bundle for an
// optional share file. The uncompressed payload is canary-scanned
// BEFORE compression, because gzip+base64 would hide a leaked
// secret from the bundle scan.

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	singleFileCapBytes  = 50 << 20 // hard cap: skip + manifest reason
	singleFileWarnBytes = 10 << 20 // banner warning inside the file
)

type singleChapter struct {
	Name string `json:"name"`
	Body string `json:"body"`
}

type singlePayload struct {
	Chapters  []singleChapter   `json:"chapters"`
	URLs      []string          `json:"urls"`
	Exchanges []json.RawMessage `json:"exchanges"`
}

var (
	singleScriptRe = regexp.MustCompile(`(?is)<script.*?</script>`)
	singleNavRe    = regexp.MustCompile(`(?is)<nav>.*?</nav>`)
)

// extractBookBody pulls the rendered chapter body out of a book
// page: nav and scripts (shard-count markers, book.js include)
// are dropped; the body was already escaped + redacted at render.
func extractBookBody(page []byte) string {
	s := string(page)
	if i := strings.Index(s, "<body>"); i >= 0 {
		s = s[i+len("<body>"):]
	}
	if i := strings.LastIndex(s, "</body>"); i >= 0 {
		s = s[:i]
	}
	s = singleNavRe.ReplaceAllString(s, "")
	s = singleScriptRe.ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}

// parseShardPayload extracts the JSON payload from a
// window.__SHIKARI_SHARD__("name",<json>); shard file.
func parseShardPayload(data []byte) (json.RawMessage, error) {
	s := strings.TrimSpace(string(data))
	i := strings.Index(s, ",")
	j := strings.LastIndex(s, ")")
	if i < 0 || j <= i {
		return nil, fmt.Errorf("malformed shard")
	}
	return json.RawMessage(s[i+1 : j]), nil
}

// buildSingleFileBook renders session-book-single.html from the
// already-built folder-book files. Returns (nil, reason, nil)
// when the size cap skips the export.
func buildSingleFileBook(m *bundleModel, files map[string][]byte, shell []byte, st bookStats) ([]byte, string, error) {
	payload := singlePayload{URLs: []string{}, Exchanges: []json.RawMessage{}}
	payload.Chapters = append(payload.Chapters, singleChapter{Name: "index.html", Body: extractBookBody(shell)})
	var chapterNames []string
	for name := range files {
		if strings.HasPrefix(name, "chapters/") && strings.HasSuffix(name, ".html") {
			chapterNames = append(chapterNames, name)
		}
	}
	sort.Strings(chapterNames)
	for _, name := range chapterNames {
		payload.Chapters = append(payload.Chapters, singleChapter{Name: name, Body: extractBookBody(files[name])})
	}
	var shardNames []string
	for name := range files {
		if strings.HasPrefix(name, "data/urls-") || strings.HasPrefix(name, "data/exchanges-") {
			shardNames = append(shardNames, name)
		}
	}
	sort.Strings(shardNames)
	for _, name := range shardNames {
		raw, err := parseShardPayload(files[name])
		if err != nil {
			return nil, "", fmt.Errorf("single-file export: %s: %w", name, err)
		}
		if strings.HasPrefix(name, "data/urls-") {
			var rows []string
			if err := json.Unmarshal(raw, &rows); err != nil {
				return nil, "", fmt.Errorf("single-file export: %s: %w", name, err)
			}
			payload.URLs = append(payload.URLs, rows...)
		} else {
			var rows []json.RawMessage
			if err := json.Unmarshal(raw, &rows); err != nil {
				return nil, "", fmt.Errorf("single-file export: %s: %w", name, err)
			}
			payload.Exchanges = append(payload.Exchanges, rows...)
		}
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	// Canary gate on the PLAINTEXT payload: compression must never
	// become a hiding place for a secret-shaped value.
	if err := scanBundleBytes("session-book-single.html (payload)", plain); err != nil {
		return nil, "", err
	}
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, "", err
	}
	if _, err := gz.Write(plain); err != nil {
		return nil, "", err
	}
	if err := gz.Close(); err != nil {
		return nil, "", err
	}
	encoded := base64.StdEncoding.EncodeToString(buf.Bytes())
	// Shell + CSS + JS overhead is small and bounded; cap on the
	// encoded payload plus a fixed allowance.
	if len(encoded)+64<<10 > singleFileCapBytes {
		return nil, fmt.Sprintf("single-file export skipped: encoded payload %d bytes exceeds cap %d; folder book is complete", len(encoded), singleFileCapBytes), nil
	}
	warn := ""
	if len(encoded) > singleFileWarnBytes {
		warn = fmt.Sprintf("<p><strong>Size warning:</strong> this single file is large (payload %d bytes encoded). The folder book opens faster and carries raw/ + evidence/ files.</p>", len(encoded))
	}
	var findings strings.Builder
	if len(m.Findings) == 0 {
		findings.WriteString("<li>None confirmed.</li>")
	}
	for _, f := range m.Findings {
		fmt.Fprintf(&findings, "<li>%s -- %s (%s, %s)</li>", esc(f.ID), esc(f.Title), esc(f.Module), esc(f.Severity))
	}
	page := fmt.Sprintf(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">%s<meta name="viewport" content="width=device-width,initial-scale=1"><title>SHIKARI Session Book (single file)</title><style>%s
#toc button{margin:.15rem}.rows td{word-break:break-all}
@media print{#toc,#searchbar,button,input{display:none}}
@media (max-width:480px){table{display:block;overflow-x:auto}}</style></head><body>
<h1>SHIKARI Session Book (single-file export)</h1>
<p>Target: <code>%s</code> | Run: %s | Generated: %s | Version: %s | book_version: %d</p>
<p>%s</p>
<p>URLs %d | exchanges %d | retained evidence %d | tool runs %d | chapters %d. Archive policy: metadata for every exchange; full evidence retained for errors, status&gt;=400 and every 100th exchange (sampled). Redaction at capture; payload canary-scanned before compression. raw/ and evidence/ files live in the folder book only -- links to them are marked, not embedded.</p>
%s
<h2>Confirmed findings</h2><ul>%s</ul>
<noscript><p>JavaScript is disabled: this static summary is all a single-file export can show without JS. Open the folder book index.html for the full chapters, or enable JS in a current Chrome/Edge/Firefox.</p></noscript>
<div id="searchbar"><input id="q" placeholder="search URLs / exchanges"><button id="qbtn">Search</button><p id="meta" aria-live="polite">loading payload...</p><table class="rows"><tbody id="rows"></tbody></table></div>
<nav id="toc"></nav>
<main id="chapter"></main>
<script>window.__SINGLE_PAYLOAD__=%q;</script>
<script>%s</script>
</body></html>`+"\n",
		bookCSP, bookCSS+advCSS,
		esc(m.Target), esc(m.RunID), esc(m.GeneratedAt.Format("2 Jan 2006 15:04 MST")), esc(m.Version), bookVersion,
		esc(m.Coverage),
		st.URLs, st.Exchanges, st.Retained, st.ToolRuns, len(payload.Chapters),
		warn, findings.String(),
		encoded, singleBookJS)
	return []byte(page), "", nil
}

// singleBookJS: DecompressionStream decode, chapter TOC, link
// rewriting to in-file chapters, substring search over URLs +
// exchanges rendered via textContent only. ?q= auto-searches and
// #chapter=<name> deep-links, so headless file:// gates can prove
// search without synthetic clicks.
const singleBookJS = `
let BOOK=null;
async function decodePayload(){
 if(typeof DecompressionStream==='undefined')throw new Error('DecompressionStream unavailable in this browser; use current Chrome/Edge/Firefox or the folder book');
 const bin=atob(window.__SINGLE_PAYLOAD__);const bytes=new Uint8Array(bin.length);
 for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);
 const stream=new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
 const reader=stream.getReader();const chunks=[];let total=0;
 for(;;){const r=await reader.read();if(r.done)break;chunks.push(r.value);total+=r.value.length;}
 const out=new Uint8Array(total);let off=0;for(const c of chunks){out.set(c,off);off+=c.length;}
 return JSON.parse(new TextDecoder().decode(out));}
function showChapter(idx){
 const ch=BOOK.chapters[idx];if(!ch)return;
 const main=document.getElementById('chapter');
 main.innerHTML=ch.body;
 for(const a of main.querySelectorAll('a[href]')){
  const href=a.getAttribute('href')||'';
  const base=href.replace(/^(\.\.\/|\.\/)+/,'');
  const target=BOOK.chapters.findIndex(c=>c.name===base||c.name.endsWith('/'+base.split('/').pop())&&base.startsWith('chapters/'));
  if(target>=0){a.href='#chapter='+encodeURIComponent(BOOK.chapters[target].name);
   a.addEventListener('click',ev=>{ev.preventDefault();showChapter(target);});}
  else{a.removeAttribute('href');a.title='in the folder book only (raw/evidence not embedded in single-file export)';
   a.textContent=a.textContent+' [folder book]';}}
 document.title='SHIKARI Session Book - '+ch.name;}
function renderRows(rows){const el=document.getElementById('rows');el.textContent='';
 for(const r of rows.slice(0,100)){const tr=document.createElement('tr');const td=document.createElement('td');
  td.textContent=r;tr.appendChild(td);el.appendChild(tr);}}
function singleSearch(){
 const q=(document.getElementById('q').value||'').toLowerCase();const t0=performance.now();
 let hits=[],total=0;
 for(const u of BOOK.urls)if(u.toLowerCase().includes(q)){total++;if(hits.length<100)hits.push(u);}
 for(const e of BOOK.exchanges){const s=JSON.stringify(e);
  if(s.toLowerCase().includes(q)){total++;if(hits.length<100)hits.push(e.id+' '+e.method+' '+e.url+' -> '+e.status);}}
 document.getElementById('meta').textContent=total+' hits in '+Math.round(performance.now()-t0)+'ms (showing '+hits.length+')';
 renderRows(hits);}
document.addEventListener('DOMContentLoaded',async()=>{
 const meta=document.getElementById('meta');
 try{BOOK=await decodePayload();}catch(err){meta.textContent='single-file payload failed: '+err.message;return;}
 const toc=document.getElementById('toc');
 BOOK.chapters.forEach((ch,i)=>{const b=document.createElement('button');b.textContent=ch.name;
  b.addEventListener('click',()=>showChapter(i));toc.appendChild(b);});
 document.getElementById('qbtn').addEventListener('click',singleSearch);
 meta.textContent='ready: '+BOOK.chapters.length+' chapters, '+BOOK.urls.length+' URLs, '+BOOK.exchanges.length+' exchanges';
 window.__SINGLE_READY__=true;
 const want=new URLSearchParams(location.search).get('q');
 let start=0;
 if(location.hash.startsWith('#chapter=')){const name=decodeURIComponent(location.hash.slice(9));
  const i=BOOK.chapters.findIndex(c=>c.name===name);if(i>=0)start=i;}
 showChapter(start);
 if(want!==null){document.getElementById('q').value=want;singleSearch();}});
`
