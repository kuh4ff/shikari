param([switch]$Once)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
try { $host.UI.RawUI.WindowTitle = 'SHIKARI - Muse observer ADVANCED v8' } catch {}
try { $host.UI.RawUI.BufferSize = New-Object System.Management.Automation.Host.Size(175,300) } catch {}
try { $host.UI.RawUI.WindowSize = New-Object System.Management.Automation.Host.Size(170,55) } catch {}
$SessionsRoot = 'D:\tools\shikari\sessions'
$BundleRoot = 'C:\Users\Lenovo\Downloads\SHIKARI'
$ObsLog = 'D:\tools\shikari-src\observer-v8.log'
$script:Ver = ''
try { $script:Ver = ((& 'D:\tools\shikari\dist\shikari.exe' version 2>&1 | Select-Object -First 1) -join ' ') } catch { $script:Ver = 'version n/a' }
function Log-Obs($msg) { try { [System.IO.File]::AppendAllText($ObsLog, ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $msg + "`r`n"), (New-Object System.Text.UTF8Encoding $false)) } catch {} }
$script:Lines = New-Object System.Collections.ArrayList
function W($t, $c) { [void]$script:Lines.Add(@([string]$t, $c)) }
function Clean($s) { if ($null -eq $s) { return '' }; $s = [string]$s; $s = $s -replace '[^\x20-\x7E]', '-'; $s = $s -replace '\s+', ' '; return $s.Trim() }
function Short($s, $n) { $s = Clean $s; if ($s.Length -gt $n) { return $s.Substring(0, $n - 3) + '...' }; return $s }
$script:TailCache = @{}
function Read-LinesShared($path) {
  # Incremental: sirf naya hissa padho, poori file har refresh nahi (CPU fix).
  if (-not (Test-Path -LiteralPath $path)) { return @() }
  try {
    $fi = New-Object System.IO.FileInfo($path)
    $len = $fi.Length
    $c = $script:TailCache[$path]
    if ($null -ne $c -and $c.Len -eq $len) { return $c.Lines }
    $offset = 0; $lines = @()
    if ($null -ne $c -and $len -gt $c.Len) { $offset = $c.Len; $lines = $c.Lines }
    $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
      [void]$fs.Seek($offset, [System.IO.SeekOrigin]::Begin)
      $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
      $text = $sr.ReadToEnd(); $sr.Dispose()
    } finally { $fs.Dispose() }
    if (-not [string]::IsNullOrEmpty($text)) {
      $new = @($text -split "`r?`n" | Where-Object { $_ -ne '' })
      # partial last line (bina newline) agle refresh me dobara: offset peeche rakho
      if (-not $text.EndsWith("`n") -and $new.Count -gt 0) {
        $partial = $new[$new.Count-1]
        if ($new.Count -gt 1) { $new = $new[0..($new.Count-2)] } else { $new = @() }
        $len = $len - [System.Text.Encoding]::UTF8.GetByteCount($partial)
      }
      $lines = @($lines) + @($new)
      if ($lines.Count -gt 20000) { $lines = $lines[($lines.Count-20000)..($lines.Count-1)] }
    }
    $script:TailCache[$path] = @{ Len = $len; Lines = $lines }
    return $lines
  } catch { return @() }
}
Log-Obs 'OBSERVER-V8 START'
do {
  try {
    $script:Lines.Clear()
    W '========================================================================' 'DarkCyan'
    W ' SHIKARI - Muse observer ADVANCED v8  (live 5s refresh, incremental, Ctrl+C band)' 'Cyan'
    W ' Har TUI click/key/screen TUI ke andar se log hota hai (char masked *). Pixels nahi dikhte.' 'DarkGray'
    W (' Time ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' | ' + (Clean $script:Ver)) 'White'
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -in @('shikari.exe','shikari-observer7.exe','go.exe') })
    if ($procs.Count -eq 0) { W ' SHIKARI/GO: abhi koi process nahi (suite/hunt band ya beech me)' 'Yellow' }
    foreach ($cp in $procs) {
      $tag = $cp.Name
      if ($cp.Name -eq 'go.exe' -and $cp.CommandLine -like '*test*') { $tag = 'SUITE (go test)' }
      elseif ($cp.Name -like 'shikari*.exe' -and $cp.SessionId -eq 1) { $tag = 'SHIKARI TUI (tera wala)' }
      elseif ($cp.Name -like 'shikari*.exe') { $tag = 'SHIKARI background' }
      $cpu = 'n/a'; $mem = 'n/a'; $st = 'n/a'
      try { $p = Get-Process -Id $cp.ProcessId -ErrorAction SilentlyContinue; if ($p) { if ($null -ne $p.CPU) { $cpu = ([int]$p.CPU).ToString() + 's' }; $mem = ([int]($p.WorkingSet64 / 1MB)).ToString(); $st = $p.StartTime.ToString('HH:mm:ss') } } catch {}
      W (' ' + $tag + ' pid=' + $cp.ProcessId + ' sess=' + $cp.SessionId + ' cpu=' + $cpu + ' memMB=' + $mem + ' start=' + $st) 'Green'
      W ('   cmd: ' + (Short $cp.CommandLine 140)) 'DarkGray'
      try {
        $kids = @(Get-CimInstance Win32_Process -Filter ('ParentProcessId=' + $cp.ProcessId) -ErrorAction SilentlyContinue)
        foreach ($k in $kids) { W ('  child: ' + $k.Name + ' pid=' + $k.ProcessId + ' ' + (Short $k.CommandLine 95)) 'Magenta' }
      } catch {}
    }
    try { $c = Get-PSDrive C; $d = Get-PSDrive D; W (' Disk C free=' + [int]($c.Free/1MB) + 'MB  D free=' + [int]($d.Free/1MB) + 'MB') 'DarkGray' } catch {}
    $sess = @(Get-ChildItem -LiteralPath $SessionsRoot -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 3)
    W '--- Sessions (taaza pehle) ---' 'Cyan'
    foreach ($s in $sess) { W ('  ' + $s.Name + '  mtime=' + $s.LastWriteTime.ToString('MM-dd HH:mm:ss')) 'White' }
    if ($sess.Count -gt 0) {
      $root = $sess[0].FullName
      if ($sess[0].Name -like '*musi.ai*') { W ' *** WARNING target GALAT musi.ai, sahi muse.ai ***' 'Red' }
      $all = @(Read-LinesShared (Join-Path $root 'events.jsonl'))
      $types = @{}
      foreach ($l in $all) { if ($l -match '"type":"([^"]+)"') { $k = $Matches[1]; if ($types.ContainsKey($k)) { $types[$k]++ } else { $types[$k] = 1 } } }
      $cnt = { param($k) if ($types.ContainsKey($k)) { [int]$types[$k] } else { 0 } }
      W (' Latest session counts: events=' + $all.Count + ' requests=' + (& $cnt 'request_sent') + ' PAYLOADS=' + (& $cnt 'payload_sent') + ' tool_done=' + (& $cnt 'tool_done') + ' hunter_done=' + (& $cnt 'hunter_done') + ' validate=' + (& $cnt 'validate_verdict')) 'White'
      foreach ($l in @($all | Select-Object -Last 5)) {
        try { $e = $l | ConvertFrom-Json; $ts = ''; try { $ts = ([datetime]$e.ts).ToString('HH:mm:ss') } catch {}; W (Short ('  ev ' + $ts + ' ' + $e.type + ' ' + $e.step + ' ' + $e.method + ' ' + $e.status + ' ' + $e.generator + ' ' + $e.url + ' ' + $e.item + ' ' + $e.detail) 168) 'Gray' } catch {}
      }
      $tr = @()
      foreach ($l in @(Read-LinesShared (Join-Path $root 'toolruns.jsonl'))) { try { $tr += ($l | ConvertFrom-Json) } catch {} }
      if ($tr.Count -gt 0) {
        $done = @($tr | Where-Object { $_.status -eq 'done' }).Count
        $deg = @($tr | Where-Object { $_.status -like 'degraded*' }).Count
        $skip = @($tr | Where-Object { $_.status -like 'skip*' }).Count
        $blocked = @($tr | Where-Object { $_.status -eq 'blocked' }).Count
        $failed = @($tr | Where-Object { $_.status -in @('failed','timeout') }).Count
        $distinct = @($tr | Select-Object -ExpandProperty tool -Unique).Count
        W (' Toolruns kul=' + $tr.Count + ' distinctTool=' + $distinct + ' done=' + $done + ' degraded=' + $deg + ' skipped=' + $skip + ' blocked=' + $blocked + ' failed/timeout=' + $failed) 'White'
        foreach ($r in @($tr | Select-Object -Last 4)) { W ('  tr ' + (Short $r.tool 24).PadRight(24) + ' ' + (Short $r.status 16).PadRight(16) + ' ' + (Short $r.reason 80)) 'Gray' }
      }
    }
    W '--- TUI interactions (ek-ek click/key, live) ---' 'Cyan'
    $tuiLog = 'D:\tools\shikari\observer\tui-events.jsonl'
    $tl = @(Read-LinesShared $tuiLog)
    if ($tl.Count -eq 0) { W '  abhi koi TUI event nahi - TUI me click/key karte hi yahan ayega' 'Yellow' }
    else {
      $kinds = @{}
      foreach ($l in $tl) { if ($l -match '"kind":"([^"]+)"') { $k=$Matches[1]; if ($kinds.ContainsKey($k)){$kinds[$k]++}else{$kinds[$k]=1} } }
      $ks = ($kinds.GetEnumerator() | Sort-Object Name | ForEach-Object { $_.Name + '=' + $_.Value }) -join ' '
      W ('  kul=' + $tl.Count + '  ' + $ks) 'White'
      $showTl = @($tl | Where-Object { $_ -notmatch '"kind":"wheel"' } | Select-Object -Last 14)
      foreach ($l in $showTl) {
        try { $e = $l | ConvertFrom-Json
          $ts=''; try{$ts=([datetime]$e.ts).ToString('HH:mm:ss')}catch{}
          $line = '  ' + $ts + ' ' + (Short $e.kind 8).PadRight(8) + ' ' + (Short $e.model 14).PadRight(14) + ' scr=' + (Short $e.screen 26)
          if ($null -ne $e.x) { $line += ' @' + $e.x + ',' + $e.y }
          if ($e.button) { $line += ' ' + $e.button }
          if ($e.hit_label) { $line += ' HIT[' + (Short $e.hit_label 30) + ']' }
          if ($e.action) { $line += ' act=' + (Short $e.action 34) }
          if ($e.key) { $line += ' key=' + $e.key }
          if ($e.to) { $line += ' -> ' + (Short $e.to 40) }
          if ($e.detail) { $line += ' ' + (Short $e.detail 30) }
          $col='Gray'; if ($e.kind -eq 'click'){$col='Green'} elseif ($e.kind -eq 'key'){$col='White'} elseif ($e.kind -eq 'screen'){$col='Magenta'}
          W (Short $line 168) $col
        } catch {}
      }
    }
    try {
      Add-Type -AssemblyName UIAutomationClient -ErrorAction SilentlyContinue
      $fg = [System.Windows.Automation.AutomationElement]::FocusedElement
      if ($fg) { W (' Focus window/control: ' + (Short $fg.Current.Name 70) + ' | class=' + (Short $fg.Current.ClassName 30) + ' pid=' + $fg.Current.ProcessId) 'DarkGray' }
    } catch {}
    $bundles = @(Get-ChildItem -LiteralPath $BundleRoot -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 3)
    W '--- Report bundles (taaza pehle) ---' 'Cyan'
    foreach ($b in $bundles) {
      $rep = Join-Path $b.FullName 'report.md'
      $has = Test-Path -LiteralPath $rep
      W ('  ' + $b.Name + '  mtime=' + $b.LastWriteTime.ToString('MM-dd HH:mm:ss') + '  report.md=' + $has) 'White'
    }
    if ($bundles.Count -gt 0) {
      $rep = Join-Path $bundles[0].FullName 'report.md'
      if (Test-Path -LiteralPath $rep) {
        $txt = ''
        $repFi = New-Object System.IO.FileInfo($rep)
        $repKey = $rep + '|' + $repFi.Length + '|' + $repFi.LastWriteTimeUtc.Ticks
        if ($script:RepCacheKey -eq $repKey) { $txt = $script:RepCacheTxt }
        else { try { $txt = [System.IO.File]::ReadAllText($rep, [System.Text.Encoding]::UTF8) } catch {}; $script:RepCacheKey = $repKey; $script:RepCacheTxt = $txt }
        foreach ($kw in @('Multiflow','Auto-approve','AI pipeline','Manual tasks','Payable','reason missing')) {
          $n = ([regex]::Matches($txt, [regex]::Escape($kw))).Count
          W ('  report check "' + $kw + '" mentions=' + $n) 'DarkGray'
        }
      }
    }
    W ' Suite chal rahi ho to observer sirf dekhta hai, kuch band/kill nahi karta.' 'Yellow'
  } catch {
    Log-Obs ('render fail: ' + $_.Exception.Message)
    W (' Observer render dikkat: ' + $_.Exception.Message) 'Red'
  }
  if (-not $Once) { Clear-Host }
  foreach ($ln in $script:Lines) { Write-Host $ln[0] -ForegroundColor $ln[1] }
  if (-not $Once) { Start-Sleep -Seconds 5 }
} while (-not $Once)
