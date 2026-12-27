# SHIKARI installer for Windows - per-user, no admin.
# Downloads the release archive + checksums.txt, verifies SHA-256
# BEFORE extracting, installs to %LOCALAPPDATA%\Programs\shikari and
# puts that folder FIRST on your permanent user PATH (deduped), so
# bare `shikari` works in every new terminal. The current session
# PATH is updated too, so `shikari` also works right away when this
# script is run with: irm <url>/install.ps1 | iex
# Uninstall (config/data kept): .\install.ps1 -Uninstall
param([switch]$Uninstall)
$ErrorActionPreference='Stop'
$Dest=Join-Path $env:LOCALAPPDATA 'Programs\shikari'

function Get-PathParts([string]$PathValue,[string]$Exclude) {
  if(-not $PathValue){ return @() }
  return @($PathValue -split ';' | Where-Object {
    $_ -and ($_.TrimEnd('\') -ine $Exclude.TrimEnd('\'))
  })
}

if($Uninstall){
  $Parts=Get-PathParts ([Environment]::GetEnvironmentVariable('Path','User')) $Dest
  [Environment]::SetEnvironmentVariable('Path',($Parts -join ';'),'User')
  $env:Path=(Get-PathParts $env:Path $Dest) -join ';'
  if(Test-Path "$Dest\shikari.exe"){ Remove-Item "$Dest\shikari.exe" -Force }
  Write-Host "removed $Dest\shikari.exe and its user PATH entry (config/data kept)"
  return
}

# NEXT32 parity with install.sh: resolve latest, validate strict
# X.Y.Z, fail fast with a named error - never build a download
# URL from an unvalidated version string.
$Version=if($env:SHIKARI_VERSION){$env:SHIKARI_VERSION.Trim() -replace '^v',''}else{'latest'}
if($Version -eq 'latest'){
  try {
    $Resp=Invoke-WebRequest 'https://github.com/kuh4ff/shikari/releases/latest' -MaximumRedirection 0 -ErrorAction Stop
    $Location=[string]$Resp.Headers.Location
  } catch {
    $Location=''
    if($_.Exception.Response -and $_.Exception.Response.Headers.Location){ $Location=[string]$_.Exception.Response.Headers.Location }
    if(-not $Location){ throw "could not resolve latest SHIKARI version from https://github.com/kuh4ff/shikari/releases/latest (network/proxy? or pin SHIKARI_VERSION=X.Y.Z)" }
  }
  if($Location -match '/v([0-9]+\.[0-9]+\.[0-9]+)$'){ $Version=$Matches[1] }
  else { throw 'latest-version resolve returned an unexpected redirect (no vX.Y.Z tag at the end) - refusing to build a download URL from it; pin SHIKARI_VERSION=X.Y.Z to bypass' }
}
if($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$'){
  throw 'SHIKARI_VERSION must be X.Y.Z or latest (got an invalid version string) - refusing to build a download URL from it'
}
$Base="https://github.com/kuh4ff/shikari/releases/download/v$Version"
$Archive="shikari_${Version}_windows_amd64.zip"
$Tmp=Join-Path $env:TEMP "shikari-install"; New-Item -ItemType Directory -Force $Tmp|Out-Null
Write-Host "downloading $Archive (v$Version)"
Invoke-WebRequest "$Base/$Archive" -OutFile "$Tmp\$Archive"
Invoke-WebRequest "$Base/checksums.txt" -OutFile "$Tmp\checksums.txt"
$Line=Get-Content "$Tmp\checksums.txt"|Where-Object{$_ -match [regex]::Escape($Archive)}|Select-Object -First 1
if(-not $Line){throw "no checksum entry for $Archive - refusing to install"}
$Expected=($Line -split '\s+')[0].ToLower()
$Actual=(Get-FileHash "$Tmp\$Archive" -Algorithm SHA256).Hash.ToLower()
if($Actual -ne $Expected){throw 'CHECKSUM MISMATCH - refusing to install'}
Write-Host 'checksum OK'
New-Item -ItemType Directory -Force $Dest|Out-Null
Expand-Archive "$Tmp\$Archive" -DestinationPath $Dest -Force

# Permanent user PATH: Dest first, duplicates (any case, trailing
# backslash) removed, every other entry kept in its original order.
$UserParts=Get-PathParts ([Environment]::GetEnvironmentVariable('Path','User')) $Dest
$NewUserPath=(@($Dest)+@($UserParts)) -join ';'
[Environment]::SetEnvironmentVariable('Path',$NewUserPath,'User')

# Current session PATH: same dedup + Dest first, so `shikari` runs
# immediately in this terminal (irm | iex) without reopening it.
$SessionParts=Get-PathParts $env:Path $Dest
$env:Path=(@($Dest)+@($SessionParts)) -join ';'

Write-Host "installed $Dest\shikari.exe"
Write-Host "user PATH updated: $Dest is first (permanent, deduped) - bare 'shikari' works in new terminals"
& "$Dest\shikari.exe" version
Write-Host 'next: shikari   (first run asks before downloading any tools)'
Write-Host 'core tools (prebuilt, no Go needed): shikari tools install subfinder httpx katana nuclei ffuf interactsh-client'
