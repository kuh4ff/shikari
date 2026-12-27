package tools

// Resumable, progress-reporting asset download (NEXT5).
//
// Before: downloadAs streamed to a temp file and deleted it on
// any error — a 300 MB asset dying at 90% restarted from zero,
// silently. Now the bytes land in
// <bundled>/.downloads/<asset>.part, a retry sends
// `Range: bytes=<have>-` and appends on HTTP 206 (a server that
// answers 200 restarts cleanly), progress lines print at every
// 25% step, and only a complete download is renamed to the temp
// file the installers extract from. Checksum verification stays
// where it already was: pinned SHA-256 (prebuilt), upstream
// checksums file (github-release), recorded pin — this layer
// never extracts or runs anything.
//
// Installs are sequential (consent loop, tools install, repair),
// so one .part per asset needs no lock; two shikari processes
// installing the same tool at once can interleave appends, and
// the checksum check then refuses the result instead of running
// it — fail-closed, named, retry resumes.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DownloadProgressOut receives download progress lines.
// SHIKARI_DOWNLOAD_PROGRESS=0 silences them (scripts that parse
// stderr). Tests point it at a buffer.
var DownloadProgressOut io.Writer = os.Stderr

func downloadProgressf(format string, args ...any) {
	if os.Getenv("SHIKARI_DOWNLOAD_PROGRESS") == "0" || DownloadProgressOut == nil {
		return
	}
	fmt.Fprintf(DownloadProgressOut, format+"\n", args...)
}

// partPathFor is the resume file for one asset download.
func partPathFor(url, assetName string) string {
	name := assetName
	if name == "" {
		sum := sha256.Sum256([]byte(url))
		name = "asset-" + hex.EncodeToString(sum[:])[:16]
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_', r == '+':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	clean := b.String()
	if len(clean) > 120 {
		clean = clean[:120]
	}
	return filepath.Join(BundledDir(), ".downloads", clean+".part")
}

func assetSuffix(assetName string) string {
	lower := strings.ToLower(assetName)
	for _, ext := range []string{".tar.gz", ".tgz", ".zip", ".gz", ".exe"} {
		if strings.HasSuffix(lower, ext) {
			return ext
		}
	}
	return ""
}

// progressWriter counts bytes and prints a line at each 25%
// step (or each 10 MB when the total is unknown).
type progressWriter struct {
	asset   string
	done    int64 // includes resumed offset
	total   int64 // 0 = unknown
	lastPct int
	lastMB  int64
}

func (w *progressWriter) Write(p []byte) (int, error) {
	w.done += int64(len(p))
	if w.total > 0 {
		pct := int(w.done * 100 / w.total)
		if pct >= w.lastPct+25 && pct < 100 {
			w.lastPct = pct - pct%25
			downloadProgressf("download %s: %d%% (%s of %s)", w.asset, pct,
				HumanBytes(w.done), HumanBytes(w.total))
		}
	} else if mb := w.done >> 20; mb >= w.lastMB+10 {
		w.lastMB = mb
		downloadProgressf("download %s: %s so far (total unknown)", w.asset, HumanBytes(w.done))
	}
	return len(p), nil
}

// downloadResumable is downloadResumableOnce plus bounded
// transient retry (NEXT20): a network reset / 5xx / timeout
// mid-asset used to fail the whole tool install even though the
// .part resume makes a retry seconds later cheap and safe.
// Disk-full and deterministic failures (HTTP 4xx other than
// 429) return immediately, named. Context cancellation stops
// the loop between attempts.
func downloadResumable(ctx context.Context, url, assetName string) (string, error) {
	var err error
	for attempt := 1; attempt <= downloadMaxAttempts; attempt++ {
		var tmp string
		tmp, err = downloadResumableOnce(ctx, url, assetName)
		if err == nil {
			return tmp, nil
		}
		if attempt == downloadMaxAttempts || !IsTransientInstallError(err) || ctx.Err() != nil {
			return "", err
		}
		wait := installRetryBackoff[attempt-1]
		downloadProgressf("download %s: attempt %d failed transiently, retrying in %s (resumes from .part)",
			assetName, attempt, wait)
		select {
		case <-ctx.Done():
			return "", err
		case <-time.After(wait):
		}
	}
	return "", err
}

// downloadResumableOnce fetches url into the .part file (resuming
// when possible) and returns a temp file holding the complete
// bytes, suffix preserved for extract dispatch. On failure the
// .part stays for the next attempt and the error says so.
func downloadResumableOnce(ctx context.Context, url, assetName string) (string, error) {
	part := partPathFor(url, assetName)
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		return "", err
	}
	var offset int64
	if st, err := os.Stat(part); err == nil {
		offset = st.Size()
	}
	label := assetName
	if label == "" {
		label = filepath.Base(part)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "shikari-tools/1.0")
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	client, cerr := downloadHTTPClient(0)
	if cerr != nil {
		return "", fmt.Errorf("download %s failed: %w (partial kept at %s; retry resumes)", url, cerr, part)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s failed: %s (partial kept at %s; retry resumes)", url, RedactProxySecrets(err.Error()), part)
	}
	defer resp.Body.Close()
	resumed := false
	switch {
	case resp.StatusCode == http.StatusPartialContent && offset > 0:
		resumed = true
	case resp.StatusCode == http.StatusOK:
		offset = 0 // server ignored Range (or fresh): restart clean
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset > 0:
		// .part already holds the whole asset (killed between
		// download-complete and rename). Finalize it; the
		// caller's checksum check is the truth gate.
		downloadProgressf("download %s: already complete (%s, resuming finalize)", label, HumanBytes(offset))
		return finalizePart(part, assetName)
	default:
		hint := ""
		if resp.StatusCode == http.StatusProxyAuthRequired {
			hint = " - proxy authentication required: the proxy named by HTTP(S)_PROXY/ALL_PROXY rejected the credentials in that env value (credentials withheld); fix the proxy env user:pass or unset it for a direct connection, then retry"
		}
		return "", fmt.Errorf("download %s: HTTP %d%s (partial kept at %s; retry resumes)", url, resp.StatusCode, hint, part)
	}
	total := int64(0)
	if resp.ContentLength > 0 {
		total = offset + resp.ContentLength
	}
	if cr := resp.Header.Get("Content-Range"); cr != "" {
		if i := strings.LastIndex(cr, "/"); i >= 0 {
			if n, perr := strconv.ParseInt(strings.TrimSpace(cr[i+1:]), 10, 64); perr == nil && n > 0 {
				total = n
			}
		}
	}
	flags := os.O_CREATE | os.O_WRONLY
	if resumed {
		flags |= os.O_APPEND
		downloadProgressf("download %s: resuming at %s of %s", label, HumanBytes(offset), HumanBytes(total))
	} else {
		flags |= os.O_TRUNC
		if total > 0 {
			downloadProgressf("download %s: %s", label, HumanBytes(total))
		}
	}
	f, err := os.OpenFile(part, flags, 0o644)
	if err != nil {
		return "", err
	}
	pw := &progressWriter{asset: label, done: offset, total: total}
	_, copyErr := io.Copy(io.MultiWriter(f, pw), resp.Body)
	closeErr := f.Close()
	if copyErr != nil {
		return "", fmt.Errorf("download %s failed: %w (partial %s kept at %s; retry resumes from there)",
			url, copyErr, HumanBytes(pw.done), part)
	}
	if closeErr != nil {
		return "", closeErr
	}
	if total > 0 && pw.done != total {
		return "", fmt.Errorf("download %s incomplete: %s of %s (partial kept at %s; retry resumes)",
			url, HumanBytes(pw.done), HumanBytes(total), part)
	}
	downloadProgressf("download %s: complete (%s)", label, HumanBytes(pw.done))
	return finalizePart(part, assetName)
}

// finalizePart renames a complete .part to the temp-file shape
// installers expect (suffix preserved, caller removes it).
func finalizePart(part, assetName string) (string, error) {
	tmp, err := os.CreateTemp(BundledDir(), "shikari-tool-*"+assetSuffix(assetName))
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(name)
	if err := os.Rename(part, name); err != nil {
		return "", fmt.Errorf("download finalize %s: %w", part, err)
	}
	return name, nil
}
