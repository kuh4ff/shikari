package detect

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"shikari/core"
)

// blind.go — boolean-blind, time-based and error-based SQLi
// confirmation (DESIGN.md §6.3, blind.go). Every verdict here is
// a DIFFERENTIAL verdict: baseline vs mutant, never a single
// response. A single slow response, a single reflection, or a
// single error signature never confirms anything on its own —
// confirm.go still needs a second independent signal.

// BooleanPair is one context-matched true/false condition pair.
// The pairs come from the boolean-blind literature, matched to
// the injection context — a generic payload is not fired at
// every point. Numeric context: the parameter is an unquoted
// number. String context: the parameter sits inside quotes.
// LIKE context: a search-style point is a LIKE '%<input>%'
// context, where the equality pairs cannot fire (the trailing %
// lands inside the comparison). CASE context: an ORDER BY point,
// where the condition selects the sort key.
type BooleanPair struct {
	Context string // "numeric" | "string" | "like" | "case-order-by"
	True    string
	False   string
}

// BooleanPairs returns the context-matched true/false pairs, in
// the order the driver tries them (cheap, most common first).
func BooleanPairs() []BooleanPair {
	return []BooleanPair{
		{Context: "numeric", True: "1 AND 1=1", False: "1 AND 1=2"},
		{Context: "string", True: "' AND '1'='1", False: "' AND '1'='2"},
		{Context: "like", True: "' AND '1'='1' AND '%'='", False: "' AND '1'='2' AND '%'='"},
		{Context: "case-order-by", True: "1 ORDER BY CASE WHEN (1=1) THEN id ELSE total END", False: "1 ORDER BY CASE WHEN (1=2) THEN id ELSE total END"},
	}
}

// BooleanVerdict judges one boolean-blind pair plus its repeat
// run. Verdict "candidate" requires ALL of: the true-response
// matches the baseline, the false-response differs from the
// baseline, AND the pair repeats identically on a second run
// (repeatability is the confirmation). A nil response on any leg
// is "none" with the reason — a missing leg is never a hit.
// The repeat legs may be nil only when the caller did not run a
// repeat; in that case the verdict is "none" ("repeat not run"),
// never a candidate.
func BooleanVerdict(baseline, trueResp, falseResp, trueRepeat, falseRepeat *core.Result) (verdict, reason string) {
	if baseline == nil || trueResp == nil || falseResp == nil {
		return "none", "boolean-blind: missing baseline/true/false leg — no verdict"
	}
	if trueRepeat == nil || falseRepeat == nil {
		return "none", "boolean-blind: repeat run not supplied — a pair must repeat identically before it is a candidate"
	}
	trueCmp := Compare(trueResp, baseline)
	falseCmp := Compare(falseResp, baseline)
	if trueCmp.Verdict != "same" {
		return "none", fmt.Sprintf("boolean-blind: true-response differs from baseline (similarity %.2f) — not a plain injection point", trueCmp.Similarity)
	}
	if falseCmp.Verdict != "differs" {
		return "none", "boolean-blind: false-response matches baseline — the condition is not evaluated"
	}
	trueRep := Compare(trueRepeat, baseline)
	falseRep := Compare(falseRepeat, baseline)
	if trueRep.Verdict != "same" || falseRep.Verdict != "differs" {
		return "none", "boolean-blind: repeat run did not reproduce the pair identically — not confirmed"
	}
	return "candidate", fmt.Sprintf("boolean-blind: true matches baseline (similarity %.2f), false differs (%s), repeat identical",
		trueCmp.Similarity, strings.Join(falseCmp.DifferingWords, ","))
}

// TimingMinSamples is the minimum sample count per side (DESIGN
// §6.3.2, Q-R4-2). A timing verdict from fewer samples is
// refused with an error, never a candidate.
const TimingMinSamples = 5

// TimingMedianRatio is the mutant/baseline median ratio a timing
// verdict requires (DESIGN §6.3.2, default 3x).
const TimingMedianRatio = 3.0

// TimingMinAbsolute is the absolute mutant-median floor a timing
// verdict requires (DESIGN §6.3.2, default 2s).
const TimingMinAbsolute = 2 * time.Second

// TimingStats records a time-based verdict with ALL samples, so
// the user can re-judge it (DESIGN §6.3.2: every timing verdict
// records all ten samples).
type TimingStats struct {
	Baseline       []time.Duration
	Control        []time.Duration // benign same-shape control (SLEEP(0)); wiring gap 1
	Mutant         []time.Duration
	BaselineMedian time.Duration
	ControlMedian  time.Duration
	MutantMedian   time.Duration
	BaselineQ1     time.Duration
	BaselineQ3     time.Duration
	MutantQ1       time.Duration
	MutantQ3       time.Duration
}

// medianOf returns the median of a sorted slice. Even counts
// average the two middle values.
func medianOf(sorted []time.Duration) time.Duration {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

// quartiles returns (Q1, median, Q3) by Tukey hinges: Q1 is the
// median of the lower half, Q3 the median of the upper half (the
// median element itself is excluded from both halves for odd n).
func quartiles(sorted []time.Duration) (q1, med, q3 time.Duration) {
	n := len(sorted)
	med = medianOf(sorted)
	if n < 2 {
		return med, med, med
	}
	var lower, upper []time.Duration
	if n%2 == 1 {
		lower, upper = sorted[:n/2], sorted[n/2+1:]
	} else {
		lower, upper = sorted[:n/2], sorted[n/2:]
	}
	return medianOf(lower), med, medianOf(upper)
}

// TimingVerdict judges multi-sample timing. It returns an error
// — never a candidate — when either side has fewer than
// TimingMinSamples samples: single-sample timing is never a
// verdict (DESIGN §6.3, §6.6). Otherwise the verdict is
// "candidate" only when ALL of: mutant median >=
// TimingMedianRatio x baseline median, mutant median >=
// TimingMinAbsolute, and the interquartile ranges do not overlap
// (mutant Q1 > baseline Q3). Network jitter routinely produces
// 2x single-sample swings; five samples each side, median +
// IQR, is the minimum that separates a real SLEEP(5) from
// jitter without turning the test into a load test (§6.3.2).
func TimingVerdict(baseline, mutant []time.Duration) (*TimingStats, string, error) {
	if len(baseline) < TimingMinSamples || len(mutant) < TimingMinSamples {
		return nil, "", fmt.Errorf("timing verdict refused: need >= %d samples per side, got baseline=%d mutant=%d — single-sample timing is never a verdict", TimingMinSamples, len(baseline), len(mutant))
	}
	bs := append([]time.Duration(nil), baseline...)
	ms := append([]time.Duration(nil), mutant...)
	sort.Slice(bs, func(i, j int) bool { return bs[i] < bs[j] })
	sort.Slice(ms, func(i, j int) bool { return ms[i] < ms[j] })
	bq1, bmed, bq3 := quartiles(bs)
	mq1, mmed, mq3 := quartiles(ms)
	st := &TimingStats{
		Baseline: bs, Mutant: ms,
		BaselineMedian: bmed, MutantMedian: mmed,
		BaselineQ1: bq1, BaselineQ3: bq3,
		MutantQ1: mq1, MutantQ3: mq3,
	}
	if mmed < TimingMinAbsolute {
		return st, "none", nil
	}
	if bmed > 0 && float64(mmed) < TimingMedianRatio*float64(bmed) {
		return st, "none", nil
	}
	if mq1 <= bq3 {
		return st, "none", nil
	}
	return st, "candidate", nil
}

// TimingVerdictReason explains a "none" timing verdict in one
// line, naming which threshold failed.
func TimingVerdictReason(st *TimingStats) string {
	if st == nil {
		return "timing: no stats"
	}
	if st.MutantMedian < TimingMinAbsolute {
		return fmt.Sprintf("timing: mutant median %v below the %v absolute floor", st.MutantMedian, TimingMinAbsolute)
	}
	if st.BaselineMedian > 0 && float64(st.MutantMedian) < TimingMedianRatio*float64(st.BaselineMedian) {
		return fmt.Sprintf("timing: mutant median %v below %.0fx baseline median %v", st.MutantMedian, TimingMedianRatio, st.BaselineMedian)
	}
	if st.MutantQ1 <= st.BaselineQ3 {
		return fmt.Sprintf("timing: IQRs overlap (mutant Q1 %v <= baseline Q3 %v)", st.MutantQ1, st.BaselineQ3)
	}
	return fmt.Sprintf("timing: candidate (mutant median %v, baseline median %v, IQRs disjoint)", st.MutantMedian, st.BaselineMedian)
}

// errorOracle is one dialect error signature: a substring that
// appears in the database's error text but not in a normal page.
// The dialect is the label; the signature list is deliberately
// short — an error oracle is a SUPPORTING signal only, never
// sole proof (DESIGN §6.3).
type errorOracle struct {
	dialect string
	marker  string
}

var errorOracles = []errorOracle{
	{dialect: "mysql", marker: "you have an error in your sql syntax"},
	{dialect: "mysql", marker: "mysql_fetch"},
	{dialect: "mysql", marker: "warning: mysql"},
	{dialect: "postgres", marker: "unterminated quoted string"},
	{dialect: "postgres", marker: "pg_query"},
	{dialect: "postgres", marker: "postgresql"},
	{dialect: "mssql", marker: "unclosed quotation mark"},
	{dialect: "mssql", marker: "microsoft ole db"},
	{dialect: "mssql", marker: "sql server"},
	{dialect: "oracle", marker: "ora-"},
	{dialect: "sqlite", marker: "sqlite"},
	{dialect: "generic", marker: "sql syntax"},
}

// ErrorOracle scans body for a dialect error signature that is
// absent from the baseline body. It returns ("", false) when
// nothing fires — the common case. A hit is a supporting signal
// for confirm.go (boolean-pair + error-oracle), never a finding
// on its own.
func ErrorOracle(baselineBody, body string) (dialect string, hit bool) {
	lower, baseLower := strings.ToLower(body), strings.ToLower(baselineBody)
	for _, o := range errorOracles {
		if strings.Contains(lower, o.marker) && !strings.Contains(baseLower, o.marker) {
			return o.dialect, true
		}
	}
	return "", false
}

// SleepPair returns the (sleep, control) payloads for a DBMS:
// the sleep must follow the sleep argument (SLEEP(5) slow,
// SLEEP(0) fast) — a single slow response is not proof. SQLite
// and Oracle have no sleep probe here.
func SleepPair(dbms string) (sleep, control string, ok bool) {
	switch strings.ToLower(dbms) {
	case "mysql", "generic", "":
		return "' AND SLEEP(5)-- ", "' AND SLEEP(0)-- ", true
	case "postgres":
		return "' AND pg_sleep(5)-- ", "' AND pg_sleep(0)-- ", true
	case "mssql":
		return "' WAITFOR DELAY '0:0:5'-- ", "' WAITFOR DELAY '0:0:0'-- ", true
	}
	return "", "", false
}
