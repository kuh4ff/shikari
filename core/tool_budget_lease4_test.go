package core

import (
	"strings"
	"testing"
)

// Lease next4 lane: bounded-stdin sequential shapes +
// sslyze --reneg accept; bound se badi list, absent/>1
// concurrency, depth>1, dusra scan command -- refuse.
// Next3 ka stdin-fiction reject bina-bound shape ke liye
// sahi tha; yahan bound derivation ke andar hai, isliye
// 21-line list named rehti hai (neeche refuse proof).
func TestLeaseNext4Shapes(t *testing.T) {
	one := "https://lab.example.test/\n"
	accept := map[string]struct {
		argv  []string
		stdin string
	}{
		"hakrawler d1 1seed":  {[]string{"hakrawler", "-u", "-t", "1", "-d", "1", "-timeout", "30", "-size", "1024"}, one},
		"hakrawler d1 20seed": {[]string{"hakrawler", "-u", "-s", "-t", "1", "-d", "1"}, strings.Repeat(one, 20)},
		"jsleak 1url":         {[]string{"jsleak", "-pattern", "staged/words.txt", "-json", "staged/out.json", "-timeout", "10"}, one},
		"jsleak 20url":        {[]string{"jsleak", "-pattern", "staged/words.txt", "-timeout", "10"}, strings.Repeat(one, 20)},
		"gxss 1param":         {[]string{"gxss", "-p", "Gxss", "-c", "1", "-o", "staged/out.json"}, "https://lab.example.test/?id=1\n"},
		"gxss 20params":       {[]string{"gxss", "-p", "Gxss", "-c", "1"}, strings.Repeat("https://lab.example.test/?a=1&b=2\n", 10)},
		"airixss 1url":        {[]string{"airixss", "-payload", "confirm(1)", "-c", "1", "-s"}, one},
		"hakip2host 1ip":      {[]string{"hakip2host", "-t", "1"}, "192.0.2.10\n"},
		"sslyze reneg":        {[]string{"sslyze", "--quiet", "--json_out", "staged/out.json", "--slow_connection", "--reneg", "lab.example.test:443"}, ""},
	}
	for name, tc := range accept {
		hosts, rate, ok := BudgetFromArgv(tc.argv, tc.stdin)
		if !ok || rate != 1 || len(hosts) != 1 {
			t.Errorf("%s: hosts=%v rate=%d ok=%v, want 1 host rate 1", name, hosts, rate, ok)
		}
	}
	refuse := map[string]struct {
		argv  []string
		stdin string
	}{
		// Bound se badi list: named, census fiction nahi.
		"hakrawler 21seed": {[]string{"hakrawler", "-u", "-t", "1", "-d", "1"}, strings.Repeat(one, 21)},
		"jsleak 21url":     {[]string{"jsleak", "-pattern", "staged/words.txt"}, strings.Repeat(one, 21)},
		"airixss 21url":    {[]string{"airixss", "-payload", "confirm(1)", "-c", "1", "-s"}, strings.Repeat(one, 21)},
		"hakip2host 21ip":  {[]string{"hakip2host", "-t", "1"}, strings.Repeat("192.0.2.10\n", 21)},
		"gxss 21params":    {[]string{"gxss", "-p", "Gxss", "-c", "1"}, strings.Repeat("https://lab.example.test/?a=1\n", 21)},
		"gxss 1url 21param": {[]string{"gxss", "-p", "Gxss", "-c", "1"},
			"https://lab.example.test/?" + strings.Repeat("a=1&", 20) + "z=1\n"},
		// Concurrency absent = vendor default parallel.
		"hakrawler no threads": {[]string{"hakrawler", "-u", "-d", "1"}, one},
		"hakrawler threads 8":  {[]string{"hakrawler", "-u", "-t", "8", "-d", "1"}, one},
		"hakrawler depth 2":    {[]string{"hakrawler", "-u", "-t", "1", "-d", "2"}, one},
		"hakrawler no depth":   {[]string{"hakrawler", "-u", "-t", "1"}, one},
		"gxss no concurrency":  {[]string{"gxss", "-p", "Gxss"}, "https://lab.example.test/?id=1\n"},
		"gxss concurrency 5":   {[]string{"gxss", "-p", "Gxss", "-c", "5"}, "https://lab.example.test/?id=1\n"},
		"gxss post data":       {[]string{"gxss", "-p", "Gxss", "-c", "1", "-d", "a=1"}, "https://lab.example.test/?id=1\n"},
		"airixss concurrency":  {[]string{"airixss", "-payload", "confirm(1)", "-c", "2", "-s"}, one},
		"hakip2host threads":   {[]string{"hakip2host", "-t", "2"}, "192.0.2.10\n"},
		"hakip2host resolver":  {[]string{"hakip2host", "-t", "1", "-r", "192.0.2.53"}, "192.0.2.10\n"},
		"hakip2host port":      {[]string{"hakip2host", "-t", "1", "-p", "5353"}, "192.0.2.10\n"},
		// Empty stdin: koi bound shape nahi.
		"jsleak empty stdin":    {[]string{"jsleak", "-pattern", "staged/words.txt"}, ""},
		"hakrawler empty stdin": {[]string{"hakrawler", "-u", "-t", "1", "-d", "1"}, ""},
		// sslyze widening: dusra command/target/file.
		"sslyze full shape":    {[]string{"sslyze", "--quiet", "--slow_connection", "--certinfo", "--sslv3", "--tlsv1_2", "--heartbleed", "lab.example.test:443"}, ""},
		"sslyze reneg+cert":    {[]string{"sslyze", "--slow_connection", "--reneg", "--certinfo", "lab.example.test:443"}, ""},
		"sslyze reneg no slow": {[]string{"sslyze", "--reneg", "lab.example.test:443"}, ""},
		"sslyze two targets":   {[]string{"sslyze", "--slow_connection", "--reneg", "a.example.test:443", "b.example.test:443"}, ""},
		"sslyze targets file":  {[]string{"sslyze", "--slow_connection", "--reneg", "--targets_in", "staged/input.txt"}, ""},
		"sslyze mozilla":       {[]string{"sslyze", "--slow_connection", "--reneg", "--mozilla_config", "intermediate", "lab.example.test:443"}, ""},
		// Named groups dobara verify (next4 lab counts):
		// kxss parallel workers + 13 char/param, crlfuzz
		// 82 req/URL, smuggler 269 req, lbd QUERIES=50.
		"kxss stdin":      {[]string{"kxss"}, "https://lab.example.test/?id=1\n"},
		"crlfuzz stdin":   {[]string{"crlfuzz", "-c", "1", "-s"}, one},
		"crlfuzz list":    {[]string{"crlfuzz", "-l", "staged/input.txt", "-o", "staged/out.json", "-c", "1"}, ""},
		"smuggler desync": {[]string{"smuggler", "-u", "https://lab.example.test/", "-x", "--no-color"}, ""},
		"lbd domain":      {[]string{"lbd", "lab.example.test"}, ""},
	}
	for name, tc := range refuse {
		if _, _, ok := BudgetFromArgv(tc.argv, tc.stdin); ok {
			t.Errorf("%s: derived a lease, want named lease-uncovered: %v", name, tc.argv)
		}
	}
}
