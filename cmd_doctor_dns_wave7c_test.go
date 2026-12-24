package main

import (
	"strings"
	"testing"
)

func TestWave7CDoctorDNSCheck(t *testing.T) {
	t.Setenv("SHIKARI_DNS_RESOLVERS", "1.1.1.1")
	t.Setenv("SHIKARI_DOH_URL", "")
	chk := dnsDoctorCheck(t.TempDir(), false)
	if chk.Name != "dns" || chk.Status != "PASS" || !strings.Contains(chk.Detail, "1.1.1.1") || !strings.Contains(chk.Detail, "pin") {
		t.Fatalf("chk=%+v", chk)
	}
	t.Setenv("SHIKARI_DNS_PIN", "0")
	chk = dnsDoctorCheck(t.TempDir(), false)
	if chk.Status != "WARN" {
		t.Fatalf("pin off must WARN, chk=%+v", chk)
	}
	t.Setenv("SHIKARI_DNS_RESOLVERS", "bogus")
	chk = dnsDoctorCheck(t.TempDir(), false)
	if chk.Status != "FAIL" {
		t.Fatalf("bad resolver must FAIL, chk=%+v", chk)
	}
}
