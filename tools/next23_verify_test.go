package tools

// NEXT23: interactsh-client --version opens with ASCII-art
// banner lines; firstLine recorded "_ __ __" as the version
// in installed.json during the fresh-HOME OAST Yes journey.

import "testing"

func TestNext23FirstLineSkipsASCIIArtBanner(t *testing.T) {
	banner := "_       __                       __       __\n" +
		"(_)___  / /____ ____/ _/_____/ /____\n" +
		"/ / _ \\/ __/ -_) __/ _ `/ __/ __(_-</ _ \\\n" +
		"[INF] Current Version: v1.4.1\n"
	got := firstLine(banner)
	if got != "[INF] Current Version: v1.4.1" {
		t.Fatalf("banner line recorded as version: %q", got)
	}
	if got := firstLine("tool version 2.3.4\n"); got != "tool version 2.3.4" {
		t.Fatalf("plain version line changed: %q", got)
	}
	if got := firstLine("___\n---\n"); got != "" {
		t.Fatalf("art-only output must yield empty, got %q", got)
	}
}
