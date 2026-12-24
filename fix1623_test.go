package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFix1623PathShikariLauncher(t *testing.T) {
	dir := t.TempDir()
	name := "shikari"
	if runtime.GOOS == "windows" {
		name = "shikari.cmd"
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := pathShikariLauncher(dir); got == "" {
		t.Fatal("npm launcher on PATH not detected")
	}
	if got := pathShikariLauncher(t.TempDir()); got != "" {
		t.Fatalf("false launcher %q", got)
	}
}
