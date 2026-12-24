package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Wave2-T: writeJSON must be atomic. candidates.json is rewritten
// after every hunt module while the TUI live screen polls it, and a
// Ctrl+C / disk-full mid-write must never leave a torn file that
// resume then silently drops. A concurrent reader must always see
// complete JSON.
func TestWave2TWriteJSONAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "candidates.json")
	big := map[string]string{"blob": strings.Repeat("x", 2<<20)}
	if err := writeJSON(path, big); err != nil {
		t.Fatalf("seed write: %v", err)
	}
	var wg sync.WaitGroup
	torn := make(chan string, 1)
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			data, err := os.ReadFile(path)
			if err != nil {
				continue // brief rename window on some filesystems
			}
			var v map[string]string
			if err := json.Unmarshal(data, &v); err != nil {
				select {
				case torn <- err.Error():
				default:
				}
				return
			}
		}
	}()
	for i := 0; i < 30; i++ {
		big["blob"] = strings.Repeat("y", 2<<20) + strings.Repeat("z", i)
		if err := writeJSON(path, big); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("write %d: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
	select {
	case msg := <-torn:
		t.Fatalf("reader saw torn JSON: %s", msg)
	default:
	}
	// No temp leftovers.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "candidates.json" {
			t.Fatalf("leftover file %q after writeJSON", e.Name())
		}
	}
}

// A failed write (target is a directory: the disk-full/unwritable
// class) must error and leave no temp file behind.
func TestWave2TWriteJSONFailureClean(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "candidates.json")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(path, map[string]int{"a": 1}); err == nil {
		t.Fatal("writeJSON onto a directory must error")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("leftovers after failed writeJSON: %v", names)
	}
}
