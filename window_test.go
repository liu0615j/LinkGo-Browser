package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowSizeRemembered(t *testing.T) {
	dir := t.TempDir()
	x, y := 120, 80
	if err := saveWindowSize(dir, windowSize{Width: 800, Height: 600, X: &x, Y: &y}); err != nil {
		t.Fatal(err)
	}
	got := loadWindowSize(dir, 1920, 1080)
	if got.Width != 800 || got.Height != 600 || got.X == nil || *got.X != 120 || got.Y == nil || *got.Y != 80 {
		t.Fatalf("应记住上次大小和位置, got %+v", got)
	}
	// 坏文件回默认，不打不开窗口。
	if err := os.WriteFile(filepath.Join(dir, "window-size.json"), []byte("{坏了"), 0o600); err != nil {
		t.Fatal(err)
	}
	got = loadWindowSize(dir, 1920, 1080)
	if got.Width != defaultWindowWidth || got.Height != defaultWindowHeight {
		t.Fatalf("坏文件应回默认大小, got %+v", got)
	}
}
