package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// 独立窗口大小和位置单独存在数据目录 window-size.json，
// 不碰软件自己的数据；关掉重开记住上次大小和位置。
const (
	defaultWindowWidth  = 880
	defaultWindowHeight = 620
	minWindowWidth      = 680
	minWindowHeight     = 460
)

type windowSize struct {
	Width  int  `json:"width"`
	Height int  `json:"height"`
	X      *int `json:"x,omitempty"`
	Y      *int `json:"y,omitempty"`
}

func windowSizePath(dataDir string) string {
	return filepath.Join(dataDir, "window-size.json")
}

func clampWindowSize(size windowSize, screenW, screenH int) windowSize {
	if size.Width <= 0 {
		size.Width = defaultWindowWidth
	}
	if size.Height <= 0 {
		size.Height = defaultWindowHeight
	}
	if screenW > 40 && size.Width > screenW-40 {
		size.Width = screenW - 40
	}
	if screenH > 40 && size.Height > screenH-40 {
		size.Height = screenH - 40
	}
	if size.Width > 1200 {
		size.Width = 1200
	}
	if size.Height > 850 {
		size.Height = 850
	}
	if size.Width < minWindowWidth {
		size.Width = minWindowWidth
	}
	if size.Height < minWindowHeight {
		size.Height = minWindowHeight
	}
	if screenW > 0 && size.Width > screenW {
		size.Width = screenW
	}
	if screenH > 0 && size.Height > screenH {
		size.Height = screenH
	}
	if size.X == nil || size.Y == nil {
		size.X, size.Y = nil, nil
		return size
	}
	x, y := *size.X, *size.Y
	if screenW > 0 {
		if x > screenW-120 {
			x = screenW - 120
		}
		if x < -(size.Width - 120) {
			x = -(size.Width - 120)
		}
	}
	if y < 0 {
		y = 0
	}
	if screenH > 0 && y > screenH-60 {
		y = screenH - 60
	}
	size.X, size.Y = &x, &y
	return size
}

func loadWindowSize(dataDir string, screenW, screenH int) windowSize {
	def := clampWindowSize(windowSize{Width: defaultWindowWidth, Height: defaultWindowHeight}, screenW, screenH)
	data, err := os.ReadFile(windowSizePath(dataDir))
	if err != nil {
		return def
	}
	var size windowSize
	if err := json.Unmarshal(data, &size); err != nil {
		return def
	}
	return clampWindowSize(size, screenW, screenH)
}

func saveWindowSize(dataDir string, size windowSize) error {
	if size.Width < minWindowWidth || size.Height < minWindowHeight {
		return nil
	}
	data, err := json.Marshal(size)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	tmp := windowSizePath(dataDir) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, windowSizePath(dataDir))
}
