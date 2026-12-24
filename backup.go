package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 备份只含环境（指纹+登录状态），不含订阅链接和节点凭据。
// 备份文件含登录状态，谁拿到谁就能登你的账号，必须提醒用户别发给别人。

type backupManifest struct {
	App        string `json:"app"`
	Version    string `json:"version"`
	ExportedAt string `json:"exportedAt"`
	Envs       []Env  `json:"envs"`
}

var skipDirs = map[string]bool{
	"Cache": true, "Code Cache": true, "GPUCache": true, "DawnCache": true,
	"ShaderCache": true, "GrShaderCache": true, "Crashpad": true,
	"blob_storage": true, "Service Worker": true, "optimization_guide_model_store": true,
}

func skipFile(name string) bool {
	return strings.HasPrefix(name, "Singleton") || name == "lockfile" ||
		strings.HasSuffix(name, ".tmp")
}

func (a *app) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	a.st.mu.Lock()
	if len(a.st.running) > 0 {
		a.st.mu.Unlock()
		writeErr(w, "还有环境开着。先关闭所有环境窗口，再导出备份（开着导会丢登录状态）")
		return
	}
	envs := append([]Env(nil), a.st.data.Envs...)
	a.st.mu.Unlock()
	if len(envs) == 0 {
		writeErr(w, "还没有环境，先建几个环境再备份")
		return
	}
	// 备份里去掉节点 key（换电脑后按节点名重新匹配），不带任何凭据。
	for i := range envs {
		envs[i].NodeKey = ""
		envs[i].LastExitIP = ""
		envs[i].LastExitLoc = ""
	}
	manifest := backupManifest{
		App: "linkgo-browser", Version: AppVersion,
		ExportedAt: time.Now().Format("2006-01-02 15:04"), Envs: envs,
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	mw, _ := zw.Create("manifest.json")
	mraw, _ := json.MarshalIndent(manifest, "", "  ")
	_, _ = mw.Write(mraw)
	for _, env := range envs {
		profileDir := filepath.Join(a.st.dir, "profiles", env.ID)
		_ = filepath.Walk(profileDir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			rel, rerr := filepath.Rel(profileDir, path)
			if rerr != nil || rel == "." {
				return nil
			}
			if info.IsDir() {
				if skipDirs[info.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if skipFile(info.Name()) || info.Size() > 512<<20 {
				return nil
			}
			fw, cerr := zw.Create(filepath.ToSlash(filepath.Join("profiles", env.ID, rel)))
			if cerr != nil {
				return nil
			}
			f, oerr := os.Open(path)
			if oerr != nil {
				return nil
			}
			_, _ = io.Copy(fw, f)
			f.Close()
			return nil
		})
	}
	if err := zw.Close(); err != nil {
		writeErr(w, "备份打包失败，请检查磁盘空间后重试")
		return
	}
	filename := "linkgo-browser-backup-" + time.Now().Format("20060102-150405") + ".zip"
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename="+filename)
	_, _ = w.Write(buf.Bytes())
	logLine(a.st.dir, fmt.Sprintf("导出备份，环境 %d 个", len(envs)))
}

func (a *app) handleBackupImport(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeErr(w, "备份文件读不出来，确认选的是本软件导出的 zip")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		writeErr(w, "先选择备份 zip 文件")
		return
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 2<<30))
	if err != nil {
		writeErr(w, "备份文件读不出来")
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		writeErr(w, "这不是有效的备份 zip 文件")
		return
	}
	var manifest *backupManifest
	for _, f := range zr.File {
		if f.Name == "manifest.json" {
			rc, err := f.Open()
			if err != nil {
				break
			}
			mraw, _ := io.ReadAll(io.LimitReader(rc, 16<<20))
			rc.Close()
			var m backupManifest
			if json.Unmarshal(mraw, &m) == nil && m.App == "linkgo-browser" {
				manifest = &m
			}
		}
	}
	if manifest == nil || len(manifest.Envs) == 0 {
		writeErr(w, "备份里没有环境，确认选的是本软件导出的备份")
		return
	}

	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	existingIDs := map[string]bool{}
	for _, e := range a.st.data.Envs {
		existingIDs[e.ID] = true
	}
	used := a.st.usedNodeKeysLocked()
	nodes := a.st.allNodesLocked()
	restored, needAssign := 0, 0
	idMap := map[string]string{}
	for _, env := range manifest.Envs {
		newEnv := env
		if existingIDs[newEnv.ID] || newEnv.ID == "" {
			newEnv.ID = newID()
		}
		existingIDs[newEnv.ID] = true
		// 环境号不能和现有环境重号：号空着就保留（自动命名
		// 与号码一致），被占或旧备份没号就补最小空号；
		// 用户改过的名字不动。
		usedNums := a.st.usedEnvNumsLocked()
		if newEnv.Num <= 0 || usedNums[newEnv.Num] {
			newEnv.Num = a.st.allocateEnvNumsLocked(1)[0]
		}
		if parseEnvNum(newEnv.Name) > 0 {
			newEnv.Name = fmt.Sprintf("环境 %d", newEnv.Num)
		}
		// 登录标记按恢复后的实际数据重新检测，不沿用备份里的旧值。
		newEnv.LoginDataKnown = nil
		idMap[env.ID] = newEnv.ID
		// 节点按名字重新匹配没被占用的；匹配不到就留空，界面提示重新分配。
		newEnv.NodeKey = ""
		if !newEnv.Direct {
			matched := false
			for _, n := range nodes {
				if n.Supported && n.Node.Name == env.NodeName {
					if _, taken := used[n.Key]; !taken {
						newEnv.NodeKey = n.Key
						used[n.Key] = newEnv.ID
						matched = true
						break
					}
				}
			}
			if !matched {
				needAssign++
			}
		}
		a.st.data.Envs = append(a.st.data.Envs, newEnv)
		restored++
	}
	a.st.sortEnvsByNumLocked()
	a.st.syncNextNumLocked()
	if err := a.st.saveLocked(); err != nil {
		writeErr(w, "保存失败，请检查磁盘空间后重试")
		return
	}
	// 解压登录状态文件（防 zip 路径穿越）。
	for _, f := range zr.File {
		if !strings.HasPrefix(f.Name, "profiles/") || strings.HasSuffix(f.Name, "/") {
			continue
		}
		parts := strings.SplitN(f.Name, "/", 3)
		if len(parts) < 3 {
			continue
		}
		newIDv, ok := idMap[parts[1]]
		if !ok {
			continue
		}
		rel := filepath.Clean(parts[2])
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			continue
		}
		dst := filepath.Join(a.st.dir, "profiles", newIDv, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = io.Copy(out, io.LimitReader(rc, 512<<20))
			out.Close()
		}
		rc.Close()
	}
	logLine(a.st.dir, fmt.Sprintf("恢复备份，环境 %d 个，待分配节点 %d 个", restored, needAssign))
	writeJSON(w, map[string]any{"ok": true, "restored": restored, "needAssign": needAssign})
}
