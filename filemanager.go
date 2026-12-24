package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// File Manager cPanel-complete set (v1.2): new file/folder, copy, move,
// permissions (chmod), view, trash + restore, bulk operations.
// Everything stays inside the site docroot via safeJoin; trash lives
// outside the docroot under the panel data dir.

type fmBody struct {
	Site  string   `json:"site"`
	Path  string   `json:"path"`
	Paths []string `json:"paths"`
	Name  string   `json:"name"`
	Dest  string   `json:"dest"` // destination directory (relative)
	Mode  string   `json:"mode"` // octal, e.g. "644"
}

func (a *app) fmSite(w http.ResponseWriter, r *http.Request, siteID string) (*Website, string, bool) {
	site := a.websiteFor(r, siteID)
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return nil, "", false
	}
	return site, a.store.docRoot(site), true
}

func fmTarget(w http.ResponseWriter, docRoot, rel string) (string, bool) {
	target, err := safeJoin(docRoot, rel)
	if err != nil || target == docRoot {
		writeError(w, http.StatusBadRequest, "invalid path")
		return "", false
	}
	return target, true
}

func validPlainName(name string) bool {
	return name != "" && name != "." && name != ".." &&
		name == filepath.Base(name) && !strings.Contains(name, "/")
}

func (a *app) handleNewFolder(w http.ResponseWriter, r *http.Request) {
	var body fmBody
	if !decodeJSON(w, r, &body) {
		return
	}
	_, docRoot, ok := a.fmSite(w, r, body.Site)
	if !ok {
		return
	}
	if !validPlainName(body.Name) {
		writeError(w, http.StatusBadRequest, "folder name must be a plain name")
		return
	}
	target, ok := fmTarget(w, docRoot, filepath.Join(body.Path, body.Name))
	if !ok {
		return
	}
	if _, err := os.Stat(target); err == nil {
		writeError(w, http.StatusConflict, body.Name+" already exists")
		return
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "name": body.Name})
}

func (a *app) handleNewFile(w http.ResponseWriter, r *http.Request) {
	var body fmBody
	if !decodeJSON(w, r, &body) {
		return
	}
	_, docRoot, ok := a.fmSite(w, r, body.Site)
	if !ok {
		return
	}
	if !validPlainName(body.Name) {
		writeError(w, http.StatusBadRequest, "file name must be a plain name")
		return
	}
	target, ok := fmTarget(w, docRoot, filepath.Join(body.Path, body.Name))
	if !ok {
		return
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		if os.IsExist(err) {
			writeError(w, http.StatusConflict, body.Name+" already exists")
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	f.Close()
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "name": body.Name})
}

func fmCopyTree(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, in)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}
	if err := os.Mkdir(dst, info.Mode().Perm()); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if err := fmCopyTree(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// copy/move one or many paths into a destination directory.
func (a *app) handleCopyMove(w http.ResponseWriter, r *http.Request, move bool) {
	var body fmBody
	if !decodeJSON(w, r, &body) {
		return
	}
	site, docRoot, ok := a.fmSite(w, r, body.Site)
	if !ok {
		return
	}
	paths := body.Paths
	if len(paths) == 0 && body.Path != "" {
		paths = []string{body.Path}
	}
	if len(paths) == 0 {
		writeError(w, http.StatusBadRequest, "no files selected")
		return
	}
	destDir, err := safeJoin(docRoot, body.Dest)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid destination")
		return
	}
	if info, err := os.Stat(destDir); err != nil || !info.IsDir() {
		writeError(w, http.StatusBadRequest, "destination folder not found")
		return
	}
	done := 0
	for _, rel := range paths {
		src, ok := fmTarget(w, docRoot, rel)
		if !ok {
			return
		}
		dst := filepath.Join(destDir, filepath.Base(src))
		if src == dst {
			writeError(w, http.StatusBadRequest, filepath.Base(src)+" is already in that folder")
			return
		}
		if strings.HasPrefix(dst, src+string(os.PathSeparator)) {
			writeError(w, http.StatusBadRequest, "cannot move a folder into itself")
			return
		}
		if _, err := os.Stat(dst); err == nil {
			writeError(w, http.StatusConflict, filepath.Base(dst)+" already exists in destination")
			return
		}
		if move {
			if err := os.Rename(src, dst); err != nil {
				// Cross-device fallback.
				if err := fmCopyTree(src, dst); err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
				os.RemoveAll(src)
			}
		} else if err := fmCopyTree(src, dst); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		done++
	}
	action := "file.copy"
	if move {
		action = "file.move"
	}
	p := a.principal(r)
	a.audit(p.Username, p.Role, action, site.Domain, strings.Join(paths, ","), clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": done})
}

func (a *app) handleCopyFile(w http.ResponseWriter, r *http.Request) { a.handleCopyMove(w, r, false) }
func (a *app) handleMoveFile(w http.ResponseWriter, r *http.Request) { a.handleCopyMove(w, r, true) }

func (a *app) handleChmod(w http.ResponseWriter, r *http.Request) {
	var body fmBody
	if !decodeJSON(w, r, &body) {
		return
	}
	_, docRoot, ok := a.fmSite(w, r, body.Site)
	if !ok {
		return
	}
	target, ok := fmTarget(w, docRoot, body.Path)
	if !ok {
		return
	}
	mode, err := strconv.ParseUint(strings.TrimSpace(body.Mode), 8, 32)
	if err != nil || mode > 0o777 {
		writeError(w, http.StatusBadRequest, "mode must be octal like 644 or 755")
		return
	}
	if err := os.Chmod(target, os.FileMode(mode)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": fmt.Sprintf("%03o", mode)})
}

// View: serve a file inline (images/text preview in a new tab).
func (a *app) handleViewFile(w http.ResponseWriter, r *http.Request) {
	_, docRoot, ok := a.siteFromQuery(w, r)
	if !ok {
		return
	}
	target, ok := fmTarget(w, docRoot, r.URL.Query().Get("path"))
	if !ok {
		return
	}
	info, err := os.Stat(target)
	if err != nil || info.IsDir() {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	w.Header().Set("Content-Disposition", "inline; filename=\""+filepath.Base(target)+"\"")
	http.ServeFile(w, r, target)
}

// --- Trash (cPanel-style restore) ---

func (a *app) trashDir(site *Website) string {
	return filepath.Join(a.cfg.dataDir, "trash", site.ID)
}

type trashEntry struct {
	Name     string `json:"name"`     // stored name in trash
	Original string `json:"original"` // original relative path
	Size     int64  `json:"size"`
	IsDir    bool   `json:"isDir"`
	Deleted  string `json:"deletedAt"`
}

func (a *app) handleTrashFile(w http.ResponseWriter, r *http.Request) {
	var body fmBody
	if !decodeJSON(w, r, &body) {
		return
	}
	site, docRoot, ok := a.fmSite(w, r, body.Site)
	if !ok {
		return
	}
	paths := body.Paths
	if len(paths) == 0 && body.Path != "" {
		paths = []string{body.Path}
	}
	if len(paths) == 0 {
		writeError(w, http.StatusBadRequest, "no files selected")
		return
	}
	dir := a.trashDir(site)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, rel := range paths {
		src, ok := fmTarget(w, docRoot, rel)
		if !ok {
			return
		}
		if _, err := os.Stat(src); err != nil {
			writeError(w, http.StatusNotFound, rel+" not found")
			return
		}
		stamp := time.Now().UTC().Format("20060102-150405")
		stored := stamp + "__" + strings.ReplaceAll(filepath.ToSlash(rel), "/", "__")
		dst := filepath.Join(dir, stored)
		if err := os.Rename(src, dst); err != nil {
			if err := fmCopyTree(src, dst); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			os.RemoveAll(src)
		}
	}
	p := a.principal(r)
	a.audit(p.Username, p.Role, "file.trash", site.Domain, strings.Join(paths, ","), clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": len(paths)})
}

func (a *app) handleListTrash(w http.ResponseWriter, r *http.Request) {
	site, _, ok := a.fmSite(w, r, r.URL.Query().Get("site"))
	if !ok {
		return
	}
	entries, _ := os.ReadDir(a.trashDir(site))
	out := []trashEntry{}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		original := e.Name()
		deleted := ""
		if parts := strings.SplitN(e.Name(), "__", 2); len(parts) == 2 {
			deleted = parts[0]
			original = strings.ReplaceAll(parts[1], "__", "/")
		}
		out = append(out, trashEntry{
			Name: e.Name(), Original: original, Size: info.Size(),
			IsDir: e.IsDir(), Deleted: deleted,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entries": out})
}

func (a *app) handleRestoreTrash(w http.ResponseWriter, r *http.Request) {
	var body fmBody
	if !decodeJSON(w, r, &body) {
		return
	}
	site, docRoot, ok := a.fmSite(w, r, body.Site)
	if !ok {
		return
	}
	if !validPlainName(body.Name) {
		writeError(w, http.StatusBadRequest, "invalid trash item")
		return
	}
	src := filepath.Join(a.trashDir(site), body.Name)
	if _, err := os.Stat(src); err != nil {
		writeError(w, http.StatusNotFound, "trash item not found")
		return
	}
	original := body.Name
	if parts := strings.SplitN(body.Name, "__", 2); len(parts) == 2 {
		original = strings.ReplaceAll(parts[1], "__", "/")
	}
	dst, ok := fmTarget(w, docRoot, original)
	if !ok {
		return
	}
	if _, err := os.Stat(dst); err == nil {
		writeError(w, http.StatusConflict, original+" already exists — rename or delete it first")
		return
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := os.Rename(src, dst); err != nil {
		if err := fmCopyTree(src, dst); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		os.RemoveAll(src)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restored": original})
}

func (a *app) handleEmptyTrash(w http.ResponseWriter, r *http.Request) {
	var body fmBody
	if !decodeJSON(w, r, &body) {
		return
	}
	site, _, ok := a.fmSite(w, r, body.Site)
	if !ok {
		return
	}
	dir := a.trashDir(site)
	if body.Name != "" { // delete one item permanently
		if !validPlainName(body.Name) {
			writeError(w, http.StatusBadRequest, "invalid trash item")
			return
		}
		if err := os.RemoveAll(filepath.Join(dir, body.Name)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else if err := os.RemoveAll(dir); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
