package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// File Manager extract/compress (v1.1.1): .zip, .tar.gz, .tgz, .tar
// extract into the archive's folder (or a subfolder named after it);
// compress a file/folder to .zip or .tar.gz beside it. All paths go
// through safeJoin; extracted size and entry count are capped.

const (
	maxExtractBytes   = 500 << 20
	maxExtractEntries = 10000
)

func isArchiveName(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, ".zip") || strings.HasSuffix(n, ".tar.gz") ||
		strings.HasSuffix(n, ".tgz") || strings.HasSuffix(n, ".tar")
}

func extractZip(src, destDir string) (int, error) {
	r, err := zip.OpenReader(src)
	if err != nil {
		return 0, errors.New("not a valid .zip archive")
	}
	defer r.Close()
	if len(r.File) > maxExtractEntries {
		return 0, errors.New("archive has too many entries")
	}
	files := 0
	var total int64
	for _, f := range r.File {
		target, err := safeJoin(destDir, f.Name)
		if err != nil {
			return files, errors.New("unsafe path in archive: " + f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return files, err
			}
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		total += int64(f.UncompressedSize64)
		if total > maxExtractBytes {
			return files, errors.New("archive exceeds size limit")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return files, err
		}
		rc, err := f.Open()
		if err != nil {
			return files, err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			rc.Close()
			return files, err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, maxExtractBytes))
		closeErr := out.Close()
		rc.Close()
		if copyErr != nil {
			return files, copyErr
		}
		if closeErr != nil {
			return files, closeErr
		}
		files++
	}
	return files, nil
}

func extractTar(src, destDir string, gzipped bool) (int, error) {
	f, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var reader io.Reader = f
	if gzipped {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return 0, errors.New("not a valid .tar.gz archive")
		}
		defer gz.Close()
		reader = gz
	}
	tr := tar.NewReader(reader)
	files, entries := 0, 0
	var total int64
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, errors.New("not a valid tar archive")
		}
		entries++
		if entries > maxExtractEntries {
			return files, errors.New("archive has too many entries")
		}
		target, err := safeJoin(destDir, header.Name)
		if err != nil {
			return files, errors.New("unsafe path in archive: " + header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return files, err
			}
		case tar.TypeReg:
			total += header.Size
			if total > maxExtractBytes {
				return files, errors.New("archive exceeds size limit")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return files, err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if err != nil {
				return files, err
			}
			_, copyErr := io.Copy(out, io.LimitReader(tr, maxExtractBytes))
			closeErr := out.Close()
			if copyErr != nil {
				return files, copyErr
			}
			if closeErr != nil {
				return files, closeErr
			}
			files++
		}
	}
	return files, nil
}

func (a *app) handleExtractFile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Site string `json:"site"`
		Path string `json:"path"`
		Here bool   `json:"here"` // true: extract here; false: into subfolder
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	site := a.websiteFor(r, body.Site)
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	docRoot := a.store.docRoot(site)
	src, err := safeJoin(docRoot, body.Path)
	if err != nil || src == docRoot {
		writeError(w, http.StatusBadRequest, "invalid file path")
		return
	}
	if !isArchiveName(src) {
		writeError(w, http.StatusBadRequest, "only .zip, .tar.gz, .tgz and .tar can be extracted")
		return
	}
	if info, err := os.Stat(src); err != nil || info.IsDir() {
		writeError(w, http.StatusNotFound, "archive not found")
		return
	}
	destDir := filepath.Dir(src)
	if !body.Here {
		base := filepath.Base(src)
		for _, suf := range []string{".tar.gz", ".tgz", ".zip", ".tar"} {
			base = strings.TrimSuffix(base, suf)
			base = strings.TrimSuffix(base, strings.ToUpper(suf))
		}
		destDir = filepath.Join(destDir, base)
		relDest, relErr := filepath.Rel(docRoot, destDir)
		if relErr != nil {
			writeError(w, http.StatusBadRequest, "invalid destination")
			return
		}
		if _, err := safeJoin(docRoot, relDest); err != nil {
			writeError(w, http.StatusBadRequest, "invalid destination")
			return
		}
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	lower := strings.ToLower(src)
	var files int
	switch {
	case strings.HasSuffix(lower, ".zip"):
		files, err = extractZip(src, destDir)
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		files, err = extractTar(src, destDir, true)
	default:
		files, err = extractTar(src, destDir, false)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rel, _ := filepath.Rel(docRoot, destDir)
	p := a.principal(r)
	a.audit(p.Username, p.Role, "file.extract", site.Domain, body.Path, clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "files": files, "dest": filepath.ToSlash(rel),
	})
}

func compressPath(src, dest, format string) error {
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	base := filepath.Dir(src)
	var writeErr error
	if format == "zip" {
		zw := zip.NewWriter(out)
		writeErr = filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			rel, err := filepath.Rel(base, path)
			if err != nil {
				return err
			}
			header, err := zip.FileInfoHeader(info)
			if err != nil {
				return err
			}
			header.Name = filepath.ToSlash(rel)
			if info.IsDir() {
				header.Name += "/"
			} else {
				header.Method = zip.Deflate
			}
			w, err := zw.CreateHeader(header)
			if err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(w, f)
			f.Close()
			return copyErr
		})
		if closeErr := zw.Close(); writeErr == nil {
			writeErr = closeErr
		}
	} else {
		gz := gzip.NewWriter(out)
		tw := tar.NewWriter(gz)
		writeErr = filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			rel, err := filepath.Rel(base, path)
			if err != nil {
				return err
			}
			header, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			header.Name = filepath.ToSlash(rel)
			if err := tw.WriteHeader(header); err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(tw, f)
			f.Close()
			return copyErr
		})
		if closeErr := tw.Close(); writeErr == nil {
			writeErr = closeErr
		}
		if closeErr := gz.Close(); writeErr == nil {
			writeErr = closeErr
		}
	}
	if closeErr := out.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		os.Remove(dest)
	}
	return writeErr
}

func (a *app) handleCompressFile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Site   string `json:"site"`
		Path   string `json:"path"`
		Format string `json:"format"` // zip | tar.gz
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Format != "zip" && body.Format != "tar.gz" {
		writeError(w, http.StatusBadRequest, "format must be zip or tar.gz")
		return
	}
	site := a.websiteFor(r, body.Site)
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	docRoot := a.store.docRoot(site)
	src, err := safeJoin(docRoot, body.Path)
	if err != nil || src == docRoot {
		writeError(w, http.StatusBadRequest, "invalid file path")
		return
	}
	if _, err := os.Stat(src); err != nil {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	dest := src + "." + body.Format
	if _, err := os.Stat(dest); err == nil {
		writeError(w, http.StatusConflict, filepath.Base(dest)+" already exists")
		return
	}
	if err := compressPath(src, dest, body.Format); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	info, _ := os.Stat(dest)
	var size int64
	if info != nil {
		size = info.Size()
	}
	p := a.principal(r)
	a.audit(p.Username, p.Role, "file.compress", site.Domain, body.Path, clientIP(r))
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok": true, "name": filepath.Base(dest), "size": size,
	})
}
