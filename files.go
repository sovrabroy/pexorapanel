package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// safeJoin joins rel onto root and guarantees the result stays inside root.
// This is the path-traversal guard for File Manager, backups and WordPress.
func safeJoin(root, rel string) (string, error) {
	if strings.Contains(rel, "\x00") {
		return "", errors.New("invalid path")
	}
	cleanRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	joined := filepath.Join(cleanRoot, filepath.Clean("/"+rel))
	if joined != cleanRoot && !strings.HasPrefix(joined, cleanRoot+string(os.PathSeparator)) {
		return "", errors.New("path escapes the website directory")
	}
	return joined, nil
}

type fileEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"` // relative to docroot, slash-separated
	IsDir   bool   `json:"isDir"`
	Size    int64  `json:"size"`
	ModTime string `json:"modTime"`
	Mode    string `json:"mode"`
}

func listFiles(root, rel string) ([]fileEntry, error) {
	dir, err := safeJoin(root, rel)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := []fileEntry{}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		relPath := filepath.ToSlash(filepath.Join(rel, e.Name()))
		out = append(out, fileEntry{
			Name:    e.Name(),
			Path:    relPath,
			IsDir:   e.IsDir(),
			Size:    info.Size(),
			ModTime: info.ModTime().UTC().Format(time.RFC3339),
			Mode:    formatMode(info.Mode()),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

// --- Backups (tar.gz of a docroot) ---

func createBackup(docRoot, backupsDir, domain string) (string, int64, error) {
	if err := os.MkdirAll(backupsDir, 0o755); err != nil {
		return "", 0, err
	}
	name := fmt.Sprintf("%s-%s.tar.gz", domain, time.Now().UTC().Format("20060102-150405"))
	dest := filepath.Join(backupsDir, name)
	f, err := os.Create(dest)
	if err != nil {
		return "", 0, err
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	walkErr := filepath.Walk(docRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(docRoot, path)
		if err != nil || rel == "." {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil // never follow/store symlinks in backups
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(tw, file)
			file.Close()
			return copyErr
		}
		return nil
	})
	if walkErr != nil {
		tw.Close()
		gz.Close()
		f.Close()
		os.Remove(dest)
		return "", 0, walkErr
	}
	if err := tw.Close(); err != nil {
		gz.Close()
		f.Close()
		return "", 0, err
	}
	if err := gz.Close(); err != nil {
		f.Close()
		return "", 0, err
	}
	if err := f.Close(); err != nil {
		return "", 0, err
	}
	info, err := os.Stat(dest)
	if err != nil {
		return "", 0, err
	}
	return name, info.Size(), nil
}

type backupEntry struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	ModTime string `json:"modTime"`
	Mode    string `json:"mode"`
}

func listBackups(backupsDir string) ([]backupEntry, error) {
	entries, err := os.ReadDir(backupsDir)
	if errors.Is(err, os.ErrNotExist) {
		return []backupEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []backupEntry{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, backupEntry{Name: e.Name(), Size: info.Size(),
			ModTime: info.ModTime().UTC().Format(time.RFC3339)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModTime > out[j].ModTime })
	return out, nil
}

func backupPath(backupsDir, name string) (string, error) {
	if name != filepath.Base(name) || !strings.HasSuffix(name, ".tar.gz") {
		return "", errors.New("invalid backup name")
	}
	return safeJoin(backupsDir, name)
}

// extractTarGz extracts a .tar.gz stream into destDir with traversal
// protection. stripPrefix (e.g. "wordpress/") is removed from entry names.
// Returns number of files written. Total extracted size is capped.
func extractTarGz(r io.Reader, destDir, stripPrefix string, maxTotalBytes int64) (int, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("not a valid .tar.gz: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := 0
	var total int64
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, err
		}
		name := strings.TrimPrefix(header.Name, "./")
		if stripPrefix != "" {
			if !strings.HasPrefix(name, stripPrefix) {
				continue
			}
			name = strings.TrimPrefix(name, stripPrefix)
		}
		if name == "" {
			continue
		}
		target, err := safeJoin(destDir, name)
		if err != nil {
			return files, fmt.Errorf("unsafe path in archive: %s", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return files, err
			}
		case tar.TypeReg:
			total += header.Size
			if total > maxTotalBytes {
				return files, errors.New("archive exceeds size limit")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return files, err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if err != nil {
				return files, err
			}
			_, copyErr := io.Copy(out, io.LimitReader(tr, maxTotalBytes))
			closeErr := out.Close()
			if copyErr != nil {
				return files, copyErr
			}
			if closeErr != nil {
				return files, closeErr
			}
			files++
		default:
			// Symlinks, devices etc. are skipped on purpose.
			continue
		}
	}
	return files, nil
}

func formatMode(m os.FileMode) string {
	return fmt.Sprintf("%03o", m.Perm())
}
