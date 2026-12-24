package main

// One-click App Installer (v1.0): Node.js, Python and PHP/Laravel apps
// with templates, venv/npm dependency install, panel-managed processes or
// systemd units (PEXORA_APPLY_APPS=1), nginx reverse proxy, env editor,
// logs, zip + git deploy. Strict per-owner isolation like all resources.

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var appNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)
var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var gitBranchRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,100}$`)

func (a *app) appRoot(app *PanelApp) string {
	return filepath.Join(a.cfg.dataDir, "apps", app.ID)
}
func (a *app) appLogPath(app *PanelApp) string {
	return filepath.Join(a.cfg.dataDir, "apps", app.ID+".log")
}

func (a *app) appFor(r *http.Request, id string) *PanelApp {
	p := a.principal(r)
	for _, ap := range a.store.snapshot().Apps {
		if ap.ID == id && a.owns(p, ap.Owner) {
			return ap
		}
	}
	return nil
}

func (a *app) saveApp(ap *PanelApp) {
	_ = a.store.mutate(func(d *storeData) error {
		for i, e := range d.Apps {
			if e.ID == ap.ID {
				cp := *ap
				d.Apps[i] = &cp
				return nil
			}
		}
		d.Apps = append(d.Apps, ap)
		return nil
	})
}

func appView(ap *PanelApp) map[string]any {
	envKeys := []string{}
	for k := range ap.Env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	return map[string]any{
		"id": ap.ID, "owner": ap.Owner, "name": ap.Name, "domain": ap.Domain,
		"runtime": ap.Runtime, "version": ap.Version, "template": ap.Template,
		"startCommand": ap.StartCommand, "port": ap.Port, "status": ap.Status,
		"pid": ap.PID, "gitUrl": ap.GitURL, "gitBranch": ap.GitBranch,
		"envKeys": envKeys, "createdAt": ap.CreatedAt,
		"url": "https://" + ap.Domain,
	}
}

// --- Runtime detection ---

func toolVersion(bin string, args ...string) string {
	path, err := exec.LookPath(bin)
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.Split(string(out), "\n")[0])
}

func detectRuntimes() map[string]any {
	nodeVersions := []map[string]any{}
	if v := toolVersion("node", "--version"); v != "" {
		p, _ := exec.LookPath("node")
		nodeVersions = append(nodeVersions, map[string]any{"version": v, "path": p, "source": "PATH"})
	}
	home, _ := os.UserHomeDir()
	if entries, err := os.ReadDir(filepath.Join(home, ".nvm", "versions", "node")); err == nil {
		for _, e := range entries {
			bin := filepath.Join(home, ".nvm", "versions", "node", e.Name(), "bin", "node")
			if _, err := os.Stat(bin); err == nil {
				nodeVersions = append(nodeVersions, map[string]any{
					"version": e.Name(), "path": bin, "source": "nvm"})
			}
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".volta", "bin", "node")); err == nil {
		nodeVersions = append(nodeVersions, map[string]any{
			"version": toolVersion(filepath.Join(home, ".volta", "bin", "node"), "--version"),
			"path":    filepath.Join(home, ".volta", "bin", "node"), "source": "volta"})
	}
	pythonVersions := []map[string]any{}
	for _, cand := range []string{"python3.13", "python3.12", "python3.11", "python3.10", "python3"} {
		if v := toolVersion(cand, "--version"); v != "" {
			p, _ := exec.LookPath(cand)
			pythonVersions = append(pythonVersions, map[string]any{"version": v, "path": p, "bin": cand})
			if cand == "python3" {
				break
			}
		}
	}
	return map[string]any{
		"node":   map[string]any{"installed": len(nodeVersions) > 0, "versions": nodeVersions, "npm": toolVersion("npm", "--version")},
		"python": map[string]any{"installed": len(pythonVersions) > 0, "versions": pythonVersions, "pip": toolVersion("pip3", "--version")},
		"php":    map[string]any{"installed": toolVersion("php", "--version") != "", "version": toolVersion("php", "--version"), "composer": toolVersion("composer", "--version")},
		"git":    toolVersion("git", "--version"),
		"templates": map[string]any{
			"node":   []string{"express", "nextjs", "nestjs", "plain-node"},
			"python": []string{"flask", "django", "fastapi", "wsgi"},
			"php":    []string{"laravel", "plain-php"},
		},
	}
}

func (a *app) handleRuntimes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true, "runtimes": detectRuntimes(),
		"applyApps": a.cfg.applyApps})
}

// --- Port allocation ---

func (a *app) allocatePort() (int, error) {
	used := map[int]bool{}
	for _, ap := range a.store.snapshot().Apps {
		used[ap.Port] = true
	}
	for port := 3000; port <= 3999; port++ {
		if used[port] {
			continue
		}
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			continue
		}
		ln.Close()
		return port, nil
	}
	return 0, fmt.Errorf("no free app port in 3000-3999")
}

// --- Start command validation (no shell) ---

var allowedAppBins = map[string]bool{
	"node": true, "npm": true, "npx": true, "python": true, "python3": true,
	"gunicorn": true, "uvicorn": true, "flask": true, "php": true,
}

func validateStartCommand(cmd string) ([]string, error) {
	if strings.ContainsAny(cmd, "\n\r;|&><`") || strings.Contains(cmd, "$(") || strings.Contains(cmd, "&&") {
		return nil, fmt.Errorf("start command must be a single command without shell operators")
	}
	fields := strings.Fields(cmd)
	if len(fields) == 0 || len(fields) > 20 {
		return nil, fmt.Errorf("start command is required (max 20 words)")
	}
	bin := fields[0]
	base := filepath.Base(bin)
	if strings.HasPrefix(bin, "./venv/bin/") {
		if !allowedAppBins[base] && base != "python" {
			return nil, fmt.Errorf("venv binary %q is not allowed", base)
		}
	} else if !allowedAppBins[base] || strings.Contains(bin, "/") {
		return nil, fmt.Errorf("start command must begin with one of: node npm npx python python3 gunicorn uvicorn flask php (or ./venv/bin/...)")
	}
	for _, f := range fields[1:] {
		if strings.Contains(f, "..") && strings.HasPrefix(f, "/") {
			return nil, fmt.Errorf("absolute paths outside the app are not allowed in start command")
		}
	}
	return fields, nil
}

func defaultStartCommand(runtime, template string) string {
	switch template {
	case "express", "plain-node":
		return "node server.js"
	case "nextjs":
		return "npx next start -p {port}"
	case "nestjs":
		return "node dist/main.js"
	case "flask":
		return "./venv/bin/gunicorn -w 2 -b 127.0.0.1:{port} app:app"
	case "django":
		return "./venv/bin/gunicorn -w 2 -b 127.0.0.1:{port} config.wsgi:application"
	case "fastapi":
		return "./venv/bin/uvicorn main:app --host 127.0.0.1 --port {port}"
	case "wsgi":
		return "python3 app.py"
	case "laravel", "plain-php":
		return "php -S 127.0.0.1:{port} -t public"
	}
	if runtime == "python" {
		return "python3 app.py"
	}
	return "node server.js"
}

// --- Templates ---

func writeFile(root, rel, content string) error {
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func scaffoldApp(root, runtime, template, name string) error {
	os.MkdirAll(root, 0o755)
	switch template {
	case "plain-node":
		writeFile(root, "package.json", fmt.Sprintf(`{"name":%q,"version":"1.0.0","private":true,"scripts":{"start":"node server.js"}}`, name)+"\n")
		return writeFile(root, "server.js", `const http = require("http");
const port = process.env.PORT || 3000;
http.createServer((req, res) => {
  res.writeHead(200, {"Content-Type": "application/json"});
  res.end(JSON.stringify({app: "`+name+`", runtime: "node", ok: true}));
}).listen(port, "127.0.0.1", () => console.log("listening on " + port));
`)
	case "express":
		writeFile(root, "package.json", fmt.Sprintf(`{"name":%q,"version":"1.0.0","private":true,"scripts":{"start":"node server.js"},"dependencies":{"express":"^4.19.2"}}`, name)+"\n")
		return writeFile(root, "server.js", `const express = require("express");
const app = express();
app.use(express.json());
app.get("/", (req, res) => res.json({app: "`+name+`", runtime: "express", ok: true}));
app.get("/health", (req, res) => res.json({ok: true}));
const port = process.env.PORT || 3000;
app.listen(port, "127.0.0.1", () => console.log("Express listening on " + port));
`)
	case "nextjs":
		writeFile(root, "package.json", fmt.Sprintf(`{"name":%q,"version":"1.0.0","private":true,"scripts":{"dev":"next dev","build":"next build","start":"next start"},"dependencies":{"next":"^14.2.0","react":"^18.3.0","react-dom":"^18.3.0"}}`, name)+"\n")
		writeFile(root, "next.config.js", "/** @type {import('next').NextConfig} */\nmodule.exports = {};\n")
		writeFile(root, "app/layout.js", "export default function RootLayout({children}){return <html><body>{children}</body></html>}\n")
		return writeFile(root, "app/page.js", "export default function Page(){return <main><h1>"+name+"</h1><p>Next.js on PexoraPanel</p></main>}\n")
	case "nestjs":
		writeFile(root, "package.json", fmt.Sprintf(`{"name":%q,"version":"1.0.0","private":true,"scripts":{"build":"nest build","start":"node dist/main.js"},"dependencies":{"@nestjs/common":"^10.0.0","@nestjs/core":"^10.0.0","@nestjs/platform-express":"^10.0.0","reflect-metadata":"^0.2.0","rxjs":"^7.8.0"},"devDependencies":{"@nestjs/cli":"^10.0.0","typescript":"^5.0.0"}}`, name)+"\n")
		writeFile(root, "tsconfig.json", `{"compilerOptions":{"module":"commonjs","target":"ES2021","outDir":"./dist","experimentalDecorators":true,"emitDecoratorMetadata":true}}`+"\n")
		writeFile(root, "nest-cli.json", `{"collection":"@nestjs/schematics","sourceRoot":"src"}`+"\n")
		writeFile(root, "src/app.controller.ts", "import { Controller, Get } from '@nestjs/common';\n@Controller()\nexport class AppController { @Get() root() { return {app: '"+name+"', runtime: 'nestjs', ok: true}; } }\n")
		writeFile(root, "src/app.module.ts", "import { Module } from '@nestjs/common';\nimport { AppController } from './app.controller';\n@Module({controllers:[AppController]})\nexport class AppModule {}\n")
		return writeFile(root, "src/main.ts", "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\nasync function bootstrap(){const app=await NestFactory.create(AppModule);await app.listen(process.env.PORT||3000,'127.0.0.1');}\nbootstrap();\n")
	case "flask":
		writeFile(root, "requirements.txt", "flask>=3.0\ngunicorn>=22.0\n")
		return writeFile(root, "app.py", `import os
from flask import Flask, jsonify
app = Flask(__name__)

@app.route("/")
def index():
    return jsonify(app="`+name+`", runtime="flask", ok=True)

@app.route("/health")
def health():
    return jsonify(ok=True)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "3000")))
`)
	case "fastapi":
		writeFile(root, "requirements.txt", "fastapi>=0.110\nuvicorn>=0.29\n")
		return writeFile(root, "main.py", `from fastapi import FastAPI
app = FastAPI()

@app.get("/")
def index():
    return {"app": "`+name+`", "runtime": "fastapi", "ok": True}

@app.get("/health")
def health():
    return {"ok": True}
`)
	case "django":
		writeFile(root, "requirements.txt", "django>=5.0\ngunicorn>=22.0\n")
		writeFile(root, "manage.py", "#!/usr/bin/env python\nimport os, sys\nif __name__ == '__main__':\n    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')\n    from django.core.management import execute_from_command_line\n    execute_from_command_line(sys.argv)\n")
		writeFile(root, "config/__init__.py", "")
		writeFile(root, "config/settings.py", `import os
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "change-me-in-env")
DEBUG = os.environ.get("DJANGO_DEBUG", "0") == "1"
ALLOWED_HOSTS = ["*"]
ROOT_URLCONF = "config.urls"
INSTALLED_APPS = ["django.contrib.contenttypes", "django.contrib.staticfiles"]
MIDDLEWARE = ["django.middleware.common.CommonMiddleware"]
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "db.sqlite3"}}
STATIC_URL = "static/"
WSGI_APPLICATION = "config.wsgi.application"
`)
		writeFile(root, "config/urls.py", "from django.http import JsonResponse\nfrom django.urls import path\ndef index(request):\n    return JsonResponse({'app': '"+name+"', 'runtime': 'django', 'ok': True})\nurlpatterns = [path('', index)]\n")
		return writeFile(root, "config/wsgi.py", "import os\nfrom django.core.wsgi import get_wsgi_application\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')\napplication = get_wsgi_application()\n")
	case "wsgi":
		writeFile(root, "requirements.txt", "")
		return writeFile(root, "app.py", `import os, json
from wsgiref.simple_server import make_server

def app(environ, start_response):
    body = json.dumps({"app": "`+name+`", "runtime": "wsgi", "ok": True}).encode()
    start_response("200 OK", [("Content-Type", "application/json")])
    return [body]

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "3000"))
    print("listening on", port)
    make_server("127.0.0.1", port, app).serve_forever()
`)
	case "laravel":
		writeFile(root, "README-LARAVEL.txt",
			"Laravel app placeholder.\nIf Composer is installed, use Install Dependencies / recreate with template laravel\n"+
				"and dependency install enabled to run: composer create-project laravel/laravel\n"+
				"Or upload your Laravel zip via Deploy, keeping public/ as document root.\n")
		return writeFile(root, "public/index.php",
			"<?php header('Content-Type: application/json'); echo json_encode(['app'=>'"+name+"','runtime'=>'laravel-placeholder','ok'=>true,'note'=>'Run composer create-project or upload your Laravel app']);\n")
	case "plain-php":
		return writeFile(root, "public/index.php",
			"<?php header('Content-Type: application/json'); echo json_encode(['app'=>'"+name+"','runtime'=>'php','ok'=>true]);\n")
	}
	return fmt.Errorf("unknown template %q for runtime %q", template, runtime)
}

var runtimeTemplates = map[string]map[string]bool{
	"node":   {"express": true, "nextjs": true, "nestjs": true, "plain-node": true},
	"python": {"flask": true, "django": true, "fastapi": true, "wsgi": true},
	"php":    {"laravel": true, "plain-php": true},
}

// --- Dependency install ---

func runTool(ctx context.Context, dir string, env []string, name string, args ...string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		// allow ./venv/bin/... style
		if strings.HasPrefix(name, "./") {
			path = filepath.Join(dir, name)
			if _, err := os.Stat(path); err != nil {
				return "", fmt.Errorf("%s not found", name)
			}
		} else {
			return "", fmt.Errorf("%s is not installed on this server", name)
		}
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	text := out.String()
	if len(text) > 3000 {
		text = text[len(text)-3000:]
	}
	return text, err
}

func (a *app) installAppDeps(ctx context.Context, ap *PanelApp) (string, error) {
	root := a.appRoot(ap)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	switch ap.Runtime {
	case "node":
		if _, err := os.Stat(filepath.Join(root, "package.json")); err != nil {
			return "", fmt.Errorf("no package.json in app root")
		}
		out, err := runTool(ctx, root, nil, "npm", "install", "--omit=dev", "--no-audit", "--no-fund")
		if err != nil {
			return out, fmt.Errorf("npm install failed: %s", truncStr(out, 500))
		}
		if ap.Template == "nextjs" || ap.Template == "nestjs" {
			out2, err := runTool(ctx, root, nil, "npm", "run", "build")
			out += out2
			if err != nil {
				return out, fmt.Errorf("npm run build failed: %s", truncStr(out2, 500))
			}
		}
		return out, nil
	case "python":
		py := "python3"
		if ap.Version != "" && regexp.MustCompile(`^python3(\.\d+)?$`).MatchString(ap.Version) {
			py = ap.Version
		}
		venvPy := filepath.Join(root, "venv", "bin", "python")
		if _, err := os.Stat(venvPy); err != nil {
			out, err := runTool(ctx, root, nil, py, "-m", "venv", "venv")
			if err != nil {
				return out, fmt.Errorf("venv creation failed (install python3-venv): %s", truncStr(out, 400))
			}
		}
		req := filepath.Join(root, "requirements.txt")
		if data, err := os.ReadFile(req); err == nil && len(bytes.TrimSpace(data)) > 0 {
			out, err := runTool(ctx, root, nil, "./venv/bin/pip", "install", "-r", "requirements.txt")
			if err != nil {
				return out, fmt.Errorf("pip install failed: %s", truncStr(out, 500))
			}
			return out, nil
		}
		return "venv ready; requirements.txt empty", nil
	case "php":
		if ap.Template == "laravel" {
			if _, err := os.Stat(filepath.Join(root, "artisan")); err == nil {
				out, err := runTool(ctx, root, nil, "composer", "install", "--no-dev", "--no-interaction")
				if err != nil {
					return out, fmt.Errorf("composer install failed: %s", truncStr(out, 500))
				}
				return out, nil
			}
			// create-project into a temp dir then move in
			tmp := filepath.Join(root, ".laravel-tmp")
			os.RemoveAll(tmp)
			out, err := runTool(ctx, root, nil, "composer", "create-project", "laravel/laravel", ".laravel-tmp", "--no-interaction")
			if err != nil {
				return out, fmt.Errorf("composer create-project failed (is Composer + network available?): %s", truncStr(out, 500))
			}
			if _, err := copyTree(tmp, root); err != nil {
				return out, err
			}
			os.RemoveAll(tmp)
			return out, nil
		}
		return "no dependencies for plain PHP", nil
	}
	return "", fmt.Errorf("unknown runtime")
}

// --- systemd unit + process management ---

func renderSystemdUnit(a *app, ap *PanelApp) string {
	fields, _ := validateStartCommand(ap.StartCommand)
	for i, f := range fields {
		fields[i] = strings.ReplaceAll(f, "{port}", strconv.Itoa(ap.Port))
	}
	execLine := strings.Join(fields, " ")
	if strings.HasPrefix(fields[0], "./") {
		execLine = filepath.Join(a.appRoot(ap), fields[0]) + " " + strings.Join(fields[1:], " ")
	}
	var envLines strings.Builder
	fmt.Fprintf(&envLines, "Environment=PORT=%d\n", ap.Port)
	keys := []string{}
	for k := range ap.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&envLines, "Environment=%s=%s\n", k, ap.Env[k])
	}
	user := "www-data"
	if ap.Owner != a.admin.Username {
		if u := a.store.getUser(ap.Owner); u != nil && u.SystemStatus == "system user created" {
			user = ap.Owner
		}
	}
	return fmt.Sprintf(`[Unit]
Description=PexoraPanel app %s (%s)
After=network.target

[Service]
Type=simple
User=%s
WorkingDirectory=%s
ExecStart=%s
%sRestart=on-failure
RestartSec=3
StandardOutput=append:%s
StandardError=append:%s

[Install]
WantedBy=multi-user.target
`, ap.Name, ap.Domain, user, a.appRoot(ap), execLine, envLines.String(),
		a.appLogPath(ap), a.appLogPath(ap))
}

func (a *app) writeAppUnit(ap *PanelApp) (bool, string) {
	dir := filepath.Join(a.cfg.dataDir, "systemd")
	os.MkdirAll(dir, 0o755)
	unit := renderSystemdUnit(a, ap)
	path := filepath.Join(dir, "pexora-app-"+ap.ID+".service")
	if err := os.WriteFile(path, []byte(unit), 0o600); err != nil { // env values inside
		return false, err.Error()
	}
	if !a.cfg.applyApps {
		return false, "systemd unit generated at " + path + " (panel-managed process used; set PEXORA_APPLY_APPS=1 for systemd)"
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false, "systemctl not found — unit generated only"
	}
	dest := "/etc/systemd/system/pexora-app-" + ap.ID + ".service"
	if err := os.WriteFile(dest, []byte(unit), 0o600); err != nil {
		return false, "could not install unit (root?): " + err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return false, "daemon-reload failed: " + strings.TrimSpace(string(out))
	}
	return true, "systemd unit installed: " + dest
}

func (a *app) writeAppEnvFile(ap *PanelApp) {
	var b strings.Builder
	fmt.Fprintf(&b, "PORT=%d\n", ap.Port)
	keys := []string{}
	for k := range ap.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, ap.Env[k])
	}
	os.WriteFile(filepath.Join(a.appRoot(ap), ".env"), []byte(b.String()), 0o600)
}

func (a *app) appRunning(ap *PanelApp) bool {
	if a.cfg.applyApps {
		if out, err := exec.Command("systemctl", "is-active", "pexora-app-"+ap.ID).Output(); err == nil {
			return strings.TrimSpace(string(out)) == "active"
		}
		return false
	}
	a.procsMu.Lock()
	defer a.procsMu.Unlock()
	if a.procs == nil {
		return false
	}
	cmd, ok := a.procs[ap.ID]
	return ok && cmd.Process != nil && cmd.ProcessState == nil
}

func (a *app) startApp(ap *PanelApp) (string, error) {
	if a.appRunning(ap) {
		return "already running", nil
	}
	fields, err := validateStartCommand(ap.StartCommand)
	if err != nil {
		return "", err
	}
	for i, f := range fields {
		fields[i] = strings.ReplaceAll(strings.ReplaceAll(f, "{port}", strconv.Itoa(ap.Port)), "$PORT", strconv.Itoa(ap.Port))
	}
	a.writeAppEnvFile(ap)
	unitApplied, unitMsg := a.writeAppUnit(ap)
	if a.cfg.applyApps && unitApplied {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "systemctl", "enable", "--now", "pexora-app-"+ap.ID).CombinedOutput(); err != nil {
			ap.Status = "error"
			a.saveApp(ap)
			return unitMsg, fmt.Errorf("systemctl start failed: %s", strings.TrimSpace(string(out)))
		}
		ap.Status = "running"
		a.saveApp(ap)
		return unitMsg + "; started via systemd", nil
	}
	// Panel-managed child process.
	bin := fields[0]
	if strings.HasPrefix(bin, "./") {
		bin = filepath.Join(a.appRoot(ap), bin)
	} else if bin == "python" {
		if _, err := os.Stat(filepath.Join(a.appRoot(ap), "venv", "bin", "python")); err == nil {
			bin = filepath.Join(a.appRoot(ap), "venv", "bin", "python")
		} else {
			bin = "python3"
		}
	} else if bin == "gunicorn" || bin == "uvicorn" || bin == "flask" {
		cand := filepath.Join(a.appRoot(ap), "venv", "bin", bin)
		if _, err := os.Stat(cand); err == nil {
			bin = cand
		}
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		ap.Status = "not-installed"
		a.saveApp(ap)
		return unitMsg, fmt.Errorf("%s is not installed on this server — install the runtime (install.sh --with-node / --with-python) or run Install Dependencies", fields[0])
	}
	logFile, err := os.OpenFile(a.appLogPath(ap), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return unitMsg, err
	}
	cmd := exec.Command(path, fields[1:]...)
	cmd.Dir = a.appRoot(ap)
	env := append(os.Environ(), "PORT="+strconv.Itoa(ap.Port))
	for k, v := range ap.Env {
		env = append(env, k+"="+v)
	}
	cmd.Env = env
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		logFile.Close()
		ap.Status = "error"
		a.saveApp(ap)
		return unitMsg, fmt.Errorf("start failed: %w", err)
	}
	a.procsMu.Lock()
	if a.procs == nil {
		a.procs = map[string]*exec.Cmd{}
	}
	a.procs[ap.ID] = cmd
	a.procsMu.Unlock()
	ap.Status = "running"
	ap.PID = cmd.Process.Pid
	a.saveApp(ap)
	go func(id string, c *exec.Cmd, lf *os.File) {
		c.Wait()
		lf.Close()
		a.procsMu.Lock()
		delete(a.procs, id)
		a.procsMu.Unlock()
		for _, e := range a.store.snapshot().Apps {
			if e.ID == id && e.Status == "running" {
				e.Status = "stopped"
				e.PID = 0
				a.saveApp(e)
			}
		}
	}(ap.ID, cmd, logFile)
	// brief liveness check so instant crashes report honestly
	time.Sleep(400 * time.Millisecond)
	if !a.appRunning(ap) {
		ap.Status = "error"
		ap.PID = 0
		a.saveApp(ap)
		return unitMsg, fmt.Errorf("app exited immediately — check Logs")
	}
	return unitMsg + "; started as panel-managed process pid " + strconv.Itoa(ap.PID), nil
}

func (a *app) stopApp(ap *PanelApp) (string, error) {
	if a.cfg.applyApps {
		if _, err := exec.LookPath("systemctl"); err == nil {
			exec.Command("systemctl", "stop", "pexora-app-"+ap.ID).CombinedOutput()
		}
	}
	a.procsMu.Lock()
	cmd, ok := a.procs[ap.ID]
	a.procsMu.Unlock()
	if ok && cmd.Process != nil {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	ap.Status = "stopped"
	ap.PID = 0
	a.saveApp(ap)
	return "stopped", nil
}

// --- Handlers ---

func (a *app) handleListApps(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var out []map[string]any
	for _, ap := range a.store.snapshot().Apps {
		if a.owns(p, ap.Owner) {
			if ap.Status == "running" && !a.appRunning(ap) {
				ap.Status = "stopped"
				ap.PID = 0
				a.saveApp(ap)
			}
			out = append(out, appView(ap))
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "apps": out, "applyApps": a.cfg.applyApps})
}

func (a *app) handleCreateApp(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name         string            `json:"name"`
		Domain       string            `json:"domain"`
		Runtime      string            `json:"runtime"`
		Version      string            `json:"version"`
		Template     string            `json:"template"`
		StartCommand string            `json:"startCommand"`
		Env          map[string]string `json:"env"`
		InstallDeps  bool              `json:"installDeps"`
		Owner        string            `json:"owner"`
		GitURL       string            `json:"gitUrl"`
		GitBranch    string            `json:"gitBranch"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	p := a.principal(r)
	owner, err := a.resolveOwner(p, body.Owner)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	body.Name = strings.ToLower(strings.TrimSpace(body.Name))
	if !appNameRe.MatchString(body.Name) {
		writeError(w, 400, "app name must be lowercase letters/digits/hyphens")
		return
	}
	domain, err := validateDomain(body.Domain)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	templates, ok := runtimeTemplates[body.Runtime]
	if !ok {
		writeError(w, 400, "runtime must be node, python or php")
		return
	}
	if body.Template == "" {
		for t := range templates {
			body.Template = t
			break
		}
	}
	if !templates[body.Template] {
		writeError(w, 400, "template "+body.Template+" is not available for "+body.Runtime)
		return
	}
	for _, ap := range a.store.snapshot().Apps {
		if ap.Owner == owner && ap.Name == body.Name {
			writeError(w, 409, "app name already exists")
			return
		}
		if ap.Domain == domain {
			writeError(w, 409, "domain already used by app "+ap.Name)
			return
		}
	}
	if body.StartCommand == "" {
		body.StartCommand = defaultStartCommand(body.Runtime, body.Template)
	}
	if _, err := validateStartCommand(body.StartCommand); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	for k, v := range body.Env {
		if !envKeyRe.MatchString(k) || strings.ContainsAny(v, "\n\r") {
			writeError(w, 400, "invalid env var "+k)
			return
		}
	}
	port, err := a.allocatePort()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	id, _ := randomToken(8)
	ap := &PanelApp{ID: id, Owner: owner, Name: body.Name, Domain: domain,
		Runtime: body.Runtime, Version: body.Version, Template: body.Template,
		StartCommand: body.StartCommand, Port: port, Env: body.Env,
		Status: "stopped", CreatedAt: nowUTC()}
	root := a.appRoot(ap)
	os.MkdirAll(root, 0o755)
	gitMsg := ""
	if body.GitURL != "" {
		if err := a.gitCloneApp(r.Context(), ap, body.GitURL, body.GitBranch); err != nil {
			os.RemoveAll(root)
			writeError(w, 400, err.Error())
			return
		}
		gitMsg = "cloned " + body.GitURL
	} else if err := scaffoldApp(root, body.Runtime, body.Template, body.Name); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	a.saveApp(ap)
	a.writeAppEnvFile(ap)
	// Website record + reverse-proxy (or public/) vhost + DNS zone.
	site, _, err := a.ensureWebsiteRecord(owner, domain, "8.3")
	if err == nil {
		a.store.updateWebsite(site.ID, func(s *Website) error {
			if body.Runtime == "php" {
				s.PublicDir = "public"
				s.ProxyPort = 0
				// point docroot content at app root via symlink-free copy note:
			} else {
				s.ProxyPort = port
			}
			return nil
		})
		if fresh := a.store.getWebsite(site.ID); fresh != nil {
			// For PHP apps, serve from app root: copy scaffold public into docroot if empty-ish
			if body.Runtime == "php" {
				copyTree(root, a.store.docRoot(fresh))
			}
			a.regenerateVhost(fresh)
		}
	}
	depsMsg := "dependencies not installed yet — use Install Dependencies"
	if body.InstallDeps {
		out, err := a.installAppDeps(r.Context(), ap)
		if err != nil {
			ap.Status = "not-installed"
			a.saveApp(ap)
			depsMsg = err.Error()
			_ = out
		} else {
			depsMsg = "dependencies installed"
		}
	}
	_, unitMsg := a.writeAppUnit(ap)
	a.audit(p.Username, p.Role, "app.create", body.Name, body.Runtime+"/"+body.Template+" "+domain, clientIP(r))
	writeJSON(w, 201, map[string]any{"ok": true, "app": appView(ap),
		"message": strings.TrimSpace(gitMsg + " " + depsMsg + ". " + unitMsg)})
}

func (a *app) handleAppStart(w http.ResponseWriter, r *http.Request) {
	ap := a.appFor(r, r.PathValue("id"))
	if ap == nil {
		writeError(w, 404, "app not found")
		return
	}
	msg, err := a.startApp(ap)
	if err != nil {
		writeError(w, 502, err.Error())
		return
	}
	p := a.principal(r)
	a.audit(p.Username, p.Role, "app.start", ap.Name, ap.Domain, clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true, "app": appView(ap), "message": msg})
}

func (a *app) handleAppStop(w http.ResponseWriter, r *http.Request) {
	ap := a.appFor(r, r.PathValue("id"))
	if ap == nil {
		writeError(w, 404, "app not found")
		return
	}
	msg, _ := a.stopApp(ap)
	writeJSON(w, 200, map[string]any{"ok": true, "app": appView(ap), "message": msg})
}

func (a *app) handleAppRestart(w http.ResponseWriter, r *http.Request) {
	ap := a.appFor(r, r.PathValue("id"))
	if ap == nil {
		writeError(w, 404, "app not found")
		return
	}
	a.stopApp(ap)
	msg, err := a.startApp(ap)
	if err != nil {
		writeError(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "app": appView(ap), "message": msg})
}

func (a *app) handleDeleteApp(w http.ResponseWriter, r *http.Request) {
	ap := a.appFor(r, r.PathValue("id"))
	if ap == nil {
		writeError(w, 404, "app not found")
		return
	}
	a.stopApp(ap)
	_ = a.store.mutate(func(d *storeData) error {
		kept := d.Apps[:0]
		for _, e := range d.Apps {
			if e.ID != ap.ID {
				kept = append(kept, e)
			}
		}
		d.Apps = kept
		return nil
	})
	os.Remove(filepath.Join(a.cfg.dataDir, "systemd", "pexora-app-"+ap.ID+".service"))
	deletedFiles := false
	if r.URL.Query().Get("deleteFiles") == "true" {
		os.RemoveAll(a.appRoot(ap))
		os.Remove(a.appLogPath(ap))
		deletedFiles = true
	}
	p := a.principal(r)
	a.audit(p.Username, p.Role, "app.delete", ap.Name, ap.Domain, clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true, "filesDeleted": deletedFiles,
		"message": "app deleted; port " + strconv.Itoa(ap.Port) + " released"})
}

func (a *app) handleAppLogs(w http.ResponseWriter, r *http.Request) {
	ap := a.appFor(r, r.PathValue("id"))
	if ap == nil {
		writeError(w, 404, "app not found")
		return
	}
	data, err := os.ReadFile(a.appLogPath(ap))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": true, "logs": "", "message": "no logs yet — start the app first"})
		return
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) > 200 {
		lines = lines[len(lines)-200:]
	}
	writeJSON(w, 200, map[string]any{"ok": true, "logs": strings.Join(lines, "\n")})
}

func (a *app) handleAppEnvGet(w http.ResponseWriter, r *http.Request) {
	ap := a.appFor(r, r.PathValue("id"))
	if ap == nil {
		writeError(w, 404, "app not found")
		return
	}
	masked := map[string]string{}
	for k := range ap.Env {
		masked[k] = "••••••••"
	}
	writeJSON(w, 200, map[string]any{"ok": true, "env": masked,
		"note": "values are masked; saving replaces the whole set"})
}

func (a *app) handleAppEnvPut(w http.ResponseWriter, r *http.Request) {
	ap := a.appFor(r, r.PathValue("id"))
	if ap == nil {
		writeError(w, 404, "app not found")
		return
	}
	var body struct {
		Env map[string]string `json:"env"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	for k, v := range body.Env {
		if !envKeyRe.MatchString(k) || strings.ContainsAny(v, "\n\r") || len(v) > 4096 {
			writeError(w, 400, "invalid env var "+k)
			return
		}
	}
	ap.Env = body.Env
	a.saveApp(ap)
	a.writeAppEnvFile(ap)
	a.writeAppUnit(ap)
	writeJSON(w, 200, map[string]any{"ok": true, "message": "env saved (mode 0600) — restart the app to apply"})
}

func (a *app) handleAppInstallDeps(w http.ResponseWriter, r *http.Request) {
	ap := a.appFor(r, r.PathValue("id"))
	if ap == nil {
		writeError(w, 404, "app not found")
		return
	}
	out, err := a.installAppDeps(r.Context(), ap)
	if err != nil {
		ap.Status = "not-installed"
		a.saveApp(ap)
		writeJSON(w, 502, map[string]any{"ok": false, "error": err.Error(), "output": truncStr(out, 2000)})
		return
	}
	if ap.Status == "not-installed" {
		ap.Status = "stopped"
		a.saveApp(ap)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": "dependencies installed", "output": truncStr(out, 2000)})
}

// --- Deploy: zip + git ---

func validateGitURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("git URL must be a public https:// URL")
	}
	if u.User != nil {
		return fmt.Errorf("git URL must not contain credentials")
	}
	if !strings.HasSuffix(u.Path, ".git") && !strings.Contains(u.Host, "github.com") {
		return fmt.Errorf("git URL should end with .git")
	}
	return nil
}

func (a *app) gitCloneApp(ctx context.Context, ap *PanelApp, gitURL, branch string) error {
	if err := validateGitURL(gitURL); err != nil {
		return err
	}
	if branch == "" {
		branch = "main"
	}
	if !gitBranchRe.MatchString(branch) || strings.Contains(branch, "..") {
		return fmt.Errorf("invalid branch name")
	}
	root := a.appRoot(ap)
	tmp := root + ".clone-tmp"
	os.RemoveAll(tmp)
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	out, err := runTool(ctx, filepath.Dir(root), nil, "git", "clone", "--depth", "1",
		"--branch", branch, gitURL, tmp)
	if err != nil {
		os.RemoveAll(tmp)
		return fmt.Errorf("git clone failed: %s", truncStr(out, 400))
	}
	os.MkdirAll(root, 0o755)
	if _, err := copyTree(tmp, root); err != nil {
		return err
	}
	// keep .git for pull updates
	os.RemoveAll(filepath.Join(root, ".git"))
	os.Rename(filepath.Join(tmp, ".git"), filepath.Join(root, ".git"))
	os.RemoveAll(tmp)
	ap.GitURL = gitURL
	ap.GitBranch = branch
	return nil
}

func (a *app) handleAppDeployGit(w http.ResponseWriter, r *http.Request) {
	ap := a.appFor(r, r.PathValue("id"))
	if ap == nil {
		writeError(w, 404, "app not found")
		return
	}
	var body struct {
		GitURL string `json:"gitUrl"`
		Branch string `json:"branch"`
	}
	if r.ContentLength > 0 {
		decodeJSON(w, r, &body)
	}
	root := a.appRoot(ap)
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil && body.GitURL == "" {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		defer cancel()
		out, err := runTool(ctx, root, nil, "git", "pull", "--ff-only")
		if err != nil {
			writeError(w, 502, "git pull failed: "+truncStr(out, 400))
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "message": "pulled latest", "output": truncStr(out, 1000)})
		return
	}
	if err := a.gitCloneApp(r.Context(), ap, body.GitURL, body.Branch); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	a.saveApp(ap)
	p := a.principal(r)
	a.audit(p.Username, p.Role, "app.deploy.git", ap.Name, body.GitURL, clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true, "message": "cloned — run Install Dependencies, then Restart"})
}

func (a *app) handleAppDeployZip(w http.ResponseWriter, r *http.Request) {
	ap := a.appFor(r, r.PathValue("id"))
	if ap == nil {
		writeError(w, 404, "app not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 210<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeError(w, 400, "upload too large or invalid (limit 200 MB)")
		return
	}
	file, header, err := r.FormFile("archive")
	if err != nil {
		writeError(w, 400, "archive file field is required (.zip)")
		return
	}
	defer file.Close()
	tmp, err := os.CreateTemp("", "pexora-app-*.zip")
	if err != nil {
		writeError(w, 500, "could not store upload")
		return
	}
	defer os.Remove(tmp.Name())
	written, err := io.Copy(tmp, io.LimitReader(file, 200<<20))
	tmp.Close()
	if err != nil || written == 0 {
		writeError(w, 400, "upload failed or empty")
		return
	}
	n, err := extractZipSafe(tmp.Name(), a.appRoot(ap), 500<<20)
	if err != nil {
		writeError(w, 400, "zip extract failed: "+err.Error())
		return
	}
	p := a.principal(r)
	a.audit(p.Username, p.Role, "app.deploy.zip", ap.Name, header.Filename, clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true, "files": n,
		"message": "deployed " + strconv.Itoa(n) + " files — run Install Dependencies if needed, then Restart"})
}

func extractZipSafe(zipPath, dest string, maxBytes int64) (int, error) {
	info, err := os.Stat(zipPath)
	if err != nil {
		return 0, err
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, fmt.Errorf("not a valid .zip: %w", err)
	}
	defer zr.Close()
	if len(zr.File) > 100000 {
		return 0, fmt.Errorf("zip has too many entries")
	}
	files := 0
	var total int64
	for _, f := range zr.File {
		name := strings.TrimPrefix(f.Name, "./")
		if name == "" || strings.HasPrefix(name, "/") {
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		target, err := safeJoin(dest, name)
		if err != nil {
			return files, fmt.Errorf("unsafe path in zip: %s", f.Name)
		}
		if f.FileInfo().IsDir() {
			os.MkdirAll(target, 0o755)
			continue
		}
		total += int64(f.UncompressedSize64)
		if total > maxBytes {
			return files, fmt.Errorf("zip extracted size exceeds limit")
		}
		if info.Size() > 0 && total > 100*info.Size() && total > 100<<20 {
			return files, fmt.Errorf("zip compression ratio looks like a zip bomb — refused")
		}
		rc, err := f.Open()
		if err != nil {
			return files, err
		}
		os.MkdirAll(filepath.Dir(target), 0o755)
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			rc.Close()
			return files, err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, maxBytes))
		out.Close()
		rc.Close()
		if copyErr != nil {
			return files, copyErr
		}
		files++
	}
	return files, nil
}
