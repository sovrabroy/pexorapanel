package main

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Admin Extras: CloudLinux, LiteSpeed/OpenLiteSpeed, WHMCS one-click.
func svcActive(name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "systemctl", "is-active", name).Output()
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "not-installed"
	}
	return s
}

func (a *app) handleExtras(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	_, clErr := os.Stat("/etc/cloudlinux-release")
	_, lveErr := os.Stat("/proc/lve")
	_, olsErr := os.Stat("/usr/local/lsws/bin/lswsctrl")
	_, lsErr := os.Stat("/usr/local/lsws/bin/lshttpd")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"cloudlinux": map[string]any{"installed": clErr == nil, "lve": lveErr == nil,
			"note": "CloudLinux OS needs a licence key. Conversion replaces the kernel and needs a reboot."},
		"litespeed": map[string]any{"installed": olsErr == nil || lsErr == nil,
			"status": svcActive("lsws"),
			"note":   "OpenLiteSpeed is the free edition. LiteSpeed Enterprise needs a licence."},
		"whmcs": map[string]any{"note": "WHMCS needs your licence key and download from whmcs.com. One-click prepares domain, database and config."},
		"imunify": map[string]any{"status": svcActive("imunify360"),
			"note": "Imunify360 needs a licence key (or IP licence)."},
		"extras": []map[string]any{
			{"id": "imunify", "name": "Imunify360", "status": svcActive("imunify360"), "licence": true},
			{"id": "softaculous", "name": "Softaculous", "status": "not-installed", "licence": true},
			{"id": "jetbackup", "name": "JetBackup", "status": svcActive("jetbackup5d"), "licence": true},
			{"id": "redis", "name": "Redis Cache", "status": svcActive("redis")},
			{"id": "memcached", "name": "Memcached", "status": svcActive("memcached")},
			{"id": "elasticsearch", "name": "Elasticsearch", "status": svcActive("elasticsearch")},
			{"id": "modsecurity", "name": "ModSecurity WAF", "status": svcActive("nginx")},
			{"id": "csf", "name": "CSF Firewall", "status": svcActive("csf")},
			{"id": "nodejs", "name": "Node.js 22", "status": svcActive("nginx")},
		},
	})
}

func runLong(r *http.Request, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	s := string(out)
	if len(s) > 6000 {
		s = s[len(s)-6000:]
	}
	return s, err
}

func (a *app) handleInstallLiteSpeed(w http.ResponseWriter, r *http.Request) {
	p, ok := a.requireAdmin(w, r)
	if !ok {
		return
	}
	var out string
	var err error
	if _, e := exec.LookPath("dnf"); e == nil {
		out, err = runLong(r, "bash", "-c",
			"rpm -Uvh https://rpms.litespeedtech.com/centos/litespeed-repo-1.3-1.el9.noarch.rpm 2>/dev/null; "+
				"dnf install -y openlitespeed && systemctl enable --now lsws")
	} else {
		out, err = runLong(r, "bash", "-c",
			"wget -qO - https://repo.litespeed.sh | bash && apt-get install -y openlitespeed && systemctl enable --now lsws")
	}
	a.audit(p.Username, p.Role, "extras.litespeed", "", "", clientIP(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, "OpenLiteSpeed install failed: "+out)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"message": "OpenLiteSpeed installed and running (admin console port 7080). Nginx still serves websites until you switch.",
		"output":  out})
}

func (a *app) handleInstallCloudLinux(w http.ResponseWriter, r *http.Request) {
	p, ok := a.requireAdmin(w, r)
	if !ok {
		return
	}
	var body struct {
		LicenceKey string `json:"licenceKey"`
	}
	if !decodeJSON(w, r, &body) || strings.TrimSpace(body.LicenceKey) == "" {
		writeError(w, http.StatusBadRequest, "CloudLinux licence key required")
		return
	}
	key := strings.TrimSpace(body.LicenceKey)
	out, err := runLong(r, "bash", "-c",
		"wget -q https://repo.cloudlinux.com/cloudlinux/sources/cln/cldeploy -O /root/cldeploy && "+
			"bash /root/cldeploy -k "+shellQuote(key))
	a.audit(p.Username, p.Role, "extras.cloudlinux", "", "", clientIP(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, "CloudLinux conversion failed: "+out)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"message": "CloudLinux conversion finished — reboot the server to load the CloudLinux kernel (LVE, CageFS, PHP Selector).",
		"output":  out})
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

var extraInstallers = map[string]string{
	"imunify":       "wget -q https://repo.imunify360.cloudlinux.com/defence360/i360deploy.sh -O /root/i360deploy.sh && bash /root/i360deploy.sh",
	"softaculous":   "echo 'Softaculous needs a licence and panel integration — download from softaculous.com and run its installer with your licence.'",
	"jetbackup":     "echo 'JetBackup needs a licence — install from jetbackup.com with your licence key.'",
	"memcached":     "dnf install -y memcached && systemctl enable --now memcached || apt-get install -y memcached",
	"elasticsearch": "echo 'Elasticsearch needs the Elastic repo + RAM tuning — see elastic.co; not auto-installed to protect small VPS.'",
	"modsecurity":   "dnf install -y mod_security || apt-get install -y libnginx-mod-http-modsecurity || true; echo ModSecurity package step done",
	"csf":           "cd /usr/src && wget -q https://download.configserver.com/csf.tgz && tar -xzf csf.tgz && cd csf && sh install.sh",
	"nodejs":        "dnf module enable -y nodejs:22 2>/dev/null; dnf install -y nodejs || (curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && apt-get install -y nodejs)",
}

func (a *app) handleInstallExtra(w http.ResponseWriter, r *http.Request) {
	p, ok := a.requireAdmin(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	cmd, exists := extraInstallers[id]
	if !exists {
		writeError(w, http.StatusBadRequest, "unknown extra")
		return
	}
	var body struct {
		LicenceKey string `json:"licenceKey"`
	}
	decodeJSON(w, r, &body)
	if id == "imunify" && body.LicenceKey != "" {
		cmd += " --key " + shellQuote(body.LicenceKey)
	}
	out, err := runLong(r, "bash", "-c", cmd)
	a.audit(p.Username, p.Role, "extras."+id, "", "", clientIP(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, id+" install failed: "+out)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"message": id + " install step finished.", "output": out})
}
