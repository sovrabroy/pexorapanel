package main

// Cron manager (v0.3): per-user jobs, a real 5-field cron parser with
// next-run computation, injection-safe generated crontab files in
// data/cron/<user>.crontab, applied via `crontab -u` only with
// PEXORA_APPLY_CRON=1 as root for a created system user.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// --- Cron expression parser ---

type cronExpr struct {
	minute, hour, dom, month, dow [64]bool
	domRestricted, dowRestricted  bool
	raw                           string
}

var cronAliases = map[string]string{
	"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *",
	"@monthly": "0 0 1 * *", "@weekly": "0 0 * * 0",
	"@daily": "0 0 * * *", "@midnight": "0 0 * * *",
	"@hourly": "0 * * * *",
}

var monthNames = map[string]int{
	"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
	"jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
var dowNames = map[string]int{
	"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
}

func parseCronField(field string, min, max int, names map[string]int, out *[64]bool) error {
	if field == "" {
		return errors.New("empty cron field")
	}
	for _, part := range strings.Split(field, ",") {
		if part == "" {
			return fmt.Errorf("invalid cron field %q", field)
		}
		step := 1
		base := part
		if i := strings.Index(part, "/"); i >= 0 {
			base = part[:i]
			n, err := strconv.Atoi(part[i+1:])
			if err != nil || n < 1 || n > max {
				return fmt.Errorf("invalid step in %q", part)
			}
			step = n
		}
		var lo, hi int
		value := func(s string) (int, error) {
			if names != nil {
				if v, ok := names[strings.ToLower(s)]; ok {
					return v, nil
				}
			}
			v, err := strconv.Atoi(s)
			if err != nil {
				return 0, fmt.Errorf("invalid cron value %q", s)
			}
			return v, nil
		}
		switch {
		case base == "*":
			lo, hi = min, max
		case strings.Contains(base, "-"):
			bits := strings.SplitN(base, "-", 2)
			var err error
			if lo, err = value(bits[0]); err != nil {
				return err
			}
			if hi, err = value(bits[1]); err != nil {
				return err
			}
			if lo > hi {
				return fmt.Errorf("invalid range %q", base)
			}
		default:
			v, err := value(base)
			if err != nil {
				return err
			}
			lo, hi = v, v
			if step > 1 {
				hi = max // "2/5" means 2-max step 5 in Vixie cron
			}
		}
		if lo < min || hi > max {
			return fmt.Errorf("cron value out of range %d-%d in %q", min, max, part)
		}
		for v := lo; v <= hi; v += step {
			out[v] = true
		}
	}
	return nil
}

func parseCron(raw string) (*cronExpr, error) {
	schedule := strings.TrimSpace(raw)
	if strings.ContainsAny(schedule, "\n\r\x00") {
		return nil, errors.New("schedule must be a single line")
	}
	if alias, ok := cronAliases[strings.ToLower(schedule)]; ok {
		schedule = alias
	}
	fields := strings.Fields(schedule)
	if len(fields) != 5 {
		return nil, errors.New("schedule must have 5 fields: minute hour day-of-month month day-of-week (or @daily/@hourly/…)")
	}
	e := &cronExpr{raw: strings.Join(fields, " ")}
	if err := parseCronField(fields[0], 0, 59, nil, &e.minute); err != nil {
		return nil, fmt.Errorf("minute: %w", err)
	}
	if err := parseCronField(fields[1], 0, 23, nil, &e.hour); err != nil {
		return nil, fmt.Errorf("hour: %w", err)
	}
	if err := parseCronField(fields[2], 1, 31, nil, &e.dom); err != nil {
		return nil, fmt.Errorf("day-of-month: %w", err)
	}
	if err := parseCronField(fields[3], 1, 12, monthNames, &e.month); err != nil {
		return nil, fmt.Errorf("month: %w", err)
	}
	// Day-of-week 0-7, both 0 and 7 are Sunday.
	var dow [64]bool
	if err := parseCronField(fields[4], 0, 7, dowNames, &dow); err != nil {
		return nil, fmt.Errorf("day-of-week: %w", err)
	}
	for i := 0; i <= 7; i++ {
		if dow[i] {
			e.dow[i%7] = true
		}
	}
	e.domRestricted = fields[2] != "*"
	e.dowRestricted = fields[4] != "*"
	return e, nil
}

func (e *cronExpr) matches(t time.Time) bool {
	if !e.minute[t.Minute()] || !e.hour[t.Hour()] || !e.month[int(t.Month())] {
		return false
	}
	domOK := e.dom[t.Day()]
	dowOK := e.dow[int(t.Weekday())]
	// Standard cron: when both dom and dow are restricted, either matches.
	if e.domRestricted && e.dowRestricted {
		return domOK || dowOK
	}
	return domOK && dowOK
}

// nextRun returns the first matching minute strictly after from.
// Searches up to ~4 years (leap-day schedules).
func (e *cronExpr) nextRun(from time.Time) (time.Time, bool) {
	t := from.Truncate(time.Minute).Add(time.Minute)
	limit := t.AddDate(4, 0, 2)
	for t.Before(limit) {
		if e.matches(t) {
			return t, true
		}
		t = t.Add(time.Minute)
	}
	return time.Time{}, false
}

// humanCron renders a plain-language preview for common shapes.
func humanCron(raw string) string {
	e, err := parseCron(raw)
	if err != nil {
		return "invalid schedule"
	}
	f := strings.Fields(e.raw)
	switch e.raw {
	case "* * * * *":
		return "Every minute"
	case "0 * * * *":
		return "Every hour, on the hour"
	case "0 0 * * *":
		return "Every day at midnight"
	case "0 0 * * 0":
		return "Every Sunday at midnight"
	case "0 0 1 * *":
		return "On the 1st of every month at midnight"
	}
	if strings.HasPrefix(f[0], "*/") && f[1] == "*" && f[2] == "*" && f[3] == "*" && f[4] == "*" {
		return "Every " + strings.TrimPrefix(f[0], "*/") + " minutes"
	}
	if strings.HasPrefix(f[1], "*/") && f[2] == "*" && f[3] == "*" && f[4] == "*" {
		return fmt.Sprintf("Every %s hours at minute %s", strings.TrimPrefix(f[1], "*/"), f[0])
	}
	// Fixed time of day?
	if isNumber(f[0]) && isNumber(f[1]) {
		when := fmt.Sprintf("at %02s:%02s", pad2(f[1]), pad2(f[0]))
		switch {
		case f[2] == "*" && f[3] == "*" && f[4] == "*":
			return "Every day " + when
		case f[2] == "*" && f[3] == "*" && dowNames[strings.ToLower(f[4])] >= 0 && !isNumber(f[4]):
			return "Every " + titleCase(f[4]) + " " + when
		case f[2] == "*" && f[3] == "*" && isNumber(f[4]):
			days := []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}
			if n, _ := strconv.Atoi(f[4]); n >= 0 && n <= 7 {
				return "Every " + days[n] + " " + when
			}
		case isNumber(f[2]) && f[3] == "*" && f[4] == "*":
			return "On day " + f[2] + " of every month " + when
		}
	}
	return "Custom schedule: " + e.raw + " (minute hour day month weekday)"
}

func isNumber(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}
func pad2(s string) string {
	if len(s) == 1 {
		return "0" + s
	}
	return s
}
func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + strings.ToLower(s[1:])
}

// --- Validation (crontab injection defence) ---

func validateCronJob(label, schedule, command, email string) (*cronExpr, error) {
	for name, v := range map[string]string{"label": label, "command": command, "email": email} {
		if strings.ContainsAny(v, "\n\r\x00") {
			return nil, fmt.Errorf("%s must be a single line (newlines would inject extra crontab lines)", name)
		}
	}
	if len(label) > 120 {
		return nil, errors.New("label is too long (max 120 characters)")
	}
	command = strings.TrimSpace(command)
	if command == "" {
		return nil, errors.New("command is required")
	}
	if len(command) > 1000 {
		return nil, errors.New("command is too long (max 1000 characters)")
	}
	if email != "" {
		if _, err := validateEmail(email); err != nil {
			return nil, err
		}
	}
	return parseCron(schedule)
}

// renderCrontab builds one user's crontab file content. Only enabled jobs
// are active lines; disabled jobs are kept as comments. MAILTO is set
// per-job through the dedicated email field only.
func renderCrontab(owner string, jobs []*CronJob) string {
	var b strings.Builder
	b.WriteString("# Generated by PexoraPanel v" + version + " for " + owner + " — do not edit by hand.\n")
	b.WriteString("PATH=/usr/local/bin:/usr/bin:/bin\n")
	b.WriteString("SHELL=/bin/sh\n")
	sorted := append([]*CronJob(nil), jobs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].CreatedAt < sorted[j].CreatedAt })
	for _, j := range sorted {
		label := strings.ReplaceAll(j.Label, "\n", " ")
		if label != "" {
			b.WriteString("# " + label + " (" + j.ID + ")\n")
		}
		if !j.Enabled {
			b.WriteString("# disabled: " + j.Schedule + " " + j.Command + "\n")
			continue
		}
		if j.Email != "" {
			b.WriteString("MAILTO=" + j.Email + "\n")
		} else {
			b.WriteString("MAILTO=\"\"\n")
		}
		b.WriteString(j.Schedule + " " + j.Command + "\n")
	}
	return b.String()
}

func (a *app) crontabPath(owner string) string {
	return filepath.Join(a.cfg.dataDir, "cron", owner+".crontab")
}

// regenerateCrontab writes data/cron/<owner>.crontab and, only with
// PEXORA_APPLY_CRON=1 as root for a created system user, installs it via
// `crontab -u <user> <file>` (no shell, validated username).
func (a *app) regenerateCrontab(owner string) (bool, string) {
	dir := filepath.Join(a.cfg.dataDir, "cron")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return false, "could not create cron dir: " + err.Error()
	}
	jobs := []*CronJob{}
	for _, j := range a.store.snapshot().CronJobs {
		if j.Owner == owner {
			jobs = append(jobs, j)
		}
	}
	path := a.crontabPath(owner)
	if err := os.WriteFile(path, []byte(renderCrontab(owner, jobs)), 0o640); err != nil {
		return false, "could not write crontab file: " + err.Error()
	}
	if !a.cfg.applyCron {
		return false, "crontab written to data/cron/" + owner +
			".crontab only — set PEXORA_APPLY_CRON=1 (panel as root) to install it for the system user"
	}
	if a.currentEUID() != 0 {
		return false, "PEXORA_APPLY_CRON is on but the panel is not running as root — crontab NOT installed"
	}
	if owner == a.admin.Username {
		return false, "admin cron jobs are not installed as a system crontab (no admin system user) — file kept in data/cron"
	}
	u := a.store.getUser(owner)
	if u == nil || u.SystemStatus != "system user created" {
		return false, "system user for " + owner + " not created yet — crontab NOT installed (see PEXORA_APPLY_USERS)"
	}
	crontab, err := exec.LookPath("crontab")
	if err != nil {
		return false, "crontab command not found — install cron/cronie on the server"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, crontab, "-u", owner, path).CombinedOutput()
	if err != nil {
		return false, "crontab install failed: " + strings.TrimSpace(string(out))
	}
	return true, "crontab installed for system user " + owner
}

func cronView(j *CronJob) map[string]any {
	view := map[string]any{
		"id": j.ID, "owner": j.Owner, "label": j.Label,
		"schedule": j.Schedule, "command": j.Command, "email": j.Email,
		"enabled": j.Enabled, "human": humanCron(j.Schedule),
		"lastRunAt": j.LastRunAt, "lastOutput": j.LastOutput,
		"createdAt": j.CreatedAt,
	}
	if j.LastExit != nil {
		view["lastExit"] = *j.LastExit
	}
	if e, err := parseCron(j.Schedule); err == nil {
		if next, ok := e.nextRun(time.Now()); ok {
			view["nextRun"] = next.UTC().Format(time.RFC3339)
		}
	}
	return view
}

// --- HTTP handlers ---

func (a *app) handleListCron(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	ownerFilter := ""
	if p.isAdmin() {
		ownerFilter = r.URL.Query().Get("owner")
	}
	jobs := []map[string]any{}
	for _, j := range a.store.snapshot().CronJobs {
		if !a.owns(p, j.Owner) {
			continue
		}
		if ownerFilter != "" && j.Owner != ownerFilter {
			continue
		}
		jobs = append(jobs, cronView(j))
	}
	// Presets built from the principal's own websites.
	presets := []map[string]any{}
	for _, s := range a.visibleWebsites(r) {
		docRoot := a.store.docRoot(s)
		presets = append(presets,
			map[string]any{"id": "wp-cron-" + s.ID, "label": "WordPress cron — " + s.Domain,
				"schedule": "*/5 * * * *",
				"command":  "curl -fsS https://" + s.Domain + "/wp-cron.php?doing_wp_cron >/dev/null 2>&1"},
			map[string]any{"id": "backup-" + s.ID, "label": "Daily backup — " + s.Domain,
				"schedule": "0 3 * * *",
				"command": "tar -czf " + filepath.Join(a.backupsDir(), s.Domain+"-$(date +\\%Y\\%m\\%d).tar.gz") +
					" -C " + docRoot + " ."},
			map[string]any{"id": "cache-" + s.ID, "label": "Clear cache — " + s.Domain,
				"schedule": "0 4 * * *",
				"command":  "find " + filepath.Join(docRoot, "wp-content/cache") + " -type f -delete 2>/dev/null || true"},
		)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "jobs": jobs, "presets": presets,
		"applyCron": a.cfg.applyCron, "runNowEnabled": a.cfg.cronRunEnabled || a.cfg.terminalEnabled,
		"note": "Jobs are written to data/cron/<user>.crontab and installed for the system user " +
			"only with PEXORA_APPLY_CRON=1 (panel as root). Run-now needs PEXORA_CRON_RUN=1 or the terminal enabled.",
	})
}

func (a *app) handleCreateCron(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Label    string `json:"label"`
		Schedule string `json:"schedule"`
		Command  string `json:"command"`
		Email    string `json:"email"`
		Enabled  *bool  `json:"enabled"`
		Owner    string `json:"owner"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	owner, err := a.resolveOwner(p, body.Owner)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	expr, err := validateCronJob(body.Label, body.Schedule, body.Command, body.Email)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := randomToken(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	job := &CronJob{
		ID: id, Owner: owner, Label: strings.TrimSpace(body.Label),
		Schedule: expr.raw, Command: strings.TrimSpace(body.Command),
		Email: strings.TrimSpace(body.Email), Enabled: enabled,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := a.store.mutate(func(d *storeData) error {
		d.CronJobs = append(d.CronJobs, job)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	applied, msg := a.regenerateCrontab(owner)
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok": true, "job": cronView(job),
		"crontabApplied": applied, "crontabMessage": msg,
		"message": "Cron job created: " + humanCron(job.Schedule),
	})
}

func (a *app) cronJobFor(r *http.Request, id string) *CronJob {
	p := a.principal(r)
	for _, j := range a.store.snapshot().CronJobs {
		if j.ID == id && a.owns(p, j.Owner) {
			return j
		}
	}
	return nil
}

func (a *app) handleUpdateCron(w http.ResponseWriter, r *http.Request) {
	job := a.cronJobFor(r, r.PathValue("id"))
	if job == nil {
		writeError(w, http.StatusNotFound, "cron job not found")
		return
	}
	var body struct {
		Label    *string `json:"label"`
		Schedule *string `json:"schedule"`
		Command  *string `json:"command"`
		Email    *string `json:"email"`
		Enabled  *bool   `json:"enabled"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	merged := *job
	if body.Label != nil {
		merged.Label = *body.Label
	}
	if body.Schedule != nil {
		merged.Schedule = *body.Schedule
	}
	if body.Command != nil {
		merged.Command = *body.Command
	}
	if body.Email != nil {
		merged.Email = *body.Email
	}
	if body.Enabled != nil {
		merged.Enabled = *body.Enabled
	}
	expr, err := validateCronJob(merged.Label, merged.Schedule, merged.Command, merged.Email)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	merged.Schedule = expr.raw
	merged.Command = strings.TrimSpace(merged.Command)
	err = a.store.mutate(func(d *storeData) error {
		for i, j := range d.CronJobs {
			if j.ID == job.ID {
				d.CronJobs[i] = &merged
				return nil
			}
		}
		return errors.New("cron job not found")
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	applied, msg := a.regenerateCrontab(job.Owner)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "job": cronView(&merged),
		"crontabApplied": applied, "crontabMessage": msg,
	})
}

func (a *app) handleDeleteCron(w http.ResponseWriter, r *http.Request) {
	job := a.cronJobFor(r, r.PathValue("id"))
	if job == nil {
		writeError(w, http.StatusNotFound, "cron job not found")
		return
	}
	err := a.store.mutate(func(d *storeData) error {
		for i, j := range d.CronJobs {
			if j.ID == job.ID {
				d.CronJobs = append(d.CronJobs[:i], d.CronJobs[i+1:]...)
				return nil
			}
		}
		return errors.New("cron job not found")
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	applied, msg := a.regenerateCrontab(job.Owner)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "message": "Cron job deleted",
		"crontabApplied": applied, "crontabMessage": msg,
	})
}

// handleRunCron runs a job now, only when explicitly enabled
// (PEXORA_CRON_RUN=1 or terminal on). It runs the owner's own command
// through /bin/sh exactly like cron would, with a timeout, and records
// last run time + exit status + truncated output.
func (a *app) handleRunCron(w http.ResponseWriter, r *http.Request) {
	job := a.cronJobFor(r, r.PathValue("id"))
	if job == nil {
		writeError(w, http.StatusNotFound, "cron job not found")
		return
	}
	if !a.cfg.cronRunEnabled && !a.cfg.terminalEnabled {
		writeError(w, http.StatusForbidden,
			"run-now is disabled — the job runs on the server schedule after the crontab is applied. "+
				"Enable PEXORA_CRON_RUN=1 (or PEXORA_TERMINAL=1) to allow run-now.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", job.Command)
	out, runErr := cmd.CombinedOutput()
	exitCode := 0
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	output := string(out)
	if len(output) > 4096 {
		output = output[:4096] + "\n…(truncated)"
	}
	now := time.Now().UTC().Format(time.RFC3339)
	a.store.mutate(func(d *storeData) error {
		for _, j := range d.CronJobs {
			if j.ID == job.ID {
				j.LastRunAt = now
				code := exitCode
				j.LastExit = &code
				j.LastOutput = output
			}
		}
		return nil
	})
	updated := a.cronJobFor(r, job.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "job": cronView(updated), "exitCode": exitCode, "output": output,
		"message": fmt.Sprintf("Ran now as the panel user, exit code %d", exitCode),
	})
}
