package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func totpCode(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset])&0x7f)<<24 | uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 | uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000)
}

func verifyTOTP(secret, code string, at ...time.Time) bool {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).
		DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return false
	}
	code = strings.TrimSpace(code)
	now := time.Now()
	if len(at) > 0 {
		now = at[0]
	}
	counter := uint64(now.Unix() / 30)
	for _, d := range []int64{-1, 0, 1} {
		if hmac.Equal([]byte(totpCode(key, uint64(int64(counter)+d))), []byte(code)) {
			return true
		}
	}
	return false
}

func hashRecoveryCode(code string) string { return recoveryHash(code) }
func verifyRecoveryCode(hash, code string) bool {
	norm := strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(code)), "-", "")
	return hash == recoveryHash(norm) || hash == recoveryHash(code)
}

func recoveryHash(code string) string {
	h := sha256.Sum256([]byte(strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(code)), "-", "")))
	return hex.EncodeToString(h[:])
}

// checkSecondFactor returns (ok, required).
func (a *app) checkSecondFactor(username, code string) (bool, bool) {
	if username == a.admin.Username {
		if !a.admin.TOTPEnabled {
			return true, false
		}
		if verifyTOTP(a.admin.TOTPSecret, code) {
			return true, true
		}
		for i, h := range a.admin.RecoveryHashes {
			if h == recoveryHash(code) {
				a.admin.RecoveryHashes = append(a.admin.RecoveryHashes[:i], a.admin.RecoveryHashes[i+1:]...)
				saveAdmin(a.cfg.dataDir, a.admin)
				return true, true
			}
		}
		return false, true
	}
	for _, u := range a.store.snapshot().Users {
		if u.Username == username && u.TOTPEnabled {
			if verifyTOTP(u.TOTPSecret, code) {
				return true, true
			}
			for _, h := range u.RecoveryHashes {
				if h == recoveryHash(code) {
					return true, true
				}
			}
			return false, true
		}
	}
	return true, false
}

func (a *app) handle2FAEnroll(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if p.isAdmin() && !verifyPassword(a.admin, body.Password) {
		writeError(w, http.StatusUnauthorized, "wrong password")
		return
	}
	raw := make([]byte, 20)
	rand.Read(raw)
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	if p.isAdmin() {
		a.admin.TOTPPending = secret
		saveAdmin(a.cfg.dataDir, a.admin)
	} else {
		a.store.mutate(func(d *storeData) error {
			for _, u := range d.Users {
				if u.Username == p.Username {
					u.TOTPPending = secret
				}
			}
			return nil
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "secret": secret,
		"otpauthUri": "otpauth://totp/PexoraPanel:" + p.Username + "?secret=" + secret + "&issuer=PexoraPanel",
		"message":    "Add the secret to your authenticator app, then verify a code."})
}

func (a *app) handle2FAVerify(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	pending := ""
	if p.isAdmin() {
		pending = a.admin.TOTPPending
	} else {
		for _, u := range a.store.snapshot().Users {
			if u.Username == p.Username {
				pending = u.TOTPPending
			}
		}
	}
	if pending == "" || !verifyTOTP(pending, body.Code) {
		writeError(w, http.StatusBadRequest, "wrong code — try again")
		return
	}
	codes := make([]string, 8)
	hashes := make([]string, 8)
	for i := range codes {
		tok, _ := randomToken(5)
		codes[i] = strings.ToUpper(tok[:5] + "-" + tok[5:])
		hashes[i] = recoveryHash(codes[i])
	}
	if p.isAdmin() {
		a.admin.TOTPSecret, a.admin.TOTPPending = pending, ""
		a.admin.TOTPEnabled, a.admin.RecoveryHashes = true, hashes
		saveAdmin(a.cfg.dataDir, a.admin)
	} else {
		a.store.mutate(func(d *storeData) error {
			for _, u := range d.Users {
				if u.Username == p.Username {
					u.TOTPSecret, u.TOTPPending = pending, ""
					u.TOTPEnabled, u.RecoveryHashes = true, hashes
				}
			}
			return nil
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "recoveryCodes": codes,
		"message": "2FA enabled"})
}

func (a *app) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if p.isAdmin() {
		if !verifyPassword(a.admin, body.Password) ||
			!verifyTOTP(a.admin.TOTPSecret, body.Code) {
			writeError(w, http.StatusUnauthorized, "wrong password or code")
			return
		}
		a.admin.TOTPEnabled, a.admin.TOTPSecret, a.admin.RecoveryHashes = false, "", nil
		saveAdmin(a.cfg.dataDir, a.admin)
	} else {
		a.store.mutate(func(d *storeData) error {
			for _, u := range d.Users {
				if u.Username == p.Username {
					u.TOTPEnabled, u.TOTPSecret, u.RecoveryHashes = false, "", nil
				}
			}
			return nil
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "2FA disabled"})
}
