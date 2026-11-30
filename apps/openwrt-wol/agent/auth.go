package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"sync"
	"time"
)

const (
	wakeDomain = "crossdesk.wol.v1"
	// Routers without a battery-backed clock drift; keep the window generous.
	maxClockSkew = 5 * time.Minute
)

// WakeMAC is the request authenticator shared with the CrossDesk clients.
func WakeMAC(key, agentID, mac string, ts int64, nonce string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(wakeDomain + "\n" + agentID + "\n" + mac + "\n" +
		strconv.FormatInt(ts, 10) + "\n" + nonce))
	return hex.EncodeToString(h.Sum(nil))
}

type Verifier struct {
	Key string
	Now func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time
}

// Verify returns an error code, or "" when the request is authentic and fresh.
func (v *Verifier) Verify(agentID, mac string, ts int64, nonce, auth string) string {
	if v.Key == "" {
		return "AGENT_NOT_CONFIGURED"
	}
	if !hmac.Equal([]byte(WakeMAC(v.Key, agentID, mac, ts, nonce)), []byte(auth)) {
		return "BAD_AUTH"
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	sent := time.Unix(ts, 0)
	if sent.Before(now.Add(-maxClockSkew)) || sent.After(now.Add(maxClockSkew)) {
		return "CLOCK_SKEW"
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.seen == nil {
		v.seen = map[string]time.Time{}
	}
	for old, expires := range v.seen {
		if now.After(expires) {
			delete(v.seen, old)
		}
	}
	if _, replay := v.seen[nonce]; replay {
		return "REPLAYED"
	}
	if len(v.seen) >= 4096 {
		return "AGENT_BUSY"
	}
	v.seen[nonce] = sent.Add(2 * maxClockSkew)
	return ""
}
