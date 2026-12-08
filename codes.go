package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Pairing by code: a host can't always show a QR code or hand over a link (another
// computer across an air gap). So it seals its pairing link with a key stretched from six
// random words (protocol/paircode.ts) and parks the sealed box here under a short slot
// number; the device is told "47-maple-orbit-tiger-crisp-lunar-sword", fetches slot 47 and
// opens the box with the words. The relay only ever holds the sealed box: it can't read
// it, and a changed box doesn't open. A box lives a few minutes, then it's gone.

const (
	maxCodeBox     = 4096             // bytes of sealed box
	maxCodeTTL     = 15 * time.Minute // the longest a box is kept
	maxCodes       = 10_000           // boxes kept at once, from everyone
	maxCodesPerIP  = 20               // from one address at once
	codeSlotDigits = 4                // slots are 10…9999: short to type
)

type codeBox struct {
	box     string
	token   string
	expires time.Time
	ip      string
}

// Codes is the mailbox of sealed pairing boxes, by slot.
type Codes struct {
	mu    sync.Mutex
	boxes map[int]*codeBox
	now   func() time.Time
	// ip is who's asking (the hub's: through its trusted proxies).
	ip func(*http.Request) string
}

func NewCodes(ip func(*http.Request) string) *Codes {
	c := &Codes{boxes: map[int]*codeBox{}, now: time.Now, ip: ip}
	go func() {
		for range time.Tick(30 * time.Second) {
			c.mu.Lock()
			c.expireLocked()
			c.mu.Unlock()
		}
	}()
	return c
}

func (c *Codes) expireLocked() {
	now := c.now()
	for slot, b := range c.boxes {
		if now.After(b.expires) {
			delete(c.boxes, slot)
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// freeSlotLocked picks a random free slot: two digits while there's room, then more.
func (c *Codes) freeSlotLocked() (int, bool) {
	for digits, hi := 2, 100; digits <= codeSlotDigits; digits, hi = digits+1, hi*10 {
		lo := hi / 10
		if digits == 2 {
			lo = 10
		}
		for try := 0; try < 30; try++ {
			n, _ := rand.Int(rand.Reader, big.NewInt(int64(hi-lo)))
			slot := lo + int(n.Int64())
			if _, taken := c.boxes[slot]; !taken {
				return slot, true
			}
		}
	}
	return 0, false
}

// Post keeps a sealed box: {"box", "ttl" (seconds)} → {"slot", "delete" (a token to take it
// away early), "expires"}.
func (c *Codes) Post(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Box string `json:"box"`
		TTL int    `json:"ttl"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCodeBox+512)).Decode(&req); err != nil || req.Box == "" || len(req.Box) > maxCodeBox {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a sealed box (up to 4 KB) is needed"})
		return
	}
	ttl := time.Duration(req.TTL) * time.Second
	if ttl <= 0 || ttl > maxCodeTTL {
		ttl = maxCodeTTL
	}
	ip := c.ip(r)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked()
	mine := 0
	for _, b := range c.boxes {
		if b.ip == ip {
			mine++
		}
	}
	if len(c.boxes) >= maxCodes || mine >= maxCodesPerIP {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many pairing codes right now: try again in a few minutes"})
		return
	}
	slot, ok := c.freeSlotLocked()
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no free slot: try again in a few minutes"})
		return
	}
	tok := make([]byte, 16)
	rand.Read(tok)
	b := &codeBox{box: req.Box, token: base64.RawURLEncoding.EncodeToString(tok), expires: c.now().Add(ttl), ip: ip}
	c.boxes[slot] = b
	writeJSON(w, http.StatusCreated, map[string]any{"slot": slot, "delete": b.token, "expires": b.expires.UnixMilli()})
}

// Get hands a slot's box to whoever asks (it's sealed): {"box"}, or 404 once it's gone.
func (c *Codes) Get(w http.ResponseWriter, r *http.Request) {
	slot, err := strconv.Atoi(r.PathValue("slot"))
	c.mu.Lock()
	b := c.boxes[slot]
	if b != nil && c.now().After(b.expires) {
		delete(c.boxes, slot)
		b = nil
	}
	c.mu.Unlock()
	if err != nil || b == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such code (it expired, or was mistyped)"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"box": b.box})
}

// Delete takes a box away before it expires (the host paired, or stopped): its token in
// the Authorization header ("Bearer TOKEN").
func (c *Codes) Delete(w http.ResponseWriter, r *http.Request) {
	slot, _ := strconv.Atoi(r.PathValue("slot"))
	tok := r.Header.Get("Authorization")
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.boxes[slot]
	if b == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if subtle.ConstantTimeCompare([]byte(tok), []byte("Bearer "+b.token)) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "not yours"})
		return
	}
	delete(c.boxes, slot)
	w.WriteHeader(http.StatusNoContent)
}
