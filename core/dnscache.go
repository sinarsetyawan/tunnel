package main

// Cache DNS untuk kueri yang dijawab lewat VPS. Tiap kueri yang tidak ada di cache
// harus menyeberang ke VPS lalu ke resolver; dengan VPS yang jauh itu beberapa
// ratus milidetik untuk SETIAP nama, padahal satu halaman web bisa memuat puluhan
// nama yang sama berulang-ulang.

import (
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsCacheMax    = 4096
	dnsCacheMinTTL = 5 * time.Second
	dnsCacheMaxTTL = 10 * time.Minute
	dnsNegativeTTL = 30 * time.Second
)

type dnsCacheEntry struct {
	resp    []byte
	expires time.Time
}

type dnsCache struct {
	mu  sync.Mutex
	m   map[string]dnsCacheEntry
	now func() time.Time // diganti di tes
}

func newDNSCache() *dnsCache {
	return &dnsCache{m: map[string]dnsCacheEntry{}, now: time.Now}
}

// dnsCacheKey: nama (huruf kecil) + tipe + kelas dari satu-satunya pertanyaan.
// Kueri dengan lebih dari satu pertanyaan tidak di-cache.
func dnsCacheKey(query []byte) string {
	var p dnsmessage.Parser
	if _, err := p.Start(query); err != nil {
		return ""
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return ""
	}
	q := qs[0]
	return strings.ToLower(q.Name.String()) + "|" + q.Type.String() + "|" + q.Class.String()
}

// dnsResponseTTL: berapa lama jawaban ini boleh disimpan; 0 = jangan disimpan.
func dnsResponseTTL(resp []byte) time.Duration {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || h.Truncated {
		return 0
	}
	switch h.RCode {
	case dnsmessage.RCodeNameError:
		return dnsNegativeTTL
	case dnsmessage.RCodeSuccess:
	default:
		return 0 // SERVFAIL dll.: tanya ulang lain kali
	}
	if err := p.SkipAllQuestions(); err != nil {
		return 0
	}
	min := uint32(0)
	n := 0
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if n == 0 || ah.TTL < min {
			min = ah.TTL
		}
		n++
		if err := p.SkipAnswer(); err != nil {
			return 0
		}
	}
	if n == 0 {
		return dnsNegativeTTL // NODATA, mis. AAAA untuk nama yang cuma punya IPv4
	}
	ttl := time.Duration(min) * time.Second
	if ttl < dnsCacheMinTTL {
		ttl = dnsCacheMinTTL
	}
	if ttl > dnsCacheMaxTTL {
		ttl = dnsCacheMaxTTL
	}
	return ttl
}

// get mengembalikan salinan jawaban yang ID-nya disesuaikan dengan kueri, atau nil.
func (c *dnsCache) get(query []byte) []byte {
	if c == nil || len(query) < 2 {
		return nil
	}
	key := dnsCacheKey(query)
	if key == "" {
		return nil
	}
	c.mu.Lock()
	e, ok := c.m[key]
	if ok && !c.now().Before(e.expires) {
		delete(c.m, key)
		ok = false
	}
	c.mu.Unlock()
	if !ok {
		return nil
	}
	out := append([]byte(nil), e.resp...)
	out[0], out[1] = query[0], query[1]
	return out
}

func (c *dnsCache) put(query, resp []byte) {
	if c == nil || len(resp) < 2 {
		return
	}
	key := dnsCacheKey(query)
	ttl := dnsResponseTTL(resp)
	if key == "" || ttl == 0 {
		return
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= dnsCacheMax {
		for k, e := range c.m {
			if !now.Before(e.expires) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= dnsCacheMax {
			c.m = map[string]dnsCacheEntry{}
		}
	}
	c.m[key] = dnsCacheEntry{append([]byte(nil), resp...), now.Add(ttl)}
}
