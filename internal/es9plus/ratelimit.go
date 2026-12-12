package es9plus

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	maxTrackedClients = 10000
	ipv6ClientPrefix  = 64
)

type bucket struct {
	tokens float64
	last   time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	now     func() time.Time
	buckets map[string]*bucket
}

func newRateLimiter(rate float64, burst int, now func() time.Time) *rateLimiter {
	return &rateLimiter{rate: rate, burst: float64(burst), now: now, buckets: map[string]*bucket{}}
}

func (l *rateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxTrackedClients {
			l.evict(now)
		}

		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}

	b.tokens = l.refill(b, now)
	b.last = now

	if b.tokens < 1 {
		return false
	}

	b.tokens--

	return true
}

func (l *rateLimiter) refill(b *bucket, now time.Time) float64 {
	return min(l.burst, b.tokens+max(0, now.Sub(b.last).Seconds())*l.rate)
}

func (l *rateLimiter) evict(now time.Time) {
	for key, b := range l.buckets {
		if l.refill(b, now) >= l.burst {
			delete(l.buckets, key)
		}
	}

	if len(l.buckets) >= maxTrackedClients {
		clear(l.buckets)
	}
}

func clientKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}

	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, ipv6ClientPrefix).Masked().String()
	}

	return addr.String()
}
