package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"github.com/wucongkai/uu-remote-macos-network-fix/core"
)

const (
	dnsTypeA    uint16 = 1
	dnsTypeAAAA uint16 = 28
	dnsClassIN  uint16 = 1
)

type dnsCacheEntry struct {
	ips       []string
	expiresAt time.Time
}

type ipHostEntry struct {
	host      string
	expiresAt time.Time
}

// handleDNSQuery resolves a raw DNS wire query captured from TUN (UDP or TCP :53).
// - Suppresses AAAA answers (empty NOERROR) so UU immediately uses IPv4 through the fixed path.
// - Resolves A queries for UU / NetEase domains via TCP DNS with caching & IP-to-host tracking.
// - Exchanges non-UU queries via TCP DNS as well so third-party domains inside the app still work.
func (e *Engine) handleDNSQuery(ctx context.Context, query []byte) ([]byte, error) {
	q, err := core.ParseDNSQuestion(query)
	if err != nil {
		return nil, err
	}
	e.dnsQueries.Add(1)
	e.notifyStats()

	// Suppress IPv6 (AAAA) so Android UU doesn't try broken IPv6 routes.
	if q.QType == dnsTypeAAAA && q.QClass == dnsClassIN {
		return core.BuildDNSEmptyResponse(query, q.QuestionEnd), nil
	}

	// UU / NetEase A records: resolve via TCP DNS + cache + map IP -> host for TCP:443 failover.
	if q.QType == dnsTypeA && q.QClass == dnsClassIN && core.AllowedHost(q.Name) {
		ips, ttl, err := e.resolveAllowedHost(ctx, q.Name)
		if err != nil {
			e.log.Warn("DNS TCP 解析失败 host=%s err=%v", q.Name, err)
			return nil, err
		}
		var addrs []netip.Addr
		for _, ip := range ips {
			if a, perr := netip.ParseAddr(ip); perr == nil && a.Is4() {
				addrs = append(addrs, a)
			}
		}
		if len(addrs) == 0 {
			return core.BuildDNSEmptyResponse(query, q.QuestionEnd), nil
		}
		e.log.Info("DNS TCP 解析成功 host=%s ips=%v", q.Name, ips)
		return core.BuildDNSAResponse(query, q.QuestionEnd, addrs, ttl), nil
	}

	// Other DNS queries from the allowed app: forward via TCP DNS to bypass broken UDP DNS.
	var lastErr error
	for _, srv := range e.dnsServers {
		reply, err := core.ExchangeRawTCPDNS(ctx, e.dialFunc, srv, query)
		if err == nil {
			return reply, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (e *Engine) resolveAllowedHost(ctx context.Context, host string) ([]string, uint32, error) {
	now := time.Now()
	e.dnsMu.Lock()
	if cached, ok := e.dnsCache[host]; ok && cached.expiresAt.After(now) && len(cached.ips) > 0 {
		ips := append([]string(nil), cached.ips...)
		rem := uint32(time.Until(cached.expiresAt).Seconds())
		if rem < 10 {
			rem = 10
		}
		e.dnsMu.Unlock()
		return ips, rem, nil
	}
	e.dnsMu.Unlock()

	var qidBuf [2]byte
	if _, err := rand.Read(qidBuf[:]); err != nil {
		return nil, 0, err
	}
	qid := binary.BigEndian.Uint16(qidBuf[:])
	pkt, err := core.BuildDNSQuery(qid, host)
	if err != nil {
		return nil, 0, err
	}

	var lastErr error
	for _, srv := range e.dnsServers {
		ips, ttl, qerr := core.QueryTCPDNS(ctx, e.dialFunc, srv, qid, pkt)
		if qerr == nil && len(ips) > 0 {
			ips = core.FilterGlobalIPv4(ips)
			if len(ips) > 0 {
				good, bad := e.partitionGoodBad(ips)
				ordered := append(good, bad...)
				e.cacheHostIPs(host, ordered, ttl)
				return ordered, clampTTL(ttl), nil
			}
		}
		lastErr = qerr
	}
	if lastErr == nil {
		lastErr = errors.New("TCP DNS no public IPv4 address")
	}
	return nil, 0, lastErr
}

// resolveFallbackIPs queries secondary TCP DNS servers first (skipping the primary resolver
// that just yielded an unreachable IP) and returns as soon as any server provides a fresh candidate.
func (e *Engine) resolveFallbackIPs(ctx context.Context, host string) ([]string, error) {
	var qidBuf [2]byte
	if _, err := rand.Read(qidBuf[:]); err != nil {
		return nil, err
	}
	qid := binary.BigEndian.Uint16(qidBuf[:])
	pkt, err := core.BuildDNSQuery(qid, host)
	if err != nil {
		return nil, err
	}

	servers := e.dnsServers
	if len(servers) > 1 {
		servers = append(append([]string(nil), e.dnsServers[1:]...), e.dnsServers[0])
	}

	var collected []string
	var lastErr error
	for _, srv := range servers {
		if ctx.Err() != nil {
			break
		}
		qCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		ips, _, qerr := core.QueryTCPDNS(qCtx, e.dialFunc, srv, qid, pkt)
		cancel()
		if qerr == nil {
			collected = append(collected, ips...)
			good, _ := e.partitionGoodBad(core.FilterGlobalIPv4(collected))
			if len(good) > 0 {
				e.cacheHostIPs(host, good, 120)
				return good, nil
			}
		} else {
			lastErr = qerr
		}
	}
	filtered := core.FilterGlobalIPv4(collected)
	if len(filtered) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("fallback DNS no public IPv4 address")
	}
	good, bad := e.partitionGoodBad(filtered)
	ordered := append(good, bad...)
	e.cacheHostIPs(host, ordered, 120)
	return ordered, nil
}

func clampTTL(ttl uint32) uint32 {
	if ttl < 10 {
		return 10
	}
	if ttl > 300 {
		return 300
	}
	return ttl
}

func (e *Engine) cacheHostIPs(host string, ips []string, ttl uint32) {
	ttl = clampTTL(ttl)
	exp := time.Now().Add(time.Duration(ttl) * time.Second)
	hostExp := time.Now().Add(10 * time.Minute)
	e.dnsMu.Lock()
	e.dnsCache[host] = dnsCacheEntry{
		ips:       append([]string(nil), ips...),
		expiresAt: exp,
	}
	for _, ip := range ips {
		e.ipToHost[ip] = ipHostEntry{host: host, expiresAt: hostExp}
	}
	e.dnsMu.Unlock()
}

func (e *Engine) lookupHostForIP(ip string) (string, bool) {
	now := time.Now()
	e.dnsMu.Lock()
	defer e.dnsMu.Unlock()
	entry, ok := e.ipToHost[ip]
	if !ok {
		return "", false
	}
	if !entry.expiresAt.After(now) {
		delete(e.ipToHost, ip)
		return "", false
	}
	return entry.host, true
}

func (e *Engine) markBadIP(ip string) {
	if e.badIPTTL <= 0 {
		return
	}
	e.dnsMu.Lock()
	e.badIPs[ip] = time.Now().Add(e.badIPTTL)
	e.dnsMu.Unlock()
}

func (e *Engine) clearBadIP(ip string) {
	e.dnsMu.Lock()
	delete(e.badIPs, ip)
	e.dnsMu.Unlock()
}

func (e *Engine) isBadIP(ip string) bool {
	now := time.Now()
	e.dnsMu.Lock()
	defer e.dnsMu.Unlock()
	exp, ok := e.badIPs[ip]
	if !ok {
		return false
	}
	if !exp.After(now) {
		delete(e.badIPs, ip)
		return false
	}
	return true
}

func (e *Engine) partitionGoodBad(ips []string) (good, bad []string) {
	now := time.Now()
	e.dnsMu.Lock()
	defer e.dnsMu.Unlock()
	for _, ip := range ips {
		if exp, ok := e.badIPs[ip]; ok {
			if exp.After(now) {
				bad = append(bad, ip)
				continue
			}
			delete(e.badIPs, ip)
		}
		good = append(good, ip)
	}
	return good, bad
}
