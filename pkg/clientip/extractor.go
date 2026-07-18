package clientip

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

var ErrInvalidSource = errors.New("invalid HTTP request source")

// Info describes how the client address was derived.
type Info struct {
	Addr   netip.Addr
	Peer   netip.Addr
	Header Header
	Chain  []netip.Addr
}

type Extractor struct {
	trustedProxies []netip.Prefix
	headers        []Header
	maxHeaderBytes int
	maxHops        int
}

// New validates config and creates an immutable extractor.
func New(config Config) (*Extractor, error) {
	validated, err := normalizeConfig(config)
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(validated.TrustedProxies))
	for _, value := range validated.TrustedProxies {
		prefix, parseErr := netip.ParsePrefix(value)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: normalized trusted proxy: %v", ErrInvalidConfig, parseErr)
		}
		prefixes = append(prefixes, prefix)
	}
	return &Extractor{
		trustedProxies: prefixes,
		headers:        append([]Header(nil), validated.Headers...),
		maxHeaderBytes: validated.MaxHeaderBytes,
		maxHops:        validated.MaxHops,
	}, nil
}

// Extract returns the client address selected from request. A malformed
// enabled header is an error and is never silently downgraded to another
// header or the TCP peer.
func (e *Extractor) Extract(request *http.Request) (Info, error) {
	if e == nil || request == nil {
		return Info{}, ErrInvalidSource
	}
	peer, err := parseRemoteAddr(request.RemoteAddr)
	if err != nil {
		return Info{}, err
	}
	info := Info{Addr: peer, Peer: peer}
	if !e.isTrustedProxy(peer) {
		return info, nil
	}
	for _, header := range e.headers {
		switch header {
		case HeaderForwarded:
			value, present, valueErr := e.headerValue(request, "Forwarded")
			if valueErr != nil {
				return Info{}, valueErr
			}
			if !present {
				continue
			}
			chain, parseErr := parseForwarded(value)
			if parseErr != nil {
				return Info{}, parseErr
			}
			return e.infoFromChain(peer, header, chain)
		case HeaderXForwardedFor:
			value, present, valueErr := e.headerValue(request, "X-Forwarded-For")
			if valueErr != nil {
				return Info{}, valueErr
			}
			if !present {
				continue
			}
			chain, parseErr := parseXForwardedFor(value)
			if parseErr != nil {
				return Info{}, parseErr
			}
			return e.infoFromChain(peer, header, chain)
		case HeaderXRealIP:
			values := request.Header.Values("X-Real-IP")
			if len(values) == 0 {
				continue
			}
			if len(values) > 1 || len(values[0]) > e.maxHeaderBytes || strings.TrimSpace(values[0]) == "" {
				return Info{}, ErrInvalidSource
			}
			address, parseErr := parseForwardedNode(values[0])
			if parseErr != nil {
				return Info{}, parseErr
			}
			return Info{Addr: address, Peer: peer, Header: header, Chain: []netip.Addr{address}}, nil
		}
	}
	return info, nil
}

func (e *Extractor) headerValue(request *http.Request, name string) (string, bool, error) {
	values := request.Header.Values(name)
	if len(values) == 0 {
		return "", false, nil
	}
	total := len(values) - 1
	for _, value := range values {
		total += len(value)
		if total > e.maxHeaderBytes {
			return "", false, ErrInvalidSource
		}
	}
	return strings.Join(values, ","), true, nil
}

func (e *Extractor) infoFromChain(peer netip.Addr, header Header, chain []netip.Addr) (Info, error) {
	if len(chain) == 0 || len(chain) > e.maxHops {
		return Info{}, ErrInvalidSource
	}
	current := peer
	for index := len(chain) - 1; index >= 0; index-- {
		if !e.isTrustedProxy(current) {
			break
		}
		current = chain[index]
	}
	return Info{Addr: current, Peer: peer, Header: header, Chain: append([]netip.Addr(nil), chain...)}, nil
}

func (e *Extractor) isTrustedProxy(address netip.Addr) bool {
	for _, prefix := range e.trustedProxies {
		if prefix.Contains(normalizeAddr(address)) {
			return true
		}
	}
	return false
}

func parseRemoteAddr(value string) (netip.Addr, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Addr{}, ErrInvalidSource
	}
	host, _, err := net.SplitHostPort(value)
	if err != nil {
		host = strings.Trim(value, "[]")
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, ErrInvalidSource
	}
	return normalizeAddr(address), nil
}
