package clientip

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

var ErrInvalidConfig = errors.New("invalid clientip config")

type Header string

const (
	HeaderForwarded     Header = "forwarded"
	HeaderXForwardedFor Header = "x-forwarded-for"
	HeaderXRealIP       Header = "x-real-ip"
)

const (
	defaultMaxHeaderBytes = 8 * 1024
	defaultMaxHops        = 16
)

// Config controls trusted proxy and forwarding-header extraction.
type Config struct {
	TrustedProxies []string `json:"trusted-proxies" desc:"可信反向代理 IP 或 CIDR 列表"`
	Headers        []Header `json:"headers" desc:"按优先级启用的客户端地址转发头"`
	MaxHeaderBytes int      `json:"max-header-bytes" desc:"转发头允许的最大字节数"`
	MaxHops        int      `json:"max-hops" desc:"代理链允许的最大地址数量"`
}

// DefaultConfig enables standard forwarding headers with bounded parsing.
// A zero Config intentionally trusts only the direct TCP peer.
func DefaultConfig() Config {
	return Config{
		Headers:        defaultHeaders(),
		MaxHeaderBytes: defaultMaxHeaderBytes,
		MaxHops:        defaultMaxHops,
	}
}

func defaultHeaders() []Header {
	return []Header{HeaderForwarded, HeaderXForwardedFor, HeaderXRealIP}
}

func (c Config) Validate() error {
	_, err := normalizeConfig(c)
	return err
}

func normalizeConfig(c Config) (Config, error) {
	prefixes := make([]string, 0, len(c.TrustedProxies))
	seenProxies := make(map[string]struct{}, len(c.TrustedProxies))
	for _, raw := range c.TrustedProxies {
		prefix, err := parsePrefixOrAddr(raw)
		if err != nil {
			return c, fmt.Errorf("%w: invalid trusted proxy %q", ErrInvalidConfig, strings.TrimSpace(raw))
		}
		value := prefix.String()
		if _, exists := seenProxies[value]; exists {
			return c, fmt.Errorf("%w: duplicate trusted proxy %q", ErrInvalidConfig, value)
		}
		seenProxies[value] = struct{}{}
		prefixes = append(prefixes, value)
	}
	headers := make([]Header, 0, len(c.Headers))
	seenHeaders := make(map[Header]struct{}, len(c.Headers))
	for _, header := range c.Headers {
		switch header {
		case HeaderForwarded, HeaderXForwardedFor, HeaderXRealIP:
		default:
			return c, fmt.Errorf("%w: unsupported header %q", ErrInvalidConfig, header)
		}
		if _, exists := seenHeaders[header]; exists {
			return c, fmt.Errorf("%w: duplicate header %q", ErrInvalidConfig, header)
		}
		seenHeaders[header] = struct{}{}
		headers = append(headers, header)
	}
	if c.MaxHeaderBytes == 0 {
		c.MaxHeaderBytes = defaultMaxHeaderBytes
	}
	if c.MaxHeaderBytes < 256 {
		return c, fmt.Errorf("%w: max header bytes must be at least 256", ErrInvalidConfig)
	}
	if c.MaxHops == 0 {
		c.MaxHops = defaultMaxHops
	}
	if c.MaxHops < 1 {
		return c, fmt.Errorf("%w: max hops must be positive", ErrInvalidConfig)
	}
	c.TrustedProxies = prefixes
	c.Headers = headers
	return c, nil
}

func parsePrefixOrAddr(raw string) (netip.Prefix, error) {
	value := strings.TrimSpace(raw)
	if address, err := netip.ParseAddr(value); err == nil {
		address = normalizeAddr(address)
		return netip.PrefixFrom(address, address.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	address := prefix.Addr()
	bits := prefix.Bits()
	if address.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, errors.New("mapped IPv4 prefix is wider than IPv4")
		}
		address = address.Unmap()
		bits -= 96
	}
	return netip.PrefixFrom(normalizeAddr(address), bits).Masked(), nil
}

func normalizeAddr(address netip.Addr) netip.Addr {
	return address.WithZone("").Unmap()
}
