package clientip

import (
	"net"
	"net/netip"
	"strings"
)

func parseXForwardedFor(value string) ([]netip.Addr, error) {
	parts, err := splitQuoted(value, ',')
	if err != nil || len(parts) == 0 {
		return nil, ErrInvalidSource
	}
	chain := make([]netip.Addr, 0, len(parts))
	for _, part := range parts {
		address, parseErr := parseForwardedNode(part)
		if parseErr != nil {
			return nil, parseErr
		}
		chain = append(chain, address)
	}
	return chain, nil
}

func parseForwarded(value string) ([]netip.Addr, error) {
	elements, err := splitQuoted(value, ',')
	if err != nil || len(elements) == 0 {
		return nil, ErrInvalidSource
	}
	chain := make([]netip.Addr, 0, len(elements))
	for _, element := range elements {
		parameters, splitErr := splitQuoted(element, ';')
		if splitErr != nil {
			return nil, ErrInvalidSource
		}
		found := false
		for _, parameter := range parameters {
			name, raw, ok := strings.Cut(parameter, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "for") {
				continue
			}
			if found {
				return nil, ErrInvalidSource
			}
			address, parseErr := parseForwardedNode(raw)
			if parseErr != nil {
				return nil, parseErr
			}
			chain = append(chain, address)
			found = true
		}
		if !found {
			return nil, ErrInvalidSource
		}
	}
	return chain, nil
}

func parseForwardedNode(value string) (netip.Addr, error) {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		unquoted, err := unquoteForwarded(value[1 : len(value)-1])
		if err != nil {
			return netip.Addr{}, err
		}
		value = unquoted
	} else if strings.ContainsRune(value, '"') {
		return netip.Addr{}, ErrInvalidSource
	}
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "unknown") || strings.HasPrefix(value, "_") {
		return netip.Addr{}, ErrInvalidSource
	}
	if strings.HasPrefix(value, "[") {
		end := strings.IndexByte(value, ']')
		if end < 0 {
			return netip.Addr{}, ErrInvalidSource
		}
		host := value[1:end]
		if remainder := value[end+1:]; remainder != "" && !validPortSuffix(remainder) {
			return netip.Addr{}, ErrInvalidSource
		}
		address, err := netip.ParseAddr(host)
		if err != nil {
			return netip.Addr{}, ErrInvalidSource
		}
		return normalizeAddr(address), nil
	}
	if host, port, err := net.SplitHostPort(value); err == nil {
		if port == "" {
			return netip.Addr{}, ErrInvalidSource
		}
		address, parseErr := netip.ParseAddr(host)
		if parseErr != nil {
			return netip.Addr{}, ErrInvalidSource
		}
		return normalizeAddr(address), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, ErrInvalidSource
	}
	return normalizeAddr(address), nil
}

func validPortSuffix(value string) bool {
	if len(value) < 2 || value[0] != ':' {
		return false
	}
	for _, character := range value[1:] {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func splitQuoted(value string, separator byte) ([]string, error) {
	parts := make([]string, 0, 1)
	start := 0
	quoted := false
	escaped := false
	for index := 0; index < len(value); index++ {
		character := value[index]
		if escaped {
			escaped = false
			continue
		}
		if quoted && character == '\\' {
			escaped = true
			continue
		}
		if character == '"' {
			quoted = !quoted
			continue
		}
		if character == separator && !quoted {
			part := strings.TrimSpace(value[start:index])
			if part == "" {
				return nil, ErrInvalidSource
			}
			parts = append(parts, part)
			start = index + 1
		}
	}
	if quoted || escaped {
		return nil, ErrInvalidSource
	}
	part := strings.TrimSpace(value[start:])
	if part == "" {
		return nil, ErrInvalidSource
	}
	return append(parts, part), nil
}

func unquoteForwarded(value string) (string, error) {
	var result strings.Builder
	escaped := false
	for _, character := range value {
		if escaped {
			result.WriteRune(character)
			escaped = false
			continue
		}
		if character == '\\' {
			escaped = true
			continue
		}
		result.WriteRune(character)
	}
	if escaped {
		return "", ErrInvalidSource
	}
	return result.String(), nil
}
