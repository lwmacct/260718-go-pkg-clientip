package clientip

import (
	"errors"
	"net/http/httptest"
	"testing"
)

func TestExtractorIgnoresHeadersFromUntrustedPeer(t *testing.T) {
	extractor := newTestExtractor(t, Config{TrustedProxies: []string{"10.0.0.0/8"}, Headers: defaultHeaders()})
	request := httptest.NewRequest("GET", "http://service.local/", nil)
	request.RemoteAddr = "192.0.2.9:1234"
	request.Header.Set("X-Forwarded-For", "198.51.100.7")
	info, err := extractor.Extract(request)
	if err != nil || info.Addr.String() != "192.0.2.9" || info.Peer != info.Addr || info.Header != "" {
		t.Fatalf("client info = %#v, err=%v", info, err)
	}
}

func TestExtractorRemovesTrustedProxyChainFromRight(t *testing.T) {
	extractor := newTestExtractor(t, Config{TrustedProxies: []string{"10.0.0.0/8", "192.0.2.0/24"}, Headers: []Header{HeaderXForwardedFor}})
	request := httptest.NewRequest("GET", "http://service.local/", nil)
	request.RemoteAddr = "10.0.0.1:1234"
	request.Header.Set("X-Forwarded-For", "198.51.100.8, 203.0.113.9, 192.0.2.9")
	info, err := extractor.Extract(request)
	if err != nil || info.Addr.String() != "203.0.113.9" || len(info.Chain) != 3 || info.Header != HeaderXForwardedFor {
		t.Fatalf("client info = %#v, err=%v", info, err)
	}
}

func TestExtractorParsesForwardedIPv6Chain(t *testing.T) {
	extractor := newTestExtractor(t, Config{TrustedProxies: []string{"10.0.0.0/8"}, Headers: []Header{HeaderForwarded}})
	request := httptest.NewRequest("GET", "http://service.local/", nil)
	request.RemoteAddr = "10.0.0.1:1234"
	request.Header.Set("Forwarded", `for="[2001:db8::7]:4711";proto=https, for=10.0.0.2`)
	info, err := extractor.Extract(request)
	if err != nil || info.Addr.String() != "2001:db8::7" {
		t.Fatalf("client info = %#v, err=%v", info, err)
	}
}

func TestExtractorUsesOnlyExplicitlyEnabledHeaders(t *testing.T) {
	extractor := newTestExtractor(t, Config{TrustedProxies: []string{"10.0.0.0/8"}, Headers: []Header{HeaderXRealIP}})
	request := httptest.NewRequest("GET", "http://service.local/", nil)
	request.RemoteAddr = "10.0.0.1:1234"
	request.Header.Set("Forwarded", `for="unterminated`)
	request.Header.Set("X-Real-IP", "198.51.100.7")
	info, err := extractor.Extract(request)
	if err != nil || info.Addr.String() != "198.51.100.7" {
		t.Fatalf("client info = %#v, err=%v", info, err)
	}
}

func TestExtractorRejectsMalformedPreferredHeader(t *testing.T) {
	extractor := newTestExtractor(t, Config{TrustedProxies: []string{"10.0.0.0/8"}, Headers: defaultHeaders()})
	request := httptest.NewRequest("GET", "http://service.local/", nil)
	request.RemoteAddr = "10.0.0.1:1234"
	request.Header.Set("Forwarded", `for="unterminated`)
	request.Header.Set("X-Forwarded-For", "198.51.100.7")
	if _, err := extractor.Extract(request); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("expected invalid source, got %v", err)
	}
}

func TestExtractorRejectsMultipleXRealIPValues(t *testing.T) {
	extractor := newTestExtractor(t, Config{TrustedProxies: []string{"10.0.0.0/8"}, Headers: []Header{HeaderXRealIP}})
	request := httptest.NewRequest("GET", "http://service.local/", nil)
	request.RemoteAddr = "10.0.0.1:1234"
	request.Header.Add("X-Real-IP", "198.51.100.7")
	request.Header.Add("X-Real-IP", "198.51.100.8")
	if _, err := extractor.Extract(request); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("expected invalid source, got %v", err)
	}
}

func TestExtractorRejectsHeaderLimitsAndTooManyHops(t *testing.T) {
	extractor := newTestExtractor(t, Config{TrustedProxies: []string{"10.0.0.0/8"}, Headers: []Header{HeaderXForwardedFor}, MaxHeaderBytes: 256, MaxHops: 1})
	request := httptest.NewRequest("GET", "http://service.local/", nil)
	request.RemoteAddr = "10.0.0.1:1234"
	request.Header.Set("X-Forwarded-For", "198.51.100.7, 198.51.100.8")
	if _, err := extractor.Extract(request); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("expected hop limit error, got %v", err)
	}
	request.Header.Set("X-Forwarded-For", "198.51.100.7"+string(make([]byte, 256)))
	if _, err := extractor.Extract(request); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("expected header limit error, got %v", err)
	}
}

func TestExtractorRejectsInvalidRemoteAddr(t *testing.T) {
	extractor := newTestExtractor(t, Config{})
	request := httptest.NewRequest("GET", "http://service.local/", nil)
	request.RemoteAddr = "invalid"
	if _, err := extractor.Extract(request); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("expected invalid source, got %v", err)
	}
}

func newTestExtractor(t *testing.T, config Config) *Extractor {
	t.Helper()
	extractor, err := New(config)
	if err != nil {
		t.Fatalf("new extractor: %v", err)
	}
	return extractor
}

func FuzzExtractorForwarded(f *testing.F) {
	f.Add(`for="[2001:db8::7]:4711";proto=https, for=10.0.0.2`)
	f.Add(`for="unterminated`)
	extractor, err := New(Config{TrustedProxies: []string{"10.0.0.0/8"}, Headers: []Header{HeaderForwarded}})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, value string) {
		request := httptest.NewRequest("GET", "http://service.local/", nil)
		request.RemoteAddr = "10.0.0.1:1234"
		request.Header.Set("Forwarded", value)
		_, _ = extractor.Extract(request)
	})
}
