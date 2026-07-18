package clientip

import (
	"errors"
	"reflect"
	"testing"
)

func TestConfigValidateNormalizesTrustedProxies(t *testing.T) {
	config := Config{TrustedProxies: []string{"10.0.0.1", "::ffff:192.0.2.7/120"}, Headers: defaultHeaders()}
	validated, err := normalizeConfig(config)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if validated.TrustedProxies[0] != "10.0.0.1/32" || validated.TrustedProxies[1] != "192.0.2.0/24" || validated.MaxHops == 0 {
		t.Fatalf("unexpected normalized config: %#v", validated)
	}
}

func TestConfigFieldsHaveDescriptions(t *testing.T) {
	typeOf := reflect.TypeOf(Config{})
	for index := range typeOf.NumField() {
		field := typeOf.Field(index)
		if field.Tag.Get("desc") == "" {
			t.Fatalf("Config.%s has no desc tag", field.Name)
		}
	}
}

func TestConfigRejectsInvalidAndDuplicateValues(t *testing.T) {
	tests := []Config{
		{TrustedProxies: []string{"proxy.example.com"}},
		{TrustedProxies: []string{"10.0.0.1", "10.0.0.1/32"}},
		{Headers: []Header{"invalid"}},
		{Headers: []Header{HeaderForwarded, HeaderForwarded}},
		{MaxHeaderBytes: 128},
		{MaxHops: -1},
	}
	for _, config := range tests {
		if err := config.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected invalid config, got %v for %#v", err, config)
		}
	}
}

func TestZeroConfigTrustsOnlyDirectPeer(t *testing.T) {
	extractor, err := New(Config{})
	if err != nil || len(extractor.headers) != 0 || len(extractor.trustedProxies) != 0 {
		t.Fatalf("unexpected zero config: extractor=%#v err=%v", extractor, err)
	}
}

func TestDefaultConfigEnablesStandardHeaders(t *testing.T) {
	config := DefaultConfig()
	if len(config.Headers) != 3 || config.Headers[0] != HeaderForwarded || config.MaxHeaderBytes == 0 || config.MaxHops == 0 {
		t.Fatalf("unexpected defaults: %#v", config)
	}
}
