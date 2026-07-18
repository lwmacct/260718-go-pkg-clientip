package clientip_test

import (
	"fmt"
	"net/http/httptest"

	"github.com/lwmacct/260718-go-pkg-clientip/pkg/clientip"
)

func Example() {
	extractor, _ := clientip.New(clientip.Config{TrustedProxies: []string{"10.0.0.0/8"}, Headers: []clientip.Header{clientip.HeaderXForwardedFor}})
	request := httptest.NewRequest("GET", "http://service.local/", nil)
	request.RemoteAddr = "10.0.0.1:1234"
	request.Header.Set("X-Forwarded-For", "198.51.100.7")
	info, _ := extractor.Extract(request)
	fmt.Println(info.Addr)
	// Output: 198.51.100.7
}
