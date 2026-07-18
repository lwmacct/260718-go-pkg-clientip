// Package clientip extracts a client IP address from an HTTP request.
//
// Forwarded headers are considered only when the direct TCP peer is in the
// explicitly configured trusted proxy set. The package does not authorize the
// address or provide HTTP middleware; applications compose those concerns.
package clientip
