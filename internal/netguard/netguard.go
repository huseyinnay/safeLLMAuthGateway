package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrEgressBlocked is returned whenever code attempts a prohibited outbound network connection.
var ErrEgressBlocked = errors.New("netguard: outbound network access is strictly prohibited (zero-egress policy)")

// EndpointSpec describes a validated listener address.
type EndpointSpec struct {
	Network string // "unix" or "tcp"
	Address string
}

// BlockedEnvPrefixes lists environment variables scrubbed to eliminate proxy/telemetry/cloud leaks.
var BlockedEnvPrefixes = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "NO_PROXY",
	"http_proxy", "https_proxy", "all_proxy", "ftp_proxy", "no_proxy",
	"HF_TOKEN", "HUGGING_FACE", "HF_HUB",
	"OPENAI_", "ANTHROPIC_", "GEMINI_",
	"AWS_", "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_",
	"OTEL_", "SENTRY_", "TELEMETRY",
	"CURL_", "SSL_CERT_",
}

type blockedTransport struct{}

func (blockedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, ErrEgressBlocked
}

// LockdownGoRuntime disables Go's global HTTP transport/client and scrubs sensitive env vars.
func LockdownGoRuntime() {
	http.DefaultTransport = blockedTransport{}
	http.DefaultClient = &http.Client{
		Transport: blockedTransport{},
	}
	SanitizeProcessEnv()
}

// SanitizeProcessEnv removes proxy, cloud token, and telemetry variables from the current process.
func SanitizeProcessEnv() {
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		for _, prefix := range BlockedEnvPrefixes {
			if key == prefix || strings.HasPrefix(key, prefix) {
				_ = os.Unsetenv(key)
				break
			}
		}
	}
	_ = os.Setenv("DO_NOT_TRACK", "1")
}

// PrivateOnlyDialContext restricts TCP connections (such as PostgreSQL) to loopback or private
// RFC1918/RFC4193 addresses only, rejecting any publicly routable IP address.
func PrivateOnlyDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "unix", "unixgram", "unixpacket":
		d := &net.Dialer{Timeout: 5 * time.Second}
		return d.DialContext(ctx, network, addr)
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: unsupported network %q", ErrEgressBlocked, network)
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid address %q", ErrEgressBlocked, addr)
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("netguard: resolve %q failed: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no IP resolved for %q", ErrEgressBlocked, host)
	}

	var allowed []net.IPAddr
	for _, ipAddr := range ips {
		if ipAddr.IP.IsLoopback() || ipAddr.IP.IsPrivate() {
			allowed = append(allowed, ipAddr)
		}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("%w: target %q resolved only to non-private IP(s)", ErrEgressBlocked, host)
	}

	d := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	var lastErr error
	for _, ipAddr := range allowed {
		conn, dialErr := d.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// ValidateListenEndpoint validates the gateway listen address.
// Allows Unix sockets and loopback IPs (127.0.0.1 / ::1) by default.
// When allowWildcardInContainer is true (e.g. Docker container with host bind 127.0.0.1:8080:8080),
// 0.0.0.0:<port> or [::]:<port> is also permitted.
func ValidateListenEndpoint(listen string, allowWildcardInContainer bool) (*EndpointSpec, error) {
	raw := strings.TrimSpace(listen)
	if raw == "" {
		return nil, errors.New("netguard: listen endpoint cannot be empty")
	}

	if strings.HasPrefix(raw, "unix://") {
		return validateUnixPath(strings.TrimPrefix(raw, "unix://"))
	}
	if strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, ".sock") {
		return validateUnixPath(raw)
	}

	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return nil, fmt.Errorf("netguard: invalid listen address %q: %w", raw, err)
	}
	if port == "" || port == "0" {
		return nil, fmt.Errorf("netguard: explicit TCP port required in %q", raw)
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("netguard: hostname %q not allowed; use literal IP or unix:///path.sock", host)
	}
	if ip.IsUnspecified() {
		if !allowWildcardInContainer {
			return nil, fmt.Errorf("netguard: wildcard bind %q requires --allow-container-bind", host)
		}
		return &EndpointSpec{
			Network: "tcp",
			Address: net.JoinHostPort(ip.String(), port),
		}, nil
	}
	if !ip.IsLoopback() && !ip.IsPrivate() {
		return nil, fmt.Errorf("netguard: non-private IP %q is forbidden", host)
	}

	return &EndpointSpec{
		Network: "tcp",
		Address: net.JoinHostPort(ip.String(), port),
	}, nil
}

func validateUnixPath(p string) (*EndpointSpec, error) {
	clean := filepath.Clean(strings.TrimSpace(p))
	if clean == "" || clean == "." || clean == "/" {
		return nil, fmt.Errorf("netguard: invalid unix socket path %q", p)
	}
	abs, err := filepath.Abs(clean)
	if err != nil {
		return nil, fmt.Errorf("netguard: cannot resolve unix socket path: %w", err)
	}
	if len(abs) > 104 {
		return nil, fmt.Errorf("netguard: unix socket path %q exceeds 104-byte kernel limit", abs)
	}
	return &EndpointSpec{
		Network: "unix",
		Address: abs,
	}, nil
}
