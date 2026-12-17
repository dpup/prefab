package auth

import (
	"net/url"
	"strings"

	"github.com/dpup/prefab/errors"
	"google.golang.org/grpc/codes"
)

// ErrInvalidRedirect is returned when a client-supplied redirect_uri is not a
// local path and does not point at an allowed origin.
var ErrInvalidRedirect = errors.NewC("auth: redirect_uri is not allowed", codes.InvalidArgument)

// ValidateRedirectURI checks a client-supplied redirect target. Redirect
// targets are attacker-controlled input: login providers append credentials to
// them (magic-link tokens) and the server sends them in Location headers, so an
// unchecked value is both a credential leak and an open redirect.
//
// A target is accepted when it is either:
//
//   - a path on this server: it starts with a single "/" and has no scheme or
//     host, or
//   - an absolute http(s) URL whose origin (scheme, host and port) equals the
//     origin of address or of one of the allowed origins. Hosts must be ASCII;
//     internationalized names are matched in punycode form only.
//
// Everything else is rejected, including scheme-relative URLs ("//host"),
// non-http schemes, URLs with credentials, and anything containing backslashes
// or control characters, which browsers normalize in ways that change the host.
//
// An empty uri is valid and means "no redirect".
func ValidateRedirectURI(uri, address string, allowedOrigins []string) error {
	if uri == "" {
		return nil
	}
	if strings.ContainsRune(uri, '\\') || containsControl(uri) {
		return errors.Mark(ErrInvalidRedirect, 0)
	}
	u, err := url.Parse(uri)
	if err != nil {
		return errors.Mark(ErrInvalidRedirect, 0)
	}

	// Local path.
	if u.Scheme == "" && u.Host == "" {
		if strings.HasPrefix(uri, "/") && !strings.HasPrefix(uri, "//") {
			return nil
		}
		return errors.Mark(ErrInvalidRedirect, 0)
	}

	// Absolute URL: the origin must be known.
	origin, ok := originOf(u)
	if !ok {
		return errors.Mark(ErrInvalidRedirect, 0)
	}
	for _, allowed := range append([]string{address}, allowedOrigins...) {
		if o, err := ParseRedirectOrigin(allowed); err == nil && o == origin {
			return nil
		}
	}
	return errors.Mark(ErrInvalidRedirect, 0)
}

// ParseRedirectOrigin normalizes an allowlist entry such as
// "https://app.example.com" to its origin, and reports an error when the entry
// could never match a redirect target: not an absolute http(s) URL, or
// containing credentials, a non-ASCII host, or anything after the host.
func ParseRedirectOrigin(entry string) (string, error) {
	u, err := url.Parse(entry)
	if err != nil {
		return "", errors.Errorf("auth: invalid redirect origin %q: %v", entry, err)
	}
	origin, ok := originOf(u)
	if !ok {
		return "", errors.Errorf("auth: invalid redirect origin %q: must be an http(s) origin such as https://app.example.com", entry)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.Errorf("auth: invalid redirect origin %q: must not include a path, query or fragment", entry)
	}
	return origin, nil
}

// originOf returns the normalized scheme://host[:port] of an absolute http(s)
// URL, with the scheme's default port removed.
//
// It refuses URLs with userinfo ("https://good.example@evil.example" is a
// classic way to disguise the real host) and hosts that are not plain ASCII.
// The ASCII rule matters: Go and browsers disagree about how to case-fold and
// normalize non-ASCII hosts (Go lowercases U+0130 to "i", browsers map it to a
// different IDN host), so comparing them here would approve hosts the browser
// then treats as somewhere else. Internationalized names must be given in
// punycode ("xn--...") form.
func originOf(u *url.URL) (string, bool) {
	scheme := asciiLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" || u.User != nil {
		return "", false
	}
	for _, c := range []byte(u.Host) {
		if c <= 0x20 || c >= 0x7f || c == '%' {
			return "", false
		}
	}
	host := asciiLower(u.Host)
	if port := u.Port(); (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		host = strings.TrimSuffix(host, ":"+port)
	}
	return scheme + "://" + host, true
}

// asciiLower lowercases A-Z only, leaving every other byte untouched.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, s)
}

func containsControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
