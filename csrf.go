package prefab

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/serverutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
)

const (
	// Header name used by XHR requests to pass CSRF checks.
	// See https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html#employing-custom-request-headers-for-ajaxapi
	csrfHeader = "x-csrf-protection"

	// Base name of the cookie used for storing the CSRF token. On the wire the
	// name is "__Host-pf-ct" whenever the cookie is Secure, see CSRFCookieName.
	csrfCookie = "pf-ct"

	// Query param and metadata key used for double-submit cookie pattern.
	csrfParam = "csrf-token"

	// Duration for which the CSRF token is valid.
	csrfExpiration = time.Hour * 6

	// Length of the CSRF token.
	csrfTokenLength = 32
)

// SendCSRFToken sends a CSRF token in the response cookies and returns the
// value for use in the response body. The response is marked uncacheable by
// the gateway because it sets a cookie.
//
// The cookie is named by CSRFCookieName: "__Host-pf-ct" when cookies are
// Secure, which stops a sibling subdomain or a plain-http page from planting
// a token of its own, and "pf-ct" for plain-http local development.
func SendCSRFToken(ctx context.Context, signingKey []byte) string {
	ct := csrfTokenFromCookie(ctx)
	if ct == "" {
		ct = generateCSRFToken(signingKey)
	}

	// Resend the cookie so we can push out expiration.
	//
	// SameSite stays Lax rather than Strict. Strict would add nothing: the
	// cookie is only checked on requests that also carry the token as a
	// parameter, which a cross-site attacker cannot know, and Lax already keeps
	// it off cross-site POSTs. Strict would however withhold the cookie when a
	// user arrives from another site, so this function would mint a new token on
	// that navigation and invalidate the one held by the user's other tabs.
	//
	// Path must be "/" and Domain must stay unset for the __Host- prefix.
	err := serverutil.SendCookie(ctx, &http.Cookie{
		Name:     CSRFCookieName(ctx),
		Value:    ct,
		Path:     "/",
		Secure:   serverutil.SecureCookies(ctx),
		HttpOnly: false, // Per OWASP recommendation.
		Expires:  time.Now().Add(csrfExpiration),
		SameSite: http.SameSiteLaxMode,
	})
	if err != nil {
		// This error will occur when the ctx hasn't gone through the GRPC stack,
		// since that is a configuration error, we panic.
		panic("csrf: failed to send cookie: " + err.Error())
	}

	return ct
}

// VerifyCSRF checks the incoming request for a CSRF token. It looks for the
// token in the query params and cookies, and verifies that they match. If the
// token is missing or invalid, an error is returned.
func VerifyCSRF(ctx context.Context, signingKey []byte) error {
	if h := serverutil.HTTPHeader(ctx, csrfHeader); h != "" {
		// Simply the presence of the header is enough.
		return nil
	}

	md, _ := metadata.FromIncomingContext(ctx)
	params := md.Get(csrfParam)
	if len(params) == 0 || params[0] == "" {
		return errors.Codef(codes.FailedPrecondition, "csrf: missing token in request (x-csrf-protection)")
	}

	fromCookie := csrfTokenFromCookie(ctx)
	if fromCookie == "" {
		return errors.Codef(codes.FailedPrecondition, "csrf: missing token in cookies")
	}

	if params[0] != fromCookie {
		return errors.Codef(codes.FailedPrecondition, "csrf: token mismatch")
	}

	return verifyCSRFToken(fromCookie, signingKey)
}

func csrfTokenFromCookie(ctx context.Context) string {
	cookies := serverutil.CookiesFromIncomingContext(ctx)
	// Only the name that matches this deployment is read. Accepting the plain
	// name on a secure deployment would let a sibling subdomain plant a token.
	c, ok := cookies[CSRFCookieName(ctx)]
	if !ok {
		return ""
	}
	return c.Value
}

// GenerateCSRFToken returns a freshly-generated CSRF token signed with the
// provided key. The key must not be empty: VerifyCSRFToken rejects every token
// when given an empty key. The token is suitable for embedding in a form field, a
// cookie, or a response body; use VerifyCSRFToken to check it on a later
// request. Unlike SendCSRFToken, this function does not touch any request
// or response state, so it can be used from plain http.Handler code (e.g.,
// an OAuth consent page) where the gRPC metadata pipeline isn't available.
func GenerateCSRFToken(signingKey []byte) string {
	return generateCSRFToken(signingKey)
}

// VerifyCSRFToken checks that a token's HMAC signature matches the signing
// key. It does not check that the token matches a separately-stored value
// (e.g., a cookie) — callers are expected to do that comparison themselves
// before invoking this function (the double-submit pattern).
func VerifyCSRFToken(token string, signingKey []byte) error {
	return verifyCSRFToken(token, signingKey)
}

func generateCSRFToken(signingKey []byte) string {
	randomData := make([]byte, csrfTokenLength)
	if _, err := rand.Read(randomData); err != nil {
		// Errors should not occur under normal operation and are unlikely to be
		// recoverable. So let it fail hard.
		panic("csrf: random number generation failed: " + err.Error())
	}

	hasher := hmac.New(sha256.New, signingKey)
	hasher.Write(randomData)
	mac := hex.EncodeToString(hasher.Sum(nil))

	return mac + "_" + hex.EncodeToString(randomData)
}

func verifyCSRFToken(token string, signingKey []byte) error {
	// With an empty key anyone can compute a valid MAC, so nothing verifies.
	if len(signingKey) == 0 {
		return errors.Codef(codes.FailedPrecondition, "csrf: signing key is empty")
	}
	parts := strings.SplitN(token, "_", 2)
	expectedParts := 2
	if len(parts) != expectedParts {
		return errors.Codef(codes.FailedPrecondition, "csrf: invalid token")
	}

	actualMac, err := hex.DecodeString(parts[0])
	if err != nil {
		return errors.Codef(codes.FailedPrecondition, "csrf: invalid signature")
	}

	randomData, err := hex.DecodeString(parts[1])
	if err != nil {
		return errors.Codef(codes.FailedPrecondition, "csrf: invalid data")
	}

	hasher := hmac.New(sha256.New, signingKey)
	hasher.Write(randomData)
	expectedMac := hasher.Sum(nil)

	if !hmac.Equal(actualMac, expectedMac) {
		return errors.Codef(codes.FailedPrecondition, "csrf: signature mismatch")
	}

	return nil
}

// Gateway option that maps the CSRF query-param to incoming GRPC metadata.
func csrfMetadataAnnotator(_ context.Context, r *http.Request) metadata.MD {
	md := map[string]string{}
	ct := r.URL.Query().Get(csrfParam)
	if ct != "" {
		md[csrfParam] = ct
	}
	return metadata.New(md)
}

// GRPC interceptor that handles CSRF checks.
func csrfInterceptor(signingKey []byte) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		mode := "auto"
		if v, ok := serverutil.MethodOption(info, E_CsrfMode); ok {
			mode = strings.ToLower(v.(string))
		}

		if mode == "off" {
			logging.Track(ctx, "server.csrf_mode", "off")
			return handler(ctx, req)
		}

		if mode == "auto" {
			if httpMethod := serverutil.HTTPMethod(ctx); httpMethod == "" {
				// If no HTTP method, assume non-browser client and skip checks.
				logging.Track(ctx, "server.csrf_mode", "auto-off")
				return handler(ctx, req)
			} else if httpMethod == "GET" || httpMethod == "HEAD" || httpMethod == "OPTIONS" {
				// None mutating requests, generally don't need protection.
				logging.Track(ctx, "server.csrf_mode", "auto-off")
				return handler(ctx, req)
			}
			logging.Track(ctx, "server.csrf_mode", "auto-on")
		} else {
			logging.Track(ctx, "server.csrf_mode", "on")
		}

		// If we're here, we need to verify the CSRF token.
		if err := VerifyCSRF(ctx, signingKey); err != nil {
			return nil, err
		}

		return handler(ctx, req)
	}
}
