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

	// Value the CSRF header must carry.
	csrfHeaderValue = "1"

	// Base name of the cookie used for storing the CSRF token. On the wire the
	// name is "__Host-pf-ct" whenever the cookie is Secure, see CSRFCookieName.
	csrfCookie = "pf-ct"

	// Query param and metadata key used for double-submit cookie pattern.
	csrfParam = "csrf-token"

	// Duration for which the CSRF token is valid.
	csrfExpiration = time.Hour * 6

	// Length of the CSRF token.
	csrfTokenLength = 32

	// Default CSRF mode for methods without a csrf_mode option.
	csrfModeAuto = "auto"
)

// SendCSRFToken sends a CSRF token in the response cookies and returns the
// value for use in the response body. The response is marked uncacheable by
// the gateway because it sets a cookie.
//
// The cookie is named by CSRFCookieName: "__Host-pf-ct" when cookies are
// Secure, which stops a sibling subdomain or a plain-http page from planting
// a token of its own, and "pf-ct" for plain-http local development.
//
// With an empty signing key no token is issued: nothing is sent and the empty
// string is returned. A token signed with an empty key could be forged by
// anyone, and VerifyCSRF would reject it anyway.
//
// The token already in the request's cookie is sent back unchanged when it
// verifies with signingKey or with any of the server's own CSRF keys
// (CSRFSigningKeysFromContext), so a caller that passes one key does not
// discard a token the server still accepts while its key is being rotated.
// Prefer SendCSRFTokenWithKeys(ctx, CSRFSigningKeysFromContext(ctx)), which
// also signs with the key the server signs with.
func SendCSRFToken(ctx context.Context, signingKey []byte) string {
	return SendCSRFTokenWithKeys(ctx, [][]byte{signingKey})
}

// SendCSRFTokenWithKeys is SendCSRFToken for a server whose CSRF key is
// being rotated (see WithCSRFSigningKeys and CSRFSigningKeysFromContext): a
// new token is signed with the first key, and the token in the request's
// cookie is kept if it verifies with any of the keys, or with any of the
// server's own CSRF keys when ctx is a request context of a server.
//
// A cookie token that verifies with none of them (it was signed with a key
// that has since been removed, or was not issued by this server) is replaced
// by a new one, so that a browser is never left resending a token that can
// no longer pass. With no usable first key nothing is issued and the empty
// string is returned.
func SendCSRFTokenWithKeys(ctx context.Context, signingKeys [][]byte) string {
	if len(signingKeys) == 0 || len(signingKeys[0]) == 0 {
		return ""
	}
	// Keep the browser's token while it is still good, so that a second tab,
	// or an instance that signs with a different key in the middle of a
	// rotation, does not invalidate the token the first tab holds.
	//
	// "Still good" means that the caller's keys or the server's verify it.
	// The server's keys count because a caller may hold only one of them (the
	// single key it has always passed to SendCSRFToken) while the server
	// accepts several: replacing a token the server accepts would invalidate
	// it in the browser's other tabs for nothing.
	ct := csrfTokenFromCookie(ctx)
	if ct == "" || (verifyCSRFTokenAny(ct, signingKeys) != nil && verifyCSRFTokenAny(ct, serverCSRFKeys(ctx)) != nil) {
		ct = generateCSRFToken(signingKeys[0])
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

// serverCSRFKeys returns the CSRF keys of the server ctx belongs to, without
// copying them, or nil. For verification only.
func serverCSRFKeys(ctx context.Context) [][]byte {
	if s, ok := ServerFromContext(ctx); ok {
		return s.csrfSigningKeys
	}
	return nil
}

// VerifyCSRF checks the incoming request for CSRF protection. A request
// passes in one of two ways:
//
//  1. The `X-CSRF-Protection: 1` header (the OWASP custom request header
//     pattern). A cross-site page cannot add a custom header without a CORS
//     preflight, which only succeeds for origins in CORSOrigins that also list
//     the header in CORSAllowHeaders. The value must be exactly "1"; any other
//     value, or several differing values, does not count.
//  2. The double-submit cookie: a `csrf-token` query parameter that matches the
//     `pf-ct` cookie and carries a valid signature.
//
// If neither holds an error is returned.
func VerifyCSRF(ctx context.Context, signingKey []byte) error {
	return VerifyCSRFWithKeys(ctx, [][]byte{signingKey})
}

// VerifyCSRFWithKeys is VerifyCSRF for a server whose CSRF key is being
// rotated: a signed token is accepted if it verifies with any of the keys
// (see VerifyCSRFTokenWithKeys). Pass CSRFSigningKeysFromContext.
func VerifyCSRFWithKeys(ctx context.Context, signingKeys [][]byte) error {
	header := serverutil.HTTPHeaderValues(ctx, csrfHeader)
	if csrfHeaderSatisfied(header) {
		return nil
	}

	md, _ := metadata.FromIncomingContext(ctx)
	params := md.Get(csrfParam)
	if len(params) == 0 || params[0] == "" {
		if len(header) > 0 {
			return errors.Codef(codes.FailedPrecondition, "csrf: the x-csrf-protection header must have the value %q", csrfHeaderValue)
		}
		return errors.Codef(codes.FailedPrecondition, "csrf: missing token in request (x-csrf-protection)")
	}

	fromCookie := csrfTokenFromCookie(ctx)
	if fromCookie == "" {
		return errors.Codef(codes.FailedPrecondition, "csrf: missing token in cookies")
	}

	if params[0] != fromCookie {
		return errors.Codef(codes.FailedPrecondition, "csrf: token mismatch")
	}

	return verifyCSRFTokenAny(fromCookie, signingKeys)
}

// csrfHeaderSatisfied reports whether the CSRF header was sent with the
// documented value. Every value must match, so a request that carries the
// header twice with different values is not accepted.
func csrfHeaderSatisfied(values []string) bool {
	if len(values) == 0 {
		return false
	}
	for _, v := range values {
		if v != csrfHeaderValue {
			return false
		}
	}
	return true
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

// VerifyCSRFTokenWithKeys is VerifyCSRFToken with several keys: the token is
// accepted if its signature matches any of them. It is how a token signed
// before a key rotation keeps verifying while the old key is still listed
// (sign with the first key, verify with all).
//
// The token names no key, so each key is tried: one HMAC-SHA256 over 32
// bytes per key, compared in constant time. Empty keys are ignored, and with
// no usable key at all every token is rejected.
func VerifyCSRFTokenWithKeys(token string, signingKeys [][]byte) error {
	return verifyCSRFTokenAny(token, signingKeys)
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
	return verifyCSRFTokenAny(token, [][]byte{signingKey})
}

// verifyCSRFTokenAny checks a token's signature against each key.
func verifyCSRFTokenAny(token string, signingKeys [][]byte) error {
	// With an empty key anyone can compute a valid MAC, so an empty key
	// verifies nothing. Having no key at all is also the state of a server
	// with no CSRF signing key configured.
	usable := 0
	for _, key := range signingKeys {
		if len(key) > 0 {
			usable++
		}
	}
	if usable == 0 {
		return errors.Codef(codes.FailedPrecondition, "csrf: signed tokens are disabled because no signing key "+
			"is configured (server.csrfSigningKey); send the x-csrf-protection header instead")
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

	// The token does not say which key signed it, so every key is tried: one
	// HMAC per configured key, each compared in constant time. All of them are
	// computed whichever matches.
	valid := false
	for _, key := range signingKeys {
		if len(key) == 0 {
			continue
		}
		hasher := hmac.New(sha256.New, key)
		hasher.Write(randomData)
		if hmac.Equal(actualMac, hasher.Sum(nil)) {
			valid = true
		}
	}
	if !valid {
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

// csrfInterceptor is the GRPC interceptor that handles CSRF checks.
//
// Trust model for "auto" mode. CSRF is an attack on browsers: a hostile page
// makes the victim's browser send a request that carries the victim's cookies.
// Browsers reach RPCs through the Gateway (cross-site pages cannot produce a
// native `application/grpc` request without a CORS preflight), and the Gateway
// attaches the real HTTP method as the `pf-http-method` metadata key. Nothing
// the HTTP client sends can set, replace or duplicate that key:
// serverutil.HeaderMatcher drops every `Grpc-Metadata-*` header that could name
// it, and the Gateway's X-HTTP-Method-Override handling is disabled (see
// builder.build), so the method cannot be rewritten before it is recorded. So
// for a Gateway request there is exactly one value and it is the method on the
// request line.
//
// The client still chooses which method to send. "auto" mode trusts that an
// RPC bound to GET is safe to call cross-site; an RPC that changes state must
// not have a GET binding, or must set csrf_mode to "on". The auth plugin's
// Login and Logout RPCs have GET bindings and are a known exception, see
// docs/security.md.
//
// A native gRPC caller is not a browser and controls all of its own metadata,
// including `pf-http-method`, `pf-header-*` and `grpcgateway-cookie`. That is
// not a CSRF concern: such a caller can only present credentials it already
// holds. It is therefore allowed through when it sends no `pf-http-method`
// (the normal case), and whatever it claims is taken at face value: claiming an
// unsafe method makes the check stricter for that caller only.
//
// The decision fails closed. CSRF is skipped only when the key is absent, or
// has exactly one value which is a safe method. Duplicated, empty or
// unrecognized values are verified like an unsafe method.
func csrfInterceptor(signingKeys ...[]byte) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		mode := csrfModeAuto
		// By name, as for streams: a method without a proto descriptor has no
		// csrf_mode option and gets the default ("auto").
		if v, ok := serverutil.MethodOptionByName(info.FullMethod, E_CsrfMode); ok {
			mode = strings.ToLower(v.(string))
		}
		if err := enforceCSRF(ctx, mode, signingKeys); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// GRPC interceptor that handles CSRF checks for streaming RPCs. It applies the
// same rules as the unary interceptor, before the stream handler runs.
//
// CSRF only concerns browser requests, which reach streaming methods through
// the GRPC Gateway or an SSE endpoint. Both record the HTTP method in metadata,
// so in "auto" mode GET streams (including every SSE stream, which is always a
// GET) and direct gRPC clients are not checked, and streams opened with a
// non-safe HTTP method are.
func csrfStreamInterceptor(signingKeys ...[]byte) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		mode := csrfModeAuto
		if v, ok := serverutil.MethodOptionByName(info.FullMethod, E_CsrfMode); ok {
			mode = strings.ToLower(v.(string))
		}
		if err := enforceCSRF(ss.Context(), mode, signingKeys); err != nil {
			return err
		}
		return handler(srv, ss)
	}
}

// enforceCSRF applies the CSRF mode of a method to the request in ctx. It is
// shared by the unary and stream interceptors so the two cannot drift.
func enforceCSRF(ctx context.Context, mode string, signingKeys [][]byte) error {
	if mode == "off" {
		logging.Track(ctx, "server.csrf_mode", "off")
		return nil
	}

	if mode == csrfModeAuto {
		if !csrfRequiredForMethods(serverutil.HTTPMethods(ctx)) {
			logging.Track(ctx, "server.csrf_mode", "auto-off")
			return nil
		}
		logging.Track(ctx, "server.csrf_mode", "auto-on")
	} else {
		logging.Track(ctx, "server.csrf_mode", "on")
	}

	// If we're here, we need to verify the CSRF token.
	return VerifyCSRFWithKeys(ctx, signingKeys)
}

// csrfRequiredForMethods decides whether "auto" mode enforces CSRF, given every
// value of the `pf-http-method` metadata key. See csrfInterceptor.
func csrfRequiredForMethods(methods []string) bool {
	switch len(methods) {
	case 0:
		// Not a Gateway request: a native gRPC client, which is not subject to
		// CSRF.
		return false
	case 1:
		switch methods[0] {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			// Non-mutating requests don't need protection.
			return false
		}
		return true
	default:
		// The Gateway only ever sends one value.
		return true
	}
}
