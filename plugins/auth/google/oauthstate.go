package google

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/serverutil"
	"google.golang.org/grpc/codes"
)

const (
	// How long a login may take between leaving for Google and coming back.
	// Bounds both the state parameter and the flow cookie.
	stateExpiration = time.Minute * 5

	// Tolerated clock difference between instances when checking that a state
	// was not issued in the future.
	stateClockSkew = time.Minute

	// stateKeyInfo is the HKDF context label that binds the derived key to this
	// one purpose. Changing it invalidates any state parameters in flight. The
	// version is bumped whenever the state format changes, so that a state in
	// one format can never verify as another.
	stateKeyInfo = "prefab google oauth state v2"

	// flowCookie is the base name of the cookie that ties a login to the
	// browser that started it. On the wire it is "__Host-pf-google-oauth"
	// whenever cookies are Secure, see serverutil.CookieName.
	flowCookie = "pf-google-oauth"

	// A flow secret is 32 random bytes in unpadded base64url, as produced by
	// oauth2.GenerateVerifier.
	flowSecretLen = 43
)

var (
	errStateInvalid = errors.NewC("google: invalid state parameter", codes.InvalidArgument)
	errStateExpired = errors.NewC("google: state parameter has expired", codes.InvalidArgument)
	errNoFlowCookie = errors.NewC("google: login was not started in this browser, has expired, or was already completed", codes.InvalidArgument)
)

// stateEncoding is unpadded base64url in strict mode: every byte string has
// exactly one encoding, and none of them contains the "." that separates the
// parts of a state.
var stateEncoding = base64.RawURLEncoding.Strict()

// oauthState is what the server needs back from Google's redirect.
//
// On the wire a state is
//
//	base64url(JSON payload) "." base64url(MAC)
//
// where MAC = HMAC-SHA256(stateKey, base64url(JSON payload) "." flowSecret).
//
// The MAC is computed over the payload exactly as transmitted rather than over
// a re-encoding of the parsed fields, and it is compared as text. There is
// therefore exactly one string that verifies for a given payload and flow
// secret: no alternative base64, extra JSON members, key casing or signature
// encoding is accepted.
//
// The flow secret is not part of the state. It lives in an HttpOnly cookie in
// the browser that started the login, so a state only verifies in that
// browser. See flowCookie.
type oauthState struct {
	// OriginalState is the opaque state value the client passed when starting
	// the login.
	OriginalState string `json:"s"`

	// RequestUri is where to send the user after login. It was checked by
	// auth.ValidateRedirectURI before the state was created.
	RequestUri string `json:"r"`

	// IssuedAt is the creation time in Unix seconds.
	IssuedAt int64 `json:"t"`
}

// newOauthState returns the encoded state for a login that should end at
// redirectUri, bound to flowSecret.
func (p *GooglePlugin) newOauthState(redirectUri, originalState, flowSecret string) string {
	payload, err := json.Marshal(&oauthState{
		OriginalState: originalState,
		RequestUri:    redirectUri,
		IssuedAt:      time.Now().Unix(),
	})
	if err != nil {
		// A struct of two strings and an integer always marshals.
		panic("google: failed to encode oauth state: " + err.Error())
	}
	encoded := stateEncoding.EncodeToString(payload)
	return encoded + "." + p.stateMAC(encoded, flowSecret)
}

// stateKey derives a dedicated HMAC key for signing the state parameter from
// the Google client secret, so the secret itself is only ever used to
// authenticate to Google.
func (p *GooglePlugin) stateKey() []byte {
	key, err := hkdf.Key(sha256.New, []byte(p.clientSecret), nil, stateKeyInfo, sha256.Size)
	if err != nil {
		// The requested length is a constant well inside the HKDF limit, so this
		// only happens when the runtime refuses the secret itself (FIPS-only
		// mode rejects keys shorter than 112 bits).
		panic("google: failed to derive oauth state key: " + err.Error())
	}
	return key
}

// stateMAC authenticates an encoded payload together with the flow secret.
// Neither input can contain the "." used to join them (see stateEncoding and
// validFlowSecret), so two different pairs never produce the same MAC input.
func (p *GooglePlugin) stateMAC(encodedPayload, flowSecret string) string {
	h := hmac.New(sha256.New, p.stateKey())
	h.Write([]byte(encodedPayload))
	h.Write([]byte{'.'})
	h.Write([]byte(flowSecret))
	return stateEncoding.EncodeToString(h.Sum(nil))
}

// parseState verifies a state against the flow secret from the browser's
// cookie and returns its contents. It fails when the state was not issued by
// this server, was issued for another browser, was altered in any way, or is
// older than stateExpiration.
func (p *GooglePlugin) parseState(raw, flowSecret string) (*oauthState, error) {
	if raw == "" {
		return nil, errors.NewC("google: state parameter is empty", codes.InvalidArgument)
	}
	if !validFlowSecret(flowSecret) {
		return nil, errors.Mark(errNoFlowCookie, 0)
	}
	encoded, mac, ok := strings.Cut(raw, ".")
	if !ok {
		return nil, errors.Mark(errStateInvalid, 0)
	}

	// Constant-time comparison of the MAC text. A wrong flow secret (a cookie
	// from another login) fails here exactly like a forged state.
	if !hmac.Equal([]byte(mac), []byte(p.stateMAC(encoded, flowSecret))) {
		return nil, errors.Mark(errStateInvalid, 0)
	}

	// Everything below runs on bytes this server produced.
	payload, err := stateEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.Mark(errStateInvalid, 0)
	}
	var state oauthState
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil {
		return nil, errors.Mark(errStateInvalid, 0)
	}

	issued := time.Unix(state.IssuedAt, 0)
	now := time.Now()
	if issued.Add(stateExpiration).Before(now) {
		return nil, errors.Mark(errStateExpired, 0)
	}
	if issued.After(now.Add(stateClockSkew)) {
		return nil, errors.Mark(errStateInvalid, 0)
	}
	return &state, nil
}

// validFlowSecret reports whether s has the shape of a flow secret. Anything
// else is treated as a missing cookie.
func validFlowSecret(s string) bool {
	if len(s) != flowSecretLen {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// newFlowCookie builds the cookie that binds a login to this browser. Its
// value is the flow secret, which doubles as the PKCE code verifier.
//
// It is HttpOnly so page scripts cannot read the verifier, and uses the
// __Host- prefix when Secure so that a sibling subdomain cannot plant a cookie
// for a login the attacker started (which is how the binding would otherwise
// be defeated). SameSite must be Lax, not Strict: the cookie has to come back
// on the top-level redirect from accounts.google.com.
func newFlowCookie(ctx context.Context, flowSecret string) *http.Cookie {
	return &http.Cookie{
		Name:     serverutil.CookieName(ctx, flowCookie),
		Value:    flowSecret,
		Path:     "/",
		Secure:   serverutil.SecureCookies(ctx),
		HttpOnly: true,
		MaxAge:   int(stateExpiration / time.Second),
		SameSite: http.SameSiteLaxMode,
	}
}

// expiredFlowCookie builds the cookie that removes the flow cookie from the
// browser. Name, Path and (absent) Domain must match newFlowCookie.
func expiredFlowCookie(ctx context.Context) *http.Cookie {
	c := newFlowCookie(ctx, "")
	c.MaxAge = -1
	c.Expires = time.Unix(1, 0)
	return c
}

// flowSecretFromContext returns the flow secret the browser sent with the
// request, or "" if there is none. Only the cookie name for this deployment is
// read: on a secure deployment an un-prefixed cookie, which another subdomain
// could have set, is ignored.
func flowSecretFromContext(ctx context.Context) string {
	c, ok := serverutil.CookiesFromIncomingContext(ctx)[serverutil.CookieName(ctx, flowCookie)]
	if !ok {
		return ""
	}
	return c.Value
}
