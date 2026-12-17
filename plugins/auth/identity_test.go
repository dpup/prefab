package auth

import (
	"context"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/plugins/storage/memstore"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
)

func TestTokenRoundTrip(t *testing.T) {
	ctx := WithSigningKeyForTest(t.Context())

	original := Identity{
		Subject:   "1",
		Provider:  "test",
		SessionID: "session-1",
		// Use JWT time library to make sure the dates have the same precision when comparing in tests.
		AuthTime:      jwt.NewNumericDate(time.Now()).Time,
		Email:         "andor@aldhani-rebels.org",
		EmailVerified: true,
		Name:          "Casian Andor",
	}

	tokenString, err := IdentityToken(ctx, original)
	require.NoError(t, err, "failed to issue token")

	parsed, err := ParseIdentityToken(ctx, tokenString)
	require.NoError(t, err, "failed to parse token")

	assert.Equal(t, original, parsed, "Parsed and original identities do not match")
}

func TestTokenExpiration(t *testing.T) {
	ctx := WithSigningKeyForTest(t.Context())
	identity := Identity{Subject: "2", Provider: "test"}

	tokenString, err := IdentityToken(ctx, identity)
	require.NoError(t, err, "failed to issue token")

	// Stub time to return a time in the future.
	timeFunc = func() time.Time {
		return time.Now().Add(time.Hour * 24 * 365)
	}
	defer func() {
		timeFunc = time.Now
	}()

	_, err = ParseIdentityToken(ctx, tokenString)
	require.ErrorIs(t, err, ErrExpired)
	require.EqualError(t, err, "token has expired: token has invalid claims: token is expired")

	// Clients can tell an expired token from an invalid one.
	st := errors.ClientStatus(err)
	assert.Equal(t, codes.Unauthenticated, st.Code())
	assert.Equal(t, "token has expired", st.Message())

	_, err = ParseIdentityToken(ctx, tokenString+"x")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrExpired)
	st = errors.ClientStatus(err)
	assert.Equal(t, codes.Unauthenticated, st.Code())
	assert.Equal(t, "unauthenticated", st.Message(), "the JWT library's text is not sent to clients")
}

func TestTokenSigning(t *testing.T) {
	ctx := t.Context()
	identity := Identity{Subject: "2", Provider: "test"}

	tokenString, err := IdentityToken(injectSigningKey([]byte("evil"))(ctx), identity)
	require.NoError(t, err, "failed to issue token")

	_, err = ParseIdentityToken(injectSigningKey([]byte("actual"))(ctx), tokenString)
	assert.EqualError(t, err, "token signature is invalid: signature is invalid")
}
func TestIdentityFromEmptyContext(t *testing.T) {
	ctx := WithIdentityExtractorsForTest(t.Context())
	_, err := IdentityFromContext(ctx)
	require.ErrorIs(t, err, ErrNotFound)
}

func TestIdentityFromCookie(t *testing.T) {
	ctx := WithIdentityExtractorsForTest(t.Context())

	expected := Identity{
		Subject:   "3",
		AuthTime:  jwt.NewNumericDate(time.Now()).Time,
		Provider:  "test",
		SessionID: "session-1",
	}
	tokenString, err := IdentityToken(ctx, expected)
	require.NoError(t, err, "failed to issue token")

	md := metadata.Pairs("grpcgateway-cookie", fmt.Sprintf("%s=%s", IdentityTokenCookieName, tokenString))
	ctx = metadata.NewIncomingContext(ctx, md)

	actual, err := IdentityFromContext(ctx)
	require.NoError(t, err, "failed to extract identity: %v", err)

	assert.Equal(t, expected, actual, "identity from cookie does not match")
}

func TestIdentityFromAuthHeader(t *testing.T) {
	ctx := WithIdentityExtractorsForTest(t.Context())

	expected := Identity{
		Subject:   "4",
		AuthTime:  jwt.NewNumericDate(time.Now()).Time,
		Provider:  "test",
		SessionID: "session-1",
	}
	tokenString, err := IdentityToken(ctx, expected)
	require.NoError(t, err, "failed to issue token")

	md := metadata.Pairs("authorization", tokenString)
	ctx = metadata.NewIncomingContext(ctx, md)

	actual, err := IdentityFromContext(ctx)
	require.NoError(t, err, "failed to extract identity")

	assert.Equal(t, expected, actual, "identity from header does not match")
}

func TestIdentityFromBearerToken(t *testing.T) {
	ctx := WithIdentityExtractorsForTest(t.Context())

	expected := Identity{
		Subject:   "4",
		AuthTime:  jwt.NewNumericDate(time.Now()).Time,
		Provider:  "test",
		SessionID: "session-1",
	}
	tokenString, err := IdentityToken(ctx, expected)
	require.NoError(t, err, "failed to issue token")

	md := metadata.Pairs("authorization", fmt.Sprintf("bearer %s", tokenString))
	ctx = metadata.NewIncomingContext(ctx, md)

	actual, err := IdentityFromContext(ctx)
	require.NoError(t, err, "failed to extract identity")

	assert.Equal(t, expected, actual, "identity from header does not match")
}

func TestIdentityFromBearerToken_missingProvider(t *testing.T) {
	ctx := WithIdentityExtractorsForTest(t.Context())
	idt := Identity{
		SessionID: "12345",
		Subject:   "4",
	}
	tokenString, err := IdentityToken(ctx, idt)
	require.NoError(t, err, "failed to issue token")

	md := metadata.Pairs("authorization", fmt.Sprintf("bearer %s", tokenString))
	ctx = metadata.NewIncomingContext(ctx, md)

	actual, err := IdentityFromContext(ctx)
	assert.Equal(t, Identity{}, actual, "expected zero Identity")
	require.ErrorIs(t, err, ErrInvalidToken)
}

func TestIdentityFromBearerToken_blocked(t *testing.T) {
	blocklist := NewBlocklist(memstore.New())
	_, _ = blocklist.Block(context.Background(), "12345", time.Now().Add(time.Hour))

	ctx := WithBlockist(WithIdentityExtractorsForTest(t.Context()), blocklist)

	idt := Identity{
		SessionID: "12345",
		Subject:   "4",
		AuthTime:  jwt.NewNumericDate(time.Now()).Time,
		Provider:  "test",
	}
	tokenString, err := IdentityToken(ctx, idt)
	require.NoError(t, err, "failed to issue token")

	md := metadata.Pairs("authorization", fmt.Sprintf("bearer %s", tokenString))
	ctx = metadata.NewIncomingContext(ctx, md)

	actual, err := IdentityFromContext(ctx)
	assert.Equal(t, Identity{}, actual, "expected zero Identity")
	require.ErrorIs(t, err, ErrRevoked)
}

func TestIdentityFromBasicAuth(t *testing.T) {
	ctx := WithIdentityExtractorsForTest(t.Context())

	expected := Identity{
		Subject:   "4",
		AuthTime:  jwt.NewNumericDate(time.Now()).Time,
		Provider:  "test",
		SessionID: "session-1",
	}
	tokenString, err := IdentityToken(ctx, expected)
	require.NoError(t, err, "failed to issue token")

	basic := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%s:", tokenString)))
	md := metadata.Pairs("authorization", fmt.Sprintf("basic %s", basic))
	ctx = metadata.NewIncomingContext(ctx, md)

	actual, err := IdentityFromContext(ctx)
	require.NoError(t, err, "failed to extract identity")

	assert.Equal(t, expected, actual, "identity from header does not match")
}

func TestIdentityFromBasicAuth_invalidBasicAuth(t *testing.T) {
	ctx := WithIdentityExtractorsForTest(t.Context())

	expected := Identity{
		Subject:   "4",
		AuthTime:  jwt.NewNumericDate(time.Now()).Time,
		Provider:  "test",
		SessionID: "session-1",
	}
	tokenString, err := IdentityToken(ctx, expected)
	require.NoError(t, err, "failed to issue token")

	basic := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%s:password", tokenString)))
	md := metadata.Pairs("authorization", fmt.Sprintf("basic %s", basic))
	ctx = metadata.NewIncomingContext(ctx, md)

	_, err = IdentityFromContext(ctx)
	require.ErrorIs(t, err, ErrInvalidHeader)
}

func TestIdentityFromBasicAuth_invalidAuthorizationType(t *testing.T) {
	ctx := WithIdentityExtractorsForTest(t.Context())

	expected := Identity{
		Subject:   "4",
		AuthTime:  jwt.NewNumericDate(time.Now()).Time,
		Provider:  "test",
		SessionID: "session-1",
	}
	tokenString, err := IdentityToken(ctx, expected)
	require.NoError(t, err, "failed to issue token")

	basic := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%s:", tokenString)))
	md := metadata.Pairs("authorization", fmt.Sprintf("xxxxx %s", basic))
	ctx = metadata.NewIncomingContext(ctx, md)

	_, err = IdentityFromContext(ctx)
	require.ErrorIs(t, err, ErrInvalidHeader)
}

func TestCustomIdentityExtractor(t *testing.T) {
	// Create a mock session lookup table
	sessionTokens := map[string]Identity{
		"session-123": {
			Subject:       "user-456",
			Provider:      "custom-provider",
			AuthTime:      jwt.NewNumericDate(time.Now()).Time,
			Email:         "custom@example.com",
			EmailVerified: true,
			Name:          "Custom User",
		},
		"invalid-token": {}, // Empty identity to simulate validation failure
	}

	// Create a custom identity extractor that simulates session token lookup
	sessionTokenExtractor := func(ctx context.Context) (Identity, error) {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return Identity{}, errors.Mark(ErrNotFound, 0)
		}

		headers, ok := md["x-session-token"]
		if !ok || len(headers) == 0 {
			return Identity{}, errors.Mark(ErrNotFound, 0)
		}

		token := headers[0]
		identity, exists := sessionTokens[token]
		if !exists {
			return Identity{}, errors.Mark(ErrNotFound, 0).Append("session token not found")
		}

		// Validate the identity (simulating token validation)
		if identity == (Identity{}) {
			return Identity{}, errors.Mark(ErrInvalidToken, 0).Append("invalid session token")
		}

		return identity, nil
	}

	// Test the custom extractor
	baseCtx := WithSigningKeyForTest(t.Context())
	// Create a context with default extractors plus our custom one
	ctx := WithIdentityExtractors(baseCtx,
		identityFromAuthHeader,
		identityFromCookie,
		sessionTokenExtractor,
	)

	// Test with valid session token
	md := metadata.Pairs("x-session-token", "session-123")
	ctx = metadata.NewIncomingContext(ctx, md)
	actual, err := IdentityFromContext(ctx)
	require.NoError(t, err, "failed to extract identity from custom extractor")
	assert.Equal(t, sessionTokens["session-123"], actual, "identity from custom extractor does not match")

	// Test with invalid session token
	md = metadata.Pairs("x-session-token", "invalid-token")
	ctx = metadata.NewIncomingContext(ctx, md)
	_, err = IdentityFromContext(ctx)
	require.ErrorIs(t, err, ErrInvalidToken, "expected invalid token error")

	// Test with unknown session token
	md = metadata.Pairs("x-session-token", "non-existent-token")
	ctx = metadata.NewIncomingContext(ctx, md)
	_, err = IdentityFromContext(ctx)
	require.ErrorIs(t, err, ErrNotFound, "expected not found error")

	// Test that standard extractors still work when custom one is registered
	expected := Identity{
		Subject:   "auth-header-subject",
		Provider:  "test-provider",
		SessionID: "session-1",
		AuthTime:  jwt.NewNumericDate(time.Now()).Time,
	}
	tokenString, err := IdentityToken(baseCtx, expected)
	require.NoError(t, err, "failed to issue token")

	md = metadata.Pairs("authorization", tokenString)
	ctx = metadata.NewIncomingContext(
		WithIdentityExtractors(baseCtx, identityFromAuthHeader, sessionTokenExtractor),
		md,
	)

	actual, err = IdentityFromContext(ctx)
	require.NoError(t, err, "failed to extract identity from auth header with custom extractor present")
	assert.Equal(t, expected, actual, "identity from auth header with custom extractor present does not match")
}

func TestCustomIdentityExtractor_usingAuthHeader(t *testing.T) {
	// Create a mock session lookup table
	sessionTokens := map[string]Identity{
		"session-123": {
			Subject:       "user-456",
			Provider:      "custom-provider",
			AuthTime:      jwt.NewNumericDate(time.Now()).Time,
			Email:         "custom@example.com",
			EmailVerified: true,
			Name:          "Custom User",
		},
	}

	// Create a custom identity extractor that simulates session token lookup
	sessionTokenExtractor := func(ctx context.Context) (Identity, error) {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return Identity{}, errors.Mark(ErrNotFound, 0)
		}

		headers, ok := md["authorization"]
		if !ok || len(headers) == 0 {
			return Identity{}, errors.Mark(ErrNotFound, 0)
		}

		token := headers[0]
		identity, exists := sessionTokens[token]
		if !exists {
			return Identity{}, errors.Mark(ErrNotFound, 0).Append("session token not found")
		}

		return identity, nil
	}

	// Test the custom extractor
	baseCtx := WithSigningKeyForTest(t.Context())
	// Create a context with default extractors plus our custom one
	ctx := WithIdentityExtractors(baseCtx,
		identityFromAuthHeader,
		identityFromCookie,
		sessionTokenExtractor,
	)

	// Test with valid session token -- should not trigger default extractors.
	md := metadata.Pairs("authorization", "session-123")
	ctx = metadata.NewIncomingContext(ctx, md)
	actual, err := IdentityFromContext(ctx)
	require.NoError(t, err, "failed to extract identity from custom extractor")
	assert.Equal(t, sessionTokens["session-123"], actual, "identity from custom extractor does not match")

	// Test that standard extractors still work when custom one is registered
	expected := Identity{
		Subject:   "auth-header-subject",
		Provider:  "test-provider",
		SessionID: "session-1",
		AuthTime:  jwt.NewNumericDate(time.Now()).Time,
	}
	tokenString, err := IdentityToken(baseCtx, expected)
	require.NoError(t, err, "failed to issue token")

	md = metadata.Pairs("authorization", tokenString)
	ctx = metadata.NewIncomingContext(
		WithIdentityExtractors(baseCtx, identityFromAuthHeader, sessionTokenExtractor),
		md,
	)

	actual, err = IdentityFromContext(ctx)
	require.NoError(t, err, "failed to extract identity from auth header with custom extractor present")
	assert.Equal(t, expected, actual, "identity from auth header with custom extractor present does not match")
}

// resignToken re-signs the claims of an existing identity token with a
// different signing method, keeping the claims byte-for-byte equivalent.
func resignToken(t *testing.T, tokenString string, method jwt.SigningMethod, key any) string {
	t.Helper()
	claims := &Claims{}
	_, _, err := jwt.NewParser().ParseUnverified(tokenString, claims)
	require.NoError(t, err)
	out, err := jwt.NewWithClaims(method, claims).SignedString(key)
	require.NoError(t, err)
	return out
}

func TestParseIdentityToken_pinsHS256(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	ctx := WithBlockist(injectSigningKey([]byte(key))(t.Context()), NewMemoryBlocklist())

	original, err := IdentityToken(ctx, Identity{
		Subject:   "1",
		Provider:  "test",
		SessionID: "session-1",
		AuthTime:  time.Now(),
	})
	require.NoError(t, err)

	// Control: the same claims re-signed with HS256 are accepted, so the
	// rejections below are attributable to the algorithm alone.
	_, err = ParseIdentityToken(ctx, resignToken(t, original, jwt.SigningMethodHS256, []byte(key)))
	require.NoError(t, err)

	tests := []struct {
		name   string
		method jwt.SigningMethod
		key    any
	}{
		{"HS384 with the correct key", jwt.SigningMethodHS384, []byte(key)},
		{"HS512 with the correct key", jwt.SigningMethodHS512, []byte(key)},
		{"none", jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseIdentityToken(ctx, resignToken(t, original, tt.method, tt.key))
			require.Error(t, err)
			require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
		})
	}
}

// mutateToken decodes the claims of a valid identity token, applies fn, and
// re-signs the result with the same key and algorithm.
func mutateToken(t *testing.T, tokenString, key string, fn func(*Claims)) string {
	t.Helper()
	claims := &Claims{}
	_, _, err := jwt.NewParser().ParseUnverified(tokenString, claims)
	require.NoError(t, err)
	fn(claims)
	out, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(key))
	require.NoError(t, err)
	return out
}

func TestParseIdentityToken_requiredClaims(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	ctx := WithBlockist(injectSigningKey([]byte(key))(t.Context()), NewMemoryBlocklist())

	original, err := IdentityToken(ctx, Identity{Subject: "1", Provider: "test", AuthTime: time.Now()})
	require.NoError(t, err)

	// Control: an unmodified re-signed token is accepted.
	_, err = ParseIdentityToken(ctx, mutateToken(t, original, key, func(*Claims) {}))
	require.NoError(t, err)

	t.Run("missing exp is rejected", func(t *testing.T) {
		token := mutateToken(t, original, key, func(c *Claims) { c.ExpiresAt = nil })
		_, err := ParseIdentityToken(ctx, token)
		require.Error(t, err)
		require.ErrorIs(t, err, jwt.ErrTokenRequiredClaimMissing)
	})

	t.Run("missing auth_time is rejected without panicking", func(t *testing.T) {
		token := mutateToken(t, original, key, func(c *Claims) { c.AuthTime = nil })
		require.NotPanics(t, func() {
			_, err := ParseIdentityToken(ctx, token)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrInvalidToken)
		})
	})
}
