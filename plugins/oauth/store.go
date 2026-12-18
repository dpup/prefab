package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/go-oauth2/oauth2/v4"
	oauth2errors "github.com/go-oauth2/oauth2/v4/errors"
	"google.golang.org/grpc/codes"
)

// ClientStore defines the interface for OAuth client storage.
type ClientStore interface {
	GetClient(ctx context.Context, clientID string) (*Client, error)
	CreateClient(ctx context.Context, client *Client) error
	UpdateClient(ctx context.Context, client *Client) error
	DeleteClient(ctx context.Context, clientID string) error
	ListClientsByUser(ctx context.Context, userID string) ([]*Client, error)
}

// TokenStore defines the interface for OAuth token storage.
// Implement this interface to persist tokens in a database or other storage.
//
// A TokenStore never receives a usable credential. The plugin replaces every
// authorization code, access token and refresh token with its TokenDigest
// before calling the store, both in the TokenInfo passed to Create and in the
// key passed to the Get and Remove methods. An implementation stores the
// Code, Access and Refresh values it is given and matches them exactly
// (case-sensitive, no prefix matching); it must not hash them again. A read
// of the underlying table therefore yields digests, not bearer tokens.
//
// Get methods must return an error when no record matches, and must return
// the record with its Code, Access and Refresh fields exactly as stored.
//
// The one exception to "never a usable credential" is the migration fallback
// (WithLegacyRawTokenLookup, off by default). While it is on, a presented
// value whose digest matches no record of any kind is also looked up by its
// raw value, so that tokens stored before v0.7.0 keep working.
//
// "No record" is reported with ErrInvalidGrant: every Get method must return
// ErrInvalidGrant (or an error that wraps it, as errors.Is sees it) when
// nothing is stored under the key. The plugin turns that into the OAuth
// invalid_grant response. Any other error is treated as a storage failure
// and answered with 500 server_error, so a store that reports a missing or
// already used authorization code with, say, sql.ErrNoRows makes a replayed
// code look like an outage. With the migration fallback on it matters more:
// the raw lookup is made only after the digest lookups missed with
// ErrInvalidGrant. Any other error is taken to mean the store could not
// answer, so the lookup fails with a codes.Unavailable error and the raw
// value is not sent, because a failed digest lookup does not show that the
// value is unknown to the hashed records. A store that reports a miss with
// some other error therefore never reaches its legacy rows.
//
// Authorization codes are single use. The plugin enforces that within one
// process. When several instances share a store, two instances can each read
// a code before either removes it, and both would issue tokens. A store
// closes that window by also implementing CodeConsumer; a store shared
// between instances should.
type TokenStore interface {
	// Create stores a new token record. Any of Code, Access and Refresh may
	// be set; each non-empty value is a digest and should be indexed for
	// lookup.
	Create(ctx context.Context, info TokenInfo) error
	// RemoveByCode removes a record by its authorization code digest.
	RemoveByCode(ctx context.Context, code string) error
	// RemoveByAccess removes a record by its access token digest.
	RemoveByAccess(ctx context.Context, access string) error
	// RemoveByRefresh removes a record by its refresh token digest.
	RemoveByRefresh(ctx context.Context, refresh string) error
	// GetByCode retrieves a record by its authorization code digest.
	GetByCode(ctx context.Context, code string) (TokenInfo, error)
	// GetByAccess retrieves a record by its access token digest.
	GetByAccess(ctx context.Context, access string) (TokenInfo, error)
	// GetByRefresh retrieves a record by its refresh token digest.
	GetByRefresh(ctx context.Context, refresh string) (TokenInfo, error)
}

// CodeConsumer is an optional interface for a TokenStore. The plugin detects
// it with a type assertion; a TokenStore that does not implement it keeps
// working unchanged.
//
// ConsumeCode removes the record stored under an authorization code digest
// and returns it, as one atomic operation: of any number of concurrent calls
// for the same code, on any number of instances, exactly one returns the
// record and every other returns ErrInvalidGrant. In SQL this is a single
// DELETE ... RETURNING, or a DELETE whose affected-row count is checked.
//
// When the store implements it, the plugin redeems a code by calling
// ConsumeCode where it would otherwise call RemoveByCode, and refuses the
// token request with invalid_grant unless the call returns the record. That
// makes a code single use across every instance sharing the store. Without
// it, single use is enforced per process only.
//
// The built-in in-memory store implements CodeConsumer.
type CodeConsumer interface {
	// ConsumeCode atomically deletes and returns the record stored under the
	// authorization code digest. It returns ErrInvalidGrant when there is no
	// such record, including when another caller has already consumed it.
	ConsumeCode(ctx context.Context, code string) (TokenInfo, error)
}

// TokenInfo represents the data stored for an OAuth token.
// This is a simplified version of oauth2.TokenInfo for storage purposes.
//
// Code, Access and Refresh hold TokenDigest values (43 characters of
// unpadded base64url), never the code or token itself.
type TokenInfo struct {
	ClientID            string
	UserID              string
	Scope               string
	Code                string
	CodeCreateAt        time.Time
	CodeExpiresIn       time.Duration
	CodeChallenge       string
	CodeChallengeMethod string
	Access              string
	AccessCreateAt      time.Time
	AccessExpiresIn     time.Duration
	Refresh             string
	RefreshCreateAt     time.Time
	RefreshExpiresIn    time.Duration
	RedirectURI         string
}

// clientStoreAdapter adapts ClientStore to go-oauth2's ClientStore interface.
type clientStoreAdapter struct {
	store ClientStore
}

func newClientStoreAdapter(store ClientStore) *clientStoreAdapter {
	return &clientStoreAdapter{store: store}
}

// GetByID implements oauth2.ClientStore.
func (s *clientStoreAdapter) GetByID(ctx context.Context, id string) (oauth2.ClientInfo, error) {
	client, err := s.store.GetClient(ctx, id)
	if err != nil {
		return nil, err
	}
	return &clientAdapter{client: *client}, nil
}

// memoryClientStore is an in-memory implementation of ClientStore.
type memoryClientStore struct {
	mu      sync.RWMutex
	clients map[string]*Client
}

func newMemoryClientStore() *memoryClientStore {
	return &memoryClientStore{
		clients: make(map[string]*Client),
	}
}

// GetClient retrieves a client by ID.
func (s *memoryClientStore) GetClient(ctx context.Context, clientID string) (*Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	client, ok := s.clients[clientID]
	if !ok {
		return nil, ErrInvalidClient
	}
	return client, nil
}

// CreateClient creates a new client.
func (s *memoryClientStore) CreateClient(ctx context.Context, client *Client) error {
	if err := client.Validate(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.clients[client.ID]; exists {
		return ErrInvalidClient
	}
	c := *client
	s.clients[client.ID] = &c
	return nil
}

// UpdateClient updates an existing client.
func (s *memoryClientStore) UpdateClient(ctx context.Context, client *Client) error {
	if err := client.Validate(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.clients[client.ID]; !exists {
		return ErrInvalidClient
	}
	c := *client
	s.clients[client.ID] = &c
	return nil
}

// DeleteClient deletes a client.
func (s *memoryClientStore) DeleteClient(ctx context.Context, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.clients, clientID)
	return nil
}

// ListClientsByUser lists all clients created by a user.
func (s *memoryClientStore) ListClientsByUser(ctx context.Context, userID string) ([]*Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var clients []*Client
	for _, client := range s.clients {
		if client.CreatedBy == userID {
			c := *client
			clients = append(clients, &c)
		}
	}
	return clients, nil
}

// clientAdapter adapts our Client to go-oauth2's ClientInfo interface.
type clientAdapter struct {
	client Client
}

func (c *clientAdapter) GetID() string     { return c.client.ID }
func (c *clientAdapter) GetSecret() string { return c.client.Secret }
func (c *clientAdapter) GetDomain() string {
	// Return all redirect URIs joined by newline for custom validation handler.
	// RedirectURIs are validated at registration time to reject control chars,
	// so the newline separator is unambiguous.
	return strings.Join(c.client.RedirectURIs, "\n")
}
func (c *clientAdapter) IsPublic() bool { return c.client.Public }
func (c *clientAdapter) GetUserID() string {
	return c.client.CreatedBy
}

// VerifyPassword implements oauth2.ClientPasswordVerifier for constant-time
// comparison of client secrets and explicit rejection of confidential clients
// with empty secrets. Without this interface, go-oauth2 falls back to a naive
// `!=` compare that is (a) vulnerable to timing attacks, and (b) silently
// skipped when the stored secret is empty — allowing any caller to authenticate
// as a misconfigured confidential client.
func (c *clientAdapter) VerifyPassword(secret string) bool {
	if c.client.Public {
		// Public clients authenticate by client_id alone; no secret involved.
		return true
	}
	return verifyClientSecret(c.client.Secret, secret)
}

// clientSecretHashPrefix marks a Client.Secret that holds a digest of the
// client secret rather than the secret itself.
const clientSecretHashPrefix = "sha256:"

// clientSecretBytes is the amount of crypto/rand output in a generated
// client secret.
const clientSecretBytes = 32

// GenerateClientSecret returns a new random client secret and the form of it
// to store in Client.Secret. Give secret to the client's operator once and
// persist only stored: the plugin verifies presented secrets against it, and
// a read of the client table then no longer yields working credentials.
//
//	secret, stored, err := oauth.GenerateClientSecret()
//	// show `secret` to the client owner once, then:
//	store.CreateClient(ctx, &oauth.Client{ID: id, Secret: stored, ...})
func GenerateClientSecret() (secret, stored string, err error) {
	buf := make([]byte, clientSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", errors.Wrap(err, 0)
	}
	secret = base64.RawURLEncoding.EncodeToString(buf)
	return secret, HashClientSecret(secret), nil
}

// HashClientSecret returns the stored form of a client secret: the prefix
// "sha256:" followed by the unpadded base64url SHA-256 digest of the secret.
// A value that is already in stored form is returned unchanged.
//
// The digest is unsalted and fast, which is appropriate only for secrets
// with enough entropy that guessing is infeasible, such as those from
// GenerateClientSecret (256 bits). It adds little for a short or
// human-chosen secret: do not use those for OAuth clients.
//
// The "sha256:" prefix is reserved. A secret that itself has the stored shape
// ("sha256:" followed by 43 base64url characters) cannot be told apart from a
// digest, so this function returns it unchanged and the plugin treats it as a
// digest; see Client.Secret for what that means for such a secret.
func HashClientSecret(secret string) string {
	if secret == "" || IsHashedClientSecret(secret) {
		return secret
	}
	return clientSecretHashPrefix + TokenDigest(secret)
}

// IsHashedClientSecret reports whether a Client.Secret value is in the
// stored (hashed) form produced by HashClientSecret.
func IsHashedClientSecret(stored string) bool {
	digest, ok := strings.CutPrefix(stored, clientSecretHashPrefix)
	return ok && isDigestShaped(digest)
}

// verifyClientSecret checks a presented client secret against the value in
// Client.Secret, which is either a HashClientSecret digest or, for stores
// that have not migrated, the secret itself. Both sides are reduced to a
// SHA-256 digest before a constant-time comparison, so neither the content
// nor the length of the stored secret influences timing.
//
// An empty stored secret never verifies: subtle.ConstantTimeCompare("", "")
// is 1, so without this any caller would authenticate as a misconfigured
// confidential client. A stored value that carries the hash prefix but is
// malformed never verifies either, rather than being compared as plaintext.
//
// In hashed form the presented value is always hashed before comparison, so
// presenting the stored digest itself (for example after reading it from the
// client table) does not authenticate.
func verifyClientSecret(stored, presented string) bool {
	if stored == "" || presented == "" {
		return false
	}
	want := sha256.Sum256([]byte(stored))
	if digest, ok := strings.CutPrefix(stored, clientSecretHashPrefix); ok {
		raw, err := base64.RawURLEncoding.DecodeString(digest)
		if err != nil || len(raw) != sha256.Size {
			return false
		}
		copy(want[:], raw)
	}
	got := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

// tokenStoreAdapter adapts TokenStore to go-oauth2's TokenStore interface and
// is the single place where authorization codes, access tokens and refresh
// tokens are turned into digests. Everything the plugin (and go-oauth2) reads
// from or writes to the application's TokenStore goes through it, so a
// TokenStore implementation only ever sees TokenDigest values.
type tokenStoreAdapter struct {
	store TokenStore

	// legacyRawLookup reports whether lookups that miss by digest may retry
	// with the raw value (see WithLegacyRawTokenLookup). Nil means never.
	legacyRawLookup func() bool

	// refPrefix marks values handed to go-oauth2 that are already storage
	// keys rather than raw tokens (see ref). It contains a per-process random
	// nonce so a request can never supply a value the adapter would mistake
	// for one of its own references.
	refPrefix string

	// codeGuard makes authorization code redemption single-use within this
	// process. Nil disables the guard.
	codeGuard *onceGuard
}

// onceGuard remembers keys that have been used, for a limited time, so that
// each can be used once. It is process-local.
//
// It backs two single-use rules:
//
//   - Authorization codes. go-oauth2 redeems a code by reading it from the
//     store and then removing it, as two separate calls. Two token requests
//     carrying the same code can both complete the read before either
//     removal, and both would be issued tokens. The guard turns the removal
//     into an atomic claim: the first caller wins and any other is refused.
//     Across instances single use depends on the store, see CodeConsumer.
//   - Consent forms, see consentDecision.
type onceGuard struct {
	mu  sync.Mutex
	ttl time.Duration
	// perOwner caps the entries one owner may have outstanding; 0 means no
	// cap. The cap is per owner so that one owner reaching it refuses only
	// that owner's further claims.
	perOwner int
	used     map[string]struct{}
	owned    map[string]int // outstanding entries per owner, when capped
	// queue holds the entries in the order they were claimed, which is also
	// the order they expire in, so expiry pops from the front instead of
	// scanning the set.
	queue []onceEntry
	head  int
	now   func() time.Time // time.Now, replaceable in tests
}

type onceEntry struct {
	key, owner string
	at         time.Time
}

// claimResult is the outcome of onceGuard.claim.
type claimResult int

const (
	claimed        claimResult = iota // the caller is the first to use the key
	claimTaken                        // the key has been used before
	claimOwnerFull                    // the owner has too many entries outstanding
)

func newOnceGuard(ttl time.Duration, perOwner int) *onceGuard {
	return &onceGuard{
		ttl: ttl, perOwner: perOwner,
		used: make(map[string]struct{}), owned: make(map[string]int), now: time.Now,
	}
}

func newCodeRedemptionGuard(codeLifetime time.Duration) *onceGuard {
	if codeLifetime <= 0 {
		codeLifetime = 10 * time.Minute
	}
	// Remember a claim for longer than a code can live, so a claimed code can
	// never be claimed again while it would still be accepted.
	return newOnceGuard(codeLifetime+time.Minute, 0)
}

// claim records that key has been used on behalf of owner and reports
// whether the caller is the first to use it. Entries older than the guard's
// lifetime are dropped first. An owner at its cap is refused rather than
// having an older entry forgotten to make room, which would let that key be
// used a second time; other owners are unaffected.
//
// The cost is constant apart from expiry, and each entry is expired once.
func (g *onceGuard) claim(owner, key string) claimResult {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	for g.head < len(g.queue) && now.Sub(g.queue[g.head].at) > g.ttl {
		e := g.queue[g.head]
		g.queue[g.head] = onceEntry{}
		g.head++
		delete(g.used, e.key)
		if g.perOwner > 0 {
			if g.owned[e.owner]--; g.owned[e.owner] <= 0 {
				delete(g.owned, e.owner)
			}
		}
	}
	if g.head > 0 && g.head*2 >= len(g.queue) {
		g.queue = append(g.queue[:0], g.queue[g.head:]...)
		g.head = 0
	}
	if _, taken := g.used[key]; taken {
		return claimTaken
	}
	if g.perOwner > 0 {
		if g.owned[owner] >= g.perOwner {
			return claimOwnerFull
		}
		g.owned[owner]++
	}
	g.used[key] = struct{}{}
	g.queue = append(g.queue, onceEntry{key: key, owner: owner, at: now})
	return claimed
}

// outstanding returns the number of entries held.
func (g *onceGuard) outstanding() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.used)
}

func newTokenStoreAdapter(store TokenStore) *tokenStoreAdapter {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		panic("oauth: random number generation failed: " + err.Error())
	}
	return &tokenStoreAdapter{
		store:     store,
		refPrefix: "\x00prefab-oauth-ref:" + hex.EncodeToString(nonce) + ":",
	}
}

// TokenDigest returns the value under which the plugin stores and looks up an
// authorization code, access token or refresh token: the unpadded base64url
// encoding of its SHA-256 digest (43 characters).
//
// A plain, unsalted, fast hash is the right tool here, unlike for passwords.
// Codes and tokens are generated by the server from 122 bits of crypto/rand
// output (a random UUID, see go-oauth2's generates package), so there is no
// dictionary to attack and no benefit from a salt or a deliberately slow
// function: recovering a token from its digest means inverting SHA-256. A
// deterministic digest is also what lets the store index it for lookup.
//
// Applications only need this function when they query their TokenStore
// directly with a token presented by a caller.
func TokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// isDigestShaped reports whether v has the exact form TokenDigest produces.
func isDigestShaped(v string) bool {
	if len(v) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(v)
	return err == nil
}

// ref wraps a storage key so it can travel through go-oauth2 (which treats
// every TokenInfo field as a raw token) and be recognised when it comes back.
// go-oauth2's refresh flow reads the old access token from the stored record
// and asks the store to remove it; the record only holds the digest, so the
// adapter hands out a reference to that digest instead.
func (s *tokenStoreAdapter) ref(key string) string {
	if key == "" {
		return ""
	}
	return s.refPrefix + key
}

// storageKey maps a value received from go-oauth2 to the key used in the
// TokenStore: references are unwrapped, anything else is a raw token and is
// hashed.
func (s *tokenStoreAdapter) storageKey(v string) string {
	if v == "" {
		return ""
	}
	if key, ok := strings.CutPrefix(v, s.refPrefix); ok {
		return key
	}
	return TokenDigest(v)
}

// legacyEnabled reports whether the raw-value fallback is switched on.
func (s *tokenStoreAdapter) legacyEnabled() bool {
	return s.legacyRawLookup != nil && s.legacyRawLookup()
}

// tokenKind names which TokenInfo field a lookup is keyed on.
type tokenKind string

const (
	kindCode    tokenKind = "code"
	kindAccess  tokenKind = "access_token"
	kindRefresh tokenKind = "refresh_token"
)

func (s *tokenStoreAdapter) getter(kind tokenKind) func(context.Context, string) (TokenInfo, error) {
	switch kind {
	case kindCode:
		return s.store.GetByCode
	case kindRefresh:
		return s.store.GetByRefresh
	default:
		return s.store.GetByAccess
	}
}

func (s *tokenStoreAdapter) remover(kind tokenKind) func(context.Context, string) error {
	switch kind {
	case kindCode:
		return s.store.RemoveByCode
	case kindRefresh:
		return s.store.RemoveByRefresh
	default:
		return s.store.RemoveByAccess
	}
}

func keyField(info *TokenInfo, kind tokenKind) *string {
	switch kind {
	case kindCode:
		return &info.Code
	case kindRefresh:
		return &info.Refresh
	default:
		return &info.Access
	}
}

// lookup finds the record for a raw code or token presented by a caller. It
// returns the record exactly as stored (its Code, Access and Refresh fields
// are storage keys, not tokens) together with the key it was found under.
// A hit through the raw-value fallback is logged.
func (s *tokenStoreAdapter) lookup(ctx context.Context, kind tokenKind, raw string) (TokenInfo, string, error) {
	info, key, err := s.find(ctx, kind, raw)
	if err == nil && key == raw {
		logger := logging.FromContext(ctx)
		if logger == nil {
			logger = logging.NewDevLogger()
		}
		logger.Warnw("oauth: token matched by raw value via the legacy fallback; "+
			"it was stored before tokens were hashed at rest. Disable oauth.legacyRawTokenLookup "+
			"once tokens issued before the upgrade have expired.",
			"token_type", string(kind), "client_id", info.ClientID)
	}
	if errors.Is(err, errTokenStoreUnavailable) {
		logger := logging.FromContext(ctx)
		if logger == nil {
			logger = logging.NewDevLogger()
		}
		logger.Warnw("oauth: token store lookup failed with an error other than ErrInvalidGrant; "+
			"the legacy raw-token fallback was not attempted. With oauth.legacyRawTokenLookup on, "+
			"a TokenStore must report a missing record with oauth.ErrInvalidGrant.",
			"token_type", string(kind), "error", err.Error())
	}
	return info, key, err
}

// find is lookup without the log line.
//
// The store is always queried with the digest first. The raw value is sent
// to the store only when all of the following hold, to honour tokens issued
// before v0.7.0 while keeping current credentials out of the store's hands:
//
//   - the raw-value fallback is enabled (see WithLegacyRawTokenLookup);
//   - the digest lookup for this kind missed, and the store said so with
//     ErrInvalidGrant. Any other error (a timeout, a dropped connection) says
//     nothing about whether a hashed record exists, so the lookup stops there
//     with errTokenStoreUnavailable;
//   - the value is not digest-shaped: otherwise somebody who had read the
//     digests out of the store could present one as a token and have it match
//     its own row;
//   - the digest matches no record of the other two kinds either. A value
//     whose digest is on record is a credential issued by this version that
//     was presented as the wrong kind (for example a refresh token introspected
//     without a hint, which is tried as an access token first). It cannot be a
//     legacy row, so there is nothing to find by its raw value. These two
//     lookups must miss with ErrInvalidGrant as well; if either fails any
//     other way the lookup stops in the same manner.
//
// What still reaches the store raw with the fallback on is therefore limited
// to values that no hashed record knows: tokens issued before the upgrade
// (which the store already holds raw), and unknown, expired or already
// removed values.
func (s *tokenStoreAdapter) find(ctx context.Context, kind tokenKind, raw string) (TokenInfo, string, error) {
	if raw == "" {
		return TokenInfo{}, "", errors.Mark(ErrInvalidGrant, 0)
	}
	get := s.getter(kind)

	key := TokenDigest(raw)
	info, err := get(ctx, key)
	if err == nil {
		if !keyMatches(*keyField(&info, kind), key) {
			return TokenInfo{}, "", errors.Mark(ErrInvalidGrant, 0)
		}
		return info, key, nil
	}

	if !s.legacyEnabled() || isDigestShaped(raw) {
		return TokenInfo{}, "", err
	}
	if !isTokenNotFound(err) {
		return TokenInfo{}, "", storeUnavailable(kind, err)
	}
	known, otherErr := s.digestKnownAsOtherKind(ctx, kind, key)
	if otherErr != nil {
		return TokenInfo{}, "", otherErr
	}
	if known {
		return TokenInfo{}, "", err
	}
	info, legacyErr := get(ctx, raw)
	if legacyErr != nil {
		if !isTokenNotFound(legacyErr) {
			return TokenInfo{}, "", storeUnavailable(kind, legacyErr)
		}
		return TokenInfo{}, "", err
	}
	if !keyMatches(*keyField(&info, kind), raw) {
		return TokenInfo{}, "", err
	}
	return info, raw, nil
}

// errTokenStoreUnavailable is returned by lookups made with the raw-value
// fallback on when the TokenStore fails with anything other than "not
// found". It is distinct from ErrInvalidGrant so that callers answer
// "try again later" rather than "this token is invalid".
var errTokenStoreUnavailable = errors.NewC("oauth: the token store could not complete a lookup", codes.Unavailable)

// isTokenNotFound reports whether a TokenStore Get error means "no record
// matches", which stores signal with ErrInvalidGrant.
func isTokenNotFound(err error) bool {
	return errors.Is(err, ErrInvalidGrant)
}

func storeUnavailable(kind tokenKind, cause error) error {
	return errors.Wrap(errTokenStoreUnavailable, 1).
		Append("lookup by " + string(kind) + " did not return ErrInvalidGrant: " + cause.Error())
}

// digestKnownAsOtherKind reports whether the store holds a record under key
// for a kind other than the one being looked up. It returns an error, and
// the caller must not go on to a raw lookup, when the store fails to answer
// for either kind with anything other than ErrInvalidGrant.
func (s *tokenStoreAdapter) digestKnownAsOtherKind(ctx context.Context, kind tokenKind, key string) (bool, error) {
	for _, other := range []tokenKind{kindCode, kindAccess, kindRefresh} {
		if other == kind {
			continue
		}
		info, err := s.getter(other)(ctx, key)
		if err != nil {
			if !isTokenNotFound(err) {
				return false, storeUnavailable(other, err)
			}
			continue
		}
		if keyMatches(*keyField(&info, other), key) {
			return true, nil
		}
	}
	return false, nil
}

// keyMatches checks that a record returned by the store really is the one
// stored under key. It mirrors the equality check go-oauth2 performs on
// loaded tokens and guards against stores with loose matching (for example a
// case-insensitive or prefix-matching column).
func keyMatches(stored, key string) bool {
	return subtle.ConstantTimeCompare([]byte(stored), []byte(key)) == 1
}

// remove deletes the record keyed by v, which is either a raw token or a
// reference handed out by this adapter.
//
// A reference already names the storage key. A raw token is removed under
// its digest. Only with the raw-value fallback enabled can the record live
// under another key (the raw value of a pre-v0.7.0 token); then the record is
// located first, by the same rules as any other lookup, and removed under
// exactly the key it was found by. The raw value of a token is never sent to
// the store just in case.
func (s *tokenStoreAdapter) remove(ctx context.Context, kind tokenKind, v string) error {
	if v == "" {
		return nil
	}
	key, err := s.removalKey(ctx, kind, v)
	if err != nil {
		return err
	}
	return s.remover(kind)(ctx, key)
}

// removalKey returns the storage key of the record that v refers to. It
// fails only when the raw-value fallback is on and the store could not say
// where the record is.
func (s *tokenStoreAdapter) removalKey(ctx context.Context, kind tokenKind, v string) (string, error) {
	key := s.storageKey(v)
	if !strings.HasPrefix(v, s.refPrefix) && s.legacyEnabled() {
		_, found, err := s.find(ctx, kind, v)
		if errors.Is(err, errTokenStoreUnavailable) {
			// The record may live under its raw value; removing the digest
			// key and reporting success would leave it in place.
			return "", err
		}
		if err == nil {
			key = found
		}
	}
	return key, nil
}

// present converts a stored record into the form go-oauth2 expects: the field
// the record was looked up by carries the raw value the caller presented
// (go-oauth2 compares it for equality), and the other two carry references to
// their storage keys.
func (s *tokenStoreAdapter) present(info TokenInfo, kind tokenKind, raw string) oauth2.TokenInfo {
	info.Code = s.ref(info.Code)
	info.Access = s.ref(info.Access)
	info.Refresh = s.ref(info.Refresh)
	*keyField(&info, kind) = raw
	return &tokenInfoAdapter{info: info}
}

// Create stores a new token. Raw codes and tokens are replaced by their
// digests before the record reaches the TokenStore.
func (s *tokenStoreAdapter) Create(ctx context.Context, info oauth2.TokenInfo) error {
	ti := tokenInfoFromOAuth2(info)
	ti.Code = s.storageKey(ti.Code)
	ti.Access = s.storageKey(ti.Access)
	ti.Refresh = s.storageKey(ti.Refresh)
	return s.store.Create(ctx, ti)
}

// RemoveByCode removes a token by authorization code.
//
// go-oauth2 calls this exactly once per redemption, between loading the code
// and issuing tokens, so it doubles as the point where the code is claimed.
// A second redemption of the same code fails here even if it raced the first
// past the load:
//
//   - within this process, because of the redemption guard;
//   - across processes, if the store implements CodeConsumer, because only
//     one caller's ConsumeCode returns the record.
//
// A refused claim is reported as go-oauth2's invalid authorization code
// error, which the token endpoint answers with invalid_grant.
func (s *tokenStoreAdapter) RemoveByCode(ctx context.Context, code string) error {
	if code == "" {
		return nil
	}
	// Located before the claim, so that a store outage (only possible here
	// with the raw-value fallback on) does not use the code up.
	key, err := s.removalKey(ctx, kindCode, code)
	if err != nil {
		return err
	}
	if s.codeGuard != nil && s.codeGuard.claim("", s.storageKey(code)) != claimed {
		return oauth2errors.ErrInvalidAuthorizeCode
	}
	consumer, ok := s.store.(CodeConsumer)
	if !ok {
		return s.store.RemoveByCode(ctx, key)
	}
	info, err := consumer.ConsumeCode(ctx, key)
	if err != nil {
		if errors.Is(err, ErrInvalidGrant) {
			return oauth2errors.ErrInvalidAuthorizeCode
		}
		return err
	}
	if !keyMatches(info.Code, key) {
		return oauth2errors.ErrInvalidAuthorizeCode
	}
	return nil
}

// RemoveByAccess removes a token by access token.
func (s *tokenStoreAdapter) RemoveByAccess(ctx context.Context, access string) error {
	return s.remove(ctx, kindAccess, access)
}

// RemoveByRefresh removes a token by refresh token.
func (s *tokenStoreAdapter) RemoveByRefresh(ctx context.Context, refresh string) error {
	return s.remove(ctx, kindRefresh, refresh)
}

// GetByCode retrieves a token by authorization code.
func (s *tokenStoreAdapter) GetByCode(ctx context.Context, code string) (oauth2.TokenInfo, error) {
	info, _, err := s.lookup(ctx, kindCode, code)
	if err != nil {
		return nil, err
	}
	return s.present(info, kindCode, code), nil
}

// GetByAccess retrieves a token by access token.
func (s *tokenStoreAdapter) GetByAccess(ctx context.Context, access string) (oauth2.TokenInfo, error) {
	info, _, err := s.lookup(ctx, kindAccess, access)
	if err != nil {
		return nil, err
	}
	return s.present(info, kindAccess, access), nil
}

// GetByRefresh retrieves a token by refresh token.
func (s *tokenStoreAdapter) GetByRefresh(ctx context.Context, refresh string) (oauth2.TokenInfo, error) {
	info, _, err := s.lookup(ctx, kindRefresh, refresh)
	if err != nil {
		return nil, err
	}
	return s.present(info, kindRefresh, refresh), nil
}

// tokenInfoFromOAuth2 converts oauth2.TokenInfo to our TokenInfo.
func tokenInfoFromOAuth2(info oauth2.TokenInfo) TokenInfo {
	return TokenInfo{
		ClientID:            info.GetClientID(),
		UserID:              info.GetUserID(),
		Scope:               info.GetScope(),
		Code:                info.GetCode(),
		CodeCreateAt:        info.GetCodeCreateAt(),
		CodeExpiresIn:       info.GetCodeExpiresIn(),
		CodeChallenge:       info.GetCodeChallenge(),
		CodeChallengeMethod: string(info.GetCodeChallengeMethod()),
		Access:              info.GetAccess(),
		AccessCreateAt:      info.GetAccessCreateAt(),
		AccessExpiresIn:     info.GetAccessExpiresIn(),
		Refresh:             info.GetRefresh(),
		RefreshCreateAt:     info.GetRefreshCreateAt(),
		RefreshExpiresIn:    info.GetRefreshExpiresIn(),
		RedirectURI:         info.GetRedirectURI(),
	}
}

// tokenInfoAdapter adapts our TokenInfo to oauth2.TokenInfo interface.
type tokenInfoAdapter struct {
	info TokenInfo
}

func (t *tokenInfoAdapter) New() oauth2.TokenInfo            { return &tokenInfoAdapter{} }
func (t *tokenInfoAdapter) GetClientID() string              { return t.info.ClientID }
func (t *tokenInfoAdapter) SetClientID(s string)             { t.info.ClientID = s }
func (t *tokenInfoAdapter) GetUserID() string                { return t.info.UserID }
func (t *tokenInfoAdapter) SetUserID(s string)               { t.info.UserID = s }
func (t *tokenInfoAdapter) GetScope() string                 { return t.info.Scope }
func (t *tokenInfoAdapter) SetScope(s string)                { t.info.Scope = s }
func (t *tokenInfoAdapter) GetCode() string                  { return t.info.Code }
func (t *tokenInfoAdapter) SetCode(s string)                 { t.info.Code = s }
func (t *tokenInfoAdapter) GetCodeCreateAt() time.Time       { return t.info.CodeCreateAt }
func (t *tokenInfoAdapter) SetCodeCreateAt(s time.Time)      { t.info.CodeCreateAt = s }
func (t *tokenInfoAdapter) GetCodeExpiresIn() time.Duration  { return t.info.CodeExpiresIn }
func (t *tokenInfoAdapter) SetCodeExpiresIn(s time.Duration) { t.info.CodeExpiresIn = s }
func (t *tokenInfoAdapter) GetCodeChallenge() string         { return t.info.CodeChallenge }
func (t *tokenInfoAdapter) SetCodeChallenge(s string)        { t.info.CodeChallenge = s }
func (t *tokenInfoAdapter) GetCodeChallengeMethod() oauth2.CodeChallengeMethod {
	return oauth2.CodeChallengeMethod(t.info.CodeChallengeMethod)
}
func (t *tokenInfoAdapter) SetCodeChallengeMethod(s oauth2.CodeChallengeMethod) {
	t.info.CodeChallengeMethod = string(s)
}
func (t *tokenInfoAdapter) GetAccess() string                   { return t.info.Access }
func (t *tokenInfoAdapter) SetAccess(s string)                  { t.info.Access = s }
func (t *tokenInfoAdapter) GetAccessCreateAt() time.Time        { return t.info.AccessCreateAt }
func (t *tokenInfoAdapter) SetAccessCreateAt(s time.Time)       { t.info.AccessCreateAt = s }
func (t *tokenInfoAdapter) GetAccessExpiresIn() time.Duration   { return t.info.AccessExpiresIn }
func (t *tokenInfoAdapter) SetAccessExpiresIn(s time.Duration)  { t.info.AccessExpiresIn = s }
func (t *tokenInfoAdapter) GetRefresh() string                  { return t.info.Refresh }
func (t *tokenInfoAdapter) SetRefresh(s string)                 { t.info.Refresh = s }
func (t *tokenInfoAdapter) GetRefreshCreateAt() time.Time       { return t.info.RefreshCreateAt }
func (t *tokenInfoAdapter) SetRefreshCreateAt(s time.Time)      { t.info.RefreshCreateAt = s }
func (t *tokenInfoAdapter) GetRefreshExpiresIn() time.Duration  { return t.info.RefreshExpiresIn }
func (t *tokenInfoAdapter) SetRefreshExpiresIn(s time.Duration) { t.info.RefreshExpiresIn = s }
func (t *tokenInfoAdapter) GetRedirectURI() string              { return t.info.RedirectURI }
func (t *tokenInfoAdapter) SetRedirectURI(s string)             { t.info.RedirectURI = s }

// memoryTokenStore is an in-memory implementation of TokenStore intended for
// development and tests. Production deployments should supply a persistent
// TokenStore via WithTokenStore so tokens survive restart and token lifetimes
// can be managed by the storage layer. To prevent unbounded growth, Create
// sweeps expired entries before inserting new ones.
type memoryTokenStore struct {
	mu           sync.RWMutex
	accessTokens map[string]TokenInfo
	codes        map[string]TokenInfo
	refresh      map[string]TokenInfo
}

// NewMemoryTokenStore creates a new in-memory token store.
func NewMemoryTokenStore() TokenStore {
	return &memoryTokenStore{
		accessTokens: make(map[string]TokenInfo),
		codes:        make(map[string]TokenInfo),
		refresh:      make(map[string]TokenInfo),
	}
}

// Create stores a new token. It first sweeps expired records so the maps
// don't grow unboundedly for long-running processes.
func (s *memoryTokenStore) Create(ctx context.Context, info TokenInfo) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepExpiredLocked(time.Now())

	if info.Code != "" {
		s.codes[info.Code] = info
	}
	if info.Access != "" {
		s.accessTokens[info.Access] = info
	}
	if info.Refresh != "" {
		s.refresh[info.Refresh] = info
	}
	return nil
}

// sweepExpiredLocked removes expired entries from every map. Caller holds mu.
func (s *memoryTokenStore) sweepExpiredLocked(now time.Time) {
	for k, v := range s.codes {
		if v.CodeExpiresIn > 0 && v.CodeCreateAt.Add(v.CodeExpiresIn).Before(now) {
			delete(s.codes, k)
		}
	}
	for k, v := range s.accessTokens {
		if v.AccessExpiresIn > 0 && v.AccessCreateAt.Add(v.AccessExpiresIn).Before(now) {
			delete(s.accessTokens, k)
		}
	}
	for k, v := range s.refresh {
		if v.RefreshExpiresIn > 0 && v.RefreshCreateAt.Add(v.RefreshExpiresIn).Before(now) {
			delete(s.refresh, k)
		}
	}
}

// RemoveByCode removes a token by authorization code.
func (s *memoryTokenStore) RemoveByCode(ctx context.Context, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.codes, code)
	return nil
}

// RemoveByAccess removes a token by access token.
func (s *memoryTokenStore) RemoveByAccess(ctx context.Context, access string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.accessTokens, access)
	return nil
}

// RemoveByRefresh removes a token by refresh token.
func (s *memoryTokenStore) RemoveByRefresh(ctx context.Context, refresh string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.refresh, refresh)
	return nil
}

// ConsumeCode implements CodeConsumer: the lookup and the removal happen
// under one lock, so only one caller gets the record.
func (s *memoryTokenStore) ConsumeCode(ctx context.Context, code string) (TokenInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	info, ok := s.codes[code]
	if !ok {
		return TokenInfo{}, ErrInvalidGrant
	}
	delete(s.codes, code)
	return info, nil
}

// GetByCode retrieves a token by authorization code.
func (s *memoryTokenStore) GetByCode(ctx context.Context, code string) (TokenInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	info, ok := s.codes[code]
	if !ok {
		return TokenInfo{}, ErrInvalidGrant
	}
	return info, nil
}

// GetByAccess retrieves a token by access token.
func (s *memoryTokenStore) GetByAccess(ctx context.Context, access string) (TokenInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	info, ok := s.accessTokens[access]
	if !ok {
		return TokenInfo{}, ErrInvalidGrant
	}
	return info, nil
}

// GetByRefresh retrieves a token by refresh token.
func (s *memoryTokenStore) GetByRefresh(ctx context.Context, refresh string) (TokenInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	info, ok := s.refresh[refresh]
	if !ok {
		return TokenInfo{}, ErrInvalidGrant
	}
	return info, nil
}

// Client represents an OAuth2 client application.
type Client struct {
	// ID is the unique client identifier.
	ID string
	// Secret is the client secret for confidential clients, either in stored
	// (hashed) form as produced by HashClientSecret or GenerateClientSecret,
	// or as the secret itself. Prefer the stored form in any persistent
	// ClientStore. Leave empty for public clients.
	//
	// The prefix "sha256:" is reserved for the stored form, and a value that
	// begins with it is never treated as a plaintext secret:
	//
	//   - "sha256:" followed by 43 base64url characters is taken to be a
	//     digest. If it was in fact a plaintext secret chosen before v0.7.0,
	//     the client can no longer authenticate (invalid_client): presenting
	//     the stored value never verifies. This cannot be detected, because
	//     such a secret is indistinguishable from a digest. Issue the client
	//     a new secret, or store "sha256:" + TokenDigest(secret) to keep it.
	//   - "sha256:" followed by anything else is rejected by Validate, so
	//     WithClient panics at startup and the built-in ClientStore refuses
	//     to create or update the client. A ClientStore that returns such a
	//     value anyway yields a client that never authenticates.
	Secret string
	// Name is a human-readable name for the client.
	Name string
	// RedirectURIs is the list of allowed redirect URIs for authorization code flow.
	RedirectURIs []string
	// Scopes is the complete list of scopes this client may be granted. A
	// request that names any other scope fails with invalid_scope.
	//
	// An empty list means the client may not be granted any scope: it can
	// still obtain tokens, but only by asking for no scope, and those tokens
	// carry none. (Before v0.7.0 an empty list meant "any scope".) Each entry
	// is one scope name as RFC 6749 section 3.3 defines it: printable ASCII
	// with no space, double quote or backslash, compared case-sensitively.
	// []string{"read write"} is rejected by Validate; write
	// []string{"read", "write"}.
	Scopes []string
	// AllowAnyScope lets the client be granted any scope it asks for (any
	// scope in WithDefinedScopes, when that is used). It is the explicit
	// replacement for the old meaning of an empty Scopes list and must be
	// set on its own: Validate rejects a client that sets both, and if a
	// ClientStore returns both, Scopes wins.
	//
	// Every scope the application checks with RequireScope, including ones
	// added later, is then within this client's reach, so prefer listing
	// Scopes. The zero value is the safe one: a ClientStore that does not
	// persist this field returns clients that are limited to their Scopes.
	// Never set it from user input. The plugin logs a warning at startup
	// for each client passed to WithClient that sets it.
	AllowAnyScope bool
	// Public indicates if this is a public client (e.g., mobile/SPA apps without a secret).
	Public bool
	// Trusted marks a first-party client: one operated by the same party as
	// this server, for which signing in is all the approval that is needed.
	// The authorization endpoint issues codes to a trusted client without
	// showing the user a consent page.
	//
	// The zero value is the safe one. A client that is not marked, including
	// every client returned by a ClientStore that does not persist this
	// field, gets a consent prompt on every authorization request.
	//
	// Never set this from user input, and never for a client registered by
	// or on behalf of a third party: any site can send a signed-in user's
	// browser to /oauth/authorize, and for a trusted client that alone
	// yields an authorization code at the client's redirect URI.
	Trusted bool
	// CreatedBy is the user ID of who created this client (for user-registered clients).
	CreatedBy string
	// CreatedAt is when the client was registered.
	CreatedAt time.Time
}

// Validate checks that the client has a well-formed configuration. It rejects
// confidential clients with empty secrets, malformed redirect URIs (see
// validateRedirectURI for the rules), Scopes entries that are not a single
// valid scope, and a client that sets both Scopes and AllowAnyScope.
func (c *Client) Validate() error {
	if c.ID == "" {
		return invalidClient("client_id is required")
	}
	if !c.Public && c.Secret == "" {
		return invalidClient("confidential client must have a non-empty secret")
	}
	if c.Public && c.Secret != "" {
		return invalidClient("public client must not have a secret")
	}
	if strings.HasPrefix(c.Secret, clientSecretHashPrefix) && !IsHashedClientSecret(c.Secret) {
		return errors.Wrap(ErrInvalidClient, 0).Append(
			"secret starts with the reserved prefix \"sha256:\" but is not a valid HashClientSecret value; " +
				"a plaintext secret must not begin with \"sha256:\" (store \"sha256:\" + oauth.TokenDigest(secret) " +
				"to keep using it, or issue a new secret with oauth.GenerateClientSecret)")
	}
	for _, u := range c.RedirectURIs {
		if err := validateRedirectURI(u); err != nil {
			return err
		}
	}
	for _, s := range c.Scopes {
		if !isScopeToken(s) {
			return errors.Wrap(ErrInvalidScope, 0).Append(fmt.Sprintf(
				"Scopes entry %q is not a single scope: list each scope as its own entry, using printable "+
					"ASCII without spaces, double quotes or backslashes", s))
		}
	}
	if c.AllowAnyScope && len(c.Scopes) > 0 {
		return errors.Wrap(ErrInvalidScope, 0).Append(
			"client sets both Scopes and AllowAnyScope; list the scopes it may be granted, or allow any, not both")
	}
	return nil
}

// invalidClient returns a copy of ErrInvalidClient that says what is wrong with
// the client's configuration. The reason is written for the developer who is
// registering the client, so it is part of the message clients receive.
func invalidClient(reason string) error {
	return errors.Wrap(ErrInvalidClient, 0).
		Append(reason).
		WithUserPresentableMessage("%s: %s", ErrInvalidClient.Error(), reason)
}

// forbiddenRedirectSchemes are schemes a redirect must never be sent to: a
// user agent that follows a redirect to one of them runs script in, or reads
// from, a context the client does not own. Custom application schemes
// (myapp://callback, com.example.app:/oauth) and http, including loopback
// addresses for native apps (RFC 8252), are deliberately allowed.
var forbiddenRedirectSchemes = map[string]bool{
	"javascript": true, "data": true, "vbscript": true, "file": true,
}

// responseParamNames are the parameters the authorization endpoint adds to a
// redirect URI. A registered URI must not already carry one: the response is
// appended to the registered query, and a client reading the first value of
// a repeated parameter would read the registered one.
var responseParamNames = map[string]bool{
	"code": true, "state": true, "error": true, "error_description": true, "error_uri": true, "iss": true,
}

// validateRedirectURI checks a redirect URI at registration, and again when
// one is used. It must be an absolute URI with a scheme, and it must not:
//
//   - contain control characters or spaces (control characters would allow
//     smuggling extra entries past the newline-joined GetDomain
//     representation, or headers into the Location response);
//   - carry a fragment (RFC 6749 section 3.1.2): the response is appended to
//     the URI, and would land inside the fragment;
//   - use the javascript, data, vbscript or file scheme;
//   - carry a query parameter the authorization response itself uses.
func validateRedirectURI(u string) error {
	fail := func(why string) error {
		return invalidClient("redirect_uri " + why)
	}
	if u == "" {
		return fail("must not be empty")
	}
	for _, c := range u {
		if c <= ' ' || c == 0x7f {
			return fail("must not contain spaces or control characters")
		}
	}
	if strings.Contains(u, "#") {
		return fail("must not contain a fragment")
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return fail("is not a valid URL")
	}
	if parsed.Scheme == "" {
		return fail("must be an absolute URL with a scheme")
	}
	if forbiddenRedirectSchemes[strings.ToLower(parsed.Scheme)] {
		return fail("must not use the " + strings.ToLower(parsed.Scheme) + ": scheme")
	}
	if _, query, ok := strings.Cut(u, "?"); ok {
		for _, pair := range strings.FieldsFunc(query, func(r rune) bool { return r == '&' || r == ';' }) {
			name, _, _ := strings.Cut(pair, "=")
			if unescaped, err := url.QueryUnescape(name); err == nil {
				name = unescaped
			}
			if responseParamNames[name] {
				return fail("must not contain the query parameter " + name +
					", which the authorization response sets")
			}
		}
	}
	return nil
}
