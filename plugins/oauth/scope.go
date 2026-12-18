package oauth

import (
	"context"
	"slices"
	"strings"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
)

// isScopeToken reports whether s is a single scope as RFC 6749 section 3.3
// defines one: one or more printable ASCII characters other than space,
// double quote and backslash. Scopes are case-sensitive and are compared
// byte for byte: "Admin" and "admin" are different scopes.
func isScopeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// Limits on the scope parameter of a request. They apply to every client,
// including one with AllowAnyScope, and are checked before the value is
// split: the scope parameter is read before the client has authenticated on
// the token endpoint, and before the user is known on the authorization
// endpoint, so the work done on it must not grow with what a stranger sends.
const (
	// MaxScopeLength is the longest scope parameter accepted, in bytes.
	MaxScopeLength = 1000
	// MaxScopeItems is the largest number of distinct scopes one request may
	// name.
	MaxScopeItems = 50
)

// parseScope splits the scope parameter of a request into its scopes.
//
// A value longer than MaxScopeLength, or naming more than MaxScopeItems
// distinct scopes, is refused with ErrInvalidScope; the length is checked
// before anything else is done with the value.
//
// The only separator is the space character (RFC 6749 section 3.3). Leading,
// trailing and repeated spaces are ignored and a scope named more than once
// is kept once, in the order first seen. Anything else that is not a scope
// character is an error (ErrInvalidScope) rather than a separator: a tab,
// newline, non-breaking space or other non-ASCII character does not split a
// scope, and is not allowed inside one. A comma is an ordinary scope
// character, so "read,write" is one scope with that name, not two.
func parseScope(raw string) ([]string, error) {
	if len(raw) > MaxScopeLength {
		return nil, errors.Mark(ErrInvalidScope, 0)
	}
	var scopes []string
	seen := make(map[string]struct{})
	for s := range strings.SplitSeq(raw, " ") {
		if s == "" {
			continue
		}
		if !isScopeToken(s) {
			return nil, errors.Mark(ErrInvalidScope, 0)
		}
		if _, dup := seen[s]; dup {
			continue
		}
		if len(scopes) == MaxScopeItems {
			return nil, errors.Mark(ErrInvalidScope, 0)
		}
		seen[s] = struct{}{}
		scopes = append(scopes, s)
	}
	return scopes, nil
}

// storedScopes splits the scope of a stored grant. Unlike parseScope it is
// lenient, because the value was not written by this request: versions
// before 0.7.0 stored the scope parameter as received, and split it on any
// whitespace when reading it back. So any whitespace separates here too
// (strings.Fields), and an item the strict rules would reject is dropped
// rather than failing the whole grant: a scope with such a name can no
// longer be requested or registered, so it cannot be granted either.
// Duplicates are dropped. There is no length limit; the cost is linear.
func storedScopes(stored string) []string {
	var scopes []string
	seen := make(map[string]struct{})
	for s := range strings.FieldsSeq(stored) {
		if !isScopeToken(s) {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		scopes = append(scopes, s)
	}
	return scopes
}

// scopeGrantable reports whether a client may be granted a scope: the scope
// is one the server defines (when WithDefinedScopes is used) and it is in the
// client's Scopes, or the client has no Scopes and has opted in to any scope
// with AllowAnyScope. A client with neither is granted nothing.
func (p *OAuthPlugin) scopeGrantable(client *Client, scope string) bool {
	if p.definedScopes != nil && !slices.Contains(p.definedScopes, scope) {
		return false
	}
	if len(client.Scopes) > 0 {
		return slices.Contains(client.Scopes, scope)
	}
	return client.AllowAnyScope
}

// validateScopes checks a requested scope against what the client may be
// granted and returns it in normalised form (see parseScope): single spaces,
// no duplicates. That returned string is what must be shown to the user,
// stored and granted. A request for no scope yields no scope; a request
// naming any scope the client may not have, or a malformed one, fails with
// ErrInvalidScope. Nothing is dropped silently.
func (p *OAuthPlugin) validateScopes(ctx context.Context, clientID, requestedScope string) (string, error) {
	requested, err := parseScope(requestedScope)
	if err != nil {
		return "", err
	}
	if len(requested) == 0 {
		return "", nil
	}

	client, err := p.clientStore.store.GetClient(ctx, clientID)
	if err != nil {
		return "", err
	}
	if client == nil {
		return "", errors.Mark(ErrInvalidClient, 0)
	}

	for _, s := range requested {
		if p.scopeGrantable(client, s) {
			continue
		}
		if len(client.Scopes) == 0 && !client.AllowAnyScope {
			if logger := logging.FromContext(ctx); logger != nil {
				logger.Warnw("oauth: scope refused: the client has no Scopes registered, so it cannot be granted any. "+
					"List the scopes it may request in Client.Scopes, or set Client.AllowAnyScope",
					"client_id", client.ID)
			}
		}
		return "", errors.Mark(ErrInvalidScope, 0)
	}
	return strings.Join(requested, " "), nil
}

// refreshedScope is the outcome of refreshScope.
type refreshedScope struct {
	// scope is the scope of the new access and refresh token, normalised.
	scope string
	// dropped lists the scopes of the grant that the client may no longer be
	// granted, and which the new token therefore does not carry.
	dropped []string
	// refusal says why the refresh was refused; set only with an error.
	refusal string
}

// refreshScope decides the scope of a refreshed token.
//
// A refresh can narrow a grant and never widen it, and a grant cannot carry
// forward a scope its client may no longer be granted. So the scope
// available to the refresh is the intersection of the grant's scope with
// what the client may be granted today (see scopeGrantable): a client whose
// Scopes were reduced, or that lost AllowAnyScope, after the grant was made
// is downscoped, not refused. The new token gets that intersection, or the
// requested scope when the request names one. Because the result is stored
// as the scope of the new grant, a scope dropped this way does not come back
// if the client is later allowed it again: the user has to authorize again.
//
// The refresh is refused with ErrInvalidScope when
//
//   - the requested scope is malformed or over the limits (see parseScope),
//   - the request names a scope outside the intersection, or
//   - the grant had scopes and none of them can be granted any more. A token
//     with no scope is not issued in place of one that had some, and the
//     grant's old scope is never kept by default.
//
// A grant with no scope refreshes to a token with no scope.
//
// The grant's stored scope is read leniently (see storedScopes); the strict
// rules apply to the request only.
func (p *OAuthPlugin) refreshScope(client *Client, granted, requested string) (refreshedScope, error) {
	refuse := func(why string) (refreshedScope, error) {
		return refreshedScope{refusal: why}, errors.Mark(ErrInvalidScope, 1)
	}
	want, err := parseScope(requested)
	if err != nil {
		return refuse("the requested scope is malformed, longer than the limit or names too many scopes")
	}

	var out refreshedScope
	var available []string
	for _, s := range storedScopes(granted) {
		if p.scopeGrantable(client, s) {
			available = append(available, s)
		} else {
			out.dropped = append(out.dropped, s)
		}
	}
	if len(available) == 0 && len(strings.Fields(granted)) > 0 {
		if len(client.Scopes) == 0 && !client.AllowAnyScope {
			return refuse("the grant has scopes but the client is registered with no Scopes and without AllowAnyScope, " +
				"so it can be granted none of them; list the client's scopes in Client.Scopes or set Client.AllowAnyScope")
		}
		return refuse("the client may no longer be granted any of the grant's scopes")
	}
	if len(want) == 0 {
		out.scope = strings.Join(available, " ")
		return out, nil
	}
	for _, s := range want {
		if !slices.Contains(available, s) {
			return refuse("the requested scope is not within the grant's scope and what the client may be granted")
		}
	}
	out.scope = strings.Join(want, " ")
	return out, nil
}

// logRefreshScope reports a refresh that was refused for its scope, or that
// was issued with less than the grant's scope. The first time each happens
// for a client in this process it is a warning that says what to do; after
// that it is logged at info level, so a client that retries does not flood
// the log with warnings.
func (p *OAuthPlugin) logRefreshScope(ctx context.Context, clientID string, res refreshedScope, err error) {
	logger := logging.FromContext(ctx)
	if logger == nil {
		logger = logging.NewDevLogger()
	}
	var msg, kind string
	kv := []interface{}{"client_id", clientID}
	switch {
	case err != nil:
		msg, kind = "oauth: refresh refused with invalid_scope", "refused"
		kv = append(kv, "reason", res.refusal)
	case len(res.dropped) > 0:
		msg, kind = "oauth: refresh downscoped: the client may no longer be granted some of the grant's scopes; "+
			"they are gone from this grant until the user authorizes again", "downscoped"
		kv = append(kv, "reason", "the client's Scopes no longer include them", "dropped", strings.Join(res.dropped, " "), "scope", res.scope)
	default:
		return
	}
	if _, warned := p.refreshScopeWarned.LoadOrStore(kind+"\x00"+clientID, struct{}{}); warned {
		logger.Infow(msg, kv...)
		return
	}
	logger.Warnw(msg, kv...)
}
