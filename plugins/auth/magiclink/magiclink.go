// Package magiclink provides passwordless authentication, allowing users to
// authenticate using a magic link that is sent to their email address.
//
// ### Configuration:
//
// |---------------------------|---------------------------|
// | Env                       | JSON                      |
// | --------------------------|---------------------------|
// | AUTH_MAGICLINK_SIGNINGKEY | auth.magiclink.signingkey |
// | AUTH_MAGICLINK_EXPIRATION | auth.magiclink.expiration |
// | --------------------------|---------------------------|
//
// ### Basic Flow
//
//  1. An initial request to the login endpoint is made with a user's email
//     address in the creds map.
//  2. A signed JWT is created and emailed to the user in a link.
//  3. The user clicks the link, which opens a confirmation page served by this
//     plugin (ConfirmPath) with a "Sign in" button. Opening the page changes
//     nothing.
//  4. The button posts the JWT back. If it is valid and has not been used, a
//     cookie is set with an identity token that can be used to authenticate
//     the user's identity, and the browser is redirected to the path of the
//     server address.
//
// Variation:
//   - If the original login request has a `redirect_uri` parameter, then the
//     magic link is constructed using the redirect URI. Once the user clicks
//     through to the destination, the application exchanges the token for an
//     identity by sending it to the login endpoint in a POST (with
//     `issue_token` to receive the identity token rather than a cookie).
//
// ### Links are redeemed by POST only
//
// Mail scanners, link previews and browser prefetchers fetch the links in a
// message. A link that logged in whoever fetched it would be spent before
// the user clicked it. So no GET redeems a link: the confirmation page only
// redeems when its form is submitted, and the login endpoint refuses a
// magic-link token that arrives in a GET request (ErrRedeemWithGET). An
// application that receives the token through `redirect_uri` must do the
// same: exchange it in a POST, ideally when the user presses a button, and
// never by navigating to or fetching a URL that contains it.
//
// ### Single use
//
// A magic link can be redeemed once. Redeeming a link records its token ID in
// the auth plugin's blocklist (see auth.Blocklist) until the link expires, and
// only the request that records it is given an identity. A second attempt,
// including one racing the first, is rejected with ErrLinkAlreadyUsed. If the
// redemption cannot be recorded the login fails.
//
// The guarantee is as strong as the blocklist. The built-in in-memory
// blocklist makes a link single-use within one process, and forgets when the
// process restarts: a link that was redeemed and has not expired yet can then
// be redeemed again, so the link lifetime bounds the exposure. A deployment
// with several instances needs a shared blocklist (a storage plugin on a
// shared database, or auth.WithBlocklist) whose Block is atomic, otherwise a
// link could be redeemed once per instance.
//
// TODO: Provide a way to rate-limit and/or block login requests.
package magiclink

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/keyring"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/email"
	"github.com/dpup/prefab/plugins/eventbus"
	"github.com/dpup/prefab/plugins/templates"
	"github.com/dpup/prefab/serverutil"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
)

const (
	// Constant name for the Magic Link auth plugin.
	PluginName = "auth_magiclink"

	// Constant name used as the auth provider in API requests.
	ProviderName = "magiclink"

	jwtIssuer   = "prefab"
	jwtAudience = "magiclink"
	jwtLeeway   = 5 * time.Second

	// jwtType is the `typ` header of magic-link tokens. Identity tokens carry
	// "JWT", and each parser only accepts its own type, so one kind of token
	// can never be taken for the other, whatever keys and claims are in play.
	jwtType = "magiclink+jwt"

	// redeemedKeyPrefix namespaces the blocklist entries that record redeemed
	// links, keeping them apart from revoked identity tokens.
	redeemedKeyPrefix = "magiclink:"
)

// ErrLinkAlreadyUsed is returned when a magic link is redeemed a second time.
var ErrLinkAlreadyUsed = errors.NewC("magiclink: this link has already been used, request a new one", codes.InvalidArgument)

// ErrRedeemWithGET is returned when a magic-link token is sent to the login
// endpoint over HTTP in anything but a POST request. Nothing is redeemed and
// the link stays usable.
var ErrRedeemWithGET = errors.NewC("magiclink: a magic link cannot be redeemed with a GET request, "+
	"because mail scanners and link previews fetch links and would use it up. "+
	"Send the token in a POST to the login endpoint, or open the emailed link and confirm on the page it shows",
	codes.InvalidArgument)

func init() {
	// Register magiclink plugin config keys
	prefab.RegisterConfigKeys(
		prefab.ConfigKeyInfo{
			Key:         "auth.magiclink.signingKey",
			Description: "JWT signing key for magic link tokens (at least 32 random bytes). Always a single key; see auth.magiclink.signingKeys for a list",
			Type:        "string",
			Secret:      true,
		},
		prefab.ConfigKeyInfo{
			Key:         "auth.magiclink.signingKeys",
			Description: "List form of auth.magiclink.signingKey, for rotating the key: a list, or comma-separated in the environment. The first key signs, all verify. Set only one of the two",
			Type:        "[]string",
			Secret:      true,
		},
		prefab.ConfigKeyInfo{
			Key:         "auth.magiclink.expiration",
			Description: "How long magic link tokens should be valid for",
			Type:        "duration",
		},
	)
}

// MagicLinkOptions allow configuration of the MagicLinkPlugin.
type MagicLinkOption func(*MagicLinkPlugin)

// WithSigningKey sets the key used to sign magic link tokens. The key must
// pass prefab.ValidateSigningKey: at least prefab.MinSigningKeyBytes random
// bytes, for example from `openssl rand -hex 32`. The server refuses to start
// if it is blank, too short, a sample key or an obvious placeholder.
//
// Config key: `auth.magiclink.signingKey`.
func WithSigningKey(signingKey []byte) MagicLinkOption {
	return func(p *MagicLinkPlugin) {
		p.signingKeys = [][]byte{signingKey}
		p.signingKeySet = true
	}
}

// WithSigningKeys sets the keys magic link tokens are signed and verified
// with, so that the key can be rotated without breaking the links that are
// in people's inboxes. The first key signs; a link signed with any of the
// keys is accepted. WithSigningKeys(key) is the same as WithSigningKey(key).
//
// Rotate as for the identity token key (see auth.WithSigningKeys): add the
// new key after the current one and deploy everywhere, move it to the front
// and deploy, then remove the old key once the links signed with it have
// expired (`auth.magiclink.expiration`).
//
// Every key must pass prefab.ValidateSigningKey and differ from every
// identity token key, the list must not be empty or hold more than
// prefab.MaxSigningKeys keys, and no key may be listed twice: the server
// refuses to start otherwise.
//
// Config key: `auth.magiclink.signingKeys`
// (PF__AUTH__MAGICLINK__SIGNING_KEYS, comma-separated in the environment).
// `auth.magiclink.signingKey` is always a single key.
func WithSigningKeys(signingKeys ...[]byte) MagicLinkOption {
	return func(p *MagicLinkPlugin) {
		p.signingKeys = signingKeys
		p.signingKeySet = true
	}
}

// signingKeySpec describes the magic-link signing key in startup errors.
var signingKeySpec = prefab.SigningKeySpec{
	Name:      "magic-link",
	ConfigKey: "auth.magiclink.signingKey",
	Option:    "magiclink.WithSigningKey",
}

// WithExpiration sets the expiration to use when signing magic link tokens.
func WithExpiration(expiration time.Duration) MagicLinkOption {
	return func(p *MagicLinkPlugin) {
		p.tokenExpiration = expiration
	}
}

// Plugin for handling passwordless authentication via email.
func Plugin(opts ...MagicLinkOption) *MagicLinkPlugin {
	p := &MagicLinkPlugin{
		// The signing key is not read here: Init resolves it from WithSigningKey
		// or `auth.magiclink.signingKey`, at the same moment as the ephemeral
		// opt-in, so config loaded after Plugin() is honoured for both.
		tokenExpiration: prefab.Config.Duration("auth.magiclink.expiration"),
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Plugin for handling passwordless authentication via email.
type MagicLinkPlugin struct {
	emailer  *email.EmailPlugin
	renderer *templates.TemplatePlugin

	// The keys passed to WithSigningKey or WithSigningKeys, if any.
	signingKeys   [][]byte
	signingKeySet bool
	// The keys links are signed and verified with, set by Init: the first
	// signs, every one verifies.
	ring            *keyring.Ring
	tokenExpiration time.Duration
}

// From prefab.Plugin.
func (p *MagicLinkPlugin) Name() string {
	return PluginName
}

// From prefab.DependentPlugin.
func (p *MagicLinkPlugin) Deps() []string {
	return []string{auth.PluginName, email.PluginName, templates.PluginName}
}

// From prefab.InitializablePlugin.
func (p *MagicLinkPlugin) Init(ctx context.Context, r *prefab.Registry) error {
	// Fail closed on a missing or weak signing key.
	configured, isSet := p.signingKeys, p.signingKeySet
	if !isSet {
		// A key that is present but empty counts as set, which is an error
		// rather than "not configured".
		var err error
		if configured, isSet, err = prefab.ConfigSigningKeys(signingKeySpec); err != nil {
			return err
		}
	}
	keys, err := prefab.ResolveSigningKeys(ctx, signingKeySpec, configured, isSet)
	if err != nil {
		return err
	}
	ring, err := keyring.New(keys...)
	if err != nil {
		return errors.Wrap(err, 0).WithCode(codes.FailedPrecondition)
	}
	if p.tokenExpiration <= 0 {
		return errors.New("magiclink: config missing token expiration: set auth.magiclink.expiration " +
			"(environment variable PF__AUTH__MAGICLINK__EXPIRATION) to a positive duration such as 15m, " +
			"or use magiclink.WithExpiration")
	}

	p.emailer = r.Get(email.PluginName).(*email.EmailPlugin)
	p.renderer = r.Get(templates.PluginName).(*templates.TemplatePlugin)

	ap := r.Get(auth.PluginName).(*auth.AuthPlugin)

	// One key must not sign both kinds of token. That holds for every key of
	// either list, including those that only verify: a key that verifies
	// identity tokens and signs links (or the other way round) is shared just
	// the same. The auth plugin is a dependency, so its keys have been
	// resolved by now.
	for _, key := range keys {
		if ap.UsesSigningKey(key) {
			return errors.NewC("magiclink: auth.magiclink.signingKey must be different from auth.signingKey. "+
				"Generate a separate key for each, for example with `openssl rand -hex 32`. With key lists, no "+
				"magic-link key may also be an identity token key, in any position", codes.FailedPrecondition)
		}
	}
	// Nothing is signed or verified unless every check above has passed.
	p.ring = ring

	ap.AddLoginHandler(ProviderName, p.handleLogin)
	return nil
}

func (p *MagicLinkPlugin) handleLogin(ctx context.Context, req *auth.LoginRequest) (*auth.LoginResponse, error) {
	if req.Provider != ProviderName {
		return nil, errors.NewC("magiclink login handler called for wrong provider", codes.InvalidArgument)
	}
	if req.Creds["email"] != "" {
		return p.handleEmail(ctx, req.Creds["email"], req.RedirectUri)
	}
	if req.Creds["token"] != "" {
		if !redeemTransportAllowed(ctx) {
			return nil, errors.Mark(ErrRedeemWithGET, 0)
		}
		return p.handleToken(ctx, req.Creds["token"], req.IssueToken, req.RedirectUri)
	}
	return nil, errors.NewC("missing credentials, magiclink login requires an `email` or `token`", codes.InvalidArgument)
}

// redeemTransportAllowed reports whether the request may redeem a link. A GET
// must not change anything, and a single-use link least of all (see the
// package comment), so over HTTP only a POST is accepted.
//
//   - No method: the call did not come through the Gateway. It is a native
//     GRPC client, which is not something that follows links in a mail.
//   - One method: the Gateway recorded it and clients cannot override it.
//   - More than one: only a native GRPC caller that sets the key itself can
//     produce this. It is refused rather than guessed at.
func redeemTransportAllowed(ctx context.Context) bool {
	switch methods := serverutil.HTTPMethods(ctx); len(methods) {
	case 0:
		return true
	case 1:
		return methods[0] == http.MethodPost
	default:
		return false
	}
}

func (p *MagicLinkPlugin) handleEmail(ctx context.Context, address string, redirectUri string) (*auth.LoginResponse, error) {
	// The address is supplied by the caller, becomes the identity's email and
	// is written to the To header. Only a bare, plain ASCII address with a
	// host name domain is accepted: a display name, an address list, a quoted
	// local part, an address literal, or anything with white space, control,
	// invisible or non-ASCII characters is rejected before a token is issued.
	// The normalized form (domain in lower case) is used for both the mail
	// and the identity, so that two spellings cannot name different accounts
	// that deliver to the same mailbox.
	address, err := email.NormalizeAddress(address)
	if err != nil {
		return nil, errors.NewC("magiclink: invalid email address", codes.InvalidArgument)
	}

	token, err := p.generateToken(address)
	if err != nil {
		return nil, err
	}

	link, err := magicLinkURL(serverutil.AddressFromContext(ctx), redirectUri, token)
	if err != nil {
		return nil, err
	}

	subject, err := p.renderer.Render(ctx, "auth_magiclink_subject", nil)
	if err != nil {
		return nil, err
	}
	body, err := p.renderer.Render(ctx, "auth_magiclink", map[string]interface{}{
		"MagicLink":  link,
		"Expiration": p.tokenExpiration,
	})
	if err != nil {
		return nil, err
	}

	m := &email.Message{
		To: []string{address},
		// The subject template is free to span lines; a header cannot.
		Subject: strings.Join(strings.Fields(subject), " "),
		HTML:    body,
	}
	if err := p.emailer.Send(ctx, m); err != nil {
		return nil, errors.Codef(codes.Internal, "magiclink: email sending failed: %v", err)
	}

	return &auth.LoginResponse{
		Issued: false,
	}, nil
}

// magicLinkURL builds the link that is emailed to the user.
//
// With no redirectUri the link points at the confirmation page (ConfirmPath),
// which redeems the token when the user confirms. Otherwise the token is added
// to the redirect target as a
// `token` query parameter. The target has already been validated by the auth
// service; it is resolved against address so the emailed link is always
// absolute, and the token is added to the query properly so that it cannot end
// up inside a fragment.
func magicLinkURL(address, redirectUri, token string) (string, error) {
	if redirectUri == "" {
		return address + ConfirmPath + "?token=" + url.QueryEscape(token), nil
	}
	base, err := url.Parse(address)
	if err != nil {
		return "", errors.Codef(codes.Internal, "magiclink: invalid server address: %v", err)
	}
	target, err := url.Parse(redirectUri)
	if err != nil {
		return "", errors.NewC("magiclink: invalid redirect_uri", codes.InvalidArgument)
	}
	u := base.ResolveReference(target)
	q := u.Query()
	q.Set("token", token)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (p *MagicLinkPlugin) handleToken(ctx context.Context, token string, issueToken bool, redirectUri string) (*auth.LoginResponse, error) {
	idt, err := p.redeem(ctx, token)
	if err != nil {
		return nil, err
	}

	if issueToken {
		return &auth.LoginResponse{
			Issued: true,
			Token:  idt,
		}, nil
	}

	if err := auth.SendIdentityCookie(ctx, idt); err != nil {
		return nil, err
	}

	return &auth.LoginResponse{
		Issued:      true,
		RedirectUri: redirectUri,
	}, nil
}

// redeem exchanges a magic-link token for an identity token, once. It is the
// only way a link becomes a login: the login endpoint and the confirmation
// page both go through it.
func (p *MagicLinkPlugin) redeem(ctx context.Context, token string) (string, error) {
	identity, claims, err := p.parseTokenClaims(token)
	if err != nil {
		return "", err
	}

	// Mint the identity token first. It is not handed to anybody unless the
	// redemption below is recorded, and doing it in this order means that a
	// server which cannot issue tokens does not use up the link.
	idt, err := auth.IdentityToken(ctx, identity)
	if err != nil {
		return "", err
	}

	// Redeem the link: record its ID, and carry on only if this request is the
	// one that recorded it. Block is atomic, so of two requests presenting the
	// same link at most one gets past this point. If the redemption cannot be
	// recorded, nobody is logged in.
	redeemed, err := auth.Block(ctx, redeemedKeyPrefix+claims.ID, claims.ExpiresAt.Add(auth.BlocklistExpiryMargin))
	if err != nil {
		return "", errors.Wrap(err, 0).
			Append("magiclink: could not record that the link was used").
			WithCode(codes.Internal)
	}
	if !redeemed {
		return "", errors.Mark(ErrLinkAlreadyUsed, 0)
	}

	if bus := eventbus.FromContext(ctx); bus != nil {
		bus.Publish(auth.LoginEvent, auth.NewAuthEvent(identity))
	}
	return idt, nil
}

func (p *MagicLinkPlugin) generateToken(email string) (string, error) {
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.NewString(),
			Audience:  jwt.ClaimStrings{jwtAudience},
			Issuer:    jwtIssuer,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(p.tokenExpiration)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
		Email: email,
	}
	if p.ring == nil {
		return "", errors.NewC("magiclink: no signing key: the plugin is not initialized", codes.Internal)
	}
	// HS256 with the first key, which the `kid` header names.
	return p.ring.Sign(claims, jwtType)
}

// parseToken validates a magic-link token and returns the identity it proves.
func (p *MagicLinkPlugin) parseToken(tokenString string) (auth.Identity, error) {
	identity, _, err := p.parseTokenClaims(tokenString)
	return identity, err
}

func (p *MagicLinkPlugin) parseTokenClaims(tokenString string) (auth.Identity, *Claims, error) {
	if p.ring == nil {
		return auth.Identity{}, nil, errors.NewC("magiclink: no signing key: the plugin is not initialized", codes.Internal)
	}
	// Magic-link tokens are only ever minted with HS256, and the ring accepts
	// nothing else. A token whose `kid` is the ID of a configured key is
	// checked against that key only; one without a `kid`, as issued by v0.7.0,
	// or with a `kid` prefab did not derive, against each configured key.
	token, err := p.ring.Parse(
		tokenString,
		&Claims{},
		jwt.WithIssuer(jwtIssuer),
		jwt.WithAudience(jwtAudience),
		jwt.WithLeeway(jwtLeeway),
		jwt.WithIssuedAt(),
		// A token without `exp` would otherwise never expire.
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return auth.Identity{}, nil, errors.WrapPrefix(errors.WithCode(err, codes.InvalidArgument), "magiclink: invalid or expired token", 0)
	}
	if !token.Valid || token.Claims == nil {
		return auth.Identity{}, nil, errors.NewC("invalid token", codes.InvalidArgument)
	}

	// Only tokens minted as magic links are magic links. An identity token
	// (typ "JWT") is refused here even if it was signed with this key and
	// carries the right issuer and audience.
	if typ, _ := token.Header["typ"].(string); typ != jwtType {
		return auth.Identity{}, nil, errors.NewC("invalid token: not a magic link token", codes.InvalidArgument)
	}

	claims := token.Claims.(*Claims)
	// The ID is what makes the link single-use and the email is who it logs
	// in; a link without either is not one this plugin issued.
	if claims.ID == "" || claims.Email == "" || claims.ExpiresAt == nil {
		return auth.Identity{}, nil, errors.NewC("invalid token: missing claims", codes.InvalidArgument)
	}

	return auth.Identity{
		Provider: ProviderName,
		// A session of its own: the link's ID identifies the link, and is
		// recorded as used; the session's ID is what logout revokes.
		SessionID:     uuid.NewString(),
		AuthTime:      time.Now(),
		Subject:       claims.Email,
		Email:         claims.Email,
		EmailVerified: true,
	}, claims, nil
}

type Claims struct {
	jwt.RegisteredClaims
	Email       string `json:"email"`
	IssueToken  bool   `json:"it"`
	RedirectUri string `json:"ru"`
}
