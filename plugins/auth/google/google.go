// Package google provides authentication via Google SSO.
//
// Two methods of authentication are supported:
// - Client side via the Google SDK.
// - Server side via the OAuth2 flow.
//
// ## Client side authentication
//
// The client side flow uses the Google SDK to retrieve an identity token, which
// is then passed to the server for validation.
//
// 1. The user clicks on the "Sign in with Google" button.
// 2. The Google SDK opens a popup window.
// 3. The user logs in and grants access to the app.
// 4. The Google SDK returns an identity token to a javascript callback.
// 5. The client passes the identity token to the server's login endpoint.
// 6. The server validates the token and sets a cookie.
// 7. Subsequent API requests are authenticated via the cookie.
//
// A non-cookie option is to pass `issue_token` in the login endpoint, which
// will prompt the server to return an access token without setting cookies.
//
// ## Server side authentication
//
// https://developers.google.com/identity/protocols/oauth2/web-server#httprest
//
// To initiate a server side login, the client should make a POST request to the
// `/api/auth/login` endpoint with the following JSON body:
//
// ```json
//
//	{
//	  "provider": "google",
//	  "redirect_uri": "/dashboard"
//	}
//
// ```
//
// The server will respond with a JSON object containing a `redirect_uri` field,
// which the client should redirect the user to.
//
// A GET request may also be used, with the `provider` being passed as a
// query parameter. The response will be sent with a 301 status code, which can
// be used to redirect the user directly to Google if needed, short circuiting
// steps 1-3 below. When making a `fetch` request ensure that it is configured
// to not follow redirects.
//
// The full flow is as follows:
//
// 1. The client requests a login URL from the server.
// 2. The client redirects to the URL.
// 3. The user logs in and grants access to the app.
// 4. Google redirects the user back to the server with an authorization code.
// 5. The server exchanges the authorization code for an access token.
// 6. The server uses the access token to fetch the user's profile.
// 7. The server creates an identity token and sets a cookie.
// 8. The server redirects the user to the destination specified in the original request.
// 9. Subsequent API requests are authenticated via the cookie.
//
// ### Browser binding
//
// Step 1 sets a short-lived (5 minute) HttpOnly cookie, named
// `__Host-pf-google-oauth` on HTTPS deployments and `pf-google-oauth` on
// http://localhost, holding a random secret. The `state` sent to Google is
// authenticated together with that secret, and the secret is the PKCE code
// verifier for the code exchange. Steps 4 and 5 therefore only succeed in the
// browser that performed step 1, which prevents login CSRF: an attacker cannot
// have a victim's browser complete a login the attacker started. The cookie is
// cleared when the code is exchanged, so a state cannot be used twice.
//
// Consequences for clients:
//
//   - The request in step 1 must be able to store cookies. When it is made with
//     `fetch`, use `credentials: 'include'` (or `same-origin`).
//   - Only the most recently started login in a browser can complete. Starting
//     a second one (another tab, a double click) replaces the cookie.
//     Starting a login is a plain GET, so any other site can do this to a
//     visitor by navigating their browser to the login URL: the login they had
//     in progress then fails with "invalid oauth state" and they have to start
//     again. That is a nuisance (denial of service) only. The replacement
//     login is bound to the same browser and still ends at Google's own
//     sign-in page, so it cannot sign the visitor in as somebody else.
//   - `redirect_uri` is validated when the login starts (see
//     auth.ValidateRedirectURI) and is fixed from then on.
//
// An `idtoken` (client side authentication) sent over HTTP is only accepted in
// a POST request, which is CSRF protected; GET, HEAD and requests whose method
// is ambiguous are rejected. Native GRPC callers, which are not browsers, may
// send one as before.
//
// ## Configuring Google OAuth App
//
// Follow the official steps here: https://support.google.com/cloud/answer/6158849
//
// For development the Authorized redirect URIs should be set to:
// http://localhost:8000/api/auth/google/callback
//
// In production switch out the protocol, host, and port with your domain.
package google

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/eventbus"
	"github.com/dpup/prefab/serverutil"
	"github.com/google/uuid"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/idtoken"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
)

const (
	// Constant name for the Google auth plugin.
	PluginName = "auth_google"

	// Constant name used as the auth provider in API requests.
	ProviderName = "google"
)

func init() {
	// Register google auth plugin config keys
	prefab.RegisterConfigKeys(
		prefab.ConfigKeyInfo{
			Key:         "auth.google.id",
			Description: "Google OAuth2 client ID",
			Type:        "string",
		},
		prefab.ConfigKeyInfo{
			Key:         "auth.google.secret",
			Description: "Google OAuth2 client secret",
			Type:        "string",
			Secret:      true,
		},
	)
}

// GoogleOptions allow configuration of the GooglePlugin.
type GoogleOption func(*GooglePlugin)

// WithClient configures the GooglePlugin with the given client id and secret.
func WithClient(id, secret string) GoogleOption {
	return func(p *GooglePlugin) {
		p.clientID = id
		p.clientSecret = secret
	}
}

// WithOfflineAccess configures the plugin to request offline access from Google.
// This causes Google to return a refresh token that can be used to obtain new
// access tokens after the user's session ends.
//
// Note: Google only returns a refresh token on the first authorization or when
// the user explicitly re-consents. If you need to force a new refresh token,
// the user must revoke access in their Google account settings.
//
// Use in combination with WithTokenHandler to receive and store the tokens.
func WithOfflineAccess() GoogleOption {
	return func(p *GooglePlugin) {
		p.offlineAccess = true
	}
}

// WithScopes adds additional OAuth scopes beyond the default profile and email
// scopes. Use this to request access to other Google APIs.
//
// Example scopes:
//   - "https://www.googleapis.com/auth/gmail.readonly" - Read Gmail messages
//   - "https://www.googleapis.com/auth/calendar.readonly" - Read calendar events
//   - "https://www.googleapis.com/auth/drive.readonly" - Read Google Drive files
//
// See https://developers.google.com/identity/protocols/oauth2/scopes for a
// complete list of available scopes.
func WithScopes(scopes ...string) GoogleOption {
	return func(p *GooglePlugin) {
		p.extraScopes = append(p.extraScopes, scopes...)
	}
}

// WithTokenHandler registers a callback that receives OAuth tokens after
// successful authentication. The handler is called with the authenticated
// identity and the OAuth tokens before the login event is published.
//
// Use this to store tokens for later use with Google APIs. The application
// is responsible for securely storing and refreshing tokens as needed.
//
// If the handler returns an error, the login flow is aborted and the error
// is returned to the user.
//
// Note: The handler is only called for server-side OAuth flows (authorization
// code). Client-side flows using ID tokens do not provide OAuth tokens.
func WithTokenHandler(handler TokenHandler) GoogleOption {
	return func(p *GooglePlugin) {
		p.tokenHandler = handler
	}
}

// Plugin for handling Google authentication.
func Plugin(opts ...GoogleOption) *GooglePlugin {
	p := &GooglePlugin{
		clientID:     prefab.Config.String("auth.google.id"),
		clientSecret: prefab.Config.String("auth.google.secret"),
		endpoint:     google.Endpoint,
		userInfoURL:  userInfoEndpoint,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// GooglePlugin for handling Google authentication.
type GooglePlugin struct {
	clientID      string
	clientSecret  string
	offlineAccess bool
	extraScopes   []string
	tokenHandler  TokenHandler

	// Google's endpoints. Fields rather than constants so that tests can point
	// the plugin at a fake.
	endpoint    oauth2.Endpoint
	userInfoURL string
}

// From prefab.Plugin.
func (p *GooglePlugin) Name() string {
	return PluginName
}

// From prefab.DependentPlugin.
func (p *GooglePlugin) Deps() []string {
	return []string{auth.PluginName}
}

// From prefab.OptionProvider.
func (p *GooglePlugin) ServerOptions() []prefab.ServerOption {
	return []prefab.ServerOption{
		prefab.WithHTTPHandlerFunc("/api/auth/google/callback", p.handleGoogleCallback),
		prefab.WithClientConfig("auth.google.clientId", p.clientID),
	}
}

// From prefab.Plugin.
func (p *GooglePlugin) Init(ctx context.Context, r *prefab.Registry) error {
	if p.clientID == "" {
		return errors.New("google: config missing client id")
	}
	if p.clientSecret == "" {
		return errors.New("google: config missing client secret")
	}

	// Warn if offline access is enabled but no token handler is configured.
	// The refresh token would be obtained but discarded, which is likely a mistake.
	if p.offlineAccess && p.tokenHandler == nil {
		logging.Warn(ctx, "google: offline access enabled but no token handler configured; refresh tokens will be discarded")
	}

	ap := r.Get(auth.PluginName).(*auth.AuthPlugin)
	ap.AddLoginHandler(ProviderName, p.handleLogin)

	return nil
}

func (p *GooglePlugin) handleLogin(ctx context.Context, req *auth.LoginRequest) (*auth.LoginResponse, error) {
	if req.Provider != ProviderName {
		return nil, errors.NewC("google: login handler called for wrong provider", codes.InvalidArgument)
	}

	var userInfo *UserInfo
	var oauthToken *OAuthToken
	var err error

	switch {
	case req.Creds["code"] != "":
		// Exchanges an authorization code for an access token, and sets up the
		// identity cookies. Also returns the OAuth token for the application.
		userInfo, oauthToken, err = p.handleAuthorizationCode(ctx, req.Creds["code"], req.Creds["state"], req.RedirectUri)
	case req.Creds["idtoken"] != "":
		// An ID token is a bearer credential with nothing tying it to this
		// browser. Accepted on a GET, a link containing the attacker's own token
		// would sign whoever follows it in to the attacker's account, because
		// GET requests are exempt from CSRF checks. POST is CSRF protected.
		if !idTokenTransportAllowed(ctx) {
			return nil, errors.NewC("google: an `idtoken` must be sent in a POST request", codes.InvalidArgument)
		}
		// Verifies the id token and uses the claims to set up the identity cookies.
		// Note: ID token flow does not provide OAuth tokens for API access.
		userInfo, err = p.handleIDToken(ctx, req.Creds["idtoken"])
	case len(req.Creds) == 0 || req.Creds["state"] != "":
		// Initiates a server side OAuth flow.
		return p.redirectToGoogle(ctx, req.RedirectUri, req.Creds["state"])
	default:
		return nil, errors.NewC("google: unexpected credentials, a `code` or an `idtoken` are required", codes.InvalidArgument)
	}

	if err != nil {
		return nil, err
	}
	return p.authenticateUserInfo(ctx, userInfo, oauthToken, req)
}

// idTokenTransportAllowed reports whether the request in ctx may carry an ID
// token. It is an allow-list:
//
//   - a request that came through the gateway must have been an HTTP POST.
//     The gateway records the method exactly once, so anything other than a
//     single "POST" value (GET, HEAD, a method override, or a second value
//     smuggled in with a Grpc-Metadata-Pf-Http-Method header) is refused;
//   - a native GRPC call carries no HTTP method at all and is allowed. A
//     browser cannot be made to issue one by following a link or submitting a
//     form, which is the attack the POST rule exists for, and the CSRF
//     interceptor treats such calls as non-browser clients for the same reason.
//
// The metadata is read directly rather than through serverutil.HTTPMethod so
// that a duplicated value cannot be mistaken for "no method".
func idTokenTransportAllowed(ctx context.Context) bool {
	md, _ := metadata.FromIncomingContext(ctx)
	methods := md.Get(serverutil.MetadataHTTPPrefix + "method")
	switch len(methods) {
	case 0:
		return true
	case 1:
		return methods[0] == http.MethodPost
	default:
		return false
	}
}

// Trigger a redirect to google login. This will result in an authorization code
// being sent back to the callback endpoint.
//
// The login is tied to the browser that makes this request by a short-lived
// HttpOnly cookie holding a random flow secret. The state parameter only
// verifies together with that cookie, and the secret is also the PKCE code
// verifier, so the authorization code Google hands back can only be redeemed
// by this browser. Without that binding an attacker could start a login with
// their own Google account and have a victim's browser complete it (login
// CSRF), leaving the victim signed in as the attacker.
//
// dest has already been checked by auth.ValidateRedirectURI.
func (p *GooglePlugin) redirectToGoogle(ctx context.Context, dest string, state string) (*auth.LoginResponse, error) {
	flowSecret := oauth2.GenerateVerifier()

	// Without the cookie the login can never complete, so fail now. This also
	// covers contexts that cannot set headers at all.
	if err := serverutil.SendCookie(ctx, newFlowCookie(ctx, flowSecret)); err != nil {
		return nil, errors.Wrap(err, 0).Append("google: failed to set login cookie").WithCode(codes.Internal)
	}

	// Build scope string with default scopes plus any extra scopes.
	var scopesSb strings.Builder
	scopesSb.WriteString("openid email profile")
	for _, scope := range p.extraScopes {
		scopesSb.WriteByte(' ')
		scopesSb.WriteString(scope)
	}
	scopes := scopesSb.String()

	q := url.Values{}
	q.Add("client_id", p.clientID)
	q.Add("scope", scopes)
	q.Add("response_type", "code")
	q.Add("redirect_uri", oauthCallback(ctx))
	q.Add("state", p.newOauthState(dest, state, flowSecret))
	q.Add("code_challenge", oauth2.S256ChallengeFromVerifier(flowSecret))
	q.Add("code_challenge_method", "S256")

	if p.offlineAccess {
		q.Add("access_type", "offline")
		// Use "consent" to ensure refresh token is returned. Google only returns
		// a refresh token on the first authorization or when user re-consents.
		q.Add("prompt", "consent")
	} else {
		q.Add("access_type", "online")
		q.Add("prompt", "select_account")
	}

	u, err := url.Parse(p.endpoint.AuthURL)
	if err != nil {
		return nil, errors.Wrap(err, 0).WithCode(codes.Internal)
	}
	u.RawQuery = q.Encode()

	// The URL is not logged here, and AuthService.Login logs it without its
	// query: the state and code_challenge are of no use without the cookie, but
	// there is no reason to keep them either.
	logging.Info(ctx, "google: redirecting to authorization endpoint")

	return &auth.LoginResponse{
		Issued:      false,
		RedirectUri: u.String(),
	}, nil
}

// Since we can't control the structure of the callback, we use a standard HTTP
// handler to forward onto our standard GRPC-backed handler. This creates an
// extra hop, and could be handled internally, but for now this is simpler and
// keeps the code clean.
//
// The only redirect this handler issues is to the fixed local path
// /api/auth/login. The post-login destination travels as that request's
// redirect_uri, where AuthService.Login validates it again.
func (p *GooglePlugin) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// The request URL holds an authorization code and the response redirects it
	// onwards, so neither may be cached.
	serverutil.SetNoStore(w)

	query := r.URL.Query()
	code := query.Get("code")
	rawState := query.Get("state")

	// The state must verify against the cookie of the browser making this
	// request. A callback URL that an attacker obtained from their own login and
	// planted in a victim's browser stops here. The cookie is left alone on
	// failure, so a bogus callback does not cancel a login the browser has in
	// progress. (Another site can still cancel one by navigating the browser to
	// the login start, which replaces the cookie; see the package comment.)
	s, err := p.parseState(rawState, flowSecretFromContext(ctx))
	if err != nil {
		// TODO: Standardize pattern for HTTP handler error handler. Introduce a
		// handler interface which returns an error.
		logging.Errorf(ctx, "google: rejected callback: %s", err)
		http.Error(w, "google: invalid oauth state", http.StatusBadRequest)
		return
	}

	// Google reports a refused or failed authorization with `error` and no
	// code. The login is over: drop the cookie so the state cannot be used
	// again. The error text is attacker-influenced, so it is logged, not echoed.
	if code == "" {
		http.SetCookie(w, expiredFlowCookie(ctx))
		logging.Infow(ctx, "google: authorization was not granted", "error", query.Get("error"))
		http.Error(w, "google: sign in was cancelled or failed", http.StatusBadRequest)
		return
	}

	q := url.Values{}
	q.Add("provider", ProviderName)
	q.Add("redirect_uri", s.RequestUri)
	q.Add("creds[code]", code)
	q.Add("creds[state]", rawState)

	u := url.URL{}
	u.Path = "/api/auth/login"
	u.RawQuery = q.Encode()

	logging.Info(ctx, "Google Login: forwarding callback to GRPC handler")
	w.Header().Set("Location", u.String())
	w.WriteHeader(http.StatusFound)
}

// Handle an OAuth2 authorization code retrieved from Google.
//
// This is reached via the HTTP callback handler following the auth flow being
// triggered by `redirectToGoogle`. A client may also call the login endpoint
// with the `code` and `state` itself, but only for a login that was started by
// `redirectToGoogle` in the same browser, and with the same redirect_uri.
//
// Either way the request must come from the browser that started the login:
// the state is verified against the flow cookie, which is then cleared so the
// state cannot be used a second time, and the cookie's secret is sent to
// Google as the PKCE code verifier.
//
// Returns the user info and OAuth token. The OAuth token includes a refresh
// token if offline access was requested via WithOfflineAccess().
func (p *GooglePlugin) handleAuthorizationCode(ctx context.Context, code, rawState, redirectUri string) (*UserInfo, *OAuthToken, error) {
	flowSecret := flowSecretFromContext(ctx)
	state, err := p.parseState(rawState, flowSecret)
	if err != nil {
		// The parse error is logged, not sent to the client.
		return nil, nil, errors.WrapPrefix(errors.WithCode(err, codes.InvalidArgument), "google: failed to parse state", 0)
	}

	// The destination was fixed, and validated, when the login started. The
	// callback handler forwards exactly that value; anything else is a request
	// that was assembled by hand.
	if redirectUri != state.RequestUri {
		return nil, nil, errors.NewC("google: redirect_uri does not match the one the login was started with", codes.InvalidArgument)
	}

	// Consume the flow before talking to Google. Whatever happens next, this
	// state will not verify again in this browser.
	if err := serverutil.SendCookie(ctx, expiredFlowCookie(ctx)); err != nil {
		return nil, nil, errors.Wrap(err, 0).Append("google: failed to clear login cookie").WithCode(codes.Internal)
	}

	// Build scopes list including any extra scopes.
	scopes := []string{
		"https://www.googleapis.com/auth/userinfo.profile",
		"https://www.googleapis.com/auth/userinfo.email",
	}
	scopes = append(scopes, p.extraScopes...)

	var conf = &oauth2.Config{
		ClientID:     p.clientID,
		ClientSecret: p.clientSecret,
		Endpoint:     p.endpoint,
		RedirectURL:  oauthCallback(ctx),
		Scopes:       scopes,
	}

	// Exchange authorization code for an access token.
	logging.Infow(ctx, "google: starting token exchange", "redirect_url", conf.RedirectURL)
	token, err := conf.Exchange(ctx, code, oauth2.VerifierOption(flowSecret))
	if err != nil {
		return nil, nil, errors.Codef(codes.Internal, "google: token exchange failed: %s", err)
	}
	logging.Info(ctx, "google: token exchange completed successfully")

	// Convert to our OAuthToken type.
	oauthToken := &OAuthToken{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		TokenType:    token.TokenType,
		Expiry:       token.Expiry,
	}

	// Use the access token to fetch the user's profile.
	logging.Info(ctx, "google: fetching user profile")
	client := conf.Client(ctx, token)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, p.userInfoURL, nil)
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, errors.Codef(codes.Internal, "google: failed to fetch user profile: %s", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, errors.Codef(codes.Internal, "google: failed to get user info, status: %d", resp.StatusCode)
	}
	logging.Info(ctx, "google: user profile fetched successfully")

	userInfo, err := UserInfoFromJSON(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	return userInfo, oauthToken, nil
}

// Handle an ID Token retrieved via a clientside login. See:
// https://developers.google.com/identity/sign-in/web/backend-auth
func (p *GooglePlugin) handleIDToken(ctx context.Context, token string) (*UserInfo, error) {
	payload, err := idtoken.Validate(ctx, token, p.clientID)
	if err != nil {
		// Logged once, with the validation error, when the request fails.
		return nil, errors.WrapPrefix(errors.WithCode(err, codes.InvalidArgument), "google: failed to validate id token", 0)
	}
	return UserInfoFromClaims(payload.Claims)
}

// Maps the Google UserInfo to a prefab Identity. If req.IssueToken is true,
// then the token is returned to the client. If not, then the token is set as a
// cookie.
//
// If a TokenHandler is configured and an OAuth token is provided, the handler
// is called before the login event is published. This allows applications to
// store tokens for later use with Google APIs.
func (p *GooglePlugin) authenticateUserInfo(ctx context.Context, userInfo *UserInfo, oauthToken *OAuthToken, req *auth.LoginRequest) (*auth.LoginResponse, error) {
	identity := auth.Identity{
		Provider:      ProviderName,
		SessionID:     uuid.NewString(),
		AuthTime:      time.Now(),
		Subject:       userInfo.ID,
		Name:          userInfo.Name,
		Email:         userInfo.Email,
		EmailVerified: userInfo.IsConfirmed(),
	}

	// Create an identity token and return it to the client.
	idt, err := auth.IdentityToken(ctx, identity)
	if err != nil {
		return nil, err
	}

	logging.Infow(ctx, "google: user authenticated", "subject", identity.Subject, "email", identity.Email)

	// Call the token handler if configured and we have an OAuth token.
	// This is called before the login event so the application can associate
	// the token with the user before other handlers react to the login.
	if p.tokenHandler != nil && oauthToken != nil {
		logging.Info(ctx, "google: calling token handler")
		if err := p.tokenHandler(ctx, identity, *oauthToken); err != nil {
			return nil, errors.Wrap(err, 0).WithCode(codes.Internal).Append("google: token handler failed")
		}
		logging.Info(ctx, "google: token handler completed successfully")
	}

	if bus := eventbus.FromContext(ctx); bus != nil {
		bus.Publish(auth.LoginEvent, auth.NewAuthEvent(identity))
	}

	if req.IssueToken {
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
		RedirectUri: req.RedirectUri,
	}, nil
}

func oauthCallback(ctx context.Context) string {
	return serverutil.AddressFromContext(ctx) + "/api/auth/google/callback"
}
