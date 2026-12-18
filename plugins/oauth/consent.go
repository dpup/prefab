package oauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/logging"
)

// Names of the consent form's fields and the values of its decision field.
const (
	// ConsentDecisionField is the form field that carries the user's choice.
	ConsentDecisionField = "consent_decision"
	// ConsentApprove is the ConsentDecisionField value that approves the request.
	ConsentApprove = "approve"
	// ConsentDeny is the ConsentDecisionField value that refuses the request.
	ConsentDeny = "deny"

	// consentTokenField carries the token that authenticates the form.
	consentTokenField = "consent_token"

	// consentCookieName holds the browser half of the double-submit pair.
	consentCookieName = "pf-oauth-consent"

	// consentTTL is how long a rendered consent form can be submitted.
	consentTTL = 10 * time.Minute

	// consentUsedPerUser bounds how many submitted consent forms are
	// remembered for one user (see consentDecision). An entry is added only
	// for a form that verified for that user, and is dropped once the form
	// has expired, so a user reaches the limit only by making this many
	// accepted decisions within about twelve minutes. The limit is per user
	// so that a user who does (a script holding one session, say) is the
	// only one refused.
	consentUsedPerUser = 50

	// consentRetryAfter is the Retry-After, in seconds, sent to a user who
	// is over consentUsedPerUser.
	consentRetryAfter = 60

	// consentKeyContext derives the consent key from the base signing key, so
	// consent tokens and prefab's general CSRF tokens are not interchangeable.
	consentKeyContext = "prefab/oauth/consent/v1"
)

// ConsentRequest describes an authorization request that is waiting for the
// user's decision. It is passed to the ConsentPageRenderer.
type ConsentRequest struct {
	// Client is the client asking for access. Its Secret is not included.
	// Name and the other fields of a third-party client are chosen by that
	// third party: show the ID and RedirectURI alongside the name.
	Client Client
	// UserID is the subject of the signed-in user who is being asked.
	UserID string
	// Scopes are the scopes the client is requesting, validated against what
	// the client may be granted and without duplicates: exactly the scopes
	// of the token that an approval leads to. Empty means the client asked
	// for none; the resulting token still identifies the user and carries no
	// scopes.
	Scopes []string
	// RedirectURI is where the user agent is sent after the decision.
	RedirectURI string

	// FormAction is the URL the consent form must POST to.
	FormAction string
	// FormFields are hidden fields the form must submit unchanged. They
	// restate the authorization request and carry the token that binds the
	// decision to it. Field names and values must be HTML-escaped.
	FormFields map[string]string
}

// ConsentPageRenderer writes the page that asks the user to approve or deny
// an authorization request. Supply one with WithConsentPage to replace the
// built-in page.
//
// The page must contain a form that POSTs to c.FormAction with every entry of
// c.FormFields as a hidden field, plus a field named ConsentDecisionField
// whose value is ConsentApprove or ConsentDeny (typically the name and value
// of the two submit buttons). The decision must come from a user gesture on
// that form: do not submit it from script.
//
// Before the renderer is called the plugin has set Cache-Control: no-store
// and headers that forbid framing (X-Frame-Options: DENY and a
// frame-ancestors 'none' Content-Security-Policy), and has set the cookie the
// form depends on. A renderer may replace the Content-Security-Policy with a
// stricter one but must keep frame-ancestors 'none': a consent page that can
// be framed can be clickjacked. Escape everything taken from c.
type ConsentPageRenderer func(w http.ResponseWriter, r *http.Request, c ConsentRequest)

type consentOutcome int

const (
	consentPending consentOutcome = iota
	consentApproved
	consentDenied
	consentUnavailable
	consentTooMany
)

// consentUseKey is what the used-form set remembers for a consent token: a
// digest, so that an entry has a fixed size whatever the token's length.
func consentUseKey(token string) string {
	return TokenDigest(token)
}

// newConsentUseGuard returns the guard that makes a consent form single use.
// It remembers a form for longer than the form can be submitted.
func newConsentUseGuard() *onceGuard {
	return newOnceGuard(consentTTL+2*time.Minute, consentUsedPerUser)
}

// deriveConsentKey derives the consent signing key from a base key. An empty
// base key yields nil: no key.
func deriveConsentKey(base []byte) []byte {
	if len(base) == 0 {
		return nil
	}
	mac := hmac.New(sha256.New, base)
	mac.Write([]byte(consentKeyContext))
	return mac.Sum(nil)
}

// deriveConsentKeys derives a consent key from each base key, in order.
func deriveConsentKeys(base [][]byte) [][]byte {
	keys := make([][]byte, len(base))
	for i, key := range base {
		keys[i] = deriveConsentKey(key)
	}
	return keys
}

// consentSigningKey returns the key that signs consent forms. It is set by
// WithConsentSigningKey or resolved in Init. It is nil only when the handler
// is used without either, in which case consent cannot be asked for and the
// authorization request fails (see consentDecision).
func (p *OAuthPlugin) consentSigningKey() []byte {
	return p.consentKey
}

// consentVerifyingKeys returns every key a consent form or consent cookie
// may have been signed with: the signing key first, then any key that is
// being rotated out. It is empty exactly when consentSigningKey is nil.
func (p *OAuthPlugin) consentVerifyingKeys() [][]byte {
	if len(p.consentKey) == 0 {
		return nil
	}
	if len(p.consentVerifyKeys) == 0 || !hmac.Equal(p.consentVerifyKeys[0], p.consentKey) {
		// The handler is in use without Init, with WithConsentSigningKey.
		return [][]byte{p.consentKey}
	}
	return p.consentVerifyKeys
}

// newConsentFormID returns the random identifier of one rendered consent
// form. It makes every form distinct, including two rendered for the same
// request in the same second, so that using one up does not use up another.
func newConsentFormID() string {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		panic("oauth: random number generation failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(id)
}

// consentToken computes the form token for a consent prompt.
//
// The token is "<expiry>.<form id>.<mac>", where mac is an HMAC over the
// expiry, the form id, the nonce held in the browser's consent cookie, the
// user being asked, and every parameter of the authorization request. It is
// what makes an approval mean "this user, in this browser, approved exactly
// this request":
//
//   - Another site cannot forge the POST: it can neither read the token from
//     the consent page (same-origin policy) nor compute one (no key), and a
//     token obtained by the attacker for their own account is bound to their
//     own user and cookie.
//   - An approval cannot be replayed for a different client, redirect URI,
//     scope, state or PKCE challenge: changing any of them changes the MAC.
//
// Fields are length-prefixed so that no two different sets of values produce
// the same MAC input.
func consentToken(key []byte, formID, nonce, userID string, params authorizeParams, expires time.Time) string {
	exp := strconv.FormatInt(expires.Unix(), 10)
	mac := hmac.New(sha256.New, key)
	for _, field := range []string{
		consentKeyContext, exp, formID, nonce, userID,
		params.ClientID, params.RedirectURI, params.ResponseType, params.Scope,
		params.State, params.CodeChallenge, params.CodeChallengeMethod,
	} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(field)))
		mac.Write(n[:])
		mac.Write([]byte(field))
	}
	return exp + "." + formID + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// verifyConsentToken checks a submitted form token against the request it
// arrived with.
func verifyConsentToken(key []byte, token, nonce, userID string, params authorizeParams, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	unix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	expires := time.Unix(unix, 0)
	if !now.Before(expires) || expires.After(now.Add(consentTTL+time.Minute)) {
		return false
	}
	want := consentToken(key, parts[1], nonce, userID, params, expires)
	return hmac.Equal([]byte(want), []byte(token))
}

// verifyConsentTokenAny is verifyConsentToken for a key that is being
// rotated: the token is accepted if it verifies with any of the keys. The
// token does not name its key, so each is tried, one HMAC per key, each
// compared in constant time; an empty key is never tried.
func verifyConsentTokenAny(keys [][]byte, token, nonce, userID string, params authorizeParams, now time.Time) bool {
	valid := false
	for _, key := range keys {
		if len(key) > 0 && verifyConsentToken(key, token, nonce, userID, params, now) {
			valid = true
		}
	}
	return valid
}

// consentNonce returns the nonce from the request's consent cookie, if the
// cookie is present and was issued by this server.
func (p *OAuthPlugin) consentNonce(r *http.Request) (string, bool) {
	c, err := r.Cookie(consentCookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	if prefab.VerifyCSRFTokenWithKeys(c.Value, p.consentVerifyingKeys()) != nil {
		return "", false
	}
	return c.Value, true
}

func (p *OAuthPlugin) setConsentCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     consentCookieName,
		Value:    value,
		Path:     authorizePath,
		MaxAge:   maxAge,
		Secure:   p.issuerIsHTTPS(),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// issuerIsHTTPS reports whether the issuer's scheme is https, which decides
// whether the consent cookie is marked Secure. It parses the issuer rather
// than comparing a prefix, so it does not depend on the issuer having been
// normalised, and it treats an issuer it cannot parse as https: a cookie
// that is wrongly Secure fails visibly, one that is wrongly not does not.
func (p *OAuthPlugin) issuerIsHTTPS() bool {
	u, err := url.Parse(p.issuer)
	return err != nil || !strings.EqualFold(u.Scheme, "http")
}

// consentDecision returns the user's decision on an authorization request,
// rendering the consent page and returning consentPending if there is no
// valid decision yet.
//
// A decision counts only if it arrives in the body of a POST, together with a
// form token that verifies against the consent cookie, the signed-in user and
// the request's own parameters (see consentToken). Anything else, including a
// GET that carries the decision fields, or a POST whose token is missing,
// expired, or was minted for a different request, shows the consent page
// again; it is never treated as approval. Consent is not remembered: every
// authorization request for a client that is not Trusted is confirmed.
//
// A form is single use. Once a decision made with it has been accepted,
// approval or denial, the same form is refused: without that, whoever holds
// a submitted form and its cookie (a replayed request, the back button, a
// proxy log together with the cookie) could obtain further codes from one
// approval, or turn a denial into an approval. Clearing the cookie on use is
// not enough, since the client keeps a copy. Used forms are remembered in
// this process only, for as long as they could be submitted: an instance
// that did not see the first submission would accept a second. Sharing that
// state needs a store, which the plugin does not have for consent; the
// exposure is limited to someone who already holds the user's consent
// cookie and form within the ten minutes the form is valid.
//
// What is remembered is bounded per user (consentUsedPerUser), never
// globally: every entry stands for a decision that verified for the
// signed-in user, so only that user can add to their own count, and a user
// over the limit gets consentTooMany (429 with Retry-After) while everyone
// else carries on. The form that was refused is not used up.
//
// With no signing key (see consentSigningKey) there is no way to ask, and
// the outcome is consentUnavailable.
func (p *OAuthPlugin) consentDecision(w http.ResponseWriter, r *http.Request, client *Client, userID string, params authorizeParams) consentOutcome {
	key := p.consentSigningKey()
	if len(key) == 0 {
		return consentUnavailable
	}

	if outcome := p.submittedConsent(w, r, p.consentVerifyingKeys(), client, userID, params); outcome != consentPending {
		return outcome
	}

	// Ask. Reuse a valid nonce so that a second tab does not invalidate the
	// form in the first.
	nonce, ok := p.consentNonce(r)
	if !ok {
		nonce = prefab.GenerateCSRFToken(key)
	}
	p.setConsentCookie(w, nonce, int(consentTTL.Seconds()))

	fields := map[string]string{
		consentTokenField: consentToken(key, newConsentFormID(), nonce, userID, params, time.Now().Add(consentTTL)),
	}
	for name, values := range params.values() {
		fields[name] = values[0]
	}
	shown := *client
	shown.Secret = ""
	req := ConsentRequest{
		Client:      shown,
		UserID:      userID,
		Scopes:      strings.Fields(params.Scope),
		RedirectURI: params.RedirectURI,
		FormAction:  authorizePath,
		FormFields:  fields,
	}

	// A consent page that can be framed can be clickjacked into an approval.
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")

	render := p.consentRenderer
	if render == nil {
		render = renderDefaultConsentPage
	}
	render(w, r, req)
	return consentPending
}

// submittedConsent evaluates the decision carried by a consent form POST. It
// returns consentPending when the request carries no decision that can be
// accepted, in which case the caller shows the consent page.
func (p *OAuthPlugin) submittedConsent(w http.ResponseWriter, r *http.Request, keys [][]byte, client *Client, userID string, params authorizeParams) consentOutcome {
	if r.Method != http.MethodPost {
		return consentPending
	}
	// PostForm holds body parameters only. A decision in the query string is
	// ignored.
	decision := r.PostForm.Get(ConsentDecisionField)
	token := r.PostForm.Get(consentTokenField)
	if decision == "" && token == "" {
		return consentPending
	}
	nonce, ok := p.consentNonce(r)
	valid := ok && len(r.PostForm[ConsentDecisionField]) == 1 && len(r.PostForm[consentTokenField]) == 1 &&
		verifyConsentTokenAny(keys, token, nonce, userID, params, time.Now())
	known := decision == ConsentApprove || decision == ConsentDeny
	// Claim the form last, so that only a submission that would otherwise be
	// accepted uses it up.
	if valid && known {
		result := p.claimConsentForm(r, client, userID, token)
		if result == claimOwnerFull {
			return consentTooMany
		}
		valid = result == claimed
	}
	if !valid || !known {
		requestLogger(r).Warnw("oauth: rejected consent submission; showing the consent page again",
			"client_id", client.ID, "token_valid", valid)
		return consentPending
	}
	p.setConsentCookie(w, "", -1)
	if decision == ConsentApprove {
		return consentApproved
	}
	return consentDenied
}

// claimConsentForm uses up a verified consent form for userID, and logs why
// when it cannot. The two refusals are logged differently on purpose: a
// replayed form is about one form, a full set is about one user.
func (p *OAuthPlugin) claimConsentForm(r *http.Request, client *Client, userID, token string) claimResult {
	result := p.consentUsed.claim(userID, consentUseKey(token))
	switch result {
	case claimed:
	case claimTaken:
		requestLogger(r).Warnw("oauth: consent form submitted more than once", "client_id", client.ID)
	case claimOwnerFull:
		// The form is not used up: it can be submitted again once earlier
		// decisions have aged out.
		requestLogger(r).Warnw("oauth: consent decision refused: this user has too many recent consent decisions outstanding; "+
			"other users are not affected",
			"client_id", client.ID, "user_id", userID, "limit", consentUsedPerUser)
	}
	return result
}

// consentPageStyle is the built-in page's only stylesheet. It is inline, and
// allowed by hash in the page's Content-Security-Policy, so the page needs no
// 'unsafe-inline' and loads nothing.
const consentPageStyle = `body{font-family:system-ui,sans-serif;background:#f4f4f5;color:#18181b;margin:0}
main{max-width:28rem;margin:10vh auto;padding:2rem;background:#fff;border:1px solid #d4d4d8;border-radius:.5rem}
h1{font-size:1.25rem;margin-top:0}
code{word-break:break-all}
.meta{color:#52525b;font-size:.875rem}
.actions{display:flex;gap:.75rem;justify-content:flex-end;margin-top:1.5rem}
button{font:inherit;padding:.5rem 1rem;border-radius:.375rem;border:1px solid #a1a1aa;background:#fff;cursor:pointer}
button.approve{background:#18181b;border-color:#18181b;color:#fff}`

// consentPageCSP is the built-in page's Content-Security-Policy. Nothing may
// load or run except the hashed stylesheet, and the page may not be framed.
//
// There is deliberately no form-action directive. Some browsers apply
// form-action to the redirects that follow a form submission, and the
// response to this form is a redirect to the client's redirect URI, which may
// be on any origin or use a custom scheme. The form's action is a constant.
var consentPageCSP = func() string {
	sum := sha256.Sum256([]byte(consentPageStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; frame-ancestors 'none'; base-uri 'none'"
}()

// consentPageTemplate is rendered with html/template, which escapes every
// value for its context. The page contains no script.
var consentPageTemplate = template.Must(template.New("consent").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Authorize access</title>
<style>` + consentPageStyle + `</style>
</head>
<body>
<main>
<h1>Authorize {{.Name}}</h1>
<p><strong>{{.Name}}</strong> is asking for access to your account{{if .UserID}} (<code>{{.UserID}}</code>){{end}}.</p>
{{if .Scopes}}<p>It is requesting these scopes:</p>
<ul>{{range .Scopes}}<li><code>{{.}}</code></li>{{end}}</ul>
{{else}}<p>It did not request any specific scopes.</p>
{{end}}<p class="meta">Client ID: <code>{{.ClientID}}</code><br>
You will be sent to: <code>{{.RedirectURI}}</code></p>
<p class="meta">Only approve if you trust this application and started this request yourself.</p>
<form method="post" action="{{.FormAction}}">
{{range $name, $value := .FormFields}}<input type="hidden" name="{{$name}}" value="{{$value}}">
{{end}}<div class="actions">
<button type="submit" name="{{.DecisionField}}" value="{{.Deny}}">Deny</button>
<button type="submit" class="approve" name="{{.DecisionField}}" value="{{.Approve}}">Approve</button>
</div>
</form>
</main>
</body>
</html>
`))

// renderDefaultConsentPage is the built-in ConsentPageRenderer.
func renderDefaultConsentPage(w http.ResponseWriter, r *http.Request, c ConsentRequest) {
	name := c.Client.Name
	if name == "" {
		name = c.Client.ID
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", consentPageCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	err := consentPageTemplate.Execute(w, struct {
		ConsentRequest
		Name, ClientID, DecisionField, Approve, Deny string
	}{c, name, c.Client.ID, ConsentDecisionField, ConsentApprove, ConsentDeny})
	if err != nil {
		if logger := logging.FromContext(r.Context()); logger != nil {
			logger.Errorw("oauth: failed to render consent page", "error", err)
		}
	}
}
