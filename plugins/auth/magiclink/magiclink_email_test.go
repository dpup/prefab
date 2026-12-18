package magiclink

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/email"
	"github.com/dpup/prefab/plugins/templates"
	"github.com/dpup/prefab/serverutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

type captureSender struct {
	messages []*email.Message
}

func (c *captureSender) Send(_ context.Context, msg *email.Message) error {
	c.messages = append(c.messages, msg)
	return nil
}

func newEmailTestPlugin(t *testing.T) (*MagicLinkPlugin, *captureSender) {
	t.Helper()
	sender := &captureSender{}
	renderer := templates.Plugin()
	require.NoError(t, renderer.Load([]string{"../../templates/default"}))

	p := withOptionKeys(Plugin(
		WithSigningKey([]byte(strings.Repeat("k", 32))),
		WithExpiration(15*time.Minute),
	))
	p.emailer = email.Plugin(
		email.WithFrom("login@example.com"),
		email.WithSMTP("smtp.example.com", 587, "user", "pass"),
		email.WithSender(sender),
	)
	p.renderer = renderer
	return p, sender
}

func TestHandleEmail_SendsMagicLink(t *testing.T) {
	ctx := serverutil.WithAddress(logging.EnsureLogger(t.Context()), "https://app.example.com")
	p, sender := newEmailTestPlugin(t)

	resp, err := p.handleLogin(ctx, &auth.LoginRequest{
		Provider: ProviderName,
		Creds:    map[string]string{"email": "user@example.com"},
	})
	require.NoError(t, err)
	assert.False(t, resp.GetIssued())

	require.Len(t, sender.messages, 1)
	msg := sender.messages[0]
	assert.Equal(t, []string{"user@example.com"}, msg.To)
	assert.Equal(t, "login@example.com", msg.From)
	assert.Empty(t, msg.Cc)
	assert.Empty(t, msg.Bcc)
	assert.Empty(t, msg.Text)
	assert.Contains(t, msg.HTML, "https://app.example.com/")
	// The subject template spans lines; the header must not.
	assert.NotContains(t, msg.Subject, "\n")
	assert.Equal(t, strings.TrimSpace(msg.Subject), msg.Subject)
	assert.True(t, strings.HasPrefix(msg.Subject, "Sign in to "), msg.Subject)
}

// The address comes straight from the login request. Anything other than a
// bare address is refused before a token is minted or mail is sent.
func TestHandleEmail_RejectsUnsafeAddresses(t *testing.T) {
	ctx := logging.EnsureLogger(t.Context())
	for _, address := range []string{
		"victim@example.com\r\nBcc: attacker@evil.test",
		"victim@example.com\nBcc: attacker@evil.test",
		"victim@example.com\r\n <attacker@evil.test>",
		"victim@example.com, attacker@evil.test",
		"Admin <attacker@evil.test>",
		`"admin@example.com" <attacker@evil.test>`,
		"<victim@example.com>",
		"victim@example.com (comment)",
		" victim@example.com",
		"victim@example.com ",
		"victim@example.com\x00",
		"not-an-address",
		"victim@",
		// Invisible and look-alike characters: each of these would otherwise
		// become an identity that displays like another user's address.
		"u\u200bser@example.com", // zero width space
		"admin@corp.com\u00a0",   // no-break space
		"\ufeffuser@example.com", // byte order mark
		"us\u202eer@example.com", // right-to-left override
		"user@example.com\u2060", // word joiner
		"ａｄｍｉｎ@corp.com",         // fullwidth local part
		"admin@ｃｏｒｐ.com",         // fullwidth domain
		"user@exa\u00admple.com", // soft hyphen
		"user@bücher.example",    // internationalized domain
		"jörg@example.com",       // internationalized local part
		"user@example.com\xff",   // invalid UTF-8
		// Domains that are not public host names.
		"user@[127.0.0.1]",
		"user@[IPv6:::1]",
		"user@127.0.0.1",
		"user@localhost",
		"user@-example.com",
		"user@example-.com",
		"user@example..com",
		"user@example.com.",
		"user@.com",
		"user@" + strings.Repeat("a", 5000) + ".com",
		// Local parts that are not a dot-atom.
		`"victim@evil.test"@corp.com`,
		`"@evil.test:user"@corp.com`,
		`"a"@example.com`,
		"a..b@example.com",
		".a@example.com",
		"user@corp.com@evil.test",
	} {
		t.Run(address, func(t *testing.T) {
			p, sender := newEmailTestPlugin(t)
			_, err := p.handleLogin(ctx, &auth.LoginRequest{
				Provider: ProviderName,
				Creds:    map[string]string{"email": address},
			})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, errors.Code(err))
			assert.Empty(t, sender.messages)
		})
	}
}

// The domain is lower-cased and that one form is used for the mail and for the
// identity, so that spellings of an address cannot become separate accounts.
func TestHandleEmail_NormalizesAddress(t *testing.T) {
	ctx := serverutil.WithAddress(logging.EnsureLogger(t.Context()), "https://app.example.com")
	p, sender := newEmailTestPlugin(t)

	_, err := p.handleLogin(ctx, &auth.LoginRequest{
		Provider: ProviderName,
		Creds:    map[string]string{"email": "Jane.Doe+tag@Example.COM"},
	})
	require.NoError(t, err)
	require.Len(t, sender.messages, 1)
	msg := sender.messages[0]
	assert.Equal(t, []string{"Jane.Doe+tag@example.com"}, msg.To)

	m := regexp.MustCompile(`token\]?=([A-Za-z0-9._-]+)`).FindStringSubmatch(msg.HTML)
	require.NotNil(t, m, msg.HTML)
	identity, err := p.parseToken(m[1])
	require.NoError(t, err)
	assert.Equal(t, "Jane.Doe+tag@example.com", identity.Email)
	assert.Equal(t, "Jane.Doe+tag@example.com", identity.Subject)
}
