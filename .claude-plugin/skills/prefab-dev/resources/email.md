# Email

The email plugin provides SMTP-based email sending capabilities.

## Setup

```go
import (
    "github.com/dpup/prefab"
    "github.com/dpup/prefab/plugins/email"
)

s := prefab.New(
    prefab.WithPlugin(email.Plugin()),
)
```

## Configuration

Via YAML:
```yaml
email:
  from: noreply@example.com
  smtp:
    host: smtp.example.com
    port: 587
    username: smtp-user
    password: smtp-password
```

Via environment variables:
```bash
export PF__EMAIL__FROM=noreply@example.com
export PF__EMAIL__SMTP__HOST=smtp.example.com
export PF__EMAIL__SMTP__PORT=587
export PF__EMAIL__SMTP__USERNAME=smtp-user
export PF__EMAIL__SMTP__PASSWORD=smtp-password
```

Via functional options:
```go
s := prefab.New(
    prefab.WithPlugin(email.Plugin(
        email.WithFrom("noreply@example.com"),
        email.WithSMTP("smtp.example.com", 587, "user", "pass"),
    )),
)
```

## Transport Security

Mail is only sent over a verified TLS connection by default
(`email.smtp.requireTLS: true`). The certificate must be valid for
`email.smtp.host` (system roots, or `email.WithRootCAs(pool)` for a private CA),
TLS 1.2 is the minimum, and neither credentials nor message content are sent
before the handshake completes. If TLS cannot be established, `Send` returns an
error.

`email.smtp.tlsMode` chooses how TLS is established:

| Value | Behaviour |
| --- | --- |
| `auto` (default) | Implicit TLS when the port is 465, STARTTLS otherwise |
| `starttls` | Always STARTTLS; fails if the server does not offer it |
| `implicit` | TLS from the first byte (SMTPS on a port other than 465) |

For a local development server without TLS (MailHog, Mailpit), opt out
explicitly. A warning is logged at startup and on every send:

```yaml
email:
  from: dev@example.com
  smtp:
    host: localhost
    port: 1025
    requireTLS: false   # development only
```

```bash
export PF__EMAIL__SMTP__REQUIRE_TLS=false
```

The username and password are optional in every mode, as a pair. With
`requireTLS: false`, leave them out for a development server: when credentials
are configured and the host is not `localhost` or a loopback address, the
plugin still requires an encrypted connection and otherwise fails with
`email: credentials configured but connection is not encrypted`. No
authentication exchange is started in plain text with another machine.

Spell the keys exactly. `PF__EMAIL__SMTP__REQUIRE_TLS` (which maps to
`email.smtp.requireTls`) and `email.smtp.requireTLS` are accepted; a near miss
such as `PF__EMAIL__SMTP__REQUIRETLS`, `email.smtp.require_tls` or
`email.smtp.tlsmode` is a startup error naming the correct key, and so is
setting both accepted spellings to different values. To let the environment
variable override a config file, spell the file key `requireTls`.

Options: `email.WithRequireTLS(bool)`, `email.WithTLSMode(email.TLSModeImplicit)`,
`email.WithRootCAs(pool)`.

## Sending Emails

Messages are described with `email.Message`:

```go
func (s *Server) SendWelcome(ctx context.Context, user *User) error {
    // Get email plugin from registry
    emailPlugin := s.registry.Get("email").(*email.EmailPlugin)

    return emailPlugin.Send(ctx, &email.Message{
        To:      []string{user.Email},
        Subject: "Welcome!",
        HTML:    "<h1>Welcome to our service!</h1>",
    })
}
```

| Field | Notes |
| --- | --- |
| `From` | Optional; defaults to `email.from` |
| `To`, `Cc`, `Bcc` | One address per entry, bare or `Name <addr>`; at least one recipient |
| `ReplyTo` | Optional |
| `Subject` | Single line |
| `Text`, `HTML` | At least one; both gives `multipart/alternative` |
| `Headers` | Extra headers such as `List-Unsubscribe` |
| `Attachments` | `email.Attachment{Filename, ContentType, Data}` |

`Send` validates every message and returns an `InvalidArgument` error, without
contacting the server, when an address does not parse or any header field
contains a line break, control character, invalid UTF-8, or text without a
space that is too long for a header line (998 octets). Values are rejected, not
cleaned up, so user input cannot add headers or recipients.

- **Addresses from users:** validate with `email.NormalizeAddress(input)` and
  store and send to the value it returns. It accepts only a bare, printable
  ASCII address with a dot-atom local part and a host name domain (no display
  name, quoted local part, address literal, `localhost`, or invisible/non-ASCII
  characters), at most 254 bytes, and lower-cases the domain.
  `email.ParseAddress` accepts everything RFC 5322 allows and is not a
  substitute.
- **Display names:** build `Name <addr>` with
  `email.FormatAddress(name, addr)`, which quotes or encodes names containing
  commas, parentheses or non-ASCII text. Do not concatenate.
- **Subjects** are sent as given. Text that already looks like a MIME encoded
  word (`=?UTF-8?Q?...?=`) is not escaped.
- **Headers:** `From`, `Sender`, `To`, `Cc`, `Bcc`, `Reply-To`, `Subject`,
  `Date`, `Message-ID`, `MIME-Version`, `Content-*`, and the trace and
  signature headers `Return-Path`, `Received`, `Received-SPF`,
  `Authentication-Results`, `DKIM-Signature`, `DomainKey-Signature`, `Resent-*`
  and `ARC-*` cannot be set through `Headers`.
- **Attachments:** the filename must be a plain name (not `.` or `..`, no path
  separator, double quote or control character, at most 255 bytes) and the
  content type a bare media type; invalid values are rejected, not rewritten.
- **Not supported by `Message`:** custom `Message-ID`, `Date`, `Sender` or
  `Return-Path`, repeated headers, more than one `Reply-To`, streaming
  attachments, inline images. Implement `email.Sender` for those.
- **Not supported by the SMTP sender:** internationalized addresses (SMTPUTF8)
  and internationalized domain names. Such addresses are rejected; use the
  `xn--` form of the domain.

## With Templates

Combine with templates plugin for dynamic emails:

```go
func (s *Server) SendOrderConfirmation(ctx context.Context, order *Order) error {
    // Render template
    body, err := s.templates.Render(ctx, "order-confirmation.tmpl", order)
    if err != nil {
        return err
    }

    return s.email.Send(ctx, &email.Message{
        To:      []string{order.CustomerEmail},
        Subject: "Order Confirmation #" + order.ID,
        HTML:    body,
    })
}
```

## Testing

Use a custom sender for testing:

```go
type mockSender struct {
    messages []*email.Message
}

func (m *mockSender) Send(ctx context.Context, msg *email.Message) error {
    m.messages = append(m.messages, msg)
    return nil
}

// In tests
mock := &mockSender{}
s := prefab.New(
    prefab.WithPlugin(email.Plugin(
        email.WithSender(mock),
        email.WithFrom("test@example.com"),
    )),
)
```

A custom `Sender` is also the way to deliver through a provider API instead of
SMTP. It receives messages that already passed validation. With a custom
`Sender` only `email.from` is required; the `email.smtp` settings are not used
and need not be set.

## Attachments

```go
data, err := os.ReadFile("/path/to/report.pdf")
if err != nil {
    return err
}

emailPlugin.Send(ctx, &email.Message{
    To:      []string{recipient},
    Subject: "Report",
    Text:    "Please find the report attached.",
    Attachments: []email.Attachment{
        {Filename: "report.pdf", ContentType: "application/pdf", Data: data},
    },
})
```
