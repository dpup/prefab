package email

import (
	"fmt"
	"mime"
	"net/mail"
	"strings"
	"unicode/utf8"

	"github.com/dpup/prefab/errors"
	"google.golang.org/grpc/codes"
)

// Message is an email to be sent with EmailPlugin.Send.
//
// Addresses are RFC 5322 addresses, either bare ("user@example.com") or with a
// display name ("Jane Doe <jane@example.com>"). Each entry holds exactly one
// address. A display name that contains a comma, parentheses or other special
// characters must be quoted; use FormatAddress to build the string from a name
// and an address rather than concatenating them.
//
// Values are validated before a message is handed to a Sender: no header field
// (address, subject, header name or value, attachment name) may contain a
// carriage return, line feed or other control character, be invalid UTF-8, or
// contain text without a space that is too long to fit in a header line (998
// octets). Such messages are rejected rather than sanitized, so values that
// originate from users cannot be used to inject headers or additional
// recipients.
//
// Message covers the common cases only. It has no way to set a custom
// Message-ID, Date, Sender or Return-Path (envelope sender), to repeat a
// header, to give more than one Reply-To address, to stream attachments from a
// reader, or to embed inline images. Implement Sender for those.
type Message struct {
	// From is the sender. When empty the plugin's default from address
	// (`email.from`) is used.
	From string
	// To, Cc and Bcc are the recipients. At least one recipient is required.
	To  []string
	Cc  []string
	Bcc []string
	// ReplyTo optionally sets the Reply-To header.
	ReplyTo string
	// Subject of the message. Must be a single line. The text is sent as
	// given: it is encoded when it contains non-ASCII characters, but text
	// that already has the form of a MIME encoded word ("=?UTF-8?Q?...?=") is
	// not escaped, and mail clients will decode it. Do not build a subject
	// from untrusted input if that matters to the application.
	Subject string
	// Text is the plain-text body and HTML is the HTML body. At least one is
	// required. When both are set the message is sent as
	// multipart/alternative.
	Text string
	HTML string
	// Headers are additional headers, for example "List-Unsubscribe". Each
	// header can be given once. Headers that are derived from other fields or
	// generated when the message is written (From, Sender, To, Cc, Bcc,
	// Reply-To, Subject, Date, Message-ID, MIME-Version and every Content-*
	// header), and trace and signature headers that only mail servers should
	// add (Return-Path, Received, Received-SPF, Authentication-Results,
	// DKIM-Signature, DomainKey-Signature, and every Resent-* and ARC-*
	// header), cannot be set here.
	Headers map[string]string
	// Attachments are files to attach to the message.
	Attachments []Attachment
}

// Attachment is a file attached to a Message.
type Attachment struct {
	// Filename presented to the recipient. Required. It must be a plain file
	// name: "." and "..", and names that contain a path separator, a double
	// quote or a control character are rejected.
	Filename string
	// ContentType is the media type of the attachment, for example
	// "application/pdf", without parameters. Surrounding white space is
	// removed. When empty it is derived from the filename extension.
	ContentType string
	// Data is the content of the attachment.
	Data []byte
}

// Headers that cannot be set through Message.Headers, compared in lower case:
// those derived from other Message fields or generated when the message is
// written, and trace and signature headers that belong to mail servers.
var managedHeaders = map[string]bool{
	"from":                   true,
	"sender":                 true,
	"to":                     true,
	"cc":                     true,
	"bcc":                    true,
	"reply-to":               true,
	"subject":                true,
	"date":                   true,
	"message-id":             true,
	"mime-version":           true,
	"return-path":            true,
	"received":               true,
	"received-spf":           true,
	"authentication-results": true,
	"dkim-signature":         true,
	"domainkey-signature":    true,
}

// managedHeaderPrefixes are families of headers that cannot be set through
// Message.Headers, compared in lower case.
var managedHeaderPrefixes = []string{"content-", "resent-", "arc-"}

func isManagedHeader(name string) bool {
	name = strings.ToLower(name)
	if managedHeaders[name] {
		return true
	}
	for _, prefix := range managedHeaderPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// maxLineLength is the limit on the length of a line in a message, excluding
// the CRLF (RFC 5322 section 2.1.1). Servers may reject or break longer lines.
const maxLineLength = 998

// hasUnfoldableRun reports whether value, written as the body of the named
// header, could produce a line longer than maxLineLength. Headers are folded
// at white space, and text with non-ASCII characters is written as a sequence
// of short encoded words, so the only case is ASCII text with a long run that
// has no space in it. The estimate is conservative: the run is counted as if
// it followed the header name on the first line.
func hasUnfoldableRun(name, value string) bool {
	if len(name)+2+len(value) <= maxLineLength {
		return false
	}
	for i := range len(value) {
		if value[i] >= 0x80 {
			return false
		}
	}
	for _, word := range strings.Fields(value) {
		if len(name)+2+len(word) > maxLineLength {
			return true
		}
	}
	return false
}

// parsedMessage holds the address fields of a Message after validation.
type parsedMessage struct {
	from    *mail.Address
	to      []*mail.Address
	cc      []*mail.Address
	bcc     []*mail.Address
	replyTo *mail.Address
}

// Validate checks that the message can be sent safely: addresses parse as
// single RFC 5322 addresses, there is a sender, at least one recipient and a
// body, and no header field contains CR, LF or another control character.
//
// EmailPlugin.Send validates every message, after applying the default from
// address, so application code does not normally need to call this.
func (m *Message) Validate() error {
	_, err := m.parse()
	return err
}

func (m *Message) parse() (*parsedMessage, error) {
	if m == nil {
		return nil, invalidf("message is nil")
	}
	p := &parsedMessage{}
	var err error

	if m.From == "" {
		return nil, invalidf("missing from address")
	}
	if p.from, err = parseAddress("from", m.From); err != nil {
		return nil, err
	}
	if p.to, err = parseAddresses("to", m.To); err != nil {
		return nil, err
	}
	if p.cc, err = parseAddresses("cc", m.Cc); err != nil {
		return nil, err
	}
	if p.bcc, err = parseAddresses("bcc", m.Bcc); err != nil {
		return nil, err
	}
	if len(p.to)+len(p.cc)+len(p.bcc) == 0 {
		return nil, invalidf("message has no recipients")
	}
	if m.ReplyTo != "" {
		if p.replyTo, err = parseAddress("reply-to", m.ReplyTo); err != nil {
			return nil, err
		}
	}

	if hasControlChars(m.Subject) {
		return nil, invalidf("subject contains a line break, control character or invalid UTF-8")
	}
	if hasUnfoldableRun("Subject", m.Subject) {
		return nil, invalidf("subject contains text without a space that is longer than a header line allows (%d octets)", maxLineLength)
	}
	if m.Text == "" && m.HTML == "" {
		return nil, invalidf("message has no body")
	}

	if err := validateHeaders(m.Headers); err != nil {
		return nil, err
	}
	if err := validateAttachments(m.Attachments); err != nil {
		return nil, err
	}

	return p, nil
}

func validateHeaders(headers map[string]string) error {
	for name, value := range headers {
		if !isHeaderName(name) {
			return invalidf("invalid header name %q", name)
		}
		if isManagedHeader(name) {
			return invalidf("header %q cannot be set through Message.Headers: it is set from a Message field, generated when the "+
				"message is written, or reserved for mail servers", name)
		}
		if hasControlChars(value) {
			return invalidf("header %q contains a line break, control character or invalid UTF-8", name)
		}
		if hasUnfoldableRun(name, value) {
			return invalidf("header %q contains text without a space that is longer than a header line allows (%d octets)", name, maxLineLength)
		}
	}
	return nil
}

// maxFilenameLength is the longest attachment file name accepted, the limit
// of common file systems.
const maxFilenameLength = 255

// trimContentTypes returns attachments with surrounding white space removed
// from each content type. The input is not modified.
func trimContentTypes(attachments []Attachment) []Attachment {
	if len(attachments) == 0 {
		return attachments
	}
	out := make([]Attachment, len(attachments))
	for i, a := range attachments {
		a.ContentType = strings.TrimSpace(a.ContentType)
		out[i] = a
	}
	return out
}

func validateAttachments(attachments []Attachment) error {
	for i, a := range attachments {
		if a.Filename == "" {
			return invalidf("attachment %d has no filename", i)
		}
		if a.Filename == "." || a.Filename == ".." || hasControlChars(a.Filename) || strings.ContainsAny(a.Filename, `/\"`) {
			return invalidf("attachment %d filename must be a plain file name without a path separator, double quote, "+
				"line break or control character", i)
		}
		if len(a.Filename) > maxFilenameLength {
			return invalidf("attachment %d filename is longer than %d bytes", i, maxFilenameLength)
		}
		if a.ContentType != "" {
			// The value must be a bare media type. Parameters are rejected as
			// the name parameter is generated from the filename.
			mediaType, params, err := mime.ParseMediaType(a.ContentType)
			typ, subtype, hasSlash := strings.Cut(mediaType, "/")
			if err != nil || len(params) != 0 || hasControlChars(a.ContentType) || !hasSlash || typ == "" || subtype == "" ||
				!strings.EqualFold(mediaType, strings.TrimSpace(a.ContentType)) {
				return invalidf("attachment %d has an invalid content type %q, expected a media type such as application/pdf", i, a.ContentType)
			}
		}
	}
	return nil
}

// ParseAddress parses a single RFC 5322 address, for example
// "user@example.com" or "Jane Doe <jane@example.com>", and returns the bare
// address ("jane@example.com") and the display name, if any.
//
// It rejects input that contains CR, LF or other control characters, and
// address lists. It accepts everything RFC 5322 allows, which is more than is
// wise for an address typed into a form: quoted local parts, address literals
// and non-ASCII characters among them. To validate an address supplied by a
// user, use NormalizeAddress.
func ParseAddress(address string) (addr string, name string, err error) {
	a, err := parseAddress("email", address)
	if err != nil {
		return "", "", err
	}
	return a.Address, a.Name, nil
}

// NormalizeAddress validates a bare email address of the kind a person types
// into a form ("user@example.com") and returns it with the domain in lower
// case. The local part is returned as given, since mail servers may treat it
// as case sensitive. Store, compare and send to the returned value, not the
// input.
//
// It is deliberately stricter than RFC 5322. The address must:
//
//   - consist of printable ASCII characters only: no white space, control or
//     invisible characters, and no internationalized (non-ASCII) local part or
//     domain. An internationalized domain can be given in its "xn--" form.
//   - be at most 254 bytes long, with a local part of at most 64.
//   - have a dot-atom local part: letters, digits and !#$%&'*+-/=?^_`{|}~,
//     with single dots between them. Quoted local parts are not accepted.
//   - have a host name as its domain, with at least two labels of letters,
//     digits and hyphens that neither start nor end with a hyphen. Address
//     literals ("[127.0.0.1]"), single-label names ("localhost"), a trailing
//     dot and names whose last label is numeric are not accepted.
//
// Display names, comments and address lists are rejected.
func NormalizeAddress(address string) (string, error) {
	const maxAddressLength, maxLocalLength = 254, 64
	if len(address) > maxAddressLength {
		return "", invalidf("email address is longer than %d bytes", maxAddressLength)
	}
	for i := range len(address) {
		if c := address[i]; c <= 0x20 || c >= 0x7f {
			return "", invalidf("email address contains white space or a character that is not printable ASCII")
		}
	}
	at := strings.LastIndexByte(address, '@')
	if at < 0 || strings.IndexByte(address, '@') != at {
		return "", invalidf("email address must contain exactly one @")
	}
	local, domain := address[:at], strings.ToLower(address[at+1:])
	if len(local) > maxLocalLength || !isDotAtom(local) {
		return "", invalidf("email address has an invalid local part")
	}
	if !isHostname(domain, true) {
		return "", invalidf("email address has an invalid domain")
	}
	normalized := local + "@" + domain
	// The result must also be an address that Send accepts unchanged.
	if a, err := parseAddress("email", normalized); err != nil || a.Name != "" || a.Address != normalized {
		return "", invalidf("invalid email address")
	}
	return normalized, nil
}

// FormatAddress builds an address with a display name, for use in the address
// fields of a Message: FormatAddress("Doe, Jane", "jane@example.com") returns
// `"Doe, Jane" <jane@example.com>`. The name is quoted or encoded as needed,
// so it may contain commas, parentheses, quotes and non-ASCII text, none of
// which survive naive concatenation. With an empty name the bare address is
// returned.
//
// The address must be a bare address. An error is returned when the address
// is invalid, when the name contains a line break or control character, and
// when the name cannot be represented so that it reads back unchanged.
func FormatAddress(name, address string) (string, error) {
	a, err := parseAddress("email", address)
	if err != nil {
		return "", err
	}
	if a.Name != "" || a.Address != address {
		return "", invalidf("address must be a bare email address without a display name")
	}
	if name == "" {
		return a.Address, nil
	}
	if hasControlChars(name) {
		return "", invalidf("display name contains a line break, control character or invalid UTF-8")
	}
	formatted := (&mail.Address{Name: name, Address: a.Address}).String()
	back, err := parseAddress("email", formatted)
	if err != nil || back.Name != name || back.Address != a.Address {
		return "", invalidf("display name cannot be represented in an email header")
	}
	return formatted, nil
}

// isDotAtom reports whether s is an RFC 5322 dot-atom: runs of atext
// separated by single dots.
func isDotAtom(s string) bool {
	if s == "" {
		return false
	}
	for _, atom := range strings.Split(s, ".") {
		if atom == "" {
			return false
		}
		for i := range len(atom) {
			c := atom[i]
			if !isAlnum(c) && !strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", rune(c)) {
				return false
			}
		}
	}
	return true
}

// isHostname reports whether s is a host name in lower-case ASCII: labels of
// 1 to 63 letters, digits and hyphens that do not start or end with a hyphen,
// separated by dots, at most 253 bytes in all, and with a last label that is
// not numeric (so that an IPv4 address is not taken for a name). With
// requireDot the name must have at least two labels.
func isHostname(s string, requireDot bool) bool {
	const maxNameLength, maxLabelLength = 253, 63
	if s == "" || len(s) > maxNameLength {
		return false
	}
	labels := strings.Split(s, ".")
	if requireDot && len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > maxLabelLength || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if c != '-' && !isAlnum(c) || c >= 'A' && c <= 'Z' {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// requireASCIIAddresses rejects addresses the SMTP sender cannot deliver to:
// it supports neither SMTPUTF8 nor internationalized domain names.
func (p *parsedMessage) requireASCIIAddresses() error {
	check := func(field string, addrs ...*mail.Address) error {
		for _, a := range addrs {
			if a == nil {
				continue
			}
			for i := range len(a.Address) {
				if a.Address[i] >= 0x80 {
					return invalidf("%s address has non-ASCII characters in its local part or domain, which the SMTP sender "+
						"does not support (no SMTPUTF8 or internationalized domain names); use the xn-- form of the domain", field)
				}
			}
		}
		return nil
	}
	if err := check("from", p.from); err != nil {
		return err
	}
	if err := check("to", p.to...); err != nil {
		return err
	}
	if err := check("cc", p.cc...); err != nil {
		return err
	}
	if err := check("bcc", p.bcc...); err != nil {
		return err
	}
	return check("reply-to", p.replyTo)
}

func parseAddresses(field string, in []string) ([]*mail.Address, error) {
	out := make([]*mail.Address, 0, len(in))
	for _, s := range in {
		a, err := parseAddress(field, s)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// maxFormattedAddressLength bounds an address as written to a header, display
// name included, so that it fits in a header line.
const maxFormattedAddressLength = 900

func parseAddress(field, s string) (*mail.Address, error) {
	// Control characters are rejected before parsing. RFC 5322 permits folding
	// white space (CRLF followed by a space) inside an address, and nothing
	// that the plugin sends needs it.
	if hasControlChars(s) {
		return nil, invalidf("%s address contains a line break or control character", field)
	}
	a, err := mail.ParseAddress(s)
	if err != nil {
		return nil, invalidf("invalid %s address", field)
	}
	// Defense in depth: the parsed parts are what is written to the wire.
	if hasControlChars(a.Address) || hasControlChars(a.Name) || strings.ContainsAny(a.Address, " <>") {
		return nil, invalidf("invalid %s address", field)
	}
	// An address is written on one line. Nothing legitimate comes close: an
	// address is at most 254 bytes and the limit leaves the rest for the name.
	if len(a.String()) > maxFormattedAddressLength {
		return nil, invalidf("%s address with its display name is longer than %d bytes", field, maxFormattedAddressLength)
	}
	return a, nil
}

// hasControlChars reports whether s contains CR, LF, NUL or any other ASCII or
// C1 control character, or one of the Unicode line and paragraph separators,
// or is not valid UTF-8.
func hasControlChars(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		switch {
		case r < 0x20, r == 0x7f:
			return true
		case r >= 0x80 && r <= 0x9f:
			return true
		case r == '\u2028', r == '\u2029':
			return true
		}
	}
	return false
}

// isHeaderName reports whether s is a valid RFC 5322 header field name:
// printable ASCII without space or colon.
func isHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == ':' {
			return false
		}
	}
	return true
}

func invalidf(format string, args ...any) error {
	return errors.NewC("email: "+fmt.Sprintf(format, args...), codes.InvalidArgument)
}
