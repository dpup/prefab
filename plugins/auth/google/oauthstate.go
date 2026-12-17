package google

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/dpup/prefab/errors"
	"google.golang.org/grpc/codes"
)

const (
	stateExpiration = time.Minute * 5

	// stateKeyInfo is the HKDF context label that binds the derived key to this
	// one purpose. Changing it invalidates any state parameters in flight.
	stateKeyInfo = "prefab google oauth state v1"
)

// Wraps client state with extra information needed by the server side flow.
type oauthState struct {
	OriginalState string    `json:"s"`
	RequestUri    string    `json:"r"`
	TimeStamp     time.Time `json:"t"`
	Signature     string    `json:"sig"`
}

func (s *oauthState) Encode() string {
	b, _ := json.Marshal(s)
	return base64.StdEncoding.EncodeToString(b)
}

func (p *GooglePlugin) newOauthState(code string, redirectUri string) *oauthState {
	s := &oauthState{
		OriginalState: redirectUri,
		RequestUri:    code,
		TimeStamp:     time.Now(),
	}

	s.Signature = hex.EncodeToString(p.signState(s))

	return s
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

// signState returns the MAC over the encoded state. The caller must ensure
// s.Signature is empty.
func (p *GooglePlugin) signState(s *oauthState) []byte {
	h := hmac.New(sha256.New, p.stateKey())
	h.Write([]byte(s.Encode()))
	return h.Sum(nil)
}

func (p *GooglePlugin) parseState(s string) (*oauthState, error) {
	if s == "" {
		return nil, errors.NewC("google: state parameter is empty", codes.InvalidArgument)
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.NewC("google: invalid state parameter, not base64 encoded", codes.InvalidArgument)
	}
	var state oauthState
	err = json.Unmarshal(b, &state)
	if err != nil {
		return nil, errors.NewC("google: invalid state parameter, json decode failed", codes.InvalidArgument)
	}
	if state.TimeStamp.Add(stateExpiration).Before(time.Now()) {
		return nil, errors.NewC("google: state parameter has expired", codes.InvalidArgument)
	}

	actual, err := hex.DecodeString(state.Signature)
	if err != nil {
		return nil, errors.NewC("google: state parameter has invalid signature", codes.InvalidArgument)
	}
	state.Signature = ""

	if !hmac.Equal(actual, p.signState(&state)) {
		return nil, errors.NewC("google: state parameter has invalid signature", codes.InvalidArgument)
	}

	return &state, nil
}
