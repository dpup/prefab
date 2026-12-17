// Package pwdauth provides an authentication service plugin that allows users
// to authenticate via a email and password.
package pwdauth

import (
	"context"
	"crypto/rand"
	"sync"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/eventbus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

/*
Possible additional features:
- Facilitate updating a user's password
- Password policy enforcement
- Forgotton password flow
- Password storage separate from user storage
*/

const (
	PluginName   = "auth_pwdauth"
	ProviderName = "password"
)

// PwdAuthOption allows configuration of the PwdAuthPlugin.
type PwdAuthOption func(*PwdAuthPlugin)

// WithHasher overrides the default hasher used by the PwdAuthPlugin.
func WithHasher(h Hasher) PwdAuthOption {
	return func(p *PwdAuthPlugin) {
		p.hasher = h
	}
}

// WithAccountFinder tells the pwdauth plugin how to find user accounts.
func WithAccountFinder(f AccountFinder) PwdAuthOption {
	return func(p *PwdAuthPlugin) {
		p.accountFinder = f
	}
}

// Plugin for handling password based authentication.
func Plugin(opts ...PwdAuthOption) *PwdAuthPlugin {
	p := &PwdAuthPlugin{
		hasher: DefaultHasher,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

type PwdAuthPlugin struct {
	hasher        Hasher
	accountFinder AccountFinder

	// Hash compared against when no account matches, so that an unknown email
	// costs the same as a wrong password. Generated on first use.
	dummyHash     []byte
	dummyHashOnce sync.Once
}

// From prefab.Plugin.
func (p *PwdAuthPlugin) Name() string {
	return PluginName
}

// From prefab.DependentPlugin.
func (p *PwdAuthPlugin) Deps() []string {
	return []string{auth.PluginName}
}

// From prefab.InitializablePlugin.
func (p *PwdAuthPlugin) Init(ctx context.Context, r *prefab.Registry) error {
	if p.accountFinder == nil {
		return errors.NewC("pwdauth: plugin requires an account finder", codes.FailedPrecondition)
	}
	ap := r.Get(auth.PluginName).(*auth.AuthPlugin)
	ap.AddLoginHandler(ProviderName, p.handleLogin)
	return nil
}

func (p *PwdAuthPlugin) handleLogin(ctx context.Context, req *auth.LoginRequest) (*auth.LoginResponse, error) {
	if req.Provider != ProviderName {
		return nil, errors.NewC("pwdauth login handler called for wrong provider", codes.InvalidArgument)
	}
	if req.Creds["email"] == "" || req.Creds["password"] == "" {
		return nil, errors.NewC("missing credentials, pwdauth login requires an `email` and `password`", codes.InvalidArgument)
	}

	password := []byte(req.Creds["password"])

	a, err := p.accountFinder.FindAccount(ctx, req.Creds["email"])
	if status.Code(err) == codes.NotFound {
		// Do the same work as for a wrong password. Returning early would let
		// response times reveal which emails have accounts.
		p.compareWithDummy(password)
		return nil, errors.NewC("invalid email or password", codes.Unauthenticated)
	} else if err != nil {
		return nil, err
	}

	err = p.hasher.Compare(a.HashedPassword, password)
	if err != nil {
		return nil, errors.NewC("invalid email or password", codes.Unauthenticated)
	}

	p.maybeRehash(ctx, a, password)

	id := identityFromAccount(a)

	idt, err := auth.IdentityToken(ctx, id)
	if err != nil {
		return nil, err
	}

	if bus := eventbus.FromContext(ctx); bus != nil {
		bus.Publish(auth.LoginEvent, auth.NewAuthEvent(id))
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

// compareWithDummy runs a password comparison against a throwaway hash. The
// result is always a mismatch; only the time taken matters.
//
// This makes an unknown email cost the same as a wrong password for an account
// hashed with the configured hasher's current parameters. Accounts still on a
// different algorithm or cost (for example bcrypt hashes not yet migrated)
// take a different amount of time, so it narrows the timing signal rather than
// removing it.
func (p *PwdAuthPlugin) compareWithDummy(password []byte) {
	p.dummyHashOnce.Do(func() {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return
		}
		if h, err := p.hasher.Generate(secret); err == nil {
			p.dummyHash = h
		}
	})
	if p.dummyHash != nil {
		_ = p.hasher.Compare(p.dummyHash, password)
	}
}

// maybeRehash replaces an outdated password hash after a successful login. It
// needs both a Hasher that implements Rehasher and an AccountFinder that
// implements PasswordUpdater; otherwise it does nothing. Failures are logged
// and never fail the login: the existing hash still verifies.
func (p *PwdAuthPlugin) maybeRehash(ctx context.Context, a *Account, password []byte) {
	rehasher, ok := p.hasher.(Rehasher)
	if !ok || !rehasher.NeedsRehash(a.HashedPassword) {
		return
	}
	// A bcrypt match does not always mean this is the password the user set.
	// Leave such accounts on their existing hash rather than pin a variant.
	if bcryptAmbiguous(a.HashedPassword, password) {
		return
	}
	updater, ok := p.accountFinder.(PasswordUpdater)
	if !ok {
		return
	}
	hashed, err := p.hasher.Generate(password)
	if err != nil {
		logging.Errorw(ctx, "pwdauth: failed to rehash password", "error", err)
		return
	}
	if err := updater.UpdatePasswordHash(ctx, a.ID, a.HashedPassword, hashed); err != nil {
		logging.Errorw(ctx, "pwdauth: failed to store rehashed password", "error", err)
		return
	}
	logging.Info(ctx, "pwdauth: upgraded password hash")
}
