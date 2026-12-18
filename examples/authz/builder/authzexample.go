// An example of how to use the Authz plugin with the common builder pattern.
//
// $ go run examples/authz/main.go -example=common-builder
//
// At time of writing there is no web UI to exercise the endpoints, so you'll
// need to use CURL (or equivalent). Use the following commands to try things
// out:
//
// Get an access token for a specific user using email/password:
//
//	curl 'http://localhost:8000/api/auth/login?provider=password&creds%5Bemail%5D=logan@xmen.net&creds%5Bpassword%5D=password&issue_token=true'
//
// Save the token in an environment variable:
//
//	export AT='...'
//
// List documents:
//
//	curl -H "Authorization: bearer $AT" http://localhost:8000/api/xmen/docs
//
// View a document:
//
//	curl -H "Authorization: bearer $AT" http://localhost:8000/api/xmen/docs/3
//
// Save a document:
//
//	curl -X PUT -d '{"title": "new title", "body": "new body"}' -H"Authorization: bearer $AT" -H"X-CSRF-Protection: 1" http://localhost:8000/api/xmen/docs/3
package commonbuilder

import (
	"context"
	"fmt"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/auth/pwdauth"
	"github.com/dpup/prefab/plugins/auth/pwdauth/pwdauthtest"
	"github.com/dpup/prefab/plugins/authz"
	"github.com/dpup/prefab/plugins/authz/authztest"
	"google.golang.org/grpc/codes"
)

// Document implements the OwnedObject interface
type document struct {
	id     string
	author string
	title  string
	body   string
}

// AuthzType implements the AuthzObject interface
func (d document) AuthzType() string {
	return "document"
}

// OwnerID implements the OwnedObject interface
func (d document) OwnerID() string {
	return d.author
}

// Org implements the AuthzObject interface
type org struct {
	name string
}

// AuthzType returns the object type
func (o org) AuthzType() string {
	return "org"
}

// ScopeID implements the ScopedObject interface
func (o org) ScopeID() string {
	return o.name
}

// Run starts the builder example server
func Run() {
	// Define custom actions
	docList := authz.Action("documents.list")
	docView := authz.Action("documents.view")
	docViewMeta := authz.Action("documents.view_meta")
	docWrite := authz.Action("documents.write")

	// Create the authz plugin using the CRUD builder pattern with custom actions
	builder := authz.NewBuilder()

	// Define our hierarchy. Admins inherit from editors who inherit from viewers.
	builder.WithRoleHierarchy(authz.RoleAdmin, authz.RoleEditor, authz.RoleViewer)
	builder.WithRoleHierarchy(authz.RoleOwner, authz.RoleEditor)

	// Map our domain-specific actions to roles.
	builder.WithPolicy(authz.Allow, authz.RoleViewer, docList)
	builder.WithPolicy(authz.Allow, authz.RoleViewer, docView)
	builder.WithPolicy(authz.Allow, authz.RoleViewer, docViewMeta)

	// An editor can write all documents. Admins can act as editors on all docs,
	// while owner will only act as editor on their own docs.
	builder.WithPolicy(authz.Allow, authz.RoleEditor, docWrite)

	// Define our object fetchers using the new pattern-based approach
	// OLD PATTERN (commented for comparison):
	//   builder.WithObjectFetcherFn("org", fetchOrg)
	//   builder.WithObjectFetcherFn("document", fetchDocument)
	//
	// NEW PATTERN: Type-safe map fetchers
	builder.WithObjectFetcher("org", authz.AsObjectFetcher(authz.MapFetcher(staticOrgs)))
	builder.WithObjectFetcher("document", authz.AsObjectFetcher(authz.MapFetcher(staticDocuments)))

	// Define role describer for org using the old pattern (for reference)
	builder.WithRoleDescriberFn("org", func(ctx context.Context, identity auth.Identity, object any, scope authz.Scope) ([]authz.Role, error) {
		if object.(org).name == "xmen" {
			return rolesForIdentity(identity), nil
		}
		return []authz.Role{}, nil
	})

	// Define a role describer for the document using the Compose pattern.
	builder.WithRoleDescriber("document", authz.Compose(
		// Ownership role - automatically grants owner if user owns the document
		authz.OwnershipRole(authz.RoleOwner, func(d document) string {
			return d.OwnerID()
		}),

		// Base roles from identity - every authenticated user gets their base role
		authz.StaticRoles(func(_ context.Context, identity auth.Identity, _ document, _ authz.Scope) []authz.Role {
			// Only grant roles if in the right scope (xmen org)
			// Note: Compose automatically validates ScopedObject, but document
			// doesn't implement it, so we check manually here
			return rolesForIdentity(identity)
		}),
	))

	s := prefab.New(
		// Example only: sign with random keys that last as long as this process.
		// A real server sets auth.signingKey (PF__AUTH__SIGNING_KEY) and the
		// other signing keys instead, and refuses to start without them.
		prefab.WithEphemeralSigningKeys(),
		prefab.WithPlugin(auth.Plugin()),
		prefab.WithPlugin(pwdauth.Plugin(
			pwdauth.WithAccountFinder(accountStore{}),
			pwdauth.WithHasher(pwdauthtest.PlaintextHasher{}),
		)),

		// Add our authz plugin
		prefab.WithPlugin(builder.Build()),
	)

	// Register the GRPC service
	s.RegisterService(
		&authztest.AuthzTestService_ServiceDesc,
		authztest.RegisterAuthzTestServiceHandler,
		&testServer{},
	)

	// Start the server
	if err := s.Start(); err != nil {
		fmt.Println(err)
	}
}

func rolesForIdentity(identity auth.Identity) []authz.Role {
	roles := []authz.Role{authz.RoleUser}

	// Admin role for specific users
	if identity.Email == "logan@xmen.net" {
		roles = append(roles, authz.RoleAdmin)
	}

	// Editor role for specific users
	if identity.Email == "jean@xmen.net" {
		roles = append(roles, authz.RoleEditor)
	}

	// Viewer role for specific users
	if identity.Email == "scott@xmen.net" ||
		identity.Email == "ororo@xmen.net" ||
		identity.Email == "kurt@xmen.net" {
		roles = append(roles, authz.RoleViewer)
	}

	return roles
}

// Basic implementation of the test server
type testServer struct {
	authztest.UnimplementedAuthzTestServiceServer
}

func (t *testServer) ListDocuments(ctx context.Context, in *authztest.ListDocumentsRequest) (*authztest.ListDocumentsResponse, error) {
	return &authztest.ListDocumentsResponse{DocumentIds: []string{"1", "2", "3"}}, nil
}

func (t *testServer) GetDocument(ctx context.Context, in *authztest.GetDocumentRequest) (*authztest.GetDocumentResponse, error) {
	doc := staticDocuments[in.DocumentId]
	return &authztest.GetDocumentResponse{
		Id:    doc.id,
		Title: doc.title,
		Body:  doc.body,
	}, nil
}

func (t *testServer) SaveDocument(ctx context.Context, in *authztest.SaveDocumentRequest) (*authztest.SaveDocumentResponse, error) {
	doc := staticDocuments[in.DocumentId]
	doc.title = in.Title
	doc.body = in.Body
	return &authztest.SaveDocumentResponse{
		Id:    doc.id,
		Title: doc.title,
		Body:  doc.body,
	}, nil
}

// Account store implementation
type accountStore struct{}

func (a accountStore) FindAccount(ctx context.Context, email string) (*pwdauth.Account, error) {
	for _, acc := range staticAccounts {
		if acc.Email == email {
			return acc, nil
		}
	}
	return nil, errors.Codef(codes.NotFound, "account not found")
}

// Static data
var staticOrgs = map[string]org{
	"xmen": {name: "xmen"},
}

var staticDocuments = map[string]document{
	"1": {id: "1", author: "3", title: "The Phoenix Saga", body: "A long time ago..."},
	"2": {id: "2", author: "3", title: "The Dark Phoenix Saga", body: "A long time ago..."},
	"3": {id: "3", author: "2", title: "Days of Future Past", body: "A long time ago..."},
}

var staticAccounts = []*pwdauth.Account{
	{
		ID:             "1",
		Email:          "logan@xmen.net",
		Name:           "Logan",
		EmailVerified:  true,
		HashedPassword: []byte("password"),
	},
	{
		ID:             "2",
		Email:          "scott@xmen.net",
		Name:           "Scott Summers",
		EmailVerified:  true,
		HashedPassword: []byte("password"),
	},
	{
		ID:             "3",
		Email:          "jean@xmen.net",
		Name:           "Jean Grey",
		EmailVerified:  true,
		HashedPassword: []byte("password"),
	},
	{
		ID:             "4",
		Email:          "ororo@xmen.net",
		Name:           "Ororo Munroe",
		EmailVerified:  true,
		HashedPassword: []byte("password"),
	},
	{
		ID:             "5",
		Email:          "kurt@xmen.net",
		Name:           "Kurt Wagner",
		EmailVerified:  true,
		HashedPassword: []byte("password"),
	},
}
