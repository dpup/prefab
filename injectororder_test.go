package prefab

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/dpup/prefab/serverutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// orderTestPlugin is a plugin that adds request config injectors. Each
// injector appends its label to a list kept in the context.
type orderTestPlugin struct {
	name    string
	deps    []string
	optDeps []string
	// labels of the injectors the plugin adds, in order.
	labels []string
	// extra options are applied between the first injector and the rest; used
	// to register another plugin from within this one.
	nested []ServerOption
}

func (p *orderTestPlugin) Name() string      { return p.name }
func (p *orderTestPlugin) Deps() []string    { return p.deps }
func (p *orderTestPlugin) OptDeps() []string { return p.optDeps }
func (p *orderTestPlugin) ServerOptions() []ServerOption {
	var opts []ServerOption
	for i, label := range p.labels {
		opts = append(opts, WithRequestConfig(orderInjector(label)))
		if i == 0 {
			opts = append(opts, p.nested...)
		}
	}
	return opts
}

type orderLabelsKey struct{}

func orderInjector(label string) ConfigInjector {
	return func(ctx context.Context) context.Context {
		seen, _ := ctx.Value(orderLabelsKey{}).([]string)
		return context.WithValue(ctx, orderLabelsKey{}, append(slices.Clone(seen), label))
	}
}

// plug returns a plugin with one injector per label. deps is a
// comma-separated list; a name ending in "?" is an optional dependency.
func plug(name, deps string, labels ...string) *orderTestPlugin {
	p := &orderTestPlugin{name: name, labels: labels}
	for dep := range strings.SplitSeq(deps, ",") {
		switch {
		case dep == "":
		case strings.HasSuffix(dep, "?"):
			p.optDeps = append(p.optDeps, strings.TrimSuffix(dep, "?"))
		default:
			p.deps = append(p.deps, dep)
		}
	}
	return p
}

// injectorOrder builds a server from the options and returns the order its
// request config injectors run in, as their labels. The builder's own cookie
// mode injector must come first and is not included.
func injectorOrder(t *testing.T, opts ...ServerOption) []string {
	t.Helper()
	b := newBuilder(append(opts, WithSecureCookies(false))...)
	b.build()
	require.NotEmpty(t, b.configInjectors)

	// The first injector is the builder's, and plugin injectors can rely on it.
	first := b.configInjectors[0](context.Background())
	assert.Nil(t, first.Value(orderLabelsKey{}), "the first injector is not one of the test's")
	// Whether cookies are Secure now follows the mode it recorded, not the
	// request: without a mode, a request that claims HTTPS gets Secure cookies.
	https := serverutil.WithAddress(context.Background(), "https://app.example.com")
	require.True(t, serverutil.SecureCookies(https))
	assert.False(t, serverutil.SecureCookies(b.configInjectors[0](https)), "the cookie mode injector runs first")

	ctx := injectConfigs(context.Background(), b.configInjectors)
	labels, _ := ctx.Value(orderLabelsKey{}).([]string)
	assert.Len(t, b.configInjectors, len(labels)+1, "every injector ran exactly once")
	return labels
}

func app(label string) ServerOption { return WithRequestConfig(orderInjector(label)) }

func TestConfigInjectorOrder(t *testing.T) {
	tests := []struct {
		name string
		opts []ServerOption
		want string
	}{
		{
			name: "dependency registered first: nothing moves",
			opts: []ServerOption{
				WithPlugin(plug("auth", "", "auth1", "auth2")),
				WithPlugin(plug("oauth", "auth", "oauth1")),
			},
			want: "auth1 auth2 oauth1",
		},
		{
			name: "dependent registered first: the dependency's injectors move ahead of it",
			opts: []ServerOption{
				WithPlugin(plug("oauth", "auth", "oauth1")),
				WithPlugin(plug("auth", "", "auth1", "auth2")),
			},
			want: "auth1 auth2 oauth1",
		},
		{
			name: "no dependencies between any of the plugins: registration order",
			opts: []ServerOption{
				WithPlugin(plug("b", "", "b1")),
				WithPlugin(plug("a", "", "a1")),
				WithPlugin(plug("c", "", "c1")),
			},
			want: "b1 a1 c1",
		},
		{
			name: "unrelated plugins between a dependent and its dependency stay put",
			opts: []ServerOption{
				WithPlugin(plug("x", "", "x1")),
				WithPlugin(plug("oauth", "auth", "oauth1")),
				WithPlugin(plug("y", "", "y1")),
				WithPlugin(plug("auth", "", "auth1")),
				WithPlugin(plug("z", "", "z1")),
			},
			want: "x1 auth1 oauth1 y1 z1",
		},
		{
			// Only the dependency moves, but it overtakes everything between
			// it and its dependent: here an application injector and a plugin
			// unrelated to both.
			name: "a moved dependency overtakes unrelated plugins and application injectors",
			opts: []ServerOption{
				WithPlugin(plug("d", "a", "d1")),
				app("app1"),
				WithPlugin(plug("u", "", "u1")),
				WithPlugin(plug("a", "", "a1")),
			},
			want: "a1 d1 app1 u1",
		},
		{
			// Options a plugin applies from its own ServerOptions are the
			// plugin's, including a bare WithRequestConfig placed between two
			// of its injectors and after a plugin it registers itself.
			name: "a dependent whose injectors are split around a nested registration",
			opts: []ServerOption{
				WithPlugin(&orderTestPlugin{
					name: "d", deps: []string{"a"}, labels: []string{"d1", "d2"},
					nested: []ServerOption{app("n1"), WithPlugin(plug("u", "", "u1"))},
				}),
				WithPlugin(plug("a", "u?", "a1")),
			},
			want: "u1 a1 d1 n1 d2",
		},
		{
			name: "a plugin with an empty name is treated as the application and not ordered",
			opts: []ServerOption{
				WithPlugin(plug("", "a", "anon1")),
				WithPlugin(plug("a", "", "a1")),
			},
			want: "anon1 a1",
		},
		{
			name: "transitive dependencies, registered in reverse",
			opts: []ServerOption{
				WithPlugin(plug("c", "b", "c1")),
				WithPlugin(plug("b", "a", "b1")),
				WithPlugin(plug("a", "", "a1")),
			},
			want: "a1 b1 c1",
		},
		{
			name: "a dependency reached only through a plugin with no injectors",
			opts: []ServerOption{
				WithPlugin(plug("c", "b", "c1")),
				WithPlugin(plug("b", "a")),
				WithPlugin(plug("a", "", "a1")),
			},
			want: "a1 c1",
		},
		{
			name: "diamond",
			opts: []ServerOption{
				WithPlugin(plug("top", "left,right", "top1")),
				WithPlugin(plug("left", "base", "left1")),
				WithPlugin(plug("right", "base", "right1")),
				WithPlugin(plug("base", "", "base1")),
			},
			want: "base1 left1 right1 top1",
		},
		{
			name: "optional dependency that is not registered",
			opts: []ServerOption{
				WithPlugin(plug("b", "", "b1")),
				WithPlugin(plug("auth", "storage?", "auth1")),
				WithPlugin(plug("a", "", "a1")),
			},
			want: "b1 auth1 a1",
		},
		{
			name: "optional dependency registered later",
			opts: []ServerOption{
				WithPlugin(plug("auth", "storage?", "auth1")),
				WithPlugin(plug("storage", "", "storage1")),
			},
			want: "storage1 auth1",
		},
		{
			name: "required and optional dependencies together",
			opts: []ServerOption{
				WithPlugin(plug("p", "req,opt?,missing?", "p1")),
				WithPlugin(plug("opt", "", "opt1")),
				WithPlugin(plug("req", "", "req1")),
			},
			want: "req1 opt1 p1",
		},
		{
			name: "application injectors are never moved when the order is already valid",
			opts: []ServerOption{
				app("app1"),
				WithPlugin(plug("auth", "", "auth1")),
				app("app2"),
				WithPlugin(plug("oauth", "auth", "oauth1")),
				app("app3"),
			},
			want: "app1 auth1 app2 oauth1 app3",
		},
		{
			name: "application injectors keep their place around a moved dependency",
			opts: []ServerOption{
				app("app1"),
				WithPlugin(plug("oauth", "auth", "oauth1", "oauth2")),
				app("app2"),
				WithPlugin(plug("auth", "", "auth1", "auth2")),
				app("app3"),
			},
			// app2 was registered after oauth and still runs after it, so it can
			// read what oauth put in the context.
			want: "app1 auth1 auth2 oauth1 oauth2 app2 app3",
		},
		{
			name: "only application injectors",
			opts: []ServerOption{app("app1"), app("app2")},
			want: "app1 app2",
		},
		{
			name: "a plugin replaced by a later registration of the same name: the last one's dependencies count",
			opts: []ServerOption{
				WithPlugin(plug("p", "", "p-old")),
				app("app1"),
				WithPlugin(plug("d", "", "d1")),
				WithPlugin(plug("p", "d", "p-new")),
			},
			want: "d1 p-old app1 p-new",
		},
		{
			name: "a dependency registered twice: all of its injectors come first",
			opts: []ServerOption{
				WithPlugin(plug("d", "", "d-first")),
				WithPlugin(plug("p", "d", "p1")),
				WithPlugin(plug("d", "", "d-second")),
			},
			want: "d-first d-second p1",
		},
		{
			name: "a plugin registered twice that nothing depends on stays put",
			opts: []ServerOption{
				WithPlugin(plug("p", "", "p-first")),
				app("app1"),
				WithPlugin(plug("p", "", "p-second")),
			},
			want: "p-first app1 p-second",
		},
		{
			name: "a plugin registered from another plugin's options owns its own injectors",
			opts: []ServerOption{
				WithPlugin(plug("q", "child", "q1")),
				WithPlugin(plug("r", "parent", "r1")),
				WithPlugin(&orderTestPlugin{
					name: "parent", labels: []string{"parent1", "parent2"},
					nested: []ServerOption{WithPlugin(plug("child", "", "child1"))},
				}),
			},
			// child1 belongs to child and parent2, added after child was
			// registered, still belongs to parent.
			want: "child1 q1 parent1 parent2 r1",
		},
		{
			name: "dependency cycle: registration order (the server will not start)",
			opts: []ServerOption{
				WithPlugin(plug("a", "b", "a1")),
				app("app1"),
				WithPlugin(plug("b", "a", "b1")),
			},
			want: "a1 app1 b1",
		},
		{
			name: "missing required dependency: registration order (the server will not start)",
			opts: []ServerOption{
				WithPlugin(plug("oauth", "auth", "oauth1")),
				WithPlugin(plug("z", "oauth", "z1")),
			},
			want: "oauth1 z1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, strings.Join(injectorOrder(t, tt.opts...), " "))
		})
	}
}

// The order does not depend on map iteration or anything else that varies
// between builds of the same server.
func TestConfigInjectorOrder_Deterministic(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		seen[strings.Join(injectorOrder(t,
			WithPlugin(plug("d", "a,b,c?", "d1")),
			app("app1"),
			WithPlugin(plug("c", "b", "c1")),
			WithPlugin(plug("b", "", "b1")),
			WithPlugin(plug("a", "c?", "a1")),
		), " ")] = true
	}
	assert.Equal(t, map[string]bool{"b1 c1 a1 d1 app1": true}, seen)
}

// Deps and OptDeps are read while the server is built.
func TestConfigInjectorOrder_DepsAreReadAtNew(t *testing.T) {
	p := &depsCountingPlugin{orderTestPlugin: plug("p", "", "p1")}
	New(WithPlugin(p))
	assert.Positive(t, p.depsCalls)
	assert.Positive(t, p.optDepsCalls)
}

type depsCountingPlugin struct {
	*orderTestPlugin
	depsCalls, optDepsCalls int
}

func (p *depsCountingPlugin) Deps() []string {
	p.depsCalls++
	return nil
}

func (p *depsCountingPlugin) OptDeps() []string {
	p.optDepsCalls++
	return nil
}

// An invalid dependency graph does not stop New, and is reported by Start.
func TestConfigInjectorOrder_InvalidGraphFailsAtStart(t *testing.T) {
	s := New(
		WithPlugin(plug("a", "b", "a1")),
		WithPlugin(plug("b", "a", "b1")),
	)
	err := s.Start()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dependency cycle")
}

// The same rule on generated plugin sets: whatever the registration order,
// the result is a permutation in which every plugin's injectors follow those
// of all its dependencies, application injectors keep their order, and an
// order that was already valid is returned unchanged.
func TestConfigInjectorOrder_Properties(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for round := range 300 {
		// Plugin i may depend on plugins with a smaller number, so there are
		// no cycles.
		n := 2 + rng.Intn(6)
		plugins := make([]*orderTestPlugin, n)
		for i := range plugins {
			p := &orderTestPlugin{name: fmt.Sprintf("p%d", i)}
			for j := range i {
				switch rng.Intn(4) {
				case 0:
					p.deps = append(p.deps, fmt.Sprintf("p%d", j))
				case 1:
					p.optDeps = append(p.optDeps, fmt.Sprintf("p%d", j))
				}
			}
			if rng.Intn(5) == 0 {
				p.optDeps = append(p.optDeps, "not-registered")
			}
			for k := range rng.Intn(3) {
				p.labels = append(p.labels, fmt.Sprintf("p%d/%d", i, k))
			}
			plugins[i] = p
		}

		r := &Registry{}
		var injectors []ConfigInjector
		var owners, labels []string
		apps := 0
		for _, i := range rng.Perm(n) {
			for rng.Intn(3) == 0 {
				label := fmt.Sprintf("app/%d", apps)
				apps++
				injectors = append(injectors, orderInjector(label))
				owners = append(owners, "")
				labels = append(labels, label)
			}
			for _, label := range plugins[i].labels {
				injectors = append(injectors, orderInjector(label))
				owners = append(owners, plugins[i].name)
				labels = append(labels, label)
			}
			r.Register(plugins[i])
		}

		run := func(list []ConfigInjector) []string {
			got, _ := injectConfigs(context.Background(), list).Value(orderLabelsKey{}).([]string)
			return got
		}
		got := run(orderConfigInjectors(injectors, owners, r))
		desc := fmt.Sprintf("round %d: registered %v, got %v", round, labels, got)

		// A permutation.
		require.ElementsMatch(t, labels, got, desc)

		// Dependencies first, transitively.
		position := map[string]int{}
		for i, label := range got {
			position[label] = i
		}
		var closure func(name string, into map[string]bool)
		closure = func(name string, into map[string]bool) {
			for _, dep := range r.registeredDeps(name) {
				if !into[dep] {
					into[dep] = true
					closure(dep, into)
				}
			}
		}
		for _, p := range plugins {
			deps := map[string]bool{}
			closure(p.name, deps)
			for dep := range deps {
				for _, mine := range p.labels {
					for _, theirs := range r.Get(dep).(*orderTestPlugin).labels {
						require.Less(t, position[theirs], position[mine], "%s: %s must run before %s", desc, theirs, mine)
					}
				}
			}
		}

		// Application injectors, and each plugin's own, keep their order.
		sameOwnerInOrder := func(prefix string) {
			var before, after []string
			for _, l := range labels {
				if strings.HasPrefix(l, prefix) {
					before = append(before, l)
				}
			}
			for _, l := range got {
				if strings.HasPrefix(l, prefix) {
					after = append(after, l)
				}
			}
			require.Equal(t, before, after, desc)
		}
		sameOwnerInOrder("app/")
		for _, p := range plugins {
			sameOwnerInOrder(p.name + "/")
		}

		// Ordering what is already ordered changes nothing. The owners have to
		// be permuted the same way first.
		ownerOf := map[string]string{}
		for i, label := range labels {
			ownerOf[label] = owners[i]
		}
		var again []ConfigInjector
		var againOwners []string
		for _, label := range got {
			again = append(again, orderInjector(label))
			againOwners = append(againOwners, ownerOf[label])
		}
		require.Equal(t, got, run(orderConfigInjectors(again, againOwners, r)), desc)
	}
}

// The registry's own order: orderConfigInjectors visits dependencies the way
// Init does, so a plugin's injectors run in the order the plugins are
// initialized in when nothing else constrains them.
func TestConfigInjectorOrder_MatchesInitOrder(t *testing.T) {
	r := &Registry{}
	var injectors []ConfigInjector
	var owners []string
	for _, p := range []*orderTestPlugin{
		plug("top", "left,right", "top"),
		plug("left", "base", "left"),
		plug("right", "base,extra?", "right"),
		plug("extra", "", "extra"),
		plug("base", "", "base"),
	} {
		r.Register(p)
		injectors = append(injectors, orderInjector(p.name))
		owners = append(owners, p.name)
	}
	require.NoError(t, r.Init(context.Background()))

	ctx := injectConfigs(context.Background(), orderConfigInjectors(injectors, owners, r))
	assert.Equal(t, r.initOrder, ctx.Value(orderLabelsKey{}))
}
