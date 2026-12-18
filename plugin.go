package prefab

import (
	"context"
	"errors"
	"fmt"
)

// The base plugin interface.
type Plugin interface {
	// Name of the plugin, used for querying and dependency resolution.
	Name() string
}

// Implemented if plugin depends on other plugins.
type DependentPlugin interface {
	// Deps returns the names for plugins which this plugin depends on.
	Deps() []string
}

// Implemented if plugin has optional dependencies, which should be initialized
// before the plugin, but are not required.
type OptionalDependentPlugin interface {
	// OptDeps returns the names for plugins which this plugin optionally depends on.
	OptDeps() []string
}

// Implemented if the plugin needs to be initialized outside construction.
type InitializablePlugin interface {
	// Init the plugin. Will be called in dependency order.
	Init(ctx context.Context, r *Registry) error
}

// Implemented if the plugin needs to check the assembled server before it
// starts serving.
type StartValidatorPlugin interface {
	// ValidateStart is called once, after every plugin has been initialized and
	// immediately before the server starts listening. Nothing can be registered
	// with the server after this point, so what the plugin sees (for example
	// Server.GRPCServiceInfo, via ServerFromContext) is final. Returning an
	// error aborts startup.
	ValidateStart(ctx context.Context) error
}

// Implemented if the plugin needs to be shutdown.
type ShutdownPlugin interface {
	// Shutdown the plugin.
	Shutdown(ctx context.Context) error
}

// Registry manages plugins and their dependencies.
type Registry struct {
	plugins   map[string]Plugin
	keys      []string
	initOrder []string // Track initialization order for proper shutdown
}

// Get a plugin.
func (r *Registry) Get(key string) Plugin {
	if p, ok := r.plugins[key]; ok {
		return p
	}
	return nil
}

// GetPlugin retrieves a plugin by type.
// Returns the typed plugin and a boolean indicating success.
//
// Example:
//
//	if store, ok := GetPlugin[*storage.StoragePlugin](r); ok {
//	    // use store
//	}
func GetPlugin[T Plugin](r *Registry) (T, bool) {
	var zero T
	if r.plugins == nil {
		return zero, false
	}

	for _, p := range r.plugins {
		if typed, ok := p.(T); ok {
			return typed, true
		}
	}

	return zero, false
}

// Register a plugin.
func (r *Registry) Register(plugin Plugin) {
	if r.plugins == nil {
		r.plugins = map[string]Plugin{}
	}
	n := plugin.Name()
	r.plugins[n] = plugin
	r.keys = append(r.keys, n)
}

// Init all plugins in the Registry. Plugins will be visited in dependency order.
func (r *Registry) Init(ctx context.Context) error {
	if r.plugins == nil {
		return nil
	}

	// Validate dependency graph first.
	if err := r.validate(); err != nil {
		return err
	}

	// Initialize plugins if graph is valid.
	initialized := make(map[string]bool)
	for _, key := range r.keys {
		if err := r.initPlugin(ctx, key, initialized); err != nil {
			return err
		}
	}

	return nil
}

// ValidateStart calls ValidateStart on every plugin that implements
// StartValidatorPlugin, in registration order. It is called by the server after
// Init and stops at the first error.
func (r *Registry) ValidateStart(ctx context.Context) error {
	for _, key := range r.keys {
		if p, ok := r.plugins[key].(StartValidatorPlugin); ok {
			if err := p.ValidateStart(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

// Shutdown any plugins that implement the shutdown interface.
// Plugins are shut down in reverse initialization order to ensure that
// dependencies are still available when a plugin shuts down. A plugin that
// fails does not stop the others from being shut down; the errors are
// returned joined (see errors.Join).
func (r *Registry) Shutdown(ctx context.Context) error {
	if r.plugins == nil {
		return nil
	}
	var errs []error

	// Iterate in reverse initialization order
	for i := len(r.initOrder) - 1; i >= 0; i-- {
		key := r.initOrder[i]
		if p, ok := r.plugins[key].(ShutdownPlugin); ok {
			if err := p.Shutdown(ctx); err != nil {
				errs = append(errs, err)
			}
		}
	}

	return errors.Join(errs...)
}

// validate checks the dependency graph of the registered plugins: every
// required dependency is registered and there are no cycles.
func (r *Registry) validate() error {
	visiting := make(map[string]bool)
	for _, key := range r.keys {
		if err := r.validateDeps(key, visiting, true); err != nil {
			return err
		}
	}
	return nil
}

// registeredDeps returns the plugins that the named plugin depends on
// directly and that are registered: its Deps, then its OptDeps, which is the
// order Init visits them in. An optional dependency that is not registered is
// left out.
func (r *Registry) registeredDeps(key string) []string {
	plugin, ok := r.plugins[key]
	if !ok {
		return nil
	}
	var names []string
	if d, ok := plugin.(DependentPlugin); ok {
		names = append(names, d.Deps()...)
	}
	if d, ok := plugin.(OptionalDependentPlugin); ok {
		names = append(names, d.OptDeps()...)
	}
	deps := names[:0:0]
	for _, name := range names {
		if _, registered := r.plugins[name]; registered {
			deps = append(deps, name)
		}
	}
	return deps
}

// Walks the plugin dependency graph and ensures that deps are registered and that
// there are no cycles.
func (r *Registry) validateDeps(key string, visiting map[string]bool, required bool) error {
	if visiting[key] {
		return fmt.Errorf("plugin: dependency cycle detected involving '%v'", key)
	}

	plugin, ok := r.plugins[key]
	if !ok {
		if !required {
			return nil
		}
		// TODO: Add call graph to error message.
		return fmt.Errorf("plugin: missing dependency, '%v' not registered", key)
	}

	if d, ok := plugin.(DependentPlugin); ok {
		visiting[key] = true
		for _, dep := range d.Deps() {
			if err := r.validateDeps(dep, visiting, true); err != nil {
				return err
			}
		}
		delete(visiting, key)
	}

	if d, ok := plugin.(OptionalDependentPlugin); ok {
		visiting[key] = true
		for _, dep := range d.OptDeps() {
			if err := r.validateDeps(dep, visiting, false); err != nil {
				return err
			}
		}
		delete(visiting, key)
	}

	return nil
}

// Ensures plugins are initialized in dependency order.
func (r *Registry) initPlugin(ctx context.Context, key string, initialized map[string]bool) error {
	if initialized[key] {
		return nil
	}

	plugin, ok := r.plugins[key]
	if !ok {
		return fmt.Errorf("plugin '%v' not registered", key)
	}

	// Initialize required dependencies first
	if d, ok := plugin.(DependentPlugin); ok {
		for _, dep := range d.Deps() {
			if err := r.initPlugin(ctx, dep, initialized); err != nil {
				return err
			}
		}
	}

	// Initialize optional dependencies if they are registered
	if d, ok := plugin.(OptionalDependentPlugin); ok {
		for _, dep := range d.OptDeps() {
			if _, exists := r.plugins[dep]; exists {
				if err := r.initPlugin(ctx, dep, initialized); err != nil {
					return err
				}
			}
		}
	}

	if p, ok := plugin.(InitializablePlugin); ok {
		if err := p.Init(ctx, r); err != nil {
			return fmt.Errorf("plugin: failed to initialize '%v': %w", key, err)
		}
	}

	initialized[key] = true
	r.initOrder = append(r.initOrder, key)
	return nil
}
