package storage

import (
	"reflect"
	"sync"

	"github.com/dpup/prefab/errors"
	pluralize "github.com/gertd/go-pluralize"
	"github.com/iancoleman/strcase"
)

var (
	// pluralizer is only read after construction (Plural does not modify the
	// client), so it is safe for concurrent use.
	pluralizer = pluralize.NewClient()

	// modelNames caches derived names by reflect.Type. Name is called on every
	// store operation, from any goroutine, so the cache must be safe for
	// concurrent use: a plain map here is a fatal "concurrent map writes".
	modelNames sync.Map // map[reflect.Type]string
)

// Model defines the interface for records which want to be persisted to a
// storage engine.
type Model interface {
	// PK returns the primary key that the record is stored under.
	PK() string
}

// Namer allows Models to override how the table-name is determined, for engines
// which require it.
type Namer interface {
	Name() string
}

// Name returns a pluralied version of the model's name, either derived from the
// struct or from the `Namer` interface. It is safe for concurrent use.
//
// Name does not validate what a Namer returns. Stores that use the name as an
// SQL identifier check it with ValidateModelTableName when the model is registered
// (see ModelInitializer).
func Name(m any) string {
	if n, ok := m.(Namer); ok {
		return n.Name()
	}
	t := reflect.TypeOf(m)
	if t.Kind() == reflect.Ptr || t.Kind() == reflect.Slice {
		t = t.Elem()
	}

	if n, ok := modelNames.Load(t); ok {
		return n.(string)
	}
	// Concurrent first calls may both compute the name; the result is the same
	// and LoadOrStore keeps one of them.
	n, _ := modelNames.LoadOrStore(t, pluralizer.Plural(strcase.ToSnake(t.Name())))
	return n.(string)
}

// ValidateReceiver returns an error if the model is nil or uninitialized.
func ValidateReceiver(model Model) error {
	if model == nil || (reflect.ValueOf(model).Kind() == reflect.Ptr && reflect.ValueOf(model).IsNil()) {
		return errors.Mark(ErrNilModel, 0)
	}
	return nil
}
