package storage

import (
	"reflect"
	"sync"
	"testing"
)

type Fruit struct {
	ID   string
	Name string
}

func (f Fruit) PK() string {
	return f.ID
}

type CapitalCity struct {
	ID   string
	Name string
}

func (c CapitalCity) PK() string {
	return c.ID
}

type Vehicle struct {
	ID     string
	Wheels int
}

func (v Vehicle) PK() string {
	return v.ID
}

func (v Vehicle) Name() string {
	return "cars"
}

func TestName(t *testing.T) {
	tests := []struct {
		name  string
		model any
		want  string
	}{
		{name: "single word struct", model: Fruit{}, want: "fruits"},
		{name: "multi word struct", model: CapitalCity{}, want: "capital_cities"},
		{name: "manual override", model: Vehicle{}, want: "cars"},
		{name: "slice", model: []Fruit{}, want: "fruits"},
	}
	for i := range 3 {
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if got := Name(tt.model); got != tt.want {
					t.Errorf("Iter %d. Name() = %v, want %v", i, got, tt.want)
				}
			})
		}
	}
}

type hostileModel struct{ ID string }

func (h hostileModel) PK() string   { return h.ID }
func (h hostileModel) Name() string { return `x"; DROP TABLE users; --` }

// Name is used by every store, including ones that never build SQL, so it
// passes a Namer's value through untouched. Validation happens where the name
// becomes an identifier (see ValidateIdentifier and the SQL stores' InitModel).
func TestName_doesNotAlterNamer(t *testing.T) {
	if got := Name(hostileModel{}); got != `x"; DROP TABLE users; --` {
		t.Errorf("Name() = %q", got)
	}
	if err := ValidateIdentifier("model name", Name(hostileModel{})); err == nil {
		t.Error("hostile model name passed validation")
	}
}

func TestName_pointerAndSlice(t *testing.T) {
	if got := Name(&Fruit{}); got != "fruits" {
		t.Errorf("Name(&Fruit{}) = %q", got)
	}
	if got := Name([]CapitalCity{}); got != "capital_cities" {
		t.Errorf("Name([]CapitalCity{}) = %q", got)
	}
}

// Name caches derived names in package-level state and is called from every
// store operation. With an unsynchronized map, concurrent first calls for
// different types are a fatal "concurrent map writes" (not a recoverable
// panic), which is what this test would die with.
func TestName_concurrentFirstUse(t *testing.T) {
	const (
		rounds     = 20
		goroutines = 16
		typesEach  = 50
	)
	empty := reflect.TypeOf(struct{}{}) // Zero-sized, so the arrays cost nothing.
	for round := range rounds {
		start := make(chan struct{})
		var wg sync.WaitGroup
		for g := range goroutines {
			wg.Go(func() {
				<-start
				for i := range typesEach {
					// A distinct array type per (round, goroutine, i): never
					// seen before, so every call is a cache miss and a write.
					// Half the goroutines share types with a neighbour so that
					// the same key is also written concurrently.
					n := 1 + round*goroutines*typesEach + (g/2)*typesEach + i
					v := reflect.Zero(reflect.ArrayOf(n, empty)).Interface()
					if got := Name(v); got != "" {
						t.Errorf("Name(%T) = %q, want empty for an unnamed type", v, got)
						return
					}
					// Named types keep resolving correctly under contention.
					if got := Name(CapitalCity{}); got != "capital_cities" {
						t.Errorf("Name(CapitalCity{}) = %q", got)
						return
					}
					if got := Name(Vehicle{}); got != "cars" {
						t.Errorf("Name(Vehicle{}) = %q", got)
						return
					}
				}
			})
		}
		close(start)
		wg.Wait()
	}
}
