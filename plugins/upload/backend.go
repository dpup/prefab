package upload

import (
	"os"
	"path/filepath"

	"github.com/dpup/prefab/errors"
	"google.golang.org/grpc/codes"
)

// Backend is an interface for storing and retrieving files.
type Backend interface {
	// Save saves the file to the backend.
	Save(path string, data []byte) error

	// Get retrieves the file from the backend.
	Get(path string) ([]byte, error)
}

// MemBackend is a Backend that stores files in memory. Intended for testing
// and development. Not threadsafe.
type MemBackend struct {
	files map[string][]byte
}

// NewMemBackend returns a new MemBackend.
func NewMemBackend() Backend {
	return &MemBackend{
		files: make(map[string][]byte),
	}
}

func (b *MemBackend) Save(path string, data []byte) error {
	b.files[path] = data
	return nil
}

func (b *MemBackend) Get(path string) ([]byte, error) {
	data, ok := b.files[path]
	if !ok {
		return nil, errors.NewC("file not found", codes.NotFound)
	}
	return data, nil
}

// FSBackend is a Backend that stores files on the filesystem.
type FSBackend struct {
	rootDir string
}

// NewFSBackend returns a new FSBackend.
func NewFSBackend(rootDir string) Backend {
	return &FSBackend{rootDir: rootDir}
}

// cleanPath returns the lexically cleaned form of path, refusing any path that
// is not local to the root. This is deliberately independent of the checks in
// the HTTP handlers: the backend must be safe whatever its caller passes.
func (b *FSBackend) cleanPath(path string) (string, error) {
	// IsLocal rejects empty and absolute paths, and any path that escapes its
	// starting directory via "..", after lexical cleaning.
	cleaned := filepath.Clean(path)
	if !filepath.IsLocal(path) || cleaned == "." {
		return "", errors.NewC("upload: invalid file path", codes.InvalidArgument)
	}
	return cleaned, nil
}

// Save writes data to path, relative to the backend's root directory.
//
// All file operations go through an os.Root, so the operating system itself
// refuses to resolve anything outside the root directory. That covers what a
// lexical check cannot: symbolic links inside the root that point elsewhere.
func (b *FSBackend) Save(path string, data []byte) error {
	path, err := b.cleanPath(path)
	if err != nil {
		return err
	}

	// Ensure the root exists, then confine everything else to it.
	if err := os.MkdirAll(b.rootDir, 0755); err != nil {
		return errors.WrapPrefix(err, "upload: failed to create root directory", 0)
	}
	root, err := os.OpenRoot(b.rootDir)
	if err != nil {
		return errors.WrapPrefix(err, "upload: failed to open root directory", 0)
	}
	defer root.Close()

	if dir := filepath.Dir(path); dir != "." {
		if err := root.MkdirAll(dir, 0755); err != nil {
			return errors.WrapPrefix(err, "upload: failed to create directory", 0)
		}
	}
	if err := root.WriteFile(path, data, 0600); err != nil {
		return errors.WrapPrefix(err, "upload: failed to write file", 0)
	}
	return nil
}

// Get reads the file at path, relative to the backend's root directory. Like
// Save, it cannot be made to read outside the root.
func (b *FSBackend) Get(path string) ([]byte, error) {
	path, err := b.cleanPath(path)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(b.rootDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.NewC("upload: file not found", codes.NotFound)
		}
		return nil, errors.WrapPrefix(err, "upload: failed to open root directory", 0)
	}
	defer root.Close()

	data, err := root.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.NewC("upload: file not found", codes.NotFound)
		}
		return nil, errors.WrapPrefix(err, "upload: failed to read file", 0)
	}
	return data, nil
}
