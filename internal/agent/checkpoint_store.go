package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudwego/eino/adk"
)

// maxCheckpointBytes bounds a single serialized checkpoint. Eino checkpoints
// carry the lead's pending runner state (channels, messages, interrupt map);
// a transcript that large means compaction failed upstream, so refuse it with
// a clear error instead of silently writing a multi-megabyte blob that resume
// would then have to re-read every turn. 32 MiB is far above any healthy run.
const maxCheckpointBytes = 32 << 20

// fileCheckPointStore is a file-backed adk.CheckPointStore. One file per
// checkpoint ID under dir; writes are atomic (temp + rename) so a crash mid-save
// never leaves a torn checkpoint that resume would fail to decode. It satisfies
// adk.CheckPointStore (Get/Set) and adk.CheckPointDeleter (Delete) so the
// TurnLoop can clean the checkpoint on a clean finish.
type fileCheckPointStore struct {
	dir string
}

var (
	_ adk.CheckPointStore   = (*fileCheckPointStore)(nil)
	_ adk.CheckPointDeleter = (*fileCheckPointStore)(nil)
)

// newFileCheckPointStore returns a store rooted at dir, creating it if needed.
func newFileCheckPointStore(dir string) (*fileCheckPointStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("checkpoint store: dir is required")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("checkpoint store: %w", err)
	}
	return &fileCheckPointStore{dir: dir}, nil
}

// sanitizeKey maps a checkpoint ID to a single, safe filename. The ID is the
// run name (already a validated single path segment), but the store never
// trusts that: a key with a separator or traversal is rejected rather than
// allowed to escape dir.
func (s *fileCheckPointStore) path(key string) (string, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return "", fmt.Errorf("checkpoint store: empty checkpoint id")
	}
	if key != filepath.Base(key) || key == "." || key == ".." || strings.ContainsAny(key, `/\`) {
		return "", fmt.Errorf("checkpoint store: unsafe checkpoint id %q", key)
	}
	return filepath.Join(s.dir, key+".ckpt"), nil
}

func (s *fileCheckPointStore) Get(_ context.Context, key string) ([]byte, bool, error) {
	path, err := s.path(key)
	if err != nil {
		return nil, false, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("checkpoint store read: %w", err)
	}
	return data, true, nil
}

func (s *fileCheckPointStore) Set(_ context.Context, key string, data []byte) error {
	path, err := s.path(key)
	if err != nil {
		return err
	}
	if len(data) > maxCheckpointBytes {
		return fmt.Errorf("checkpoint store: checkpoint %q is %d bytes, over the %d-byte limit", key, len(data), maxCheckpointBytes)
	}
	// Atomic write: a torn checkpoint file would fail gob decode on resume and
	// lose the whole run. Never log data — it is opaque gob and may quote
	// hostile target content.
	tmp, err := os.CreateTemp(s.dir, "."+key+".*.tmp")
	if err != nil {
		return fmt.Errorf("checkpoint store write: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("checkpoint store write: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("checkpoint store write: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("checkpoint store rename: %w", err)
	}
	return nil
}

func (s *fileCheckPointStore) Delete(_ context.Context, key string) error {
	path, err := s.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("checkpoint store delete: %w", err)
	}
	return nil
}
