package export

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Source names Tracker as the origin of exported records.
const Source = "bastion-tracker"

const rotatedStamp = "20060102T150405.000000000Z"

// FileOptions configures a JSON Lines file destination.
type FileOptions struct {
	Path        string
	MaxBytes    int64         // rotate before the file would grow past this (100 MiB)
	MaxFiles    int           // rotated files kept; the oldest are deleted (10)
	RotateEvery time.Duration // also rotate a file this old (0 = by size only)
}

// File appends one JSON object per line to a file. A full file is renamed with the time of rotation, so a name is
// never reused and whatever ships the files can tell them apart.
type File struct {
	opts   FileOptions
	f      *os.File
	size   int64
	opened time.Time
	now    func() time.Time
}

type line struct {
	Type   string          `json:"record_type"`
	Time   string          `json:"time"`
	Source string          `json:"source"`
	Record json.RawMessage `json:"record"`
}

// NewFile opens the destination, failing at once if it cannot be written.
func NewFile(opts FileOptions) (*File, error) {
	if opts.Path == "" {
		return nil, errors.New("export file: no path")
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 100 << 20
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = 10
	}
	opts.Path = filepath.Clean(opts.Path)
	if err := os.MkdirAll(filepath.Dir(opts.Path), 0o700); err != nil {
		return nil, fmt.Errorf("export file: %w", err)
	}
	s := &File{opts: opts, now: time.Now}
	if err := s.open(); err != nil {
		return nil, err
	}
	return s, nil
}

// Name identifies the destination in logs and metrics.
func (s *File) Name() string { return "file" }

// Send appends the batch. A failed write is cut off again, so the file never ends in half a line.
func (s *File) Send(_ context.Context, batch []Record) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, r := range batch {
		if err := enc.Encode(line{r.Type, r.Time.UTC().Format(time.RFC3339Nano), Source, r.Data}); err != nil {
			return fmt.Errorf("%w: %v", ErrRejected, err)
		}
	}
	if err := s.reopenIfMoved(); err != nil {
		return err
	}
	if s.due() || (s.size > 0 && s.size+int64(buf.Len()) > s.opts.MaxBytes) {
		if err := s.rotate(); err != nil {
			return err
		}
	}
	if s.size == 0 {
		s.opened = s.now()
	}
	if _, err := s.f.Write(buf.Bytes()); err != nil {
		return errors.Join(err, s.f.Truncate(s.size))
	}
	s.size += int64(buf.Len())
	return nil
}

// Tick rotates a file that has reached its age while no records arrived.
func (s *File) Tick() error {
	if !s.due() {
		return nil
	}
	return s.rotate()
}

// Close closes the file.
func (s *File) Close() error {
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}

func (s *File) due() bool {
	return s.f != nil && s.opts.RotateEvery > 0 && s.size > 0 && s.now().Sub(s.opened) >= s.opts.RotateEvery
}

func (s *File) open() error {
	f, err := os.OpenFile(s.opts.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- path from operator config
	if err != nil {
		return fmt.Errorf("export file: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		return errors.Join(err, f.Close())
	}
	s.f, s.size, s.opened = f, info.Size(), s.now()
	return nil
}

// reopenIfMoved starts a new file when another program renamed or removed the current one.
func (s *File) reopenIfMoved() error {
	if s.f != nil {
		there, err := os.Stat(s.opts.Path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if held, herr := s.f.Stat(); err == nil && herr == nil && os.SameFile(there, held) {
			return nil
		}
		_ = s.Close()
	}
	return s.open()
}

// rotate renames the current file and starts another, then deletes the oldest beyond the limit.
func (s *File) rotate() error {
	if err := s.Close(); err != nil {
		return err
	}
	ext := filepath.Ext(s.opts.Path)
	stem := strings.TrimSuffix(s.opts.Path, ext)
	if err := os.Rename(s.opts.Path, stem+"-"+s.now().UTC().Format(rotatedStamp)+ext); err != nil {
		return errors.Join(err, s.open())
	}
	if err := s.open(); err != nil {
		return err
	}
	return s.prune(filepath.Base(stem), ext)
}

func (s *File) prune(stem, ext string) error {
	dir := filepath.Dir(s.opts.Path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	// Only names this destination gave out are ever deleted.
	rotated := regexp.MustCompile("^" + regexp.QuoteMeta(stem) + `-\d{8}T\d{6}\.\d{9}Z` + regexp.QuoteMeta(ext) + "$")
	var names []string
	for _, e := range entries {
		if rotated.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names) // oldest first
	for len(names) > s.opts.MaxFiles {
		if err := os.Remove(filepath.Join(dir, names[0])); err != nil {
			return err
		}
		names = names[1:]
	}
	return nil
}
