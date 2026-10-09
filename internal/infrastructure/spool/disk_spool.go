package spool

import (
    "crypto/rand"
    "encoding/hex"
    "os"
    "path/filepath"
    "time"
)

type DiskSpool struct{ Dir string }

func New(dir string) *DiskSpool { return &DiskSpool{Dir: dir} }

func (s *DiskSpool) Ensure() error { return os.MkdirAll(s.Dir, 0o750) }

func (s *DiskSpool) Enqueue(name string, data []byte) (string, error) {
    if err := s.Ensure(); err != nil { return "", err }
    // Use short random ID to avoid overly long filenames. Keep a timestamp prefix for ordering.
    var b [8]byte
    _, _ = rand.Read(b[:])
    short := hex.EncodeToString(b[:])
    fn := filepath.Join(s.Dir, time.Now().Format("20060102-150405")+"-"+short+".part")
    if err := os.WriteFile(fn, data, 0o640); err != nil { return "", err }
    return fn, nil
}

func (s *DiskSpool) List() ([]string, error) {
    if err := s.Ensure(); err != nil { return nil, err }
    entries, err := os.ReadDir(s.Dir)
    if err != nil { return nil, err }
    out := make([]string, 0, len(entries))
    for _, e := range entries {
        if e.IsDir() { continue }
        if filepath.Ext(e.Name()) != ".part" { continue }
        out = append(out, filepath.Join(s.Dir, e.Name()))
    }
    return out, nil
}

func (s *DiskSpool) Remove(path string) error { return os.Remove(path) }
