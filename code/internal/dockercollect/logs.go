package dockercollect

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"nir.local/forensics/internal/model"
)

type fileID struct{ device, inode uint64 }
type pinnedLog struct {
	file *os.File
	info os.FileInfo
	name string
}
type logSet struct {
	files []pinnedLog
	seen  map[fileID]bool
}

func identity(info os.FileInfo) fileID {
	stat := info.Sys().(*syscall.Stat_t)
	return fileID{stat.Dev, stat.Ino}
}

func logNames(path string) ([]string, error) { return listLogNames(path, numberedRotation) }

func numberedRotation(base, name string) bool {
	suffix, ok := strings.CutPrefix(name, base+".")
	return ok && rotation.MatchString(suffix)
}

type logRotation func(string, string) bool

func listLogNames(path string, rotated logRotation) ([]string, error) {
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	base := filepath.Base(path)
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if name == base || rotated(base, name) {
			names = append(names, name)
		}
	}
	return names, nil
}

func openLog(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("журнал не является обычным файлом")
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// Все дескрипторы остаются открытыми до завершения обеих попыток.
// Пока файл открыт, переименование не меняет его идентификатор.
func (set *logSet) pin(ctx context.Context, path string, obs *model.Consistency, rotated logRotation) (map[string]os.FileInfo, bool, error) {
	names, err := listLogNames(path, rotated)
	if err != nil {
		return nil, false, err
	}
	snapshot := map[string]os.FileInfo{}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		file, err := openLog(filepath.Join(filepath.Dir(path), name))
		if errors.Is(err, os.ErrNotExist) {
			obs.Changes["vanished_before_open"]++
			continue
		}
		if err != nil {
			return nil, false, err
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			return nil, false, err
		}
		snapshot[name] = info
		key := identity(info)
		if set.seen[key] {
			file.Close()
			continue
		}
		set.seen[key] = true
		member := name
		if obs.Retries > 0 {
			member = "retry/" + name
		}
		set.files = append(set.files, pinnedLog{file, info, member})
	}
	return snapshot, len(snapshot) != len(names) || snapshot[filepath.Base(path)] == nil, nil
}

func changedLogs(path string, before map[string]os.FileInfo, obs *model.Consistency, rotated logRotation) (bool, error) {
	names, err := listLogNames(path, rotated)
	if err != nil {
		return false, err
	}
	changed := len(names) != len(before)
	for _, name := range names {
		info, err := os.Lstat(filepath.Join(filepath.Dir(path), name))
		if errors.Is(err, os.ErrNotExist) {
			changed = true
			continue
		}
		if err != nil {
			return false, err
		}
		old, ok := before[name]
		if !ok || !os.SameFile(info, old) {
			changed = true
			continue
		}
		if info.Size() > old.Size() {
			obs.Changes["grew"]++
		} else if info.Size() < old.Size() || !info.ModTime().Equal(old.ModTime()) {
			obs.Changes["modified"]++
			obs.Status = "incomplete"
		}
	}
	return changed, nil
}

func archiveLogs(ctx context.Context, path string, w io.Writer, obs *model.Consistency) error {
	return archiveLogSet(ctx, path, w, obs, numberedRotation)
}
func archiveLogSet(ctx context.Context, path string, w io.Writer, obs *model.Consistency, rotated logRotation) error {
	set := logSet{seen: map[fileID]bool{}}
	defer func() {
		for _, item := range set.files {
			item.file.Close()
		}
	}()
	archive := tar.NewWriter(w)
	for attempt := 0; attempt <= 1; attempt++ {
		obs.Retries = attempt
		first := len(set.files)
		snapshot, unstable, err := set.pin(ctx, path, obs, rotated)
		if err != nil {
			return err
		}
		for _, item := range set.files[first:] {
			if err := ctx.Err(); err != nil {
				return err
			}
			header := tar.Header{Name: item.name, Mode: 0600, Size: item.info.Size(), ModTime: item.info.ModTime()}
			if err := archive.WriteHeader(&header); err != nil {
				return err
			}
			if _, err := io.CopyN(archive, item.file, header.Size); err != nil {
				return err
			}
		}
		changed, err := changedLogs(path, snapshot, obs, rotated)
		if err != nil {
			return err
		}
		if !changed && !unstable {
			break
		}
		obs.Changes["rotation_or_missing"]++
		if attempt == 1 || unstable {
			obs.Status = "incomplete"
		}
	}
	if len(set.files) == 0 {
		return fmt.Errorf("нет файлов журнала: %w", os.ErrNotExist)
	}
	return archive.Close()
}
