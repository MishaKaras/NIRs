package integrity

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const MaxLineBytes = 1 << 20

func OpenSession(pathname string) (*os.Root, error) {
	info, err := os.Lstat(pathname)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, fmt.Errorf("каталог сессии должен быть обычным каталогом с правами 0700")
	}
	return os.OpenRoot(pathname)
}
func SafeRelative(name string) bool {
	return name != "" && name != "." && path.Clean(name) == name && !path.IsAbs(name) && name != ".." && !strings.HasPrefix(name, "../") && !strings.ContainsAny(name, "\\\x00\r\n")
}
func Regular(root *os.Root, name string, flags int) (*os.File, error) {
	if !SafeRelative(name) {
		return nil, fmt.Errorf("путь выходит за пределы сессии")
	}
	parts := strings.Split(name, "/")
	for i := range parts {
		info, err := root.Lstat(strings.Join(parts[:i+1], "/"))
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("символические ссылки в хранилище запрещены")
		}
		if i < len(parts)-1 && !info.IsDir() {
			return nil, fmt.Errorf("неверный компонент пути")
		}
	}
	file, err := root.OpenFile(name, flags|noFollowFlags(), 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		file.Close()
		return nil, fmt.Errorf("файл должен быть обычным, с правами 0600")
	}
	return file, nil
}

// ReadLine ограничивает память и отличает завершённую JSONL-строку от оборванной.
func ReadLine(reader *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(line)+len(fragment) > MaxLineBytes+1 {
			return nil, fmt.Errorf("строка манифеста слишком велика")
		}
		line = append(line, fragment...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF && len(line) > 0 {
			return nil, fmt.Errorf("оборванная JSONL-запись без завершающего LF")
		}
		if err != nil {
			return nil, err
		}
		if len(line) < 2 {
			return nil, fmt.Errorf("пустая JSONL-запись")
		}
		return line[:len(line)-1], nil
	}
}
func HashFile(ctx context.Context, root *os.Root, name string) (string, int64, error) {
	file, err := Regular(root, name, os.O_RDONLY)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	return HashReader(ctx, file)
}

type contextReader struct {
	ctx    context.Context
	source io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.source.Read(p)
}
func HashReader(ctx context.Context, reader io.Reader) (string, int64, error) {
	hash := sha256.New()
	size, err := io.CopyBuffer(hash, contextReader{ctx, reader}, make([]byte, 64<<10))
	return hex.EncodeToString(hash.Sum(nil)), size, err
}
func SyncDirectory(root *os.Root, name string) error {
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

// ExternalPath разрешает существующего родителя и исключает каталог сессии.
func ExternalPath(sessionPath, filename string) (string, error) {
	session, err := filepath.EvalSymlinks(sessionPath)
	if err != nil {
		return "", err
	}
	session, err = filepath.Abs(session)
	if err != nil {
		return "", err
	}
	absolute, err := filepath.Abs(filename)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	result := filepath.Join(parent, filepath.Base(absolute))
	relative, err := filepath.Rel(session, result)
	if err != nil || relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("внешний корень должен находиться вне каталога сессии")
	}
	if info, err := os.Lstat(result); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("внешний корень не должен быть символической ссылкой")
	}
	return result, nil
}
func EqualLine(a, b []byte) bool { return bytes.Equal(a, b) }
