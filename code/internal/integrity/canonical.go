// Package integrity реализует JCS, хеш-цепочку и независимую проверку сессии.
package integrity

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"unicode/utf8"

	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/model"
)

var (
	ErrManifest   = errors.New("манифест не прошёл проверку")
	ErrArtifacts  = errors.New("сохранённые файлы не прошли проверку")
	ErrIncomplete = errors.New("обнаружена незавершённая сессия или неполные данные")
	ErrCustody    = errors.New("журнал хранения не соответствует манифесту")
	ErrBusy       = errors.New("сессия занята другим процессом")
)
var hexHash = regexp.MustCompile(`^[a-f0-9]{64}$`)
var uuid = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

func ValidHash(s string) bool { return hexHash.MatchString(s) }
func ValidID(s string) bool   { return uuid.MatchString(s) }
func NewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
func Canonical(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("невозможно сериализовать запись")
	}
	if !validMetadataStrings(reflect.ValueOf(value)) {
		return nil, fmt.Errorf("метаданные должны содержать корректный UTF-8")
	}
	out, err := jcs.Transform(raw)
	if err != nil {
		return nil, fmt.Errorf("запись не соответствует JCS")
	}
	return out, nil
}

func validMetadataStrings(value reflect.Value) bool {
	if !value.IsValid() {
		return true
	}
	if value.Type() == reflect.TypeOf(json.RawMessage{}) {
		return utf8.Valid(value.Bytes())
	}
	switch value.Kind() {
	case reflect.String:
		return utf8.ValidString(value.String())
	case reflect.Pointer, reflect.Interface:
		if !value.IsNil() {
			return validMetadataStrings(value.Elem())
		}
	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			if value.Type().Field(i).PkgPath == "" && !validMetadataStrings(value.Field(i)) {
				return false
			}
		}
	case reflect.Map:
		iter := value.MapRange()
		for iter.Next() {
			if !validMetadataStrings(iter.Key()) || !validMetadataStrings(iter.Value()) {
				return false
			}
		}
	case reflect.Slice, reflect.Array:
		if value.Type().Elem().Kind() == reflect.Uint8 {
			return true
		}
		for i := 0; i < value.Len(); i++ {
			if !validMetadataStrings(value.Index(i)) {
				return false
			}
		}
	}
	return true
}
func DecodeCanonical[T any](line []byte) (T, error) {
	value, err := config.Decode[T](line, ".json")
	if err != nil {
		return value, err
	}
	canonical, err := jcs.Transform(line)
	if err != nil || !bytes.Equal(line, canonical) {
		return value, fmt.Errorf("запись не является каноническим JCS")
	}
	return value, nil
}
func HeaderHash(header model.SessionHeader) (string, error) {
	b, err := Canonical(header)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

type chainBody struct {
	SessionID string          `json:"session_id"`
	Sequence  uint64          `json:"seq"`
	Payload   json.RawMessage `json:"payload"`
}

// Хешируются session_id, seq и payload; hash и prev_hash исключены.
func EntryHash(entry model.ManifestEntry) (string, error) {
	if !ValidHash(entry.PreviousHash) {
		return "", fmt.Errorf("неверный предыдущий SHA-256")
	}
	previous, _ := hex.DecodeString(entry.PreviousHash)
	body, err := Canonical(chainBody{entry.SessionID, entry.Sequence, entry.Payload})
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	hash.Write(previous)
	hash.Write(body)
	return hex.EncodeToString(hash.Sum(nil)), nil
}
func ValidateRoot(root model.TrustedRoot) error {
	if root.FormatVersion != model.FormatVersion || !ValidID(root.SessionID) || !ValidHash(root.ManifestRoot.Root) || !ValidHash(root.CollectionRoot.Root) {
		return fmt.Errorf("неверный формат внешнего корня")
	}
	if root.Phase != "collection" && root.Phase != "analysis" {
		return fmt.Errorf("неизвестный этап внешнего корня")
	}
	if root.CollectionRoot.Sequence > root.ManifestRoot.Sequence || root.ManifestRoot.Sequence > 1000000 {
		return fmt.Errorf("неверные номера контрольных точек")
	}
	if root.Phase == "collection" && root.CollectionRoot != root.ManifestRoot {
		return fmt.Errorf("корень сбора не совпадает с контрольной точкой сбора")
	}
	return nil
}
