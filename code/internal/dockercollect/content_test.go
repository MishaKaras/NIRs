package dockercollect

import (
	"bytes"
	"fmt"
	"os"
	"testing"
)

func TestLocalManifestChain(t *testing.T) {
	id := digest([]byte("config"))
	manifest := []byte(fmt.Sprintf(`{"schemaVersion":2,"config":{"digest":"%s"},"layers":[]}`, id))
	index := []byte(fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"digest":"%s","platform":{"os":"linux","architecture":"amd64"}}]}`, digest(manifest)))
	info := imageInfo{ID: id, Os: "linux", Architecture: "amd64", RepoDigests: []string{"alpine@" + digest(index)}}
	documents := map[string][]byte{digest(index): index, digest(manifest): manifest}
	read := func(key string) ([]byte, error) {
		raw, ok := documents[key]
		if !ok {
			return nil, os.ErrNotExist
		}
		return raw, nil
	}
	got := resolveDocuments(info, read)
	if !bytes.Equal(got.Index, index) || !bytes.Equal(got.Manifest, manifest) || got.Reason != "" {
		t.Fatal(got)
	}
	delete(documents, digest(manifest))
	got = resolveDocuments(info, read)
	if got.Manifest != nil || got.Reason == "" || !bytes.Equal(got.Index, index) {
		t.Fatal("при отсутствии манифеста потерян индекс или причина")
	}
	documents[digest(manifest)] = []byte("changed")
	if resolveDocuments(info, read).Manifest != nil {
		t.Fatal("принят повреждённый документ")
	}
	documents[digest(manifest)] = manifest
	info.RepoDigests = []string{"alpine@" + digest(manifest)}
	got = resolveDocuments(info, read)
	if got.Index != nil || !bytes.Equal(got.Manifest, manifest) {
		t.Fatal("прямая ссылка на манифест")
	}
	info.ID = digest([]byte("other"))
	if resolveDocuments(info, read).Manifest != nil {
		t.Fatal("принят манифест другой конфигурации")
	}
}
