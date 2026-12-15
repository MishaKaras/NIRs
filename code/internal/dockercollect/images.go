package dockercollect

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

var digestPattern = regexp.MustCompile("^sha256:[a-f0-9]{64}$")

func digest(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

type imageInfo struct {
	ID, Os, Architecture string
	RepoDigests          []string
}

func (e engine) imageDocument(ctx context.Context, path string) ([]byte, error) {
	body, err := e.get(ctx, path)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	const limit = 32 << 20
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit || !json.Valid(data) {
		return nil, fmt.Errorf("некорректный или слишком большой документ Docker")
	}
	return data, nil
}

func (e engine) image(ctx context.Context, id string) (imageInfo, []byte, error) {
	var info imageInfo
	if !digestPattern.MatchString(id) {
		return info, nil, fmt.Errorf("некорректный идентификатор образа")
	}
	raw, err := e.imageDocument(ctx, "/images/"+id+"/json")
	if err != nil {
		return info, nil, err
	}
	if json.Unmarshal(raw, &info) != nil || info.ID != id {
		return info, nil, fmt.Errorf("не совпадает ID образа")
	}
	return info, raw, nil
}

func localConfig(id string) ([]byte, string) {
	if !digestPattern.MatchString(id) {
		return nil, "нет корректного локального digest"
	}
	data, err := os.ReadFile("/var/lib/docker/image/overlay2/imagedb/content/sha256/" + strings.TrimPrefix(id, "sha256:"))
	if err != nil {
		return nil, "исходная конфигурация overlay2 недоступна"
	}
	if digest(data) != id {
		return data, "SHA-256 конфигурации отличается от ID Docker"
	}
	return data, ""
}

func (e engine) metadata(ctx context.Context, id string, w io.Writer) error {
	info, inspect, err := e.image(ctx, id)
	if err != nil {
		return err
	}
	config, reason := localConfig(id)
	missing := map[string]string{}
	documents := localDocuments(ctx, info)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if documents.Reason != "" {
		missing["manifest"] = documents.Reason
	}
	if reason != "" {
		missing["config"] = reason
	}
	history, err := e.imageDocument(ctx, "/images/"+id+"/history")
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		missing["history"] = "история Docker недоступна"
	}
	return json.NewEncoder(w).Encode(map[string]any{
		"inspect": inspect, "history": history, "config": config, "missing": missing,
		"platform": info.Os + "/" + info.Architecture, "image_id": id,
		"index": documents.Index, "manifest": documents.Manifest,
		"digests": documents.Digests, "content_source": "containerd Content/moby",
	})
}

type comparison struct {
	Result string `json:"result"`
	Reason string `json:"reason,omitempty"`
	Local  string `json:"local,omitempty"`
	Remote string `json:"remote,omitempty"`
}

func compareConfigs(local, other []byte, reason string) comparison {
	c := comparison{Result: "impossible", Reason: reason}
	if len(other) > 0 {
		c.Remote = digest(other)
	}
	if len(local) > 0 {
		c.Local = digest(local)
	}
	if reason != "" {
		return c
	}
	var a, b struct{ OS, Architecture string }
	if json.Unmarshal(local, &a) != nil || json.Unmarshal(other, &b) != nil || a.OS == "" || a.Architecture == "" || a != b {
		c.Reason = "недостаточно данных или различаются платформы"
		return c
	}
	c.Result = "different"
	if c.Local == c.Remote {
		c.Result = "match"
	}
	return c
}

func dockerHubRef(info imageInfo) (name.Digest, error) {
	for _, ref := range info.RepoDigests {
		parsed, err := name.NewDigest(ref)
		if err == nil && parsed.RegistryStr() == name.DefaultRegistry && digestPattern.MatchString(parsed.DigestStr()) {
			return parsed, nil
		}
	}
	return name.Digest{}, fmt.Errorf("нет ссылки Docker Hub по digest: %w", errors.ErrUnsupported)
}

func registryDocuments(ctx context.Context, ref name.Digest, platform v1.Platform) (map[string][]byte, error) {
	desc, err := remote.Get(ref, remote.WithContext(ctx), remote.WithAuth(authn.Anonymous), remote.WithPlatform(platform))
	if err != nil {
		return nil, err
	}
	if digest(desc.Manifest) != ref.DigestStr() {
		return nil, fmt.Errorf("не совпадает digest документа реестра")
	}
	docs := map[string][]byte{}
	expected := ref.DigestStr()
	if desc.MediaType.IsIndex() {
		docs["index"] = desc.Manifest
		index, err := desc.ImageIndex()
		if err != nil {
			return nil, err
		}
		list, err := index.IndexManifest()
		if err != nil {
			return nil, err
		}
		expected = ""
		for _, entry := range list.Manifests {
			if entry.Platform != nil && entry.Platform.OS == platform.OS && entry.Platform.Architecture == platform.Architecture {
				expected = entry.Digest.String()
				break
			}
		}
		if expected == "" {
			return nil, fmt.Errorf("нет манифеста платформы")
		}
	}
	img, err := desc.Image()
	if err != nil {
		return nil, err
	}
	manifest, err := img.RawManifest()
	if err != nil {
		return nil, err
	}
	if digest(manifest) != expected {
		return nil, fmt.Errorf("не совпадает digest манифеста")
	}
	meta, err := img.Manifest()
	if err != nil {
		return nil, err
	}
	config, err := img.RawConfigFile()
	if err != nil {
		return nil, err
	}
	if digest(config) != meta.Config.Digest.String() {
		return nil, fmt.Errorf("не совпадает digest конфигурации")
	}
	var cfg struct{ OS, Architecture string }
	if json.Unmarshal(config, &cfg) != nil || cfg.OS != platform.OS || cfg.Architecture != platform.Architecture {
		return nil, fmt.Errorf("несовместимая платформа")
	}
	docs["manifest"] = manifest
	docs["config"] = config
	return docs, nil
}

func (e engine) registry(ctx context.Context, id string, w io.Writer) error {
	info, _, err := e.image(ctx, id)
	if err != nil {
		return err
	}
	ref, err := dockerHubRef(info)
	if err != nil {
		return err
	}
	platform := v1.Platform{OS: info.Os, Architecture: info.Architecture}
	if platform.OS != "linux" || platform.Architecture != "amd64" {
		return fmt.Errorf("платформа вне стенда: %w", errors.ErrUnsupported)
	}
	local, reason := localConfig(id)
	requested := time.Now().UTC()
	docs, err := registryDocuments(ctx, ref, platform)
	if err != nil {
		return err
	}
	hashes := map[string]string{}
	for kind, data := range docs {
		hashes[kind] = digest(data)
	}
	return json.NewEncoder(w).Encode(map[string]any{"reference": ref.Name(), "platform": platform.String(), "requested_at": requested, "documents": docs, "digests": hashes, "config_comparison": compareConfigs(local, docs["config"], reason)})
}
