package dockercollect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	content "github.com/containerd/containerd/api/services/content/v1"
	images "github.com/containerd/containerd/api/services/images/v1"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (k *k3sSources) imageArtifact(ctx context.Context, kind, id string, w io.Writer) error {
	ref := k.images[id]
	localCtx := containerdContext(ctx)
	response, err := images.NewImagesClient(k.conn).Get(localCtx, &images.GetImageRequest{Name: ref})
	if status.Code(err) == codes.NotFound {
		return os.ErrNotExist
	}
	if err != nil {
		return err
	}
	target := response.GetImage().GetTarget().GetDigest()
	if !digestPattern.MatchString(target) || digestPattern.MatchString(id) && target != id {
		return fmt.Errorf("изменился digest цели образа containerd")
	}
	platform := v1.Platform{OS: runtime.GOOS, Architecture: runtime.GOARCH}
	client := content.NewContentClient(k.conn)
	read := func(key string) ([]byte, error) { return readContent(localCtx, client, key) }
	docs := resolveReference(imageInfo{Os: platform.OS, Architecture: platform.Architecture}, target, read)
	missing := map[string]string{}
	var config []byte
	switch {
	case docs.Reason != "":
		missing["manifest"] = docs.Reason
		missing["config"] = "манифест платформы недоступен"
	default:
		var manifest v1.Manifest
		if err = json.Unmarshal(docs.Manifest, &manifest); err != nil {
			return err
		}
		key := manifest.Config.Digest.String()
		config, err = read(key)
		if err != nil || digest(config) != key {
			config = nil
			missing["config"] = "config недоступна или SHA-256 отличается от значения в манифесте"
		} else {
			docs.Digests["config"] = key
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if kind == "img.meta" {
		return json.NewEncoder(w).Encode(map[string]any{"reference": ref, "target_digest": target, "platform": platform.String(), "index": docs.Index, "manifest": docs.Manifest, "config": config, "digests": docs.Digests, "missing": missing, "content_source": "containerd Content/k8s.io", "history_source": "поле history исходной конфигурации OCI"})
	}
	repository := k.upstream[id]
	if repository == "" {
		repository = ref
	}
	if before, _, ok := strings.Cut(repository, "@"); ok {
		repository = before
	}
	tagged, err := name.NewTag(repository)
	if err != nil || tagged.RegistryStr() != name.DefaultRegistry || digestPattern.MatchString(repository) {
		return errors.ErrUnsupported
	}
	remoteRef := tagged.Context().Digest(target)
	requested := time.Now().UTC()
	remote, err := registryDocuments(ctx, remoteRef, platform)
	if err != nil {
		return err
	}
	hashes := map[string]string{}
	for kind, data := range remote {
		hashes[kind] = digest(data)
	}
	return json.NewEncoder(w).Encode(map[string]any{"reference": remoteRef.Name(), "platform": platform.String(), "requested_at": requested, "documents": remote, "digests": hashes, "config_comparison": compareConfigs(config, remote["config"], missing["config"])})
}
