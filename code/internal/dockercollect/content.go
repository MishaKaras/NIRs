package dockercollect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	content "github.com/containerd/containerd/api/services/content/v1"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

type imageDocuments struct {
	Index, Manifest []byte
	Digests         map[string]string
	Reason          string
}

func localDocuments(parent context.Context, info imageInfo) imageDocuments {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	conn, err := grpc.NewClient("unix:///run/containerd/containerd.sock", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return imageDocuments{Reason: "не удалось открыть локальный интерфейс containerd"}
	}
	defer conn.Close()
	ctx = metadata.AppendToOutgoingContext(ctx, "containerd-namespace", "moby")
	client := content.NewContentClient(conn)
	return resolveDocuments(info, func(key string) ([]byte, error) { return readContent(ctx, client, key) })
}

func readContent(ctx context.Context, client content.ContentClient, key string) ([]byte, error) {
	stream, err := client.Read(ctx, &content.ReadContentRequest{Digest: key})
	if err != nil {
		return nil, err
	}
	var raw []byte
	for {
		chunk, err := stream.Recv()
		if err == io.EOF {
			return raw, nil
		}
		if err != nil {
			return nil, err
		}
		if chunk.Offset != int64(len(raw)) || len(raw)+len(chunk.Data) > 32<<20 {
			return nil, fmt.Errorf("нарушен порядок или превышен размер документа")
		}
		raw = append(raw, chunk.Data...)
	}
}

// Отправная точка только локальный RepoDigest. Обращений к реестру здесь нет.
func resolveDocuments(info imageInfo, read func(string) ([]byte, error)) imageDocuments {
	best := imageDocuments{Reason: "нет локальной ссылки RepoDigests"}
	for _, ref := range info.RepoDigests {
		_, key, ok := strings.Cut(ref, "@")
		if !ok || !digestPattern.MatchString(key) {
			continue
		}
		doc := resolveReference(info, key, read)
		if doc.Manifest != nil {
			return doc
		}
		if best.Index == nil {
			best = doc
		}
	}
	return best
}

func resolveReference(info imageInfo, key string, read func(string) ([]byte, error)) imageDocuments {
	doc := imageDocuments{Digests: map[string]string{}}
	raw, err := read(key)
	if err != nil {
		doc.Reason = "документ RepoDigests недоступен в containerd Content/moby"
		return doc
	}
	if digest(raw) != key {
		doc.Reason = "SHA-256 локального документа отличается от RepoDigest"
		return doc
	}
	var index v1.IndexManifest
	if json.Unmarshal(raw, &index) != nil || index.SchemaVersion != 2 {
		doc.Reason = "неизвестный формат локального документа"
		return doc
	}
	if index.Manifests != nil {
		doc.Index = raw
		doc.Digests["index"] = key
		key = ""
		for _, item := range index.Manifests {
			p := item.Platform
			if p != nil && p.OS == info.Os && p.Architecture == info.Architecture {
				if key != "" && key != item.Digest.String() {
					doc.Reason = "несколько манифестов для платформы"
					return doc
				}
				key = item.Digest.String()
			}
		}
		if !digestPattern.MatchString(key) {
			doc.Reason = "нет однозначного SHA-256 для платформы"
			return doc
		}
		raw, err = read(key)
		if err != nil {
			doc.Reason = "локальный манифест платформы недоступен"
			return doc
		}
		if digest(raw) != key {
			doc.Reason = "SHA-256 манифеста отличается от значения в индексе"
			return doc
		}
	}
	var manifest v1.Manifest
	if json.Unmarshal(raw, &manifest) != nil || manifest.SchemaVersion != 2 || !digestPattern.MatchString(manifest.Config.Digest.String()) || (info.ID != "" && manifest.Config.Digest.String() != info.ID) {
		doc.Reason = "локальный манифест не подтверждён по ID конфигурации Docker"
		return doc
	}
	doc.Manifest = raw
	doc.Digests["manifest"] = key
	return doc
}
