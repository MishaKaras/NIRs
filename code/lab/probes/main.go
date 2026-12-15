// Техническая проба П2, не компонент программного прототипа.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"go.yaml.in/yaml/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool, message string) {
	if !ok {
		panic(message)
	}
}
func save(out, file string, value []byte) { must(os.WriteFile(filepath.Join(out, file), value, 0600)) }
func saveJSON(out, file string, value any) {
	b, e := json.MarshalIndent(value, "", "  ")
	must(e)
	save(out, file, b)
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "jcs-vectors" {
		root := os.Args[2]
		files, err := os.ReadDir(filepath.Join(root, "input"))
		must(err)
		count := 0
		for _, file := range files {
			if file.IsDir() || !strings.HasSuffix(file.Name(), ".json") {
				continue
			}
			input, err := os.ReadFile(filepath.Join(root, "input", file.Name()))
			must(err)
			expected, err := os.ReadFile(filepath.Join(root, "output", file.Name()))
			must(err)
			actual, err := jcs.Transform(input)
			must(err)
			require(bytes.Equal(actual, expected), "JCS: несовпадение "+file.Name())
			count++
		}
		require(count == 6, "Ожидались 6 опубликованных JCS-векторов")
		fmt.Printf("JCS: %d published vectors match byte-for-byte\n", count)
		return
	}
	if len(os.Args) != 3 {
		panic("Указать container ID и каталог результатов")
	}
	cid, out := os.Args[1], os.Args[2]
	must(os.MkdirAll(out, 0700))
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	ctx = namespaces.WithNamespace(ctx, "k8s.io")
	socket := "/run/k3s/containerd/containerd.sock"
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	must(err)
	defer conn.Close()
	runtime := cri.NewRuntimeServiceClient(conn)
	status, err := runtime.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: cid, Verbose: true})
	must(err)
	raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(status)
	must(err)
	save(out, "cri-status.protojson", raw)
	require(status.Status != nil && status.Status.Id == cid, "CRI не вернул выбранный контейнер")
	require(status.Status.LogPath != "", "CRI не вернул log_path")
	require(status.Status.Labels["io.kubernetes.pod.uid"] != "", "Нет UID пода в CRI labels")
	client, err := containerd.New(socket)
	must(err)
	defer client.Close()
	ctr, err := client.LoadContainer(ctx, cid)
	must(err)
	info, err := ctr.Info(ctx)
	must(err)
	require(info.Snapshotter == "overlayfs", "Неожиданный snapshotter")
	task, err := ctr.Task(ctx, nil)
	must(err)
	pid := task.Pid()
	require(pid > 0, "Нет PID")
	mounts, err := client.SnapshotService(info.Snapshotter).Mounts(ctx, info.SnapshotKey)
	must(err)
	upper := ""
	for _, m := range mounts {
		for _, option := range m.Options {
			if strings.HasPrefix(option, "upperdir=") {
				upper = strings.TrimPrefix(option, "upperdir=")
			}
		}
	}
	require(upper != "", "Snapshotter не вернул upperdir")
	mountInfo, err := os.ReadFile(fmt.Sprintf("/proc/%d/mountinfo", pid))
	must(err)
	require(bytes.Contains(mountInfo, []byte("upperdir="+upper)), "upperdir не подтверждён mountinfo")
	save(out, "mountinfo.txt", mountInfo)
	saveJSON(out, "containerd-info.json", info)
	saveJSON(out, "snapshot-mounts.json", mounts)
	saveJSON(out, "identity.json", map[string]any{"container_id": cid, "pid": pid, "upperdir": upper, "log_path": status.Status.LogPath, "pod_uid": status.Status.Labels["io.kubernetes.pod.uid"]})

	// Локальные документы читаются из Content, без pull и обращения к реестру.
	imageRef := "docker.io/library/alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
	image, err := client.GetImage(ctx, imageRef)
	must(err)
	target := image.Target()
	data, err := content.ReadBlob(ctx, client.ContentStore(), target)
	must(err)
	require(digest.FromBytes(data) == target.Digest, "Локальный target digest не совпал")
	save(out, "local-target.json", data)
	var index ocispec.Index
	must(json.Unmarshal(data, &index))
	if len(index.Manifests) > 0 {
		found := false
		for _, d := range index.Manifests {
			if d.Platform != nil && d.Platform.OS == "linux" && d.Platform.Architecture == "amd64" {
				target = d
				found = true
				break
			}
		}
		require(found, "Нет linux/amd64 в локальном индексе")
		data, err = content.ReadBlob(ctx, client.ContentStore(), target)
		must(err)
	}
	require(digest.FromBytes(data) == target.Digest, "Локальный manifest digest не совпал")
	save(out, "local-manifest.json", data)
	var manifest ocispec.Manifest
	must(json.Unmarshal(data, &manifest))
	configBytes, err := content.ReadBlob(ctx, client.ContentStore(), manifest.Config)
	must(err)
	require(digest.FromBytes(configBytes) == manifest.Config.Digest, "Локальный config digest не совпал")
	save(out, "local-config.json", configBytes)
	ref, err := name.ParseReference(imageRef)
	must(err)
	remoteImage, err := remote.Image(ref, remote.WithContext(ctx), remote.WithPlatform(v1.Platform{OS: "linux", Architecture: "amd64"}))
	must(err)
	remoteConfig, err := remoteImage.RawConfigFile()
	must(err)
	require(bytes.Equal(configBytes, remoteConfig), "Локальная и удалённая конфигурации различны")
	save(out, "remote-config.json", remoteConfig)

	// Транспорт client-go. В запросе Secret отсутствует fallback application/json.
	kubeConfig, err := clientcmd.BuildConfigFromFlags("", "/etc/rancher/k3s/k3s.yaml")
	must(err)
	httpClient, err := rest.HTTPClientFor(kubeConfig)
	must(err)
	get := func(path, accept, impersonate string) (int, []byte) {
		request, err := http.NewRequestWithContext(ctx, "GET", kubeConfig.Host+path, nil)
		must(err)
		request.Header.Set("Accept", accept)
		if impersonate != "" {
			request.Header.Set("Impersonate-User", impersonate)
		}
		response, err := httpClient.Do(request)
		must(err)
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		must(err)
		return response.StatusCode, body
	}
	metadataAccept := "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"
	code, body := get("/api/v1/namespaces/nir-p2/secrets/fixture-secret", metadataAccept, "")
	require(code == 200, fmt.Sprintf("Metadata Secret HTTP %d", code))
	var object map[string]any
	must(json.Unmarshal(body, &object))
	require(object["kind"] == "PartialObjectMetadata" && object["data"] == nil && object["stringData"] == nil, "Secret вернулся не как метаданные")
	save(out, "secret-metadata.json", body)
	code, body = get("/api/v1/namespaces/nir-p2/secrets?limit=1", "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1", "")
	require(code == 200, "Не получен список метаданных")
	save(out, "secret-metadata-list.json", body)
	code, _ = get("/api/v1/namespaces/nir-p2/secrets/fixture-secret", "application/json;as=NeverSupported;g=meta.k8s.io;v=v1", "")
	require(code == 406, fmt.Sprintf("Ожидался 406, получен %d", code))
	reader := "system:serviceaccount:nir-p2:reader"
	code, _ = get("/api/v1/namespaces/nir-p2/pods/fixture", "application/json", reader)
	require(code == 200, "Чтение pod с ограниченной ролью не удалось")
	code, _ = get("/api/v1/namespaces/nir-p2/secrets/fixture-secret", metadataAccept, reader)
	require(code == 403, "Ожидался запрет Secret с ограниченной ролью")

	canonical, err := jcs.Transform([]byte(`{"z":1e30,"a":4.50,"b":1e-7}`))
	must(err)
	require(string(canonical) == `{"a":4.5,"b":1e-7,"z":1e+30}`, "JCS вектор чисел не совпал")
	var yamlNode yaml.Node
	must(yaml.Unmarshal([]byte("scope: {container: fixture}\n"), &yamlNode))
	require(len(yamlNode.Content) == 1, "YAML Node не разобран")
	sum := sha256.Sum256(configBytes)
	saveJSON(out, "summary.json", map[string]any{"cri": true, "containerd_snapshot": true, "local_oci": true, "registry_config_match": true, "secret_metadata": true, "metadata_list": true, "no_fallback_406": true, "restricted_rbac": true, "jcs_example": true, "yaml_node": true, "config_sha256": fmt.Sprintf("%x", sum)})
	fmt.Println("Go APIs: CRI, containerd, Content, registry, client-go metadata/RBAC/406, JCS, YAML OK")
}
