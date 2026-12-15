package dockercollect

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"nir.local/forensics/internal/model"
)

const metadataList = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"

type kubeAPI struct {
	client        *http.Client
	host, cluster string
}

func openKube(path string) *kubeAPI {
	if path == "" {
		return nil
	}
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(&clientcmd.ClientConfigLoadingRules{ExplicitPath: path}, &clientcmd.ConfigOverrides{})
	raw, err := loader.RawConfig()
	if err != nil {
		return nil
	}
	current := raw.Contexts[raw.CurrentContext]
	if current == nil || current.Cluster == "" {
		return nil
	}
	cfg, err := loader.ClientConfig()
	if err != nil {
		return nil
	}
	client, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &kubeAPI{client: client, host: cfg.Host, cluster: current.Cluster}
}

func (k *kubeAPI) request(ctx context.Context, path, accept string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", k.host+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	resp, err := k.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("нет ответа Kubernetes API")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusUnauthorized:
		return nil, fmt.Errorf("API HTTP %d: %w", resp.StatusCode, os.ErrPermission)
	case http.StatusNotFound:
		return nil, fmt.Errorf("API HTTP %d: %w", resp.StatusCode, os.ErrNotExist)
	case http.StatusNotAcceptable:
		return nil, fmt.Errorf("API HTTP %d: %w", resp.StatusCode, errors.ErrUnsupported)
	default:
		return nil, fmt.Errorf("API HTTP %d", resp.StatusCode)
	}
	const limit = 32 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit || !json.Valid(raw) {
		return nil, fmt.Errorf("ответ API не является допустимым JSON или превышает предел")
	}
	return raw, nil
}

func (k *kubeAPI) available(ctx context.Context) bool {
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, err := k.request(probe, "/version", "application/json")
	return err == nil || errors.Is(err, os.ErrPermission)
}

type objectMetadata struct {
	UID, Name, Namespace, Continue string
}

type kubePod struct {
	Metadata objectMetadata
	Spec     struct{ NodeName string }
}

func podPath(namespace string) string { return "/api/v1" + nsSegment(namespace) + "/pods" }

func nsSegment(namespace string) string {
	if namespace == "" {
		return ""
	}
	return "/namespaces/" + url.PathEscape(namespace)
}

func (k *kubeAPI) scopePods(ctx context.Context, scope model.ScopeExpr, node string) []podIdentity {
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var pods []podIdentity
	appendPod := func(p kubePod) {
		m := p.Metadata
		if m.UID != "" && m.Name != "" && m.Namespace != "" && p.Spec.NodeName == node {
			pods = append(pods, podIdentity{m.UID, m.Name, m.Namespace})
		}
	}
	if scope.Pod != nil {
		raw, err := k.request(probe, podPath(scope.Pod.Namespace)+"/"+url.PathEscape(scope.Pod.Name), "application/json")
		var p kubePod
		if err == nil && json.Unmarshal(raw, &p) == nil {
			appendPod(p)
		}
		return pods
	}
	namespace := ""
	if scope.Namespace != nil {
		namespace = *scope.Namespace
	}
	query := url.Values{"fieldSelector": {"spec.nodeName=" + node}}
	_ = k.pages(probe, podPath(namespace), "application/json", query, func(_ int, raw []byte) error {
		var list struct{ Items []kubePod }
		if err := json.Unmarshal(raw, &list); err != nil {
			return err
		}
		for _, p := range list.Items {
			appendPod(p)
		}
		return nil
	})
	return pods
}

func (k *kubeAPI) pages(ctx context.Context, path, accept string, query url.Values, save func(int, []byte) error) error {
	query.Set("limit", "200")
	tokens := map[string]bool{}
	for page := 1; ; page++ {
		raw, err := k.request(ctx, path+"?"+query.Encode(), accept)
		if err != nil {
			return err
		}
		var list struct {
			Kind, APIVersion string
			Metadata         objectMetadata
			Items            []json.RawMessage
		}
		if err = json.Unmarshal(raw, &list); err != nil || list.Items == nil {
			return fmt.Errorf("ожидался список объектов API")
		}
		if accept == metadataList {
			if list.Kind != "PartialObjectMetadataList" || list.APIVersion != "meta.k8s.io/v1" || !allowedJSONFields(raw, "kind", "apiVersion", "metadata", "items") {
				return errors.ErrUnsupported
			}
			for _, item := range list.Items {
				if !allowedJSONFields(item, "kind", "apiVersion", "metadata") {
					return errors.ErrUnsupported
				}
			}
		}
		if err = save(page, raw); err != nil {
			return err
		}
		token := list.Metadata.Continue
		if token == "" {
			return nil
		}
		if tokens[token] {
			return fmt.Errorf("API повторил токен следующей страницы")
		}
		tokens[token] = true
		query.Set("continue", token)
	}
}

type apiResource struct{ name, path, accept string }

func (k *kubeAPI) collect(ctx context.Context, kind, namespace string, pod podIdentity, w io.Writer) error {
	if kind == "pod.spec" {
		path := podPath(pod.Namespace) + "/" + url.PathEscape(pod.Name)
		raw, err := k.request(ctx, path, "application/json")
		if err != nil {
			return err
		}
		var obj struct {
			Kind     string
			Metadata objectMetadata
		}
		if json.Unmarshal(raw, &obj) != nil || obj.Kind != "Pod" || obj.Metadata.UID != pod.UID || obj.Metadata.Name != pod.Name || obj.Metadata.Namespace != pod.Namespace {
			return fmt.Errorf("ответ API относится к другому экземпляру пода")
		}
		_, err = w.Write(raw)
		return err
	}
	resources := listResources(kind, namespace)
	archive := zip.NewWriter(w)
	type capture struct {
		Path, Accept, Error string
		Pages               int
	}
	observed := map[string]capture{}
	var failures []error
	for _, r := range resources {
		if err := ctx.Err(); err != nil {
			return err
		}
		record := capture{Path: r.path, Accept: r.accept}
		err := k.pages(ctx, r.path, r.accept, url.Values{}, func(page int, raw []byte) error {
			dest, err := archive.Create(r.name + "/" + strconv.Itoa(page) + ".json")
			if err != nil {
				return err
			}
			if _, err = dest.Write(raw); err != nil {
				return err
			}
			record.Pages++
			return nil
		})
		if err != nil {
			record.Error = err.Error()
			failures = append(failures, err)
		}
		observed[r.name] = record
	}
	dest, err := archive.Create("capture.json")
	if err != nil {
		return err
	}
	if err = json.NewEncoder(dest).Encode(observed); err != nil {
		return err
	}
	return errors.Join(append(failures, archive.Close())...)
}

func listResources(kind, namespace string) []apiResource {
	ns := nsSegment(namespace)
	if kind == "k8s.events" {
		return []apiResource{{"events", "/apis/events.k8s.io/v1" + ns + "/events", "application/json"}}
	}
	rbac := "/apis/rbac.authorization.k8s.io/v1"
	apps := "/apis/apps/v1" + ns
	return []apiResource{
		{"roles", rbac + ns + "/roles", "application/json"},
		{"rolebindings", rbac + ns + "/rolebindings", "application/json"},
		{"clusterroles", rbac + "/clusterroles", "application/json"},
		{"clusterrolebindings", rbac + "/clusterrolebindings", "application/json"},
		{"serviceaccounts", "/api/v1" + ns + "/serviceaccounts", "application/json"},
		{"deployments", apps + "/deployments", "application/json"},
		{"replicasets", apps + "/replicasets", "application/json"},
		{"daemonsets", apps + "/daemonsets", "application/json"},
		{"statefulsets", apps + "/statefulsets", "application/json"},
		{"jobs", "/apis/batch/v1" + ns + "/jobs", "application/json"},
		{"cronjobs", "/apis/batch/v1" + ns + "/cronjobs", "application/json"},
		{"secrets", "/api/v1" + ns + "/secrets", metadataList},
	}
}

func allowedJSONFields(raw []byte, allowed ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields["metadata"] == nil {
		return false
	}
	for field := range fields {
		if !slices.Contains(allowed, field) {
			return false
		}
	}
	return true
}

// SelfSubjectAccessReview проверяет текущие права и не сохраняет объект в API.
func (k *kubeAPI) denied(ctx context.Context, attrs map[string]string) bool {
	raw, err := json.Marshal(map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview", "spec": map[string]any{"resourceAttributes": attrs}})
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, "POST", k.host+"/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", bytes.NewReader(raw))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return false
	}
	var review struct {
		Status struct {
			Allowed         *bool
			EvaluationError string
		}
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&review) != nil {
		return false
	}
	return review.Status.Allowed != nil && !*review.Status.Allowed && review.Status.EvaluationError == ""
}

func (k *k3sSources) preflight(ctx context.Context, t model.CollectionTask) string {
	if k.kube == nil {
		return ""
	}
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if t.TypeID == "pod.spec" {
		pod := k.pods[t.Object.ID]
		attrs := map[string]string{"verb": "get", "resource": "pods", "name": pod.Name, "namespace": pod.Namespace}
		if k.kube.denied(probe, attrs) {
			return "RBAC запретил чтение выбранного пода"
		}
	}
	if t.TypeID == "k8s.events" || t.TypeID == "k8s.objects" {
		for _, resource := range listResources(t.TypeID, k.namespace) {
			parts := strings.Split(resource.path, "/")
			attrs := map[string]string{"verb": "list", "resource": parts[len(parts)-1]}
			if parts[1] == "apis" {
				attrs["group"] = parts[2]
			}
			for i, part := range parts {
				if part == "namespaces" {
					attrs["namespace"] = parts[i+1]
					break
				}
			}
			if !k.kube.denied(probe, attrs) {
				return ""
			}
		}
		return "RBAC запретил получение всех списков задачи"
	}
	return ""
}

var logDirective = regexp.MustCompile(`(?m)^\s*log(\s|$)`)

func (k *kubeAPI) dnsLogging(ctx context.Context) bool {
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	raw, err := k.request(probe, "/api/v1/namespaces/kube-system/configmaps/coredns", "application/json")
	if err != nil {
		return false
	}
	var config struct{ Data map[string]string }
	return json.Unmarshal(raw, &config) == nil && logDirective.MatchString(config.Data["Corefile"])
}
