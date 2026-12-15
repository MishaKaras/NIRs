// Package dockercollect читает источники на локальном узле Docker.
package dockercollect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"

	"nir.local/forensics/internal/model"
)

type engine struct{ client *http.Client }

func connect(socket string) engine {
	transport := &http.Transport{DisableCompression: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	return engine{&http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (e engine) get(ctx context.Context, path string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "http://docker"+path, nil)
	if err != nil {
		return nil, err
	}
	res, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Docker API недоступен: %w", ctxOrAPIError(ctx))
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		if res.StatusCode == 404 {
			return nil, fmt.Errorf("Docker HTTP 404: %w", os.ErrNotExist)
		}
		return nil, fmt.Errorf("Docker HTTP %d", res.StatusCode)
	}
	return res.Body, nil
}
func ctxOrAPIError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fmt.Errorf("ошибка соединения")
}
func (e engine) decode(ctx context.Context, path string, v any) error {
	body, err := e.get(ctx, path)
	if err != nil {
		return err
	}
	defer body.Close()
	return json.NewDecoder(body).Decode(v)
}

var fullID = regexp.MustCompile("^[0-9a-f]{64}$")
var rotation = regexp.MustCompile("^[1-9][0-9]*(\\.gz)?$")

func (e engine) logs(ctx context.Context, id string, w io.Writer, observation *model.Consistency) error {
	var info struct {
		ID, LogPath string
		HostConfig  struct{ LogConfig struct{ Type string } }
	}
	if err := e.decode(ctx, "/containers/"+id+"/json", &info); err != nil {
		return err
	}
	if info.ID != id || info.HostConfig.LogConfig.Type != "json-file" || !filepath.IsAbs(info.LogPath) || filepath.Base(info.LogPath) != id+"-json.log" {
		return fmt.Errorf("недоступен путь json-file: %w", errors.ErrUnsupported)
	}
	return archiveLogs(ctx, info.LogPath, w, observation)
}
