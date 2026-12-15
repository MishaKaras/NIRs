package dockercollect

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"nir.local/forensics/internal/model"
)

const auditPath = "/var/log/audit/audit.log"

func auditCapability(ctx context.Context, path string) model.CapabilityObservation {
	obs := model.CapabilityObservation{Capability: model.Auditd, Reason: "не найден доступный журнал auditd"}
	names, err := logNames(path)
	if err != nil {
		return obs
	}
	for _, n := range names {
		info, err := os.Lstat(filepath.Join(filepath.Dir(path), n))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		file, err := os.Open(filepath.Join(filepath.Dir(path), n))
		if err == nil {
			file.Close()
			obs.Available = true
			break
		}
	}
	if !obs.Available {
		return obs
	}
	obs.Reason = "журнал доступен, полнота периода регистрации неизвестна"
	output, err := exec.CommandContext(ctx, "/usr/sbin/auditctl", "-s").Output()
	if err == nil {
		for _, line := range strings.Split(string(output), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && ((fields[0] == "lost" && fields[1] != "0") || ((fields[0] == "enabled" || fields[0] == "pid") && fields[1] == "0")) {
				complete := false
				obs.PeriodComplete = &complete
				obs.Reason = "журнал доступен, обнаружены потери или отключение аудита"
				break
			}
		}
	}
	return obs
}

func registryCapability(ctx context.Context) model.CapabilityObservation {
	obs := model.CapabilityObservation{Capability: model.Registry, Reason: "Docker Hub недоступен"}
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://registry-1.docker.io/v2/", nil)
	if err != nil {
		return obs
	}
	resp, err := client.Do(req)
	if err != nil {
		return obs
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 || resp.StatusCode == 401 {
		obs.Available = true
		obs.Reason = "Docker Hub ответил на запрос /v2/, доступ к документам проверяется при сборе"
	}
	return obs
}
