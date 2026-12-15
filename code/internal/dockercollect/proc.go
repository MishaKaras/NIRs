package dockercollect

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"nir.local/forensics/internal/model"
)

// Поле 22 следует за comm, которое может содержать пробелы, скобки и переводы строк.
func startTicks(stat []byte) string {
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return ""
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) < 20 {
		return ""
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return ""
	}
	return fields[19]
}

func processRecord(path string, pid int, obs *model.Consistency) map[string]any {
	row := map[string]any{"pid": pid, "identity_verified": false}
	root, err := os.OpenRoot(path)
	if err != nil {
		row["error"] = err.Error()
		obs.Changes["identity_unconfirmed"]++
		return row
	}
	defer root.Close()
	stat, err := root.ReadFile("stat")
	if err != nil {
		row["stat_error"] = err.Error()
	} else {
		row["stat"] = stat
	}
	group, err := root.ReadFile("cgroup")
	if err != nil {
		row["cgroup_error"] = err.Error()
		obs.Changes["read_errors"]++
	} else {
		row["cgroup"] = group
	}
	for _, name := range []string{"pid", "net", "mnt", "uts", "ipc", "user", "cgroup", "time"} {
		target, err := root.Readlink("ns/" + name)
		if err != nil {
			row["ns_"+name+"_error"] = err.Error()
			obs.Changes["read_errors"]++
		} else {
			row["ns_"+name] = target
		}
	}
	// Повторное открытие по имени обнаруживает замену каталога PID.
	after, err := os.Stat(path)
	original, originalErr := root.Stat(".")
	final, readErr := os.ReadFile(filepath.Join(path, "stat"))
	beforeTicks, afterTicks := startTicks(stat), startTicks(final)
	switch {
	case err != nil || originalErr != nil || readErr != nil || beforeTicks == "" || afterTicks == "":
		obs.Changes["identity_unconfirmed"]++
		row["identity_error"] = "повторная проверка недоступна"
	case !os.SameFile(original, after) || beforeTicks != afterTicks:
		obs.Changes["identity_changed"]++
		row["identity_error"] = "изменился экземпляр процесса"
	default:
		row["identity_verified"] = true
	}
	if row["identity_verified"] == false {
		row["stat_after"] = final
	}
	return row
}

func proc(ctx context.Context, dir string, w io.Writer, obs *model.Consistency) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	seen := map[string]bool{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		seen[entry.Name()] = true
		if err := enc.Encode(processRecord(filepath.Join(dir, entry.Name()), pid, obs)); err != nil {
			return err
		}
	}
	final, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range final {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		if !seen[entry.Name()] {
			obs.Changes["appeared"]++
		}
		delete(seen, entry.Name())
	}
	if len(seen) > 0 {
		obs.Changes["disappeared"] = len(seen)
	}
	if obs.Changes["read_errors"]+obs.Changes["identity_unconfirmed"]+obs.Changes["identity_changed"] > 0 {
		obs.Status = "incomplete"
	}
	return nil
}
