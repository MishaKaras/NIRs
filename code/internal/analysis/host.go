package analysis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"nir.local/forensics/internal/model"
)

var groupID = regexp.MustCompile(`^(?:docker-|cri-containerd-)?([0-9a-f]{64})(?:\.scope)?$`)

func (s *source) process(line []byte, r *record) bool {
	var row struct {
		PID          uint32
		Stat, Cgroup []byte
		Verified     bool `json:"identity_verified"`
	}
	a := s.a
	boot := a.Provenance.Context.BootID
	if json.Unmarshal(line, &row) != nil || !row.Verified || boot == "" || row.PID == 0 {
		return false
	}
	pid := strconv.FormatUint(uint64(row.PID), 10)
	end := bytes.LastIndexByte(row.Stat, ')')
	if end < 0 || !bytes.HasPrefix(row.Stat, []byte(pid+" (")) {
		return false
	}
	fields := strings.Fields(string(row.Stat[end+1:]))
	if len(fields) < 20 {
		return false
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return false
	}
	key := boot + ":" + pid + ":" + fields[19]
	r.raw = a.EndedAt.Format(time.RFC3339Nano)
	r.action = "process.snapshot"
	r.level = model.HostLevel
	r.quality = model.CollectedTime
	r.ids["pid"] = pid
	r.ids["process"] = key
	r.ids["boot_id"] = boot
	r.ids["start_ticks"] = fields[19]
	observed := a.EndedAt.UTC()
	if offset := a.Provenance.TimeReference.OffsetSeconds; offset != nil {
		if *offset > 9e9 || *offset < -9e9 {
			return false
		}
		observed = observed.Add(-time.Duration(*offset * 1e9))
	}
	for _, line := range strings.Split(string(row.Cgroup), "\n") {
		path, ok := strings.CutPrefix(line, "0::/")
		if !ok {
			continue
		}
		group := ref(a, model.CgroupObject, boot+":"+"/"+path)
		r.ids["cgroup_id"] = group.ID
		s.link(a, model.ProcessCgroup, ref(a, model.ProcessObject, key), group, &observed)
		for _, part := range strings.Split(path, "/") {
			match := groupID.FindStringSubmatch(part)
			if match == nil || !s.containers[match[1]] {
				continue
			}
			r.candidates = append(r.candidates, match[1])
			s.link(a, model.CgroupContainer, group, ref(a, model.ContainerObject, match[1]), &observed)
		}
	}
	return true
}

var query = regexp.MustCompile(`\[INFO\] (\S+) - [0-9]+ "([A-Z0-9]+) IN ([^ ]+) `)

func dns(msg string, r *record) bool {
	m := query.FindStringSubmatch(msg)
	if m == nil {
		return false
	}
	host, _, err := net.SplitHostPort(m[1])
	if err != nil || net.ParseIP(host) == nil {
		return false
	}
	r.level = model.NetworkLevel
	r.action = "dns.query"
	r.subject = host
	r.object = m[3]
	r.ids["ip"] = host
	r.attrs["qtype"] = m[2]
	return true
}

type execution struct {
	record
	calls   int
	parts   []model.SourcePosition
	members []string
	exec    bool
}

var auditHeader = regexp.MustCompile(`^type=(SYSCALL|EXECVE|CWD|PATH|PROCTITLE|EOE) msg=audit\(([0-9]+\.[0-9]{3}):([0-9]+)\):`)
var pidField = regexp.MustCompile(` pid=([0-9]+) `)
var exeField = regexp.MustCompile(` exe="([^"]+)"`)

func auditTime(raw string) (time.Time, error) {
	sec, ms, _ := strings.Cut(raw, ".")
	n, err := strconv.ParseInt(sec, 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	fraction, err := strconv.ParseInt(ms, 10, 64)
	return time.Unix(n, fraction*1e6), err
}

func (s *source) audit(line []byte, r record) {
	m := auditHeader.FindSubmatch(line)
	if m == nil {
		s.skipped++
		return
	}
	key := string(m[2]) + ":" + string(m[3])
	g := s.groups[key]
	if g == nil {
		if len(s.groups) >= maxEvents {
			s.skipped++
			return
		}
		g = &execution{}
		s.groups[key] = g
		s.keys = append(s.keys, key)
	}
	if len(g.parts) >= 256 {
		g.calls = 257
		s.skipped++
		return
	}
	g.parts = append(g.parts, r.pos)
	g.members = append(g.members, r.attrs["member"].(string))
	switch string(m[1]) {
	case "EXECVE":
		g.exec = true
	case "SYSCALL":
		g.calls++
		if !bytes.Contains(line, []byte(` key="nir_exec"`)) || !bytes.Contains(line, []byte(" arch=c000003e ")) || !bytes.Contains(line, []byte(" success=yes ")) {
			return
		}
		if bytes.Contains(line, []byte(" syscall=59 ")) {
			r.action = "execve"
		} else if bytes.Contains(line, []byte(" syscall=322 ")) {
			r.action = "execveat"
		} else {
			return
		}
		r.raw = string(m[2])
		r.level = model.HostLevel
		r.ids["serial"] = string(m[3])
		if p := pidField.FindSubmatch(line); p != nil {
			r.ids["pid"] = string(p[1])
			r.subject = string(p[1])
		}
		if p := exeField.FindSubmatch(line); p != nil {
			r.object = string(p[1])
		}
		g.record = r
	}
}

func (s *source) executions() error {
	for _, key := range s.keys {
		g := s.groups[key]
		if g.calls != 1 || !g.exec || g.action == "" {
			s.skipped++
			continue
		}
		if len(s.Events) >= maxEvents {
			return fmt.Errorf("достигнут предел событий")
		}
		g.attrs["parts"] = g.parts
		g.attrs["members"] = g.members
		if err := s.add(s.a, g.record); err != nil {
			s.skipped++
		}
	}
	return nil
}
