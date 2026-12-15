package analysis

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"nir.local/forensics/internal/model"
)

type source struct {
	*builder
	a       model.Artifact
	offset  int64
	skipped int
	groups  map[string]*execution
	keys    []string
}

func (b *builder) parse(a model.Artifact, data []byte) error {
	s := source{builder: b, a: a, groups: map[string]*execution{}}
	defer func() {
		if s.skipped > 0 {
			b.note(a, fmt.Sprintf("не нормализовано записей или групп: %d", s.skipped))
		}
	}()
	switch a.TypeID {
	case "ctr.inspect", "ctr.net":
		return b.snapshot(a)
	case "host.proc":
		// В ранних сессиях П5 нет повторной проверки экземпляра PID.
		if strings.HasSuffix(a.Provenance.ToolVersion, "-p5") {
			return fmt.Errorf("формат П5 без проверки экземпляра PID")
		}
		return s.lines("", data)
	case "net.dns", "k8s.events":
		z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return err
		}
		budget := int64(maxBytes)
		for _, f := range z.File {
			dns := a.TypeID == "net.dns"
			if dns && !strings.HasSuffix(f.Name, ".tar") || !dns && !strings.HasPrefix(f.Name, "events/") {
				continue
			}
			reader, err := f.Open()
			if err != nil {
				return err
			}
			raw, err := io.ReadAll(io.LimitReader(reader, budget+1))
			reader.Close()
			if err != nil {
				return err
			}
			budget -= int64(len(raw))
			if budget < 0 {
				return fmt.Errorf("распакованный ZIP превышает предел")
			}
			if dns {
				err = s.archive(f.Name+"/", raw)
			} else {
				err = s.page(f.Name, raw)
			}
			if err != nil {
				return err
			}
		}
		return nil
	default:
		if err := s.archive("", data); err != nil {
			return err
		}
		return s.executions()
	}
}

func (s *source) archive(prefix string, data []byte) error {
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		var reader io.Reader = tr
		if strings.HasSuffix(h.Name, ".gz") {
			gz, err := gzip.NewReader(tr)
			if err != nil {
				return err
			}
			reader = gz
		}
		raw, err := io.ReadAll(io.LimitReader(reader, maxBytes-s.offset+1))
		if err != nil {
			return err
		}
		if s.offset+int64(len(raw)) > maxBytes {
			return fmt.Errorf("распакованный tar превышает предел")
		}
		if err = s.lines(prefix+h.Name, raw); err != nil {
			return err
		}
	}
}

func (s *source) lines(member string, data []byte) error {
	start := s.offset
	for n := uint64(1); len(data) > 0; n++ {
		if len(s.Events) >= maxEvents {
			return fmt.Errorf("достигнут предел событий")
		}
		line, rest, found := bytes.Cut(data, []byte{'\n'})
		num := n
		r := record{pos: model.SourcePosition{ByteOffset: s.offset, Line: &num}, attrs: map[string]any{"member": member, "member_offset": s.offset - start}, ids: map[string]string{}}
		s.offset += int64(len(line))
		if found {
			s.offset++
		}
		data = rest
		if len(line) > 1<<20 {
			s.skipped++
			continue
		}
		switch s.a.TypeID {
		case "host.audit":
			s.audit(line, r)
			continue
		case "host.proc":
			if !s.process(line, &r) {
				s.skipped++
				continue
			}
		case "k8s.audit":
			var v struct {
				AuditID, StageTimestamp, Stage, Verb, RequestReceivedTimestamp string
				User                                                           struct{ Username string }
				ObjectRef                                                      struct{ Resource, Subresource, Namespace, Name, UID string }
			}
			if json.Unmarshal(line, &v) != nil || v.Verb == "" {
				s.skipped++
				continue
			}
			o := v.ObjectRef
			r.raw = v.StageTimestamp
			r.level = model.OrchestratorLevel
			r.subject = v.User.Username
			r.object = o.Name
			r.action = v.Verb
			if o.Subresource != "" {
				r.action = o.Resource + "/" + o.Subresource
			}
			r.ids["audit_id"] = v.AuditID
			r.ids["namespace"] = o.Namespace
			if o.Resource == "pods" && o.UID != "" {
				r.ids["pod_uid"] = o.UID
			}
			r.attrs["request_received"] = v.RequestReceivedTimestamp
			r.attrs["stage"] = v.Stage
			r.attrs["verb"] = v.Verb
			r.attrs["resource"] = o.Resource
		default:
			if !s.log(line, &r) {
				s.skipped++
				continue
			}
		}
		if err := s.add(s.a, r); err != nil {
			s.skipped++
		}
	}
	return nil
}

func (s *source) log(line []byte, r *record) bool {
	var stream, msg string
	if s.a.TypeID == "net.dns" || strings.Contains(s.a.Provenance.Representation, "CRI") {
		f := strings.SplitN(string(line), " ", 4)
		if len(f) != 4 || f[2] != "P" && f[2] != "F" {
			return false
		}
		r.raw, stream, msg = f[0], f[1], f[3]
		r.attrs["fragment"] = f[2]
	} else {
		var v struct {
			Time, Stream string
			Log          *string
		}
		if json.Unmarshal(line, &v) != nil || v.Log == nil {
			return false
		}
		r.raw, stream, msg = v.Time, v.Stream, *v.Log
	}
	if stream != "stdout" && stream != "stderr" {
		return false
	}
	r.attrs["stream"] = stream
	r.attrs["message"] = msg
	if s.a.TypeID == "net.dns" {
		return dns(msg, r)
	}
	r.level = model.ContainerLevel
	r.action = "log"
	r.subject = s.a.Object.ID
	r.candidates = direct(s.a, r)
	return true
}

func direct(a model.Artifact, r *record) []string {
	ids := []string{a.Object.ID}
	c := a.Provenance.Context
	if c.ContainerID.Value != nil {
		ids = append(ids, *c.ContainerID.Value)
	}
	if c.PodUID.Value != nil {
		r.ids["pod_uid"] = *c.PodUID.Value
	}
	return ids
}

func (b *builder) snapshot(a model.Artifact) error {
	r := record{raw: a.EndedAt.Format(time.RFC3339Nano), level: model.ContainerLevel, quality: model.CollectedTime, action: a.TypeID + ".snapshot", object: a.Object.ID, ids: map[string]string{}}
	if a.TypeID == "ctr.inspect" {
		r.candidates = direct(a, &r)
		c := a.Provenance.Context
		ctr := ref(a, model.ContainerObject, a.Object.ID)
		b.link(a, model.ContainerNode, ctr, ref(a, model.NodeObject, a.Object.NodeID), nil)
		if c.PodUID.Value != nil {
			pod := ref(a, model.PodObject, *c.PodUID.Value)
			b.link(a, model.ContainerPod, ctr, pod, nil)
			if c.Namespace.Value != nil {
				b.link(a, model.PodNamespace, pod, ref(a, model.NamespaceObject, *c.Namespace.Value), nil)
			}
		}
		if c.ImageDigest.Value != nil {
			b.link(a, model.ContainerImage, ctr, ref(a, model.ImageObject, *c.ImageDigest.Value), nil)
		}
	} else if uid := a.Provenance.Context.PodUID.Value; uid != nil {
		r.ids["pod_uid"] = *uid
	}
	return b.add(a, r)
}

func (s *source) page(name string, data []byte) error {
	var page struct{ Items []json.RawMessage }
	if err := json.Unmarshal(data, &page); err != nil {
		return err
	}
	cursor := 0
	for _, item := range page.Items {
		if len(s.Events) >= maxEvents {
			return fmt.Errorf("достигнут предел событий")
		}
		var v struct {
			EventTime, Reason, ReportingController, DeprecatedLastTimestamp string
			Regarding                                                       struct{ Kind, Name, UID, Namespace string }
			Series                                                          struct{ LastObservedTime string }
		}
		index := bytes.Index(data[cursor:], item)
		if index < 0 {
			return fmt.Errorf("позиция события не найдена")
		}
		pos := cursor + index
		cursor = pos + len(item)
		if json.Unmarshal(item, &v) != nil {
			s.skipped++
			continue
		}
		o := v.Regarding
		r := record{pos: model.SourcePosition{ByteOffset: s.offset + int64(pos)}, raw: v.EventTime, level: model.OrchestratorLevel, action: v.Reason, subject: v.ReportingController, object: o.Name, ids: map[string]string{"namespace": o.Namespace}, attrs: map[string]any{"member": name, "member_offset": pos, "series_last": v.Series.LastObservedTime}}
		if o.Kind == "Pod" && o.UID != "" {
			r.ids["pod_uid"] = o.UID
		}
		if r.raw == "" {
			r.raw = v.DeprecatedLastTimestamp
			r.quality = model.DerivedTime
		}
		if err := s.add(s.a, r); err != nil {
			s.skipped++
		}
	}
	s.offset += int64(len(data))
	return nil
}
