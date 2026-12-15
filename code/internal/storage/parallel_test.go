package storage_test

import (
	"bytes"
	"testing"
	"time"

	"nir.local/forensics/internal/integrity"
)

type gatedSource struct {
	*bytes.Reader
	ready   chan<- struct{}
	release <-chan struct{}
}

func (s *gatedSource) Read(p []byte) (int, error) {
	if s.ready != nil {
		s.ready <- struct{}{}
		s.ready = nil
		<-s.release
	}
	return s.Reader.Read(p)
}

func TestIndependentStreams(t *testing.T) {
	f := newFixture(t, "host.proc", "ctr.inspect")
	ready := make(chan struct{}, 2)
	release := make(chan struct{})
	done := make(chan error, 2)
	for _, task := range f.tasks {
		go func() {
			_, err := f.session.Save(ctx, input(task), &gatedSource{bytes.NewReader(source), ready, release})
			done <- err
		}()
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for range 2 {
		select {
		case <-ready:
		case <-timer.C:
			close(release)
			t.Fatal("потоки записи заблокировали друг друга")
		}
	}
	_, err := f.session.Save(ctx, input(f.tasks[0]), bytes.NewReader(source))
	close(release)
	if err == nil {
		t.Fatal("для активной задачи принята повторная запись")
	}
	for range 2 {
		check(t, <-done)
	}
	f.finish(t)
	result, err := integrity.Verify(ctx, f.path, f.root, false)
	check(t, err)
	if len(result.Artifacts) != 2 || !result.ManifestOK || !result.CustodyOK {
		t.Fatal(result)
	}
}
