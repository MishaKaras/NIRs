// Синтетическая проверка хранения. Живые источники и коллекторы не используются.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"nir.local/forensics/internal/config"
	"nir.local/forensics/internal/coordinator"
	"nir.local/forensics/internal/integrity"
	"nir.local/forensics/internal/model"
	"nir.local/forensics/internal/storage"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("укажите новый каталог результатов: go run ./lab/p4-smoke .local/p4-smoke-RUN")
	}
	base, err := filepath.Abs(os.Args[1])
	if err != nil {
		return err
	}
	if err = os.Mkdir(base, 0700); err != nil {
		return err
	}
	catalog, err := config.Load[model.Catalog]("configs/catalog.yaml")
	if err != nil {
		return err
	}
	profiles, err := config.Load[model.Profiles]("configs/profiles.yaml")
	if err != nil {
		return err
	}
	node := "synthetic-node"
	object := model.ObjectRef{Kind: model.NodeObject, ID: node, NodeID: node}
	store := filepath.Join(base, "sessions")
	header := model.SessionHeader{FormatVersion: model.FormatVersion, Descriptor: model.PublicDescriptor{FormatVersion: model.FormatVersion, Scope: model.ScopeExpr{Node: &node}, Storage: store}, Catalog: catalog, Profiles: profiles, Environment: model.Environment{Platform: model.Docker, NodeID: node, BootID: "synthetic-boot", Objects: []model.ObjectRef{object}}}
	header.Environment.TimeReference = model.TimeReference{Reference: "UTC синтетического узла", Method: "смещение и погрешность не измерялись"}
	var types []model.ArtifactType
	for _, a := range catalog.ArtifactTypes {
		if a.ID == "host.proc" {
			types = append(types, a)
		}
	}
	plan, err := coordinator.BuildTasks(types, header.Environment.Objects, nil, model.Docker)
	if err != nil {
		return err
	}
	ctx := context.Background()
	s, err := storage.Create(store, header, "p4-synthetic-smoke")
	if err != nil {
		return err
	}
	defer s.Close()
	task := plan.Tasks[0]
	if err = s.AppendTask(ctx, task); err != nil {
		return err
	}
	unknown := model.OptionalID{State: model.Unknown, Reason: "синтетический источник, сбор не выполнялся"}
	input := model.Artifact{TaskID: task.ID, TypeID: task.TypeID, Object: object, Provenance: model.Provenance{Source: "synthetic:bytes", Representation: "opaque bytes", Method: "in-memory fixture", Collector: "p4-smoke", ToolVersion: "1", Context: model.ContainerContext{NodeID: node, BootID: "synthetic-boot", ContainerID: unknown, PodUID: unknown, Namespace: unknown, ImageDigest: unknown}, Limitations: []string{"проверяется хранение; это не результат коллектора host.proc"}}}
	input.Provenance.TimeReference = header.Environment.TimeReference
	source := []byte{'s', 'y', 'n', 't', 'h', 'e', 't', 'i', 'c', '\r', '\n', 0, 255, '\n'}
	artifact, err := s.Save(ctx, input, bytes.NewReader(source))
	if err != nil {
		return err
	}
	rootFile := filepath.Join(base, "collection-root.json")
	collection, err := s.Finish(ctx, rootFile)
	if err != nil {
		return err
	}
	if err = s.Close(); err != nil {
		return err
	}
	collectionResult, err := integrity.Verify(ctx, s.Path(), collection, false)
	if err != nil {
		return err
	}
	analysis, err := storage.OpenAnalysis(ctx, s.Path(), collection, "p4-synthetic-reader")
	if err != nil {
		return err
	}
	defer analysis.Close()
	var copied bytes.Buffer
	if err = analysis.CopyVerified(ctx, artifact.ID, &copied); err != nil {
		return err
	}
	if !bytes.Equal(source, copied.Bytes()) {
		return fmt.Errorf("байты изменились при чтении")
	}
	if _, err = analysis.SaveDerived(ctx, "analysis", "json", bytes.NewBufferString(`{"synthetic_storage_check":true}`)); err != nil {
		return err
	}
	analysisFile := filepath.Join(base, "analysis-root.json")
	latest, err := analysis.Finish(ctx, analysisFile)
	if err != nil {
		return err
	}
	if err = analysis.Close(); err != nil {
		return err
	}
	result, err := integrity.Verify(ctx, s.Path(), latest, false)
	if err != nil {
		return err
	}
	if _, err = integrity.Verify(ctx, s.Path(), collection, false); err == nil {
		return fmt.Errorf("старый корень ошибочно подтвердил хвост")
	}
	prefix, err := integrity.Verify(ctx, s.Path(), collection, true)
	if err != nil {
		return err
	}
	receipt := struct {
		Synthetic          bool                     `json:"synthetic"`
		Session            string                   `json:"session"`
		Artifact           string                   `json:"artifact"`
		SHA256             string                   `json:"sha256"`
		CollectionRootFile string                   `json:"collection_root_file"`
		AnalysisRootFile   string                   `json:"analysis_root_file"`
		CollectionRoot     model.TrustedRoot        `json:"collection_root"`
		AnalysisRoot       model.TrustedRoot        `json:"analysis_root"`
		CollectionVerified bool                     `json:"collection_verified_before_analysis"`
		CurrentVerified    bool                     `json:"current_verified"`
		Prefix             model.VerificationResult `json:"prefix"`
	}{true, s.Path(), filepath.Join(s.Path(), artifact.RawRef), artifact.SHA256, rootFile, analysisFile, collection, latest, collectionResult.ManifestOK && collectionResult.CustodyOK, result.ManifestOK && result.CustodyOK, prefix}
	return json.NewEncoder(os.Stdout).Encode(receipt)
}
