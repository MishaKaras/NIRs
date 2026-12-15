package config

import (
	"encoding/json"
	"testing"

	"nir.local/forensics/internal/model"
)

func TestMixedAccess(t *testing.T) {
	d, err := Load[model.CollectionDescriptor]("../../configs/descriptor.docker.yaml")
	if err != nil || ValidateDescriptor(d) != nil {
		t.Fatal(err)
	}
	d.Access.Kubeconfig = "/tmp/kube"
	if ValidateDescriptor(d) == nil {
		t.Fatal("приняты Docker и kubeconfig")
	}
	d.Access.Kubeconfig = ""
	d.Access.ContainerdSocket = "/run/containerd.sock"
	if ValidateDescriptor(d) == nil {
		t.Fatal("приняты два сокета")
	}
}

func TestOperandTypes(t *testing.T) {
	for _, tc := range []struct {
		field, op, value string
		valid            bool
	}{
		{"configuration.privileged", "eq", "123", false},
		{"configuration.privileged", "ne", "null", false},
		{"configuration.host_pid", "contains", `"true"`, false},
		{"configuration.host_ipc", "in", `[true,0]`, false},
		{"configuration.host_network", "in", `[true,false]`, true},
		{"artifact.size", "eq", "1.5", false},
		{"artifact.size", "eq", "1024", true},
		{"artifact.status", "eq", "false", false},
		{"event.action", "in", `["get",false]`, false},
		{"event.action", "contains", `"exec"`, true},
	} {
		kind := model.StaticRule
		if tc.field == "event.action" {
			kind = model.EventRule
		}
		err := condition(model.Condition{Field: tc.field, Op: tc.op, Value: json.RawMessage(tc.value)}, kind, 0)
		if (err == nil) != tc.valid {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
