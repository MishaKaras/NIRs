#!/usr/bin/env python3
"""Техническая приёмка на отдельной ВМ. Запуск от root из каталога code."""
import datetime as dt
import json
import os
from pathlib import Path
import stat
import subprocess as sp
import sys
import tempfile
import time

import jsonschema
import yaml

if not __debug__ or os.getuid() or sys.argv[1:] not in (["docker"], ["k3s"]):
    sys.exit("Нужен запуск от root без -O с параметром docker или k3s")
os.umask(0o077)
mode = sys.argv[1]
kube = mode == "k3s"
other = "docker" if kube else "k3s"
assert sp.call(["systemctl", "is-active", "--quiet", other]) == 3
sp.run(["systemctl", "is-active", "--quiet", mode], check=True)
Path(".local").mkdir(exist_ok=True)
run = Path(tempfile.mkdtemp(prefix="p10-" + mode + "-", dir=".local")).resolve()
print(run, flush=True)
cli = "bin/nirctl"
profiles = yaml.safe_load(Path("configs/profiles.yaml").read_text())
descriptor = {"format_version": "1", "storage": str(run / "sessions")}
metrics = {}


def output(*args):
    return sp.check_output(args, text=True).strip()


def save(name, obj):
    path = run / name
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2))
    return path


def measure(label, *args):
    path = run / (label + ".time")
    fmt = "%e %U %S %M %I %O"
    nic = output("ip", "route", "show", "default").split(" dev ", 1)[1].split()[0]
    def traffic():
        return {key: int(Path("/sys/class/net", nic, "statistics", key).read_text())
                for key in ("rx_bytes", "tx_bytes")}
    before = traffic()
    result = output("/usr/bin/time", "-f", fmt, "-o", path, cli, *args)
    after = traffic()
    metrics[label] = dict(zip(["seconds", "user_s", "system_s", "rss_kib",
                               "input_blocks", "output_blocks"],
                              map(float, path.read_text().split()), strict=True))
    metrics[label].update({key: after[key] - before[key] for key in after})
    save("metrics.json", metrics)
    print(label, metrics[label], flush=True)
    return json.loads(result)


def inspect_queue(session):
    with (session / "manifest.jsonl").open() as stream:
        header = json.loads(next(stream))
        tasks = [json.loads(line)["payload"].get("task") for line in stream]
    assert header["environment"]["capabilities"]
    planned = [t for t in tasks if t and t["status"] == "PLANNED"]
    keys = [tuple(t["priority"][key] for key in ("rank", "secondary", "type_id", "object_id"))
            for t in planned]
    assert keys and keys == sorted(keys)
    assert [t["id"] for t in tasks if t and t["status"] == "COLLECTING"] == [t["id"] for t in planned]
    return keys


def collect(label, desc, *extra):
    receipt = measure(label, "collect", "--descriptor", desc, *extra)
    save(label + ".json", receipt)
    assert receipt["Skipped"] == receipt["Failed"] == 0, receipt
    session = Path(receipt["session"])
    return session, receipt["root_file"], inspect_queue(session)


def checks(session, root, queue):
    final = run / "report-root.json"
    issued = measure("report", "report", "--session", session, "--root-file", root,
                     "--new-root", final)
    save("issued.json", issued)
    for checkpoint, opts in [(final, []), (root, ["--prefix"])]:
        result = json.loads(output(cli, "verify", "--session", session,
                                   "--root-file", checkpoint, *opts))
        assert result["manifest_ok"] and result["custody_ok"]
    for path in [session, *session.rglob("*"), Path(root), final]:
        assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600), path
    for kind in ("json", "html", "analysis"):
        ref = issued[kind]
        assert output("sha256sum", session / ref["path"]).split()[0] == ref["sha256"]
    r = json.loads((session / issued["json"]["path"]).read_bytes())
    jsonschema.validate(r, json.loads(Path("docs/report.schema.json").read_text()))
    assert len(queue) == len(r["tasks"]) == len(r["artifacts"]) == (17 if kube else 8)
    assert r["coverage"]["value"] == 1
    assert len({a["type_id"] for a in r["artifacts"]}) == (13 if kube else 8)
    if kube:
        assert len([x for x in r["coverage_by_level"].values() if x["denominator"]]) == 5
        assert any(e["action"] == "dns.query" for e in r["timeline"])
        assert any(f["rule_id"] == "kubernetes-exec" for f in r["findings"])
        # Независимая разметка по PID из CRI и UID текущего пода.
        processes = {e["ids"]["pid"]: e["attribution"]["container_id"]
                     for e in r["timeline"] if e["action"] == "process.snapshot"}
        uid, ids = identity()
        assert len(set(ids)) == 2
        by_id = {a["id"]: a for a in r["artifacts"]}
        assert any(e["action"] == "pods/exec" and e["ids"].get("pod_uid") == uid
                   and e["attributes"].get("pod_resolution") == "interval"
                   and by_id[e["attributes"]["pod_evidence"]["artifact_id"]]["type_id"] == "pod.spec"
                   and e["attribution"]["status"] == "unresolved" for e in r["timeline"])
        for ref in ids:
            cid = ref.removeprefix("containerd://")
            info = json.loads(output("k3s", "crictl", "inspect", cid))
            assert processes[str(info["info"]["pid"])] == cid
            assert any(e["action"] == "log" and e["ids"].get("pod_uid") == uid
                       and e["attribution"]["container_id"] == cid for e in r["timeline"])
    for t in r["tasks"]:
        assert t["started_at"].endswith("Z") and t["ended_at"].endswith("Z")
        assert dt.datetime.fromisoformat(t["started_at"]) <= dt.datetime.fromisoformat(t["ended_at"])
    for a in r["artifacts"]:
        assert output("sha256sum", session / a["raw_ref"]).split()[0] == a["sha256"]
        p = a["provenance"]
        assert all(p[k] for k in ("source", "method", "representation", "collector",
                                 "tool_version", "time_reference"))
        c = p["context"]
        assert c["node_id"] and c["boot_id"]
        for field in ("container_id", "pod_uid", "namespace", "image_digest"):
            assert c[field]["state"] in ("known", "unknown", "not_applicable")
        if not kube:
            assert c["pod_uid"]["state"] == "not_applicable"
        ops = {x["operation"] for x in r["custody"] if x["artifact_id"] == a["id"]}
        assert {"collect", "store"} <= ops
        if a["type_id"] in {"host.proc", "ctr.logs", "ctr.inspect"}:
            assert {"verify", "read_analysis"} <= ops
    summary = {"queue": len(queue), "events": len(r["timeline"]),
               "cov": r["coverage"], "alpha": r["attribution"],
               "findings": len(r["findings"]), "limitations": r["limitations"]}
    save("summary.json", summary)
    print(summary, flush=True)


def identity():
    if kube:
        pod = json.loads(output("k3s", "kubectl", "-n", "nir-p2", "get", "pod", "fixture", "-o", "json"))
        return pod["metadata"]["uid"], sorted(c["containerID"] for c in pod["status"]["containerStatuses"])
    return output("docker", "inspect", "-f", "{{.State.Pid}}", cid), sorted(output("docker", "diff", cid).splitlines())


def exercise():
    before = identity()
    rules = output("auditctl", "-l")
    desc = save("full.json", descriptor)
    start = time.time_ns()
    session, root, queue = collect("full-1", desc)
    _, _, repeated = collect("full-2", desc)
    end = time.time_ns()
    assert queue == repeated
    after = identity()
    assert before == after, (before, after)
    assert output("auditctl", "-s").split("lost ")[1].split()[0] == "0"
    assert rules == output("auditctl", "-l")
    if kube:
        audit = Path("/var/lib/rancher/k3s/server/logs")
        requests = []
        for path in audit.glob("audit*.log"):
            with path.open() as log:
                for line in log:
                    if not line.endswith("\n"):
                        continue
                    row = json.loads(line)
                    ts = dt.datetime.fromisoformat(row["requestReceivedTimestamp"]).timestamp()
                    if start / 1e9 <= ts <= end / 1e9:
                        requests.append(row)
        assert any(x.get("objectRef", {}).get("resource") == "pods" for x in requests)
        assert not any(x.get("objectRef", {}).get("subresource") in ("exec", "attach") for x in requests)
    else:
        events = output("docker", "events", "--since", str(start // 10**9),
                        "--until", str(end // 10**9 + 1), "--filter", "container=" + cid)
        assert "exec_create" not in events
    save("observation.json", {"start_ns": start, "end_ns": end, "identity": before,
                              "requests_in_window": len(requests) if kube else None,
                              "exec_attach": 0, "audit_rules_unchanged": True})
    checks(session, root, queue)
    if kube:
        for p in profiles["profiles"]:
            label = p["incident_type"]
            path = save(label + "-descriptor.json", dict(descriptor, incident_types=[label]))
            _, _, keys = collect(label, path)
            assert {k[2] for k in keys} == set(profiles["base"] + p["artifact_types"])
    network = next(p for p in profiles["profiles"] if p["incident_type"] == "network")
    network["artifact_types"].append("ctr.upper")
    changed = save("modified-profiles.json", profiles)
    path = save("changed-descriptor.json", dict(descriptor, incident_types=["network"]))
    _, _, keys = collect("changed", path, "--profiles", changed)
    assert "ctr.upper" in {k[2] for k in keys}
    print("П10 проверен для", mode, flush=True)


if kube:
    descriptor.update(scope={"namespace": "nir-p2", "primary": {"pod": "fixture"}},
                      kube_audit_level="Metadata",
                      access={"kubeconfig": "/etc/rancher/k3s/k3s.yaml",
                              "containerd_socket": "/run/k3s/containerd/containerd.sock"})
    exercise()
else:
    assert not output("docker", "ps", "-aq")
    image = output("bash", "-c", '. lab/versions.env && printf %s "$BASE_IMAGE"')
    cid = output("docker", "run", "-d", "--log-driver", "json-file", "--mount",
                 f"type=bind,source={Path('lab/fixtures/entrypoint.sh').resolve()},target=/fixture.sh,readonly",
                 image, "sh", "/fixture.sh")
    try:
        descriptor.update(scope={"container": cid}, access={"docker_socket": "/var/run/docker.sock"})
        for attempt in range(60):
            if "nir-ready" in output("docker", "logs", cid):
                break
            time.sleep(.25)
        else:
            raise RuntimeError("нагрузка не готова")
        exercise()
    finally:
        sp.run(["docker", "rm", "-f", cid], check=True)
