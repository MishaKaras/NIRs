"""Независимая проверка ФТ-8.4 по полному отчёту П10 одноузлового k3s."""
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

run = Path(sys.argv[1])
session = Path(json.loads((run / "full-1.json").read_bytes())["session"])
issued = json.loads((run / "issued.json").read_bytes())["json"]
data = (session / issued["path"]).read_bytes()
assert hashlib.sha256(data).hexdigest() == issued["sha256"]
report = json.loads(data)
spec, = [a for a in report["artifacts"] if a["type_id"] == "pod.spec"]
raw = (session / spec["raw_ref"]).read_bytes()
assert hashlib.sha256(raw).hexdigest() == spec["sha256"]
meta = json.loads(raw)["metadata"]
assert meta["uid"] == spec["object"]["id"]
parse = dt.datetime.fromisoformat
start = parse(meta["creationTimestamp"]).replace(microsecond=0) + dt.timedelta(seconds=1)
end = parse(spec["started_at"])
resolved, earlier = set(), set()
stages = 0
for e in report["timeline"]:
    if e["action"] != "pods/exec":
        continue
    ids, attrs = e["ids"], e["attributes"]
    if e["object"] != meta["name"] or ids.get("namespace") != meta["namespace"]:
        continue
    assert e["attribution"]["status"] == "unresolved"
    at = parse(e["original_time"])
    if at < start:
        assert ids.get("pod_uid") != meta["uid"]
        earlier.add(ids["audit_id"])
    if attrs.get("pod_resolution") == "interval":
        assert start <= parse(attrs["request_received"]) <= at < end
        assert ids["pod_uid"] == meta["uid"]
        proof = attrs["pod_evidence"]
        assert proof["artifact_id"] == spec["id"]
        assert parse(proof["from"]) == start and parse(proof["until"]) == end
        resolved.add(ids["audit_id"])
        stages += 1
assert resolved and not resolved.intersection(earlier)
print("Стадий по интервалу", stages, "запросов", len(resolved),
      "запросов до начала интервала", len(earlier))
