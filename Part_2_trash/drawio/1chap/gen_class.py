"""Генератор UML-диаграмм классов модели (М1-М7) в формате draw.io.

Запуск: python gen_class.py  ->  class_collect.drawio, class_analysis.drawio

Связи задаются ломаной из абсолютных точек (первая точка на границе
класса-источника, последняя на границе класса-приёмника), поэтому линии
идут только по горизонтали и вертикали. Кратности и имена связей
ставятся отдельными текстовыми ячейками с вычисленными координатами,
чтобы не наезжать на стрелки и рамки.

Весь текст диаграмм классов на английском: это идентификаторы будущего
кода прототипа.
"""
import html

FONT = "fontFamily=Arial;fontSize=13;"
W = 250
X = [0, 370, 740, 1110]
CHAR = 7.2          # средняя ширина символа Arial 12px


def height(attrs, stereotype):
    return 34 + 17 * len(attrs) + (14 if stereotype else 0)


class Diagram:
    def __init__(self):
        self.cells, self.boxes, self.n = [], {}, 0

    def cls(self, cid, name, attrs, x, y, stereotype=None):
        head = ""
        if stereotype:
            head = f'<p style="margin:0;text-align:center;font-size:11px">«{stereotype}»</p>'
        body = "<br>".join(html.escape(a) for a in attrs)
        label = (f'{head}<p style="margin:2px 0 0 0;text-align:center"><b>{html.escape(name)}</b></p>'
                 f'<hr size="1"/><p style="margin:0 0 0 6px">{body}</p>')
        h = height(attrs, stereotype)
        self.boxes[cid] = (x, y, W, h)
        style = ("verticalAlign=top;align=left;overflow=fill;html=1;whiteSpace=wrap;"
                 "rounded=0;fillColor=#FFFFFF;strokeColor=#000000;" + FONT)
        self.cells.append(
            f'<mxCell id="c_{cid}" value="{html.escape(label)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{W}" height="{h}" as="geometry"/></mxCell>')

    def text(self, txt, x, y, align="left"):
        self.n += 1
        w = int(len(txt) * CHAR) + 6
        if align == "right":
            x -= w
        elif align == "center":
            x -= w / 2
        style = (f"text;html=1;align={align};verticalAlign=middle;resizable=0;"
                 "fontFamily=Arial;fontSize=12;spacing=0;")
        self.cells.append(
            f'<mxCell id="t{self.n}" value="{html.escape(txt)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="16" as="geometry"/></mxCell>')

    def end_label(self, txt, p, q):
        """Кратность у конца p отрезка p-q."""
        if not txt:
            return
        (px, py), (qx, qy) = p, q
        if py == qy:                       # горизонтальный отрезок: над линией
            if qx > px:
                self.text(txt, px + 6, py - 19, "left")
            else:
                self.text(txt, px - 6, py - 19, "right")
        else:                              # вертикальный: справа от линии
            self.text(txt, px + 6, py + 4 if qy > py else py - 20, "left")

    def edge(self, src, dst, pts, kind="assoc", name="", m_src="", m_dst=""):
        base = "html=1;endSize=10;startSize=14;rounded=0;"
        style = {"assoc": base + "endArrow=open;",
                 "comp": base + "endArrow=none;startArrow=diamondThin;startFill=1;",
                 "aggr": base + "endArrow=none;startArrow=diamondThin;startFill=0;",
                 "dep": base + "endArrow=open;dashed=1;"}[kind]

        def rel(box, p):
            x, y, w, h = self.boxes[box]
            return (p[0] - x) / w, (p[1] - y) / h
        ex, ey = rel(src, pts[0])
        nx, ny = rel(dst, pts[-1])
        style += f"exitX={ex:.4f};exitY={ey:.4f};entryX={nx:.4f};entryY={ny:.4f};"
        if len(pts) > 2:
            style += "edgeStyle=orthogonalEdgeStyle;"
        way = "".join(f'<mxPoint x="{x}" y="{y}"/>' for x, y in pts[1:-1])
        way = f'<Array as="points">{way}</Array>' if way else ""
        self.n += 1
        self.cells.append(
            f'<mxCell id="e{self.n}" style="{style}" edge="1" parent="1" source="c_{src}" '
            f'target="c_{dst}"><mxGeometry relative="1" as="geometry">{way}</mxGeometry></mxCell>')
        self.end_label(m_src, pts[0], pts[1])
        self.end_label(m_dst, pts[-1], pts[-2])
        if name:                           # имя связи: под серединой самого длинного отрезка
            segs = list(zip(pts, pts[1:]))
            (ax, ay), (bx, by) = max(segs, key=lambda s: abs(s[0][0] - s[1][0]) + abs(s[0][1] - s[1][1]))
            if ay == by:
                self.text(name, (ax + bx) / 2, ay + 4, "center")
            else:
                self.text(name, ax + 6, (ay + by) / 2 - 8, "left")

    def save(self, fname):
        doc = ('<mxfile host="drawio"><diagram name="%s" id="%s"><mxGraphModel dx="1200" dy="800" grid="1" '
               'gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="0" pageScale="1" '
               'math="0" shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>%s</root></mxGraphModel>'
               '</diagram></mxfile>') % (fname, fname, "".join(self.cells))
        open(fname + ".drawio", "w", encoding="utf-8").write(doc)


def box(d, cid):
    return d.boxes[cid]


# ---------------- Сбор ----------------
d = Diagram()
R0, R1, R2 = 0, 270, 480
d.cls("desc", "CollectionDescriptor", [
    "scope: ScopeExpr", "primaryTarget: ObjectRef [0..1]",
    "incidentClasses: Set<IncidentClass>", "allowCheckpoint: bool",
    "storage: StorageParams", "kubeAuditLevel: AuditLevel", "access: Credentials"], X[0], R0)
d.cls("prof", "Profile", [
    "incidentClass: IncidentClass", "artifactTypes: Set<ArtifactType>"], X[1], R0)
d.cls("atype", "ArtifactType", [
    "id: string", "level: Level", "granularity: Granularity",
    "source: string", "volatilityRank: 1..15", "alternatives: List<Conditions>",
    "privileges: string", "timeout: Duration"], X[2], R0)
d.cls("prov", "Provenance", [
    "containerId, podUid: string", "namespace, node: string", "imageDigest: string",
    "source: string", "collector, toolVersion: string", "clockOffset: Duration"], X[3], R0)
d.cls("sess", "CollectionSession", [
    "id: UUID", "startedAt, finishedAt: UTC", "queue: List<CollectionTask>",
    "rootHash: string", "coverage(): float"], X[1], R1)
d.cls("task", "CollectionTask", [
    "type: ArtifactType", "object: ObjectRef", "status: TaskStatus",
    "key(): (rank, primaryOrder, typeId, objId)"], X[2], R1)
d.cls("art", "Artifact", [
    "id: UUID", "sha256: string", "size: int", "tStart, tEnd: UTC",
    "rawRef: Path", "status: TaskStatus", "integrityVerified: bool"], X[3], R1)
d.cls("env", "Environment", [
    "nodes, pods, containers, images", "capabilities: Set<Capability>",
    "clockOffset: Map<Node, Duration>", "resolve(scope): ResolvedScope"], X[0], R2)
d.cls("man", "ManifestEntry", [
    "seq: int", "payload: JSON", "prevHash: string", "hash: string"], X[1], R2)
d.cls("st", "TaskStatus", [
    "PLANNED, SKIPPED, COLLECTING,", "FAILED, STORED, VERIFIED,", "CORRUPTED, ANALYZED"],
    X[2], R2, stereotype="enumeration")
d.cls("cust", "CustodyRecord", [
    "time: UTC", "operation: {collect, store,", "  verify, read}",
    "actor: string", "observedHash: string"], X[3], R2)

y0 = 45
d.edge("desc", "prof", [(X[0] + W, y0), (X[1], y0)], "assoc", "selects", "1", "1..*")
d.edge("prof", "atype", [(X[1] + W, y0), (X[2], y0)], "aggr", "", "*", "1..*")
y1 = R1 + 40
d.edge("sess", "task", [(X[1] + W, y1), (X[2], y1)], "comp", "", "1", "1..*")
d.edge("task", "art", [(X[2] + W, y1), (X[3], y1)], "assoc", "produces", "1", "0..1")
cx = [x + W / 2 for x in X]
d.edge("task", "atype", [(cx[2], R1), (cx[2], box(d, "atype")[3])], "assoc", "", "*", "1")
d.edge("art", "prov", [(cx[3], R1), (cx[3], box(d, "prov")[3])], "comp", "", "1", "1")
d.edge("art", "cust", [(cx[3], R1 + box(d, "art")[3]), (cx[3], R2)], "comp", "", "1", "1..*")
d.edge("sess", "man", [(cx[1], R1 + box(d, "sess")[3]), (cx[1], R2)], "comp", "", "1", "1..*")
# ломаные от сессии к дескриптору (вверх) и к среде (вниз)
d.edge("sess", "desc", [(X[1], R1 + 25), (cx[0], R1 + 25), (cx[0], box(d, "desc")[3])], "assoc", "", "1", "1")
d.edge("sess", "env", [(X[1], R1 + 95), (cx[0], R1 + 95), (cx[0], R2)], "assoc", "", "1", "1")
d.save("class_collect")

# ---------------- Анализ ----------------
d = Diagram()
R0, R1 = 0, 270
d.cls("art", "Artifact", ["id: UUID", "sha256: string", "integrityVerified: bool"], X[0], R0)
d.cls("ev", "Event", [
    "t: UTC", "timeQuality: TimeQuality", "level: Level", "type: EventType",
    "actor, object: string", "ids: Map<IdType, string>", "attrs: Map",
    "sourceArtifact: UUID", "attributionStatus: string"], X[1], R0)
d.cls("find", "Finding", [
    "rule: Rule", "events: List<Event>", "sourceArtifacts: List<UUID>", "context: ContainerContext [0..1]",
    "tFirst, tLast: UTC", "severity: Severity", "attackTechnique: string"], X[2], R0)
d.cls("rep", "Report", [
    "session: CollectionSession", "artifacts: List<Artifact>", "timeline: List<Event>",
    "findings: List<Finding>", "coverage, attribution: float [0..1]", "rootHash: string"], X[3], R0)
d.cls("fact", "BindingFact", [
    "a, b: Identifier", "kind: {direct,", "  membership, hierarchy, parent}",
    "validFrom, validTo: UTC [0..1]", "sourceArtifact: UUID"], X[0], R1)
d.cls("ctx", "ContainerContext", [
    "containerId: string", "podUid, namespace: string", "node, imageDigest: string",
    "lineage(pid): List<Pid>"], X[1], R1)
d.cls("rule", "Rule", [
    "id: string", "incidentClasses: Set<IncidentClass>", "kind: RuleKind",
    "condition | steps p1..pm", "window: Duration", "threshold: int",
    "severity, attackTechnique"], X[2], R1)
d.cls("rk", "RuleKind", ["static, event,", "sequence, threshold"], X[3], R1, stereotype="enumeration")
d.cls("tq", "TimeQuality", ["exact, derived, collected"], X[3], R1 + 120, stereotype="enumeration")

y0 = 45
d.edge("art", "ev", [(X[0] + W, y0), (X[1], y0)], "assoc", "normalized into", "1", "0..*")
d.edge("find", "ev", [(X[2], y0), (X[1] + W, y0)], "assoc", "", "*", "0..*")
d.edge("rep", "find", [(X[3], y0), (X[2] + W, y0)], "comp", "", "1", "0..*")
y1 = R1 + 40
d.edge("fact", "ctx", [(X[0] + W, y1), (X[1], y1)], "assoc", "forms", "*", "1")
cx = [x + W / 2 for x in X]
d.edge("art", "fact", [(cx[0], box(d, "art")[3]), (cx[0], R1)], "assoc", "yields", "1", "0..*")
d.edge("ev", "ctx", [(cx[1], box(d, "ev")[3]), (cx[1], R1)], "assoc", "attributed to", "*", "0..1")
d.edge("find", "rule", [(cx[2], box(d, "find")[3]), (cx[2], R1)], "assoc", "matched by", "*", "1")
d.save("class_analysis")
print("ok")
