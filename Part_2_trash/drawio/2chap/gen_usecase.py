import os
"""UML-диаграмма вариантов использования с проверкой пересечений.
Запуск: python gen_usecase.py -> usecase.drawio
Версия 2: без роли «Проверяющий» и варианта «Экспортировать сессию»."""

FS = int(os.environ.get("FS", 19))                     # шрифт эллипсов и актёров
EW, EH = int(os.environ.get("EW", 260)), 92            # размер эллипса
X0 = 200                                               # левая колонка (середина дуги)
X1 = X0 + int(os.environ.get("DX", 340))               # правая колонка
SG = float(os.environ.get("SG", 80))                   # изгиб дуги левой колонки
STEP = int(os.environ.get("STEP", 160))
Y0 = 50
cases = [  # id, текст, связан с: I (исследователь), E (среда)
    ("u1", "Подготовить дескриптор сбора", "I"),
    ("u2", "Выполнить сбор артефактов", "IE"),
    ("u3", "Разведать среду", ""),
    ("u6", "Обработать и проанализировать данные", "I"),
    ("u5", "Проверить целостность сессии", "I"),
    ("u7", "Сформировать и просмотреть отчёт", "I"),
]
dep = [("u2", "u3", "«include»"), ("u6", "u5", "«include»"), ("u7", "u5", "«include»")]

# левая колонка по дуге: середина правее, края левее
left = ["u1", "u2", "u6", "u5", "u7"]
arc = [-SG, 0, SG * 0.4, 0, -SG]
pos = {c: (X0 + dx, Y0 + i * STEP) for i, (c, dx) in enumerate(zip(left, arc))}
pos["u3"] = (X1, Y0 + 10)
cen = {cid: (x + EW / 2, y + EH / 2) for cid, (x, y) in pos.items()}

IX = float(os.environ.get("IX", 0))
AY = float(os.environ.get("AY", 1.25))
actors = {"I": (IX, cen["u6"][1] + AY * STEP), "E": (X1 + EW + 75, cen["u2"][1])}
# актёр: центр (x+20, y); прямоугольник 40x80

def inside_ellipse(px, py, c, shrink=0):
    cx, cy = cen[c]
    return ((px - cx) / (EW / 2 + shrink)) ** 2 + ((py - cy) / (EH / 2 + shrink)) ** 2 < 1

def seg_hits(a, b, skip):
    (ax, ay), (tx, ty) = a, b
    for k in range(1, 400):
        t = k / 400
        px, py = ax + (tx - ax) * t, ay + (ty - ay) * t
        for o, _, _ in cases:
            if o not in skip and inside_ellipse(px, py, o, 8):
                return o
    return None

problems = []
for c, _, links in cases:
    for L in links:
        ax, ay = actors[L]
        o = seg_hits((ax + 20, ay), cen[c], {c})
        if o:
            problems.append((L, c, o))
for a, b, _ in dep:
    o = seg_hits(cen[a], cen[b], {a, b})
    if o:
        problems.append((a, b, o))
# подпись «Исследователь» под фигурой не должна попадать на линии
lx, ly = actors["I"][0] + 20, actors["I"][1] + 40
for c, _, links in cases:
    if "I" in links:
        ax, ay = actors["I"][0] + 20, actors["I"][1]
        tx, ty = cen[c]
        for k in range(1, 400):
            t = k / 400
            px, py = ax + (tx - ax) * t, ay + (ty - ay) * t
            if abs(px - lx) < 68 and ly < py < ly + 24:
                problems.append(("label I", c, "")); break
# зазор между эллипсами соседних колонок
for a in left:
    for b in ("u3",):
        (xa, ya), (xb, yb) = pos[a], pos[b]
        if xb - (xa + EW) < 40 and abs(ya - yb) < EH + 10:
            problems.append(("gap", a, b))
print("пересечения:", sorted(set(problems)) or "нет")
assert not problems, problems

def cell(id_, val, style, x, y, w, h):
    return (f'<mxCell id="{id_}" value="{val}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
def edge(id_, s, t, style, val=""):
    offset = ""
    if val:
        ax, ay = cen[s]; bx, by = cen[t]
        ox, oy = (85, 0) if abs(bx-ax) < abs(by-ay) else (0, -32)
        offset = f'<mxPoint x="{ox}" y="{oy}" as="offset"/>'
    return (f'<mxCell id="{id_}" value="{val}" style="{style}" edge="1" parent="1" source="{s}" target="{t}">'
            f'<mxGeometry relative="1" as="geometry">{offset}</mxGeometry></mxCell>')

F = f"fontFamily=Arial;fontSize={FS};"
out = []
top = Y0 - 50
bottom = max(y for _, y in pos.values()) + EH + 20
bx = min(x for x, _ in pos.values()) - 20
out.append(cell("sys", "Система сбора, обработки и анализа артефактов",
                "rounded=0;whiteSpace=wrap;html=1;fillColor=none;strokeColor=#000000;fontStyle=1;verticalAlign=top;spacingTop=6;" + F,
                bx, top, X1 + EW + 20 - bx, bottom - top))
for c, txt, _ in cases:
    x, y = pos[c]
    out.append(cell(c, txt, "ellipse;whiteSpace=wrap;html=1;fillColor=#FFFFFF;strokeColor=#000000;spacingLeft=14;spacingRight=14;" + F, x, y, EW, EH))
names = {"I": "Исследователь", "E": "Исследуемая&lt;br&gt;среда"}
for L, (x, y) in actors.items():
    out.append(cell("a" + L, names[L], "shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top;html=1;fillColor=#FFFFFF;strokeColor=#000000;" + F,
                    x, y - 40, 40, 80))
n = 0
for c, _, links in cases:
    for L in links:
        n += 1
        out.append(edge(f"s{n}", "a" + L, c, "endArrow=none;html=1;"))
for s, t, lab in dep:
    n += 1
    out.append(edge(f"d{n}", s, t, f"endArrow=open;endSize=10;dashed=1;html=1;labelBackgroundColor=#FFFFFF;fontFamily=Arial;fontSize={FS-2};", lab))
doc = ('<mxfile host="drawio"><diagram name="usecase" id="usecase"><mxGraphModel dx="900" dy="700" grid="1" gridSize="10" '
       'guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="0" pageScale="1" math="0" shadow="0"><root>'
       '<mxCell id="0"/><mxCell id="1" parent="0"/>' + "".join(out) + '</root></mxGraphModel></diagram></mxfile>')
open("usecase.drawio", "w", encoding="utf-8").write(doc)
minx = actors["I"][0] + 20 - 70
maxx = X1 + EW + 75 + 20 + 60
print("ширина", maxx - minx, "шрифт pt", round(FS * 468 / (maxx - minx), 1))
