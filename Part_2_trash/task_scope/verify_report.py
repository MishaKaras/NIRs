from pathlib import Path
import hashlib, json, re, xml.etree.ElementTree as ET
import pymupdf
from PIL import Image, ImageDraw

root = Path(__file__).resolve().parents[2]
part = root / 'Part_2'
out = root / 'Part_2_trash/review_scope'
baseline = {k.replace('\\', '/'): v for k, v in json.loads((out / 'baseline.json').read_text(encoding='utf-8')).items()}
protected = [rel for rel in baseline if rel.startswith('Part_1/') or rel == 'Part_2/postanovka.typ']
changed_protected = [rel for rel in protected if hashlib.sha256((root / rel).read_bytes()).hexdigest() != baseline[rel]]
assert not changed_protected, changed_protected
assert 'Part_2/postanovka.typ' in protected and any(p.startswith('Part_1/') for p in protected)
source = '\n'.join(p.read_text(encoding='utf-8') for p in part.glob('*.typ'))
bib = (part / 'references.bib').read_text(encoding='utf-8')
keys = set(re.findall(r'@\w+\{([^,]+),', bib))
refs = {s.rstrip(':') for s in re.findall(r'@([A-Za-z][A-Za-z0-9_:-]+)', source)}
refs = {s for s in refs if ':' not in s and s != 'preview'}
fresh = [re.split(',', body, maxsplit=1)[0] for _, body in re.findall(r'@(article|inproceedings)\{(.*?)(?=\n@|\Z)', bib, re.S)
         if re.search(r'year\s*=\s*\{(202[1-9])\}', body)]
catalog = (part / '2chap.typ').read_text(encoding='utf-8').split(') <tbl:artifacts>')[0].split('table.header([*Тип*]')[1]
artifact_types = re.findall(r'^    \[\*?`([^`]+)`', catalog, re.M)
assert len(artifact_types) == 13, artifact_types
diagrams = ['attribute_flow','detection_flow','correlation','class_collect','class_analysis','class_rules','usecase']
diagram_texts = {}
for name in diagrams:
    folder = '2chap' if name == 'usecase' else '1chap'
    tree = ET.parse(root / f'Part_2_trash/drawio/{folder}/{name}.drawio')
    text = '\n'.join(c.get('value', '') for c in tree.iter('mxCell'))
    assert not re.search(r'allowCheckpoint|lineage|Процесс-предок|Порождён|цепочке предков|временное окно|threshold|sequence|контрольную точку', text, re.I), name
    assert (part / 'assets' / f'{name}.png').is_file()
    diagram_texts[name] = text
doc = pymupdf.open(part / 'main.pdf')
toc = doc.get_toc()
chapters = [(title, page) for level, title, page in toc if level == 1]
intro = next(page for title, page in chapters if title == 'ВВЕДЕНИЕ')
bibpage = next(page for title, page in chapters if title.startswith('СПИСОК'))
page_dir = out / 'pages'
page_dir.mkdir(exist_ok=True)
page_texts = []
for i, page in enumerate(doc, 1):
    page.get_pixmap(dpi=110).save(page_dir / f'{i:02}.png')
    page_texts.append(page.get_text())
    (page_dir / f'{i:02}.txt').write_text(page.get_text(), encoding='utf-8')
for begin in range(0, len(doc), 8):
    sheet = Image.new('RGB', (1200, 920), '#dddddd')
    draw = ImageDraw.Draw(sheet)
    for k, number in enumerate(range(begin + 1, min(begin + 9, len(doc) + 1))):
        im = Image.open(page_dir / f'{number:02}.png')
        im.thumbnail((295, 425))
        x, y = k % 4 * 300, k // 4 * 460
        sheet.paste(im, (x, y))
        draw.text((x + 8, y + 432), str(number), fill='black')
    sheet.save(out / f'sheet-{begin//8}.png')
old_doc = pymupdf.open(out / 'before/Part_2/main.pdf')
oldtexts = [p.get_text() for p in old_doc]
result = {
    'protected_files_unchanged': len(protected),
    'total_pages': len(doc), 'previous_total_pages': len(old_doc),
    'intro_page': intro, 'main_text_pages_so_far': bibpage - intro,
    'chapters': chapters, 'artifact_types': artifact_types,
    'active_requirement_rows': len(re.findall(r'^    \[\d\.\d\], .*?\[П\],', (part / '6appendixes.typ').read_text(encoding='utf-8'), re.M)),
    'deferred_requirement_rows': ['6.1--6.3', '8.3'],
    'missing_citation_keys': sorted(refs - keys),
    'uncited_bibliography_entries': sorted(keys - refs),
    'scientific_sources_2021_onward': len(fresh),
    'long_dashes_in_technical_text': {p.name: p.read_text(encoding='utf-8').count('—') + p.read_text(encoding='utf-8').count('---')
                                     for p in part.glob('*.typ') if p.name in ['intro.typ','1chap.typ','2chap.typ','3chap.typ','6appendixes.typ']},
    'revised_diagrams': diagrams,
    'pages_with_changed_text': [i for i, t in enumerate(page_texts, 1) if i > len(oldtexts) or t != oldtexts[i - 1]],
}
assert not result['missing_citation_keys'], result['missing_citation_keys']
assert not result['uncited_bibliography_entries'], result['uncited_bibliography_entries']
assert len(fresh) >= 10
assert not any(result['long_dashes_in_technical_text'].values())
(out / 'checks.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
print(json.dumps(result, ensure_ascii=False, indent=2))
