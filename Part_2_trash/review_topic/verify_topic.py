from pathlib import Path
import hashlib
import json

import pymupdf

root = Path(__file__).resolve().parents[2]
out = Path(__file__).resolve().parent
part = root / 'Part_2'
source = (part / 'postanovka.typ').read_text(encoding='utf-8')
stage = source[source.index('+ *разработать модель'):source.index('*Ключевая научная проблема*')]
assert stage == (out / 'stage2_before.txt').read_text(encoding='utf-8')
baseline = json.loads((out / 'baseline.json').read_text(encoding='utf-8-sig'))
changed = []
for item in baseline:
    path = Path(item['Path'])
    if hashlib.sha256(path.read_bytes()).hexdigest().upper() != item['Hash']:
        changed.append(str(path.relative_to(root)))
assert not any(name.startswith('Part_1') for name in changed)

doc = pymupdf.open(part / 'main.pdf')
texts = [page.get_text() for page in doc]
title = ' '.join(texts[0].split())
expected = ('СИСТЕМА СБОРА, ОБРАБОТКИ И АНАЛИЗА ЦИФРОВЫХ АРТЕФАКТОВ '
            'В КОНТЕЙНЕРНЫХ СРЕДАХ ДЛЯ РАССЛЕДОВАНИЯ ИНЦИДЕНТОВ '
            'ИНФОРМАЦИОННОЙ БЕЗОПАСНОСТИ')
assert expected in title
toc = [(title, page) for level, title, page in doc.get_toc() if level == 1]
intro = next(page for title, page in toc if title == 'ВВЕДЕНИЕ')
bib = next(page for title, page in toc if title.startswith('СПИСОК'))
assert bib - intro <= 50
pages = set(range(intro, 10)) | {1}
pages.update(page for title, page in toc if title.startswith(('2 ', '3 ')))
pages.update(i + 1 for i, t in enumerate(texts) if 'Блок-схема сбора, обработки' in t)
pages = sorted(pages)
for number in pages:
    doc[number - 1].get_pixmap(dpi=100).save(out / f'page-{number:02}.png')
for start in range(0, len(pages), 6):
    sheet_doc = pymupdf.open()
    sheet = sheet_doc.new_page(width=840, height=1800)
    for k, number in enumerate(pages[start:start + 6]):
        x, y = (k % 2) * 420, (k // 2) * 600
        sheet.insert_image(pymupdf.Rect(x, y, x + 420, y + 575),
                           filename=str(out / f'page-{number:02}.png'))
        sheet.insert_text((x + 10, y + 590), str(number), fontsize=12)
    sheet.get_pixmap().save(out / f'sheet-{start // 6}.png')
    sheet_doc.close()
report = {'stage2_unchanged': True, 'part1_unchanged': True,
          'title_matches': True, 'total_pages': len(doc),
          'main_text_pages_so_far': bib - intro, 'rendered_pages': pages,
          'changed_report_files': changed, 'chapters': toc}
(out / 'checks.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
print(json.dumps(report, ensure_ascii=False, indent=2))
