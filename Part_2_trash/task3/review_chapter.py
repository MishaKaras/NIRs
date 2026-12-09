from pathlib import Path
import json
import re

import pymupdf
from PIL import Image, ImageDraw

root = Path(__file__).resolve().parents[2]
part = root / 'Part_2'
out = root / 'Part_2_trash' / 'review_stack'
out.mkdir(exist_ok=True)
doc = pymupdf.open(part / 'main.pdf')
toc = doc.get_toc()
chapters = [(title, page) for level, title, page in toc if level == 1]
start = next(page for title, page in chapters if title.startswith('4 '))
bib = next(page for title, page in chapters if title.startswith('СПИСОК'))
intro = next(page for title, page in chapters if title == 'ВВЕДЕНИЕ')
appendix = next(page for title, page in chapters if title.startswith('Г '))
source = '\n'.join(f.read_text(encoding='utf-8') for f in part.glob('*.typ'))
bib_source = (part / 'references.bib').read_text(encoding='utf-8')
keys = set(re.findall(r'@\w+\{([^,]+),', bib_source))
refs = {s.rstrip(':') for s in re.findall(r'@([A-Za-z][A-Za-z0-9_:-]+)', source)}
refs = {s for s in refs if ':' not in s and s != 'preview'}
scientific = re.findall(r'@(article|inproceedings)\{(.*?)(?=\n@|\Z)', bib_source, re.S)
fresh = [re.split(r',', body, 1)[0] for _, body in scientific
         if re.search(r'year\s*=\s*\{(202[1-9])\}', body)]
pages = sorted(set(range(start, bib)) | set(range(appendix, len(doc) + 1))
               | {22, 23, 28, 29, 30, 31, 33, 34, 43, 47, 58, 59, 60})
warnings = []
for number in pages:
    page = doc[number - 1]
    page.get_pixmap(dpi=120).save(out / f'page-{number:02}.png')
    for word in page.get_text('words'):
        if word[2] > page.rect.width - 37 or word[0] < 75:
            warnings.append({'page': number, 'text': word[4], 'box': word[:4]})
for begin in range(0, len(pages), 8):
    sheet = Image.new('RGB', (1200, 900), '#dddddd')
    draw = ImageDraw.Draw(sheet)
    for k, number in enumerate(pages[begin:begin + 8]):
        im = Image.open(out / f'page-{number:02}.png')
        im.thumbnail((295, 420))
        x, y = k % 4 * 300, k // 4 * 450
        sheet.paste(im, (x, y))
        draw.text((x + 8, y + 425), str(number), fill='black')
    sheet.save(out / f'sheet-{begin//8}.png')
result = {
    'total_pages': len(doc), 'intro_page': intro,
    'main_text_pages_so_far': bib - intro,
    'chapter4_pages': [start, bib - 1],
    'appendix_d_page': appendix,
    'missing_citation_keys': sorted(refs - keys),
    'uncited_bibliography_entries': sorted(keys - refs),
    'scientific_sources_2021_onward': len(fresh),
    'em_dashes_in_chapter4': (part / '3chap.typ').read_text(encoding='utf-8').count('\u2014'),
    'margin_warnings': warnings,
    'chapters': chapters,
}
(out / 'checks.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
print(json.dumps(result, ensure_ascii=False, indent=2))
