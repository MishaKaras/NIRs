from pathlib import Path
import re,json
import pymupdf
from PIL import Image,ImageDraw

root=Path(__file__).resolve().parents[2]
p=root/'Part_2'
out=root/'Part_2_trash/review_revision'
out.mkdir(exist_ok=True)
d=pymupdf.open(p/'main.pdf')
print('Страниц PDF:',len(d))
for level,title,page in d.get_toc():
    if level==1:print(page,title)
sources='\n'.join(f.read_text(encoding='utf-8') for f in p.glob('*.typ'))
bib=(p/'references.bib').read_text(encoding='utf-8')
keys=set(re.findall(r'@\w+\{([^,]+),',bib))
rawrefs=[x.rstrip(':') for x in re.findall(r'@([A-Za-z][A-Za-z0-9_:-]+)',sources)]
refs={x for x in rawrefs if ':' not in x and x != 'preview'}
print('Без ссылок в тексте:',sorted(keys-refs))
print('Отсутствующие ссылки:',sorted(refs-keys))
print('Длинные тире в главе:',(p/'1chap.typ').read_text(encoding='utf-8').count('—'))
print('Псевдокод в Typst:',[(f.name,n+1) for f in p.glob('*.typ') for n,line in enumerate(f.read_text(encoding='utf-8').splitlines()) if 'pseudocode' in line or 'Псевдокод' in line])
for i,page in enumerate(d):
    page.get_pixmap(dpi=90).save(out/f'page-{i+1:02}.png')
for begin in range(0,len(d),8):
    w,h=300,424
    im=Image.new('RGB',(w*4,(h+25)*2),'#dddddd')
    draw=ImageDraw.Draw(im)
    for j in range(begin,min(begin+8,len(d))):
        src=Image.open(out/f'page-{j+1:02}.png');src.thumbnail((w,h))
        x,y=(j-begin)%4*w,(j-begin)//4*(h+25)
        im.paste(src,(x,y));draw.text((x+5,y+h+3),str(j+1),fill='black')
    im.save(out/f'sheet-{begin//8}.png')
print('Проверочные изображения:',out)
