"""Изолированные пробы библиотек, не код прототипа. Запуск: py -3.11 probe.py."""
import sys, pathlib, json, hashlib, urllib.request, datetime, platform, struct, re
from importlib.metadata import version
BASE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(BASE / 'deps'))
import rfc8785
from jinja2 import Environment, select_autoescape

def save(name, data):
    (BASE / name).write_text(json.dumps(data, ensure_ascii=True, indent=2, allow_nan=False), encoding='utf-8')

sources = []
def fetch(url, name):
    path = BASE / name
    if not path.exists():
        path.write_bytes(urllib.request.urlopen(url, timeout=40).read())
    b = path.read_bytes()
    sources.append(dict(url=url, file=name, sha256=hashlib.sha256(b).hexdigest(), bytes=len(b)))
    return b

results = []
def check(name, obj, expected=None, reject=False, source=None):
    row = dict(name=name, expected=expected, expect_rejection=reject, source=source)
    try:
        out = rfc8785.dumps(obj)
        row.update(output=out.decode(), output_hex=out.hex(), passed=(not reject and (expected is None or out.decode() == expected)))
    except Exception as e:
        row.update(error=type(e).__name__, detail=str(e), passed=reject)
    results.append(row)

rfc_url = 'https://www.rfc-editor.org/rfc/rfc8785.txt'
rfc = fetch(rfc_url, 'rfc8785.txt').decode()
root = 'https://raw.githubusercontent.com/cyberphone/json-canonicalization/master/testdata/'
for name in ['values', 'arrays', 'french', 'structures', 'unicode', 'weird']:
    try:
        inp = fetch(root+'input/'+name+'.json', name+'.input.json')
        out = fetch(root+'output/'+name+'.json', name+'.expected.json')
        check('official_'+name, json.loads(inp), out.decode(), source=root)
    except Exception as e:
        results.append(dict(name='official_'+name, status='unavailable', error=str(e)))

# Таблица приложения B RFC: все строки с точным IEEE754 и ожиданием.
for h, expected in re.findall(r'\|\s*([0-9a-f]{16})\s*\|([^|]*)\|', rfc):
    number = struct.unpack('>d', bytes.fromhex(h))[0]
    expected = expected.strip()
    check('rfc_appendix_B_'+h, number, expected or None, reject=not expected, source=rfc_url+'#appendix-B')

keys = ['\u20ac', '\r', '\ufb33', '1', '\U0001f600', '\u0080', '\u00f6']
obj = dict.fromkeys(keys, 0)
expected_keys = ['\r', '1', '\u0080', '\u00f6', '\u20ac', '\U0001f600', '\ufb33']
expected = '{'+','.join(json.dumps(k, ensure_ascii=False)+':0' for k in expected_keys)+'}'
check('rfc_3_2_3_UTF16', obj, expected, source=rfc_url+'#section-3.2.3')
for name, value in [('NaN', float('nan')), ('Infinity', float('inf')), ('minusInfinity', -float('inf')), ('lone_surrogate', '\ud800')]:
    check(name, value, reject=True, source=rfc_url)

# Дубликаты теряются до JCS: отдельно фиксируем небезопасный и строгий вход.
duplicates = []
def pairs(items):
    d = {}
    for k, v in items:
        if k in d:
            raise ValueError('duplicate key: '+k)
        d[k] = v
    return d
for raw in ['{"a":1,"a":2}', '{"a":1,"\\u0061":2}', '{"outer":{"x":1,"x":2}}']:
    row = dict(input=raw, default_parse=json.loads(raw), default_then_jcs=rfc8785.dumps(json.loads(raw)).decode())
    try:
        json.loads(raw, object_pairs_hook=pairs)
        row['strict_rejected'] = False
    except ValueError as e:
        row.update(strict_rejected=True, strict_error=str(e))
    duplicates.append(row)

comparisons = []
for name, value in [('negative_zero', -0.0), ('one', 1.0), ('exponent', 1e-6), ('utf16', obj)]:
    plain = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    canonical = rfc8785.dumps(value).decode()
    comparisons.append(dict(name=name, sorted_json=plain, jcs=canonical, differs=plain != canonical))

html = []
env = Environment(autoescape=select_autoescape(default_for_string=True, default=True))
for name, template, value in [
    ('text', '<pre>{{v}}</pre>', '<img src=x onerror=alert(1)> & "'),
    ('attribute', '<p title="{{v}}">x</p>', '" onmouseover="alert(1)'),
    ('url_scheme', '<a href="{{v}}">x</a>', 'javascript:alert(1)'),
    ('script_context', '<script>const v="{{v}}";</script>', '";alert(1);//'),
    ('closing_script', '<script>const v={{v|tojson}};</script>', '</script><img src=x onerror=alert(1)>')]:
    html.append(dict(name=name, input=value, template=template, output=env.from_string(template).render(v=value)))
unsafe = Environment(autoescape=False).from_string('<pre>{{v}}</pre>').render(v='<img src=x onerror=alert(1)>')
html.append(dict(name='autoescape_off_control', output=unsafe))

class Sink:
    def __init__(self): self.h = hashlib.sha256(); self.n = 0; self.calls = 0
    def write(self, b): self.h.update(b); self.n += len(b); self.calls += 1
sink = Sink()
value = {'events': [{'n': i, 's': 'тест'} for i in range(10000)]}
rfc8785.dump(value, sink)
buffered = rfc8785.dumps(value)
streaming = dict(records=10000, bytes=sink.n, write_calls=sink.calls, sha256=sink.h.hexdigest(), matches_buffered=sink.h.digest() == hashlib.sha256(buffered).digest(), note='Проверка совпадения байтов; расход памяти и скорость не измерялись, объект уже в памяти')
meta = dict(local_time=datetime.datetime.now().astimezone().isoformat(), utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), python=sys.version, executable=sys.executable, platform=platform.platform(), versions={p:version(p) for p in ['rfc8785','Jinja2','MarkupSafe']}, sources=sources, limitations=['Go и Rust не выполнялись: toolchain не найден в PATH', 'HTML проверен по строкам вывода без браузера', 'Негативные тесты duplicates/nonfinite основаны на требованиях RFC, это не отдельный официальный корпус'])
save('results.json', dict(environment=meta, jcs=results, duplicates=duplicates, sorted_json_control=comparisons, html=html, streaming=streaming))
print(json.dumps(dict(versions=meta['versions'], jcs_passed=sum(x.get('passed',False) for x in results), jcs_failed=[x for x in results if x.get('passed') is False], duplicates=duplicates, html=html, streaming=streaming), ensure_ascii=True, indent=2))
