"""Применение согласованного аудита и генерация редактируемых схем draw.io."""
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
P = ROOT / 'Part_2'
D = ROOT / 'Part_2_trash/drawio/1chap'

def edit(path, old, new):
    text = path.read_text(encoding='utf-8')
    if old not in text:
        raise ValueError(f'Не найден фрагмент в {path}: {old[:80]}')
    path.write_text(text.replace(old, new), encoding='utf-8')

(P/'1chap.typ').write_text((Path(__file__).parent/'revised_chapter.typ').read_text(encoding='utf-8'), encoding='utf-8')
edit(P/'intro.typ', 'Научная новизна результатов этапа связана с формальной моделью сбора и анализа. В ней задачи сбора строятся как пары «тип артефакта, объект» с учётом гранулярности, перечень собранных артефактов защищён хеш-цепочкой манифеста, а события разных уровней стека связываются через двухуровневую модель идентификаторов, учитывающую повторное использование номеров процессов и наследование контекста по дереву процессов.',
     'Отличие предложенного решения состоит в совместном применении приоритизированного сбора, контроля целостности и корреляции артефактов разных уровней контейнерной среды. Для описания происхождения данных адаптированы понятия PROV-DM, для атрибуции событий используется типизированный граф связей, для временной корреляции семантика группировки и окон Sigma. Собственная часть разработки включает каталог и профили сбора, правила допустимых связей и обработку неоднозначных результатов. Эффективность этих решений подлежит проверке на лабораторных сценариях.')
edit(P/'postanovka.typ', 'Формализовать метод первого этапа:', 'Уточнить метод первого этапа на основе существующих моделей происхождения данных и корреляции событий:')
edit(P/'postanovka.typ', 'формирования отчёта, оценить их сложность;', 'формирования отчёта, определить условия применимости и проверяемые свойства;')
edit(P/'main.typ', '// Псевдокод алгоритмов: подпись сверху, как у листингов\n#show figure.where(kind: "algorithm"): set figure.caption(position: top)\n#show figure.where(kind: "algorithm"): set align(left)\n#show figure.caption.where(kind: "algorithm"): set align(left)\n', '// Алгоритмы представлены блок-схемами и UML-диаграммой деятельности.\n')
f=P/'6appendixes.typ'
s=f.read_text(encoding='utf-8').replace('#import "@preview/lovelace:0.3.0": pseudocode-list\n','')
start=s.index('= Псевдокод алгоритма')
end=s.index('= Спецификация функциональных',start)
s=s[:start]+'''= Блок-схемы алгоритмов обработки <app-b>

Общая последовательность алгоритмов А1--А7 приведена на рисунке @fig:pipeline. При нарушении целостности манифеста анализ завершается диагностикой.

#figure(image("assets/pipeline_flow.png", width: 90%), caption: [Блок-схема общего процесса сбора и анализа А1--А7]) <fig:pipeline>

#pagebreak()
Алгоритм А6 применяется к проверенным конфигурационным данным и нормализованным событиям. Состояние временных правил ведётся раздельно по группам; неопределённые связи не объединяются предположением.

#figure(image("assets/detection_flow.png", width: 100%), caption: [Блок-схема поиска индикаторов компрометации А6]) <fig:detection>

'''+s[end:]
# Уточнения проверок, вызванные аудитом модели; новых номеров требований не вводится.
s=s.replace('для гранулярности «контейнер» все поля заполнены, для «узел» заполнены узел, источник, коллектор и версия', 'обязательные поля заполнены; неприменимые поля (например, UID пода для Docker) явно помечены')
s=s.replace('все процессы контейнеров области отнесены к своим контейнерам', 'на размеченных полных данных процессы отнесены правильно; два контейнера одного пода не объединяются, конфликт даёт неоднозначность')
s=s.replace('учёт повторного использования PID: процесс определяется узлом, PID и временем запуска', 'учёт повторного PID: узел, загрузка ОС, PID и время создания; неизвестные интервалы не подменяются догадкой')
s=s.replace('наследование контекста по дереву процессов для завершившихся процессов', 'происхождение завершившихся процессов по подтверждённому дереву, отдельно от текущего членства')
s=s.replace('`execve` завершившегося дочернего процесса отнесён к контейнеру родителя', 'при полной родословной происхождение установлено, при разрыве неизвестно; execve не считается созданием процесса')
s=s.replace('значение есть в отчёте', 'значение и счётчики есть в отчёте; при пустом знаменателе указано «не определено»')
s=s.replace('при остановленной службе auditd $"Cap"$ не содержит `auditd`, после запуска содержит', 'доступный сохранённый журнал учитывается независимо от службы; недоступный источник отмечен с причиной')
f.write_text(s,encoding='utf-8')
f=P/'2chap.typ'; s=f.read_text(encoding='utf-8')
s=s.replace('каталога $A$', 'каталога типов артефактов')
s=s.replace('дескриптор с двумя классами', 'дескриптор с двумя классами')
s=s.replace('определяет $"Cap"$ и смещение часов узла', 'определяет `Cap` и доступные сведения о синхронизации часов')
s=s.replace('а снимается она быстро: в экспериментах ConPoint среднее время создания составило 0,537 с @gharaibeh2024don', 'возможность исследования таких снимков показана в ConPoint @gharaibeh2024don; затраты времени для нашего стенда подлежат измерению')
s=s.replace('Например, при остановленной службе auditd множество $"Cap"$ не должно содержать `auditd`, а задачи, которым он нужен, должны получить статус «Пропущен» с указанием недостающей возможности.', 'Остановка auditd не означает недоступности уже сохранённого журнала. Разведка проверяет доступ к данным и полноту периода регистрации; если файл недоступен, задача получает статус «Пропущен» с причиной, если период неполон, это ограничение отражается в отчёте.')
s=s.replace('с множеством объектов ${o^*}$', 'с ограничением области задач первичным контейнером')
s=s.replace('Для контрольной точки модель пришлось уточнить. Она снимается не для каждого контейнера области, а только для первичной цели, поэтому к гранулярностям второй главы добавлена ещё одна, «первичная цель», с ограничением области задач первичным контейнером.', 'Контрольная точка сохраняет гранулярность контейнера, но создаётся только для первичной цели при разрешающем флаге, как установлено во второй главе.')
s=s.replace('Он же даёт связь «процесс и родитель» для процессов, завершившихся до сбора, без которой не работает наследование контекста по дереву процессов (ФТ-8.3).', 'Восстановление родства завершившихся процессов требует достаточных правил регистрации их создания и завершения; одних записей execve недостаточно. При неполных данных происхождение остаётся неизвестным (ФТ-8.3).')
s=s.replace('последовательности объединяют `k8s.audit`, `ctr.upper` или `host.audit` и `ctr.net`, пороговые правила применяются к журналу DNS.', 'последовательности объединяют исторические события `k8s.audit` и `host.audit` при однозначной привязке к одной группе. Снимки `ctr.upper` и `ctr.net` дополняют контекст, но не доказывают время исполнения файла или установления соединения. Пороговые правила применяются к журналу DNS; атрибуция IP к поду требует подтверждённого интервала, контейнер внутри многоконтейнерного пода по одному IP не определяется.')
s=s.replace('Дескриптор сбора задаётся файлом YAML и соответствует кортежу $D$ из второй главы', 'Дескриптор сбора задаётся файлом YAML и соответствует составу задания из второй главы')
s=s.replace('смещение измеряется и учитывается, но не устраняется', 'известное смещение документируется и учитывается, а неизвестная погрешность сохраняется как ограничение')
s=s.replace('остальные 30 подпунктов выполняются полностью', 'остальные 30 подпунктов запланированы к реализации в полном объёме')
s=s.replace('из них 30 выполняются прототипом полностью и один частично', 'из них 30 запланированы к реализации полностью и один частично')
f.write_text(s,encoding='utf-8')

# Библиографические основы; дата доступа относится к текущей проверке.
with (P/'references.bib').open('a',encoding='utf-8') as f:
    f.write('''
@online{prov2013,
  title = {PROV-DM: The PROV Data Model},
  author = {Moreau, Luc and Missier, Paolo},
  organization = {W3C},
  year = {2013},
  note = {W3C Recommendation, 30 April 2013},
  url = {https://www.w3.org/TR/prov-dm/},
  urldate = {2026-11-15}
}
@misc{rfc8785,
  title = {JSON Canonicalization Scheme (JCS): RFC 8785},
  author = {Rundgren, Anders and Jordan, Bradley and Erdtman, Samuel},
  year = {2020},
  publisher = {RFC Editor},
  url = {https://www.rfc-editor.org/rfc/rfc8785},
  urldate = {2026-11-15}
}
@online{linuxproc,
  title = {The /proc Filesystem. The Linux Kernel Documentation},
  organization = {The Linux Kernel Organization},
  url = {https://docs.kernel.org/filesystems/proc.html},
  urldate = {2026-11-15}
}
''')

class Diagram:
    def __init__(self,name):
        self.name=name; self.boxes={}
        self.tree=ET.Element('mxfile',host='drawio')
        page=ET.SubElement(self.tree,'diagram',name=name,id=name)
        graph=ET.SubElement(page,'mxGraphModel',grid='1',gridSize='10',page='0')
        self.root=ET.SubElement(graph,'root')
        ET.SubElement(self.root,'mxCell',id='0');ET.SubElement(self.root,'mxCell',id='1',parent='0')
    def node(self,id,label,x,y,w=280,h=60,shape='process'):
        styles={'process':'rounded=0;', 'decision':'rhombus;', 'terminal':'rounded=1;arcSize=50;', 'text':'text;strokeColor=none;fillColor=none;'}
        c=ET.SubElement(self.root,'mxCell',id=id,value=label,style=styles[shape]+'whiteSpace=wrap;html=1;fontFamily=Arial;fontSize=16;fillColor=#FFFFFF;strokeColor=#000000;spacing=6;',vertex='1',parent='1')
        ET.SubElement(c,'mxGeometry',x=str(x),y=str(y),width=str(w),height=str(h),**{'as':'geometry'})
        self.boxes[id]=(x,y,w,h)
    def edge(self,a,b,label='',points=None,style=''):
        c=ET.SubElement(self.root,'mxCell',id='edge'+str(len(self.root)),value=label,style='edgeStyle=orthogonalEdgeStyle;rounded=0;endArrow=block;endSize=7;html=1;fontFamily=Arial;fontSize=14;labelBackgroundColor=#FFFFFF;'+style,edge='1',parent='1',source=a,target=b)
        g=ET.SubElement(c,'mxGeometry',relative='1',**{'as':'geometry'})
        if points:
            ar=ET.SubElement(g,'Array',**{'as':'points'})
            for x,y in points: ET.SubElement(ar,'mxPoint',x=str(x),y=str(y))
    def save(self):
        ET.indent(self.tree)
        ET.ElementTree(self.tree).write(D/(self.name+'.drawio'),encoding='utf-8',xml_declaration=True)

d=Diagram('pipeline_flow')
steps=[('start','Начало', 'terminal'),('a1','А1. Проверить задание,<br>зафиксировать область и очередь','process'),('a2','А2. Собрать данные,<br>зафиксировать корень сбора','process'),('a3','А3. Проверить манифест<br>и хеши артефактов','process'),('ok','Манифест целостен?','decision'),('a4','А4. Нормализовать данные,<br>построить связи и атрибуцию','process'),('a5','А5. Построить временную шкалу','process'),('a6','А6. Проверить условия правил','process'),('a7','А7. Проверить данные,<br>сформировать отчёт и новый корень','process'),('end','Конец','terminal')]
for i,(id,lab,sh) in enumerate(steps):d.node(id,lab,70,i*95,320,65,sh)
for (a,_,_),(b,_,_) in zip(steps,steps[1:]):d.edge(a,b,'Да' if a=='ok' else '')
d.node('err','Сообщить о нарушении<br>и завершить анализ',450,380,260,65)
d.edge('ok','err','Нет');d.save()

d=Diagram('attribute_flow')
for id,lab,x,y,w,h,sh in [
 ('s','Начало А4',180,0,300,42,'terminal'),
 ('norm','Нормализовать проверенные данные;<br>сохранить источники и смысл времени',160,65,340,60,'process'),
 ('graph','Построить объекты и типизированные<br>связи с временными основаниями',160,150,340,60,'process'),
 ('more','Есть следующее событие?',210,235,240,70,'decision'),
 ('cand','Определить кандидатов по прямому<br>идентификатору или принадлежности процесса',160,335,340,60,'process'),
 ('unique','Ровно один кандидат?',210,425,240,70,'decision'),
 ('bind','Записать однозначную связь<br>с контейнером и её основания',160,525,340,60,'process'),
 ('unknown','Сохранить отсутствие связи<br>или неоднозначность',540,425,240,70,'process'),
 ('lineage','Отдельно проверить происхождение<br>по подтверждённым предкам',160,620,340,60,'process'),
 ('save','Сохранить контекст, ограничения<br>и ссылки на исходные артефакты',160,715,340,60,'process'),
 ('end','Вернуть события и связи',550,235,230,70,'terminal')]:d.node(id,lab,x,y,w,h,sh)
d.edge('s','norm');d.edge('norm','graph');d.edge('graph','more');d.edge('more','cand','Да');d.edge('more','end','Нет')
d.edge('cand','unique');d.edge('unique','bind','Да');d.edge('unique','unknown','Нет')
d.edge('bind','lineage');d.edge('unknown','lineage',points=[(660,650)],style='exitX=0.5;exitY=1;entryX=1;entryY=0.5;')
d.edge('lineage','save');d.edge('save','more',points=[(80,745),(80,270)],style='exitX=0;exitY=0.5;entryX=0;entryY=0.5;');d.save()

d=Diagram('detection_flow')
for id,lab,x,y,w,h,sh in [
 ('s','Начало А6',180,0,300,42,'terminal'),
 ('static','Проверить статические условия;<br>записать находки со ссылками',160,65,340,60,'process'),
 ('groups','Разделить события по подтверждённым<br>контекстам и упорядочить по времени',160,150,340,60,'process'),
 ('more','Есть следующая запись?',210,235,240,70,'decision'),
 ('event','Проверить условия одного события;<br>сохранить срабатывания',160,335,340,60,'process'),
 ('time','Время пригодно<br>для временного правила?',200,425,260,85,'decision'),
 ('window','Удалить устаревшие записи и совпадения;<br>добавить запись в окно своей группы',160,545,340,60,'process'),
 ('rule','Проверить порог и продвижение шагов;<br>завершённые цепочки сохранить',160,640,340,60,'process'),
 ('limit','Лимит состояния<br>превышен?',210,735,240,75,'decision'),
 ('warn','Отметить неполноту анализа<br>и сохранить диагностику',550,735,240,75,'process'),
 ('end','Вернуть находки<br>и ограничения обработки',550,235,240,70,'terminal')]:d.node(id,lab,x,y,w,h,sh)
d.edge('s','static');d.edge('static','groups');d.edge('groups','more');d.edge('more','event','Да');d.edge('more','end','Нет')
d.edge('event','time');d.edge('time','window','Да');d.edge('time','more','Нет',[(80,470),(80,270)],'exitX=0;exitY=0.5;entryX=0;entryY=0.5;')
d.edge('window','rule');d.edge('rule','limit');d.edge('limit','warn','Да');d.edge('limit','more','Нет',[(30,775),(30,270)],'exitX=0;exitY=0.5;entryX=0;entryY=0.5;')
d.edge('warn','end',points=[(840,775),(840,270)],style='exitX=1;exitY=0.5;entryX=1;entryY=0.5;');d.save()

d=Diagram('correlation')
for id,lab,x,y,w,h in [('event','Событие журнала',0,0,220,60),('proc','Процесс<br>узел, загрузка, PID, создание',0,140,220,70),('cgroup','cgroup',0,300,220,60),('ctr','Контейнер',0,440,220,60),('pod','Под',380,440,220,60),('ns','Пространство имён',380,300,220,60),('node','Узел',380,0,220,60),('parent','Процесс-предок',380,140,220,70)]: d.node(id,lab,x,y,w,h)
d.edge('event','proc','относится к');d.edge('proc','cgroup','входит в');d.edge('cgroup','ctr','относится к');d.edge('ctr','pod','входит в');d.edge('pod','ns','относится к')
d.edge('proc','parent','порождён',style='dashed=1;');d.edge('parent','node','размещён на')
d.node('note','Сплошные связи: атрибуция и иерархия.<br>Пунктир: происхождение, проверяется отдельно.<br>Общий под или узел не определяет контейнер.<br>У каждой связи есть время и артефакт-основание.',0,550,600,100,'text');d.save()

for name in ['state_artifact','collect_algorithm']:
    f=D/(name+'.drawio');s=f.read_text(encoding='utf-8')
    s=s.replace('[pre(a) ⊆ Cap]&lt;br&gt;задача выбрана&lt;br&gt;из очереди','[условия выполнены]&lt;br&gt;задача выбрана&lt;br&gt;из очереди')
    s=s.replace('[pre(a) ⊆ Cap]','[условия выполнены]').replace('[pre(a) ⊄ Cap]','[нет доступного способа]')
    s=s.replace('Добавить запись m&lt;sub&gt;i&lt;/sub&gt; в манифест:&lt;br&gt;H&lt;sub&gt;i&lt;/sub&gt; = SHA-256(H&lt;sub&gt;i−1&lt;/sub&gt; ‖ m&lt;sub&gt;i&lt;/sub&gt;)','Добавить запись в манифест и обновить хеш-цепочку')
    f.write_text(s,encoding='utf-8')

# Синхронизация классов: принадлежность, происхождение и качество атрибуции.
f=D/'gen_class.py';s=f.read_text(encoding='utf-8')
s=s.replace('"preconditions: Set<Capability>"','"alternatives: List<Conditions>"')
s=s.replace('"  hierarchy, parent}"','"  membership, hierarchy, parent}"')
s=s.replace('"kind: {equivalence,"','"kind: {direct,"')
s=s.replace('"validFrom, validTo: UTC"','"validFrom, validTo: UTC [0..1]", "sourceArtifact: UUID"')
s=s.replace('"ids: Set<Identifier>"','"containerId: string"')
s=s.replace('"granularity: Granularity"','"attributionStatus: string"')
f.write_text(s,encoding='utf-8')
print('Изменены главы и приложения; XML новых схем создан.')
