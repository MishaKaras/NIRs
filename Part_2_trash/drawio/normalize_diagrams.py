"""Единые размеры символов, явные координаты и редактируемые XML draw.io.
Запуск из любого каталога: python normalize_diagrams.py.
"""
from pathlib import Path
import html, json, re
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT/'Part_2_trash/drawio/1chap'
W,H,DX,DY,FS = 260,80,310,110,20
LETTERS='ABCDEFGHJKLMNPQRSTUVWXYZ'
checks=[]

class Drawing:
    def __init__(self,name,cols=3,rows=10,grid=True):
        self.name=name;self.cols=cols;self.rows=rows;self.nodes={};self.lines=[];self.labels=[];self.k=0
        self.tree=ET.Element('mxfile',host='drawio')
        page=ET.SubElement(self.tree,'diagram',name=name,id=name)
        model=ET.SubElement(page,'mxGraphModel',grid='1',gridSize='10',page='0')
        self.root=ET.SubElement(model,'root')
        ET.SubElement(self.root,'mxCell',id='0');ET.SubElement(self.root,'mxCell',id='1',parent='0')
        if grid:self.frame()
    def box(self,id,text,x,y,w=W,h=H,shape='process',font=FS,extra=''):
        style={'process':'rounded=0;', 'decision':'rhombus;', 'terminal':'rounded=1;arcSize=60;',
               'sub':'shape=process;', 'connector':'ellipse;', 'text':'text;strokeColor=none;fillColor=none;',
               'state':'rounded=1;arcSize=20;', 'initial':'ellipse;fillColor=#000000;',
               'final':'shape=endState;fillColor=#000000;'}[shape]
        style='whiteSpace=wrap;html=1;fillColor=#FFFFFF;strokeColor=#000000;strokeWidth=1.3;align=center;verticalAlign=middle;spacing=4;fontFamily=Arial;'+style+f'fontSize={font};'+extra
        c=ET.SubElement(self.root,'mxCell',id='v_'+id,value=text.replace('\n','<br>'),style=style,vertex='1',parent='1')
        ET.SubElement(c,'mxGeometry',x=str(x),y=str(y),width=str(w),height=str(h),**{'as':'geometry'})
        if shape!='text':self.nodes[id]=(x,y,w,h,shape)
        else:self.labels.append((x,y,w,h,text))
    def node(self,id,text,row,col=1,shape='process'):
        x,y=85+col*DX,70+row*DY
        if shape=='connector':self.box(id,text,x+110,y+20,40,40,shape,18)
        else:self.box(id,text,x,y,shape=shape)
    def text(self,text,x,y,w=100,h=24):
        self.k+=1;self.box('t'+str(self.k),text,x,y,w,h,'text',18,extra='align=center;verticalAlign=middle;')
    def frame(self):
        right=60+self.cols*DX; bottom=50+self.rows*DY
        self.rawline([(60,50),(right,50),(right,bottom),(60,bottom),(60,50)],color='#888888',width=.7)
        for col in range(self.cols):self.text(str(col+1),60+col*DX,12,DX,28)
        for row in range(self.rows):
            self.text(LETTERS[row],10,70+row*DY+26,35,28)
            self.rawline([(60,50+row*DY),(68,50+row*DY)],color='#888888',width=.7)
        for col in range(1,self.cols):self.rawline([(60+col*DX,50),(60+col*DX,58)],color='#888888',width=.7)
    def rawline(self,pts,arrow=False,dashed=False,color='#000000',width=1.3):
        self.k+=1
        arrowhead='open' if self.name=='state_artifact' else 'block'
        style=f'html=1;rounded=0;strokeColor={color};strokeWidth={width};endArrow={arrowhead if arrow else "none"};endSize=7;'
        if dashed:style+='dashed=1;'
        c=ET.SubElement(self.root,'mxCell',id='e'+str(self.k),style=style,edge='1',parent='1')
        g=ET.SubElement(c,'mxGeometry',relative='1',**{'as':'geometry'})
        ET.SubElement(g,'mxPoint',x=str(pts[0][0]),y=str(pts[0][1]),**{'as':'sourcePoint'})
        ET.SubElement(g,'mxPoint',x=str(pts[-1][0]),y=str(pts[-1][1]),**{'as':'targetPoint'})
        if len(pts)>2:
            a=ET.SubElement(g,'Array',**{'as':'points'})
            for x,y in pts[1:-1]:ET.SubElement(a,'mxPoint',x=str(x),y=str(y))
        if arrow:self.lines.append(pts)
    def edge(self,a,b,label='',side='down',dashed=False):
        x,y,w,h,_=self.nodes[a];xx,yy,ww,hh,_=self.nodes[b]
        if side=='down':
            pts=[(x+w/2,y+h),(xx+ww/2,yy)]
            assert pts[0][0]==pts[1][0],(self.name,a,b)
            if label:self.text(label,x+w/2+15,y+h+2,58,25)
        elif side=='right':
            pts=[(x+w,y+h/2),(xx,yy+hh/2)]
            assert pts[0][1]==pts[1][1],(self.name,a,b)
            if label:
                gap=xx-(x+w)
                self.text(label,x+w+2,y+h/2-29,max(gap-4,40),23)
        else:raise ValueError(side)
        self.rawline(pts,arrow=True,dashed=dashed)
    def seq(self,*ids):
        for a,b in zip(ids,ids[1:]):self.edge(a,b)
    def save(self):
        # Проверка линий против чужих прямоугольных габаритов.
        hits=[]
        for pts in self.lines:
            for a,b in zip(pts,pts[1:]):
                for id,(x,y,w,h,shape) in self.nodes.items():
                    if a[0]==b[0] and x+1<a[0]<x+w-1 and max(min(a[1],b[1]),y+1)<min(max(a[1],b[1]),y+h-1):hits.append(id)
                    if a[1]==b[1] and y+1<a[1]<y+h-1 and max(min(a[0],b[0]),x+1)<min(max(a[0],b[0]),x+w-1):hits.append(id)
        label_hits=[]
        for pts in self.lines:
            for a,b in zip(pts,pts[1:]):
                for x,y,w,h,txt in self.labels:
                    if a[0]==b[0] and x+1<a[0]<x+w-1 and max(min(a[1],b[1]),y+1)<min(max(a[1],b[1]),y+h-1):label_hits.append(txt)
                    if a[1]==b[1] and y+1<a[1]<y+h-1 and max(min(a[0],b[0]),x+1)<min(max(a[0],b[0]),x+w-1):label_hits.append(txt)
        flow_errors=[]
        if self.name.endswith('_flow') or self.name=='collect_algorithm':
            outgoing={k:0 for k in self.nodes};incoming={k:0 for k in self.nodes}
            for pts in self.lines:
                for i,p in [(0,pts[0]),(-1,pts[-1])]:
                    found=[]
                    for k,(x,y,w,h,_) in self.nodes.items():
                        if ((p[0] in (x,x+w) and y<=p[1]<=y+h) or (p[1] in (y,y+h) and x<=p[0]<=x+w)):found.append(k)
                    if len(found)!=1:flow_errors.append(('endpoint',p,found));continue
                    k=found[0];x,y,w,h,_=self.nodes[k]
                    if i==0:
                        outgoing[k]+=1
                        if p[0]!=x+w and p[1]!=y+h:flow_errors.append(('wrong_output_side',k))
                    else:
                        incoming[k]+=1
                        if p[0]!=x and p[1]!=y:flow_errors.append(('wrong_input_side',k))
            for k,(_,_,_,_,shape) in self.nodes.items():
                if shape=='decision' and outgoing[k]!=2:flow_errors.append(('decision_not_binary',k))
                if shape in ('process','sub') and (outgoing[k]!=1 or incoming[k]<1):flow_errors.append(('process_degree',k))
        checks.append({'diagram':self.name,'blocks':len(self.nodes),'foreign_block_hits':hits,'line_label_hits':label_hits,'flow_errors':flow_errors})
        if hits:raise ValueError((self.name,hits))
        if label_hits or flow_errors:raise ValueError((self.name,label_hits,flow_errors))
        ET.indent(self.tree);ET.ElementTree(self.tree).write(OUT/(self.name+'.drawio'),encoding='utf-8',xml_declaration=True)

def loop(d,row,target,letter='R',col=2):
    id=f'{letter}_out_{row}_{col}'
    d.node(id,letter,row,col,'connector')
    d.edge(target,id,side='right' if d.nodes[target][1]==d.nodes[id][1]-20 else 'down')

# Общая схема: отдельные алгоритмы показаны как предопределённые процессы.
d=Drawing('pipeline_flow',rows=10)
d.node('s','Начало',0,shape='terminal')
for r,id,txt in [(1,'a1','А1. Подготовить сессию'),(2,'a2','А2. Собрать артефакты'),(3,'a3','А3. Проверить целостность'),(5,'a4','А4. Нормализовать\nи связать события'),(6,'a5','А5. Построить шкалу'),(7,'a6','А6. Применить правила'),(8,'a7','А7. Сформировать отчёт')]:d.node(id,txt,r,shape='sub')
d.node('ok','Манифест\nцелостен?',4,shape='decision');d.node('bad','Выдать диагностику\nнарушения',4,2);d.node('err','Конец с ошибкой',5,2,'terminal');d.node('end','Конец',9,shape='terminal')
d.seq('s','a1','a2','a3','ok');d.edge('ok','a4','Да');d.edge('ok','bad','Нет','right');d.edge('bad','err');d.seq('a4','a5','a6','a7','end');d.save()

d=Drawing('prepare_flow',rows=10)
for id,txt,r,sh in [('s','Начало А1',0,'terminal'),('valid','Проверить дескриптор',1,'process'),('ok','Задание\nкорректно?',2,'decision'),('cap','Проверить источники\nи права доступа',3,'process'),('scope','Зафиксировать объекты\nобласти сбора',4,'process'),('has','Есть объекты?',5,'decision'),('tasks','Выбрать типы и создать\nзадачи «тип, объект»',6,'process'),('sort','Упорядочить задачи\nпо ключу приоритета',7,'process'),('manifest','Сохранить заголовок\nманифеста и очередь',8,'process'),('end','Вернуть очередь',9,'terminal')]:d.node(id,txt,r,shape=sh)
d.node('bad','Сообщить об ошибках\nдескриптора',2,2);d.node('err','Конец с ошибкой',3,2,'terminal');d.node('empty','Сообщить о пустой\nобласти сбора',5,2);d.node('emptyend','Конец без сбора',6,2,'terminal')
d.seq('s','valid','ok');d.edge('ok','cap','Да');d.edge('ok','bad','Нет','right');d.edge('bad','err');d.seq('cap','scope','has');d.edge('has','tasks','Да');d.edge('has','empty','Нет','right');d.edge('empty','emptyend');d.seq('tasks','sort','manifest','end');d.save()

d=Drawing('collect_algorithm',rows=8)
for id,txt,r,sh in [('s','Начало А2',0,'terminal'),('more','Есть задача?',1,'decision'),('select','Извлечь задачу\nиз очереди',2,'process'),('pre','Способ\nдоступен?',3,'decision'),('read','Собрать поток с SHA-256\nи заданным таймаутом',4,'process'),('ok','Получено\nбез ошибки?',5,'decision'),('store','Зафиксировать файл\nи метаданные',6,'process'),('log','Записать происхождение\nи результат в манифест',7,'process')]:d.node(id,txt,r,shape=sh)
d.node('ret','Завершить манифест\nи вывести корень',1,2);d.node('end','Конец А2',2,2,'terminal');d.node('skip','Записать «Пропущен»\nи причину',3,2);d.node('fail','Записать «Ошибка сбора»\nи причину',5,2)
d.node('rin','R',1,0,'connector');d.edge('rin','more',side='right');d.edge('s','more');d.edge('more','select','Да');d.edge('more','ret','Нет','right');d.edge('ret','end');d.edge('select','pre');d.edge('pre','read','Да');d.edge('pre','skip','Нет','right');d.edge('read','ok');d.edge('ok','store','Да');d.edge('ok','fail','Нет','right');d.edge('store','log')
for id,r in [('skip',4),('fail',6),('log',7)]:loop(d,r,id)
d.save()

d=Drawing('verify_flow',rows=9)
for id,txt,r,sh in [('s','Начало А3',0,'terminal'),('chain','Пересчитать цепочку\nдо внешнего корня',1,'process'),('ok','Цепочка\nцелостна?',2,'decision'),('list','Получить перечень\nсохранённых артефактов',3,'process'),('more','Есть артефакт?',4,'decision'),('hash','Вычислить SHA-256\nследующего файла',5,'process'),('match','Хеш совпал?',6,'decision'),('valid','Отметить успешную\nпроверку артефакта',7,'process'),('log','Сохранить результат\nв журнале проверки',8,'process')]:d.node(id,txt,r,shape=sh)
d.node('bad','Зафиксировать нарушение\nманифеста',2,2);d.node('err','Конец с ошибкой',3,2,'terminal');d.node('end','Вернуть результаты\nпроверки',4,2,'terminal');d.node('invalid','Отметить повреждение\nили отсутствие файла',6,2)
d.node('rin','R',4,0,'connector');d.edge('rin','more',side='right');d.node('lin','L',8,0,'connector');d.edge('lin','log',side='right');d.seq('s','chain','ok');d.edge('ok','list','Да');d.edge('ok','bad','Нет','right');d.edge('bad','err');d.edge('list','more');d.edge('more','hash','Да');d.edge('more','end','Нет','right');d.edge('hash','match');d.edge('match','valid','Да');d.edge('match','invalid','Нет','right');d.edge('valid','log');loop(d,7,'invalid','L');loop(d,8,'log');d.save()

d=Drawing('attribute_flow',rows=9)
for id,txt,r,sh in [('s','Начало А4',0,'terminal'),('norm','Нормализовать данные\nсо ссылками на источники',1,'process'),('graph','Построить объекты\nи типизированные связи',2,'process'),('more','Есть событие?',3,'decision'),('cands','Определить контейнеры-\nкандидаты для события',4,'process'),('unique','Один\nкандидат?',5,'decision'),('bind','Записать однозначную\nсвязь с контейнером',6,'process'),('basis','Сохранить основания\nи время действия связи',7,'process'),('save','Сохранить контекст\nи ограничения атрибуции',8,'process')]:d.node(id,txt,r,shape=sh)
d.node('end','Вернуть события\nи связи',3,2,'terminal');d.node('unknown','Сохранить отсутствие\nили неоднозначность связи',5,2)
d.node('rin','R',3,0,'connector');d.edge('rin','more',side='right');d.node('lin','L',7,0,'connector');d.edge('lin','basis',side='right');d.seq('s','norm','graph','more');d.edge('more','cands','Да');d.edge('more','end','Нет','right');d.edge('cands','unique');d.edge('unique','bind','Да');d.edge('unique','unknown','Нет','right');d.seq('bind','basis','save');loop(d,6,'unknown','L');loop(d,8,'save');d.save()

# А5 состоит из линейных операций: одна координатная колонка.
d=Drawing('timeline_flow',cols=1,rows=7)
for id,txt,r,sh in [('s','Начало А5',0,'terminal'),('times','Проверить приведённое\nвремя и поправки',1,'process'),('quality','Учесть качество меток\nи неизвестные поправки',2,'process'),('keys','Построить ключи порядка\nдля всех событий',3,'process'),('sort','Выполнить устойчивую\nсортировку событий',4,'process'),('note','Пометить неоднозначный\nпорядок событий',5,'process'),('end','Вернуть шкалу',6,'terminal')]:d.node(id,txt,r,0,sh)
d.seq('s','times','quality','keys','sort','note','end');d.save()

d=Drawing('detection_flow',rows=7)
for id,txt,r,sh in [('s','Начало А6',0,'terminal'),('static','Проверить конфигурацию;\nсохранить находки',1,'process'),('events','Получить проверенные\nнормализованные события',2,'process'),('more','Есть событие?',3,'decision'),('event','Применить правила\nк одному событию',4,'process'),('unknown','Отметить неизвестные\nусловия и ограничения',5,'process'),('findings','Сохранить находки\nи ссылки на основания',6,'process')]:d.node(id,txt,r,shape=sh)
d.node('end','Вернуть находки\nи ограничения',3,2,'terminal')
d.node('rin','R',3,0,'connector');d.edge('rin','more',side='right');d.seq('s','static','events','more');d.edge('more','event','Да');d.edge('more','end','Нет','right');d.seq('event','unknown','findings');loop(d,6,'findings');d.save()

d=Drawing('report_flow',rows=9)
for id,txt,r,sh in [('s','Начало А7',0,'terminal'),('verify','А3. Проверить\nцелостность сессии',1,'sub'),('ok','Манифест\nцелостен?',2,'decision'),('metrics','Собрать проверенные\nрезультаты и показатели',3,'process'),('report','Подготовить JSON и HTML\nс проверенным корнем',4,'process'),('hash','Сохранить отчёт\nи вычислить его SHA-256',5,'process'),('manifest','Добавить запись об отчёте\nв манифест',6,'process'),('root','Вывести новый корень\nэтапа анализа',7,'process'),('end','Вернуть отчёт',8,'terminal')]:d.node(id,txt,r,shape=sh)
d.node('bad','Выдать диагностику\nнарушения',2,2);d.node('err','Конец с ошибкой',3,2,'terminal');d.seq('s','verify','ok');d.edge('ok','metrics','Да');d.edge('ok','bad','Нет','right');d.edge('bad','err');d.seq('metrics','report','hash','manifest','root','end');d.save()

# UML состояний: все обычные состояния одинакового размера, псевдосостояния отдельной формы.
d=Drawing('state_artifact',grid=False)
for id,label,row in [('planned','Запланирован',0),('collect','Собирается',1),('stored','Сохранён',2),('verified','Проверен',3),('analyzed','Проанализирован',4)]:d.box(id,label,70,70+row*150,shape='state')
for id,label,row in [('skip','Пропущен',0),('fail','Ошибка сбора',1),('bad','Повреждён',2)]:d.box(id,label,580,70+row*150,shape='state')
d.box('init','',190,0,20,20,'initial');d.rawline([(200,20),(200,70)],arrow=True)
for a,b in [('planned','collect'),('collect','stored'),('stored','verified'),('verified','analyzed')]:d.edge(a,b)
for a,b,label in [('planned','skip','[нет доступного способа]'),('collect','fail','ошибка / таймаут'),('stored','bad','[хеш не совпал]')]:
    d.edge(a,b,side='right');x,y,w,h,_=d.nodes[a];d.text(label,350,y+8,210,28)
for id,y in [('skip',110),('fail',260),('bad',410)]:
    d.box('end_'+id,'',910,y-15,30,30,'final');d.rawline([(840,y),(910,y)],arrow=True)
for label,y in [('[условия выполнены]',170),('данные записаны',320),('[хеш совпал]',470),('события извлечены',620)]:d.text(label,235,y,260,28)
d.box('end','',185,790,30,30,'final');d.rawline([(200,750),(200,790)],arrow=True);d.save()

# Семантический граф: одинаковые вершины; подписи не лежат на линиях.
d=Drawing('correlation',grid=False)
for id,txt,x,y in [('e','Событие журнала',30,0),('p','Процесс',30,150),('cg','cgroup',30,300),('c','Контейнер',30,450),('node','Узел',550,150),('pod','Под',550,450),('ns','Пространство имён',550,300)]:d.box(id,txt,x,y)
for a,b,label in [('e','p','Относится к'),('p','cg','Входит в'),('cg','c','Относится к')]:
    d.edge(a,b);x,y,w,h,_=d.nodes[a];d.text(label,x+140,y+h+20,160,24)
d.edge('p','node',side='right');d.text('Размещён на',330,150,190,28)
d.edge('c','pod',side='right');d.text('Входит в',330,450,190,28)
d.rawline([(680,450),(680,380)],arrow=True);d.text('Относится к',705,403,170,24)
d.text('Текущая связь не переносится на прошлое по одному PID.',20,590,880,28)
d.text('Для каждой связи сохраняются время действия и артефакт-основание.',20,625,880,28)
d.text('Явный идентификатор допускает прямую привязку события к контейнеру или поду.',20,660,880,28);d.save()

(ROOT/'Part_2_trash/notes/diagram_geometry_checks.json').write_text(json.dumps(checks,ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps(checks,ensure_ascii=False,indent=2))
