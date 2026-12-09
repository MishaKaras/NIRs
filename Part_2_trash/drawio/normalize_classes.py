"""UML: одинаковые габариты классов, четыре читаемых листа вместо двух тесных."""
from normalize_diagrams import Drawing,OUT,ROOT,checks
import html,json,xml.etree.ElementTree as ET

CW,CH=320,230
X=[0,480,960];Y=[0,400]
def cls(d,id,name,attrs,col,row,enum=False):
    x,y=X[col],Y[row]
    header=56 if enum else 42
    d.box(id,'',x,y,CW,CH,font=17)
    name=('«enumeration»<br>'+name) if enum else name
    d.box(id+'_name',name,x+2,y+2,CW-4,header-4,'text',17,extra='fontStyle=1;align=center;')
    d.rawline([(x,y+header),(x+CW,y+header)])
    d.box(id+'_attrs','<br>'.join(html.escape(a) for a in attrs),x+10,y+header+8,CW-20,CH-header-16,'text',17,extra='align=left;verticalAlign=top;spacing=0;')
def line(d,a,b,pts,ms='',mt='',kind='assoc',label=''):
    d.k+=1
    style='html=1;rounded=0;strokeWidth=1.3;startSize=14;endSize=9;endArrow=open;'
    if kind=='comp':style+='endArrow=none;startArrow=diamondThin;startFill=1;'
    c=ET.SubElement(d.root,'mxCell',id='uml'+str(d.k),edge='1',parent='1',style=style)
    g=ET.SubElement(c,'mxGeometry',relative='1',**{'as':'geometry'})
    ET.SubElement(g,'mxPoint',x=str(pts[0][0]),y=str(pts[0][1]),**{'as':'sourcePoint'})
    ET.SubElement(g,'mxPoint',x=str(pts[-1][0]),y=str(pts[-1][1]),**{'as':'targetPoint'})
    if len(pts)>2:
        ar=ET.SubElement(g,'Array',**{'as':'points'})
        for x,y in pts[1:-1]:ET.SubElement(ar,'mxPoint',x=str(x),y=str(y))
    d.lines.append(pts)
    for txt,p,q in [(ms,pts[0],pts[1]),(mt,pts[-1],pts[-2])]:
        if not txt:continue
        px,py=p;qx,qy=q
        if py==qy:d.text(txt,px+12 if qx>px else px-64,py-32,52,24)
        else:d.text(txt,px+12,py+6 if qy>py else py-32,52,24)
    if label:
        a,b=max(zip(pts,pts[1:]),key=lambda s:abs(s[0][0]-s[1][0])+abs(s[0][1]-s[1][1]))
        if a[1]==b[1]:d.text(label,(a[0]+b[0])/2-80,a[1]+8,160,24)
        else:d.text(label,a[0]+14,(a[1]+b[1])/2-12,145,24)

d=Drawing('class_collect',grid=False)
cls(d,'desc','CollectionDescriptor',['scope: ScopeExpr','primaryTarget: ObjectRef [0..1]','incidentClasses: Set<Class>','storage: Path','access: Credentials'],0,0)
cls(d,'prof','Profile',['incidentClass: Class','artifactTypes: Set<TypeId>'],1,0)
cls(d,'type','ArtifactType',['id: TypeId','level: Level','granularity: Granularity','source: SourceRef','volatilityRank: 1..15','alternatives: List<Conditions>','privileges: Set<Privilege>','timeout: Duration'],2,0)
cls(d,'env','Environment',['nodeId: string','bootId: string','objects: List<ObjectRef>','capabilities: Set<Capability>','timeReference: TimeReference'],0,1)
cls(d,'session','CollectionSession',['id: UUID','descriptor: CollectionDescriptor','queue: List<CollectionTask>','manifest: List<ManifestEntry>','collectionRoot: Hash','analysisRoot: Hash [0..1]'],1,1)
cls(d,'task','CollectionTask',['typeId: TypeId','object: ObjectRef','status: TaskStatus','priority: PriorityKey','artifactId: UUID [0..1]'],2,1)
line(d,'desc','prof',[(320,90),(480,90)],'1','0..*',label='selects')
line(d,'prof','type',[(800,90),(960,90)],'*','1..*',label='references')
line(d,'session','task',[(800,500),(960,500)],'1','1..*','comp')
line(d,'task','type',[(1120,400),(1120,230)],'*','1',label='typed by')
line(d,'session','env',[(480,540),(320,540)],'1','1',label='observes')
line(d,'session','desc',[(480,440),(400,440),(400,300),(160,300),(160,230)],'1','1')
d.save()

d=Drawing('class_evidence',grid=False)
cls(d,'task','CollectionTask',['typeId: TypeId','object: ObjectRef','status: TaskStatus','artifactId: UUID [0..1]'],0,0)
cls(d,'artifact','Artifact',['id: UUID','rawRef: Path','size: int','sha256: Hash','tStart, tEnd: UTC','status: TaskStatus','integrityVerified: bool'],1,0)
cls(d,'prov','Provenance',['source: SourceRef','nodeId, bootId: string','containerId: string [0..1]','podUid: string [0..1]','imageDigest: string [0..1]','collector, version: string','timeReference: TimeReference'],2,0)
cls(d,'manifest','ManifestEntry',['sessionId: UUID','seq: int','payload: JSON','prevHash: Hash','hash: Hash'],0,1)
cls(d,'custody','CustodyRecord',['time: UTC','operation: Operation','actor: string','observedHash: Hash'],1,1)
cls(d,'status','TaskStatus',['PLANNED, SKIPPED','COLLECTING, FAILED','STORED, VERIFIED','CORRUPTED, ANALYZED'],2,1,True)
line(d,'task','artifact',[(320,90),(480,90)],'1','0..1',label='produces')
line(d,'artifact','prov',[(800,90),(960,90)],'1','1','comp')
line(d,'artifact','custody',[(640,230),(640,400)],'1','1..*','comp')
line(d,'task','manifest',[(160,230),(160,400)],'0..1','1..*',label='logged by')
d.save()

d=Drawing('class_analysis',grid=False)
cls(d,'artifact','Artifact',['id: UUID','sha256: Hash','integrityVerified: bool'],0,0)
cls(d,'event','Event',['id: UUID','time: UTC [0..1]','timeQuality: TimeQuality','sourceArtifactId: UUID','ids: Map<IdType, string>','attributes: Map','attribution: AttributionStatus','contextId: string [0..1]'],1,0)
cls(d,'ctx','ContainerContext',['containerId: string','podUid: string [0..1]','nodeId: string','imageDigest: string [0..1]'],2,0)
cls(d,'fact','BindingFact',['from, to: ObjectRef','kind: RelationKind','validFrom, validTo: UTC [0..1]','sourceArtifactId: UUID'],0,1)
cls(d,'graph','ProvenanceGraph',['vertices: Set<ObjectRef>','relations: List<BindingFact>','candidates(event): Set<Context>'],1,1)
cls(d,'quality','TimeQuality',['exact','derived','collected'],2,1,True)
line(d,'artifact','event',[(320,90),(480,90)],'1','0..*',label='source for')
line(d,'event','ctx',[(800,90),(960,90)],'*','0..1',label='attributed to')
line(d,'artifact','fact',[(160,230),(160,400)],'1','0..*',label='yields')
line(d,'graph','fact',[(480,500),(320,500)],'1','0..*',label='contains')
line(d,'graph','ctx',[(640,400),(640,310),(1120,310),(1120,230)],'1','0..*')
d.save()

d=Drawing('class_rules',grid=False)
cls(d,'finding','Finding',['id: UUID','ruleId: string','eventIds: List<UUID>','sourceArtifacts: List<UUID>','contextId: string [0..1]','timeInterval: Interval [0..1]','limitations: List<string>'],0,0)
cls(d,'rule','Rule',['id: string','kind: RuleKind','incidentClasses: Set<Class>','condition: Predicate','severity, technique: string'],1,0)
cls(d,'report','Report',['sessionId: UUID','timeline: List<Event>','findings: List<Finding>','coverage: float [0..1]','attribution: float [0..1]','verifiedRoot: Hash','limitations: List<string>'],2,0)
cls(d,'kind','RuleKind',['static','event'],1,1,True)
line(d,'finding','rule',[(320,90),(480,90)],'*','1',label='matched by')
line(d,'report','finding',[(1120,0),(1120,-90),(160,-90),(160,0)],'1','0..*','comp')
d.save()
print('Четыре UML-листа: размеры классов 320×230, шрифт 17.')
(ROOT/'Part_2_trash/notes/diagram_geometry_checks.json').write_text(json.dumps(checks,ensure_ascii=False,indent=2),encoding='utf-8')
