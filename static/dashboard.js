const $ = id => document.getElementById(id);
const api = async (path, body) => {
  const response = await fetch('/api/' + path, body === undefined ? {} : {
    method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw Error(data.error || 'Request failed (' + response.status + ')');
  return data;
};
function add(parent, tag, text='', css='') {
  const item = document.createElement(tag);
  item.textContent = text;
  item.className = css;
  parent.append(item);
  return item;
}
function status(message) {
  $('status').hidden = !message;
  $('status').textContent = message;
}
let rows = [], selected;
const stamp = row => new Date(row.created.replace(' ','T')+'Z').toLocaleString(undefined,
  {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
function historyList() {
  const nav = $('history');
  nav.replaceChildren();
  const term = $('filter').value.trim().toLowerCase();
  for (const row of rows) {
    const title = row.repository || 'Imported report';
    if (!(title+' '+row.scan_id+' '+row.suite).toLowerCase().includes(term)) continue;
    const button = add(nav,'button',title);
    button.setAttribute('aria-current', String(row.scan_id === selected));
    add(button,'small',stamp(row)+' · '+row.total+' finding'+(row.total===1?'':'s'));
    button.onclick = async () => {
      try { render(await api('scans/'+row.scan_id)); $('project').scrollIntoView({block:'nearest'}); }
      catch(e) { status(e.message); }
    };
  }
  if (!nav.children.length) add(nav,'p','No matching reports');
}
function drawTerrain() {
  const svg=$('terrain');
  const ns='http://www.w3.org/2000/svg';
  // Project a regular grid onto three overlapping hills.
  function point(i,j) {
    const x=i*8 + j*2.8-185;
    const hill=(a,b,w,h)=>Math.exp(-(((x-a)/w)**2+((j-b)/h)**2));
    const y=71+j*3.4-102*hill(408,17,112,16)-74*hill(198,38,109,13)
      -91*hill(615,43,103,20)+8*Math.sin(x/55+j/12);
    return x.toFixed(1)+','+y.toFixed(1);
  }
  for(const cross of [false,true]) {
    for(let n=0;n<=(cross?108:60);n++) {
      const path=document.createElementNS(ns,'polyline');
      path.setAttribute('points',Array.from({length:cross?61:109},(_,m)=>cross?point(n,m):point(m,n)).join(' '));
      path.setAttribute('stroke',cross?'#73c5fb':n<28?'#80f9dc':'#72aaff');
      path.setAttribute('opacity',cross?'.26':'.74');
      svg.append(path);
    }
  }
}
drawTerrain();
function banner(report,row) {
  const git=report.source==='git';
  const sample=report.repository==='Security samples';
  $('scope').textContent=git?report.owner+'  /  '+report.visibility+' repository':
    sample?'Regression test  /  Built-in samples':report.repository?'Local folder':'Imported evidence';
  $('project').textContent=report.repository || 'Imported report';
  const revision=$('revision');
  revision.replaceChildren();
  if(git) {
    add(revision,'span',report.branch);
    const commit=add(revision,'a',report.commit.slice(0,8));
    commit.href='https://github.com/'+report.owner+'/'+report.repository+'/commit/'+report.commit;
    commit.target='_blank';
    commit.rel='noreferrer';
  }
  add(revision,'span',report.suite || 'SARIF import');
  if(row) add(revision,'span',stamp(row));
}
function overview(box,report) {
  const panels=add(box,'section','','panels');
  const security=add(panels,'div','','panel');
  add(security,'div','Security','label');
  const disabled=report.security?.state==='disabled';
  if (disabled && report.visibility==='private' && report.security.ownerType==='User') {
    add(security,'h3','Unavailable');
    add(security,'p','GitHub code scanning is unavailable for personal private repositories.');
    const docs=add(security,'a','GitHub eligibility ↗','eligibility');
    docs.href='https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning';
    docs.target='_blank';
    docs.rel='noreferrer';
  } else {
    add(security,'h3',disabled?'Scanning disabled':'No security report');
    add(security,'p',disabled?'GitHub reported code scanning was off when checked.':'Security findings are unavailable for this revision.');
  }
  const quality=add(panels,'div','','panel');
  add(quality,'div','Code quality','label');
  add(quality,'h3',report.summary.total+' finding'+(report.summary.total===1?'':'s'));
  const entries=Object.entries(report.languages).sort((a,b)=>b[1]-a[1]);
  const files=entries.reduce((sum,[,n])=>sum+n,0);
  add(quality,'p',files+' source files · '+entries.length+' languages');
  const langs=add(panels,'div','','panel languages');
  add(langs,'div','Source mix','label');
  const bar=add(langs,'div','','segments');
  const legend=add(langs,'div','','legend');
  for(const [name,n] of entries){
    const segment=add(bar,'i','',name);
    segment.style.flexGrow=n;
    add(legend,'span',name+' '+n,name);
  }
}
function render(report) {
  selected=report.scan_id;
  historyList();
  const box=$('report');
  box.replaceChildren();
  banner(report,rows.find(r=>r.scan_id===selected));
  const git=report.source==='git';
  if(git) overview(box,report);
  const body=add(box,'section','','results');
  const heading=add(body,'div','','row');
  const quality=report.suite?.toLowerCase().includes('quality');
  const sample=report.repository==='Security samples';
  add(heading,'h2',quality?'Quality findings':sample?'Sample findings':'Imported findings');
  const downloads=add(heading,'div','','actions');
  for(const type of ['json','sarif']){
    const link=add(downloads,'a','↓ '+type.toUpperCase());
    link.href='/api/scans/'+selected+'/report/'+type;
  }
  if(sample) add(body,'p','These findings belong to built-in test files only.','notice');
  if(!git && report.languages) add(body,'p',Object.keys(report.languages).join(' · '),'notice');
  const c=report.comparison;
  if(c) add(body,'p',c.both+' shared · '+c.codeql_only+' CodeQL only · '+c.guardpost_only+' GuardPost only');
  const controls=add(body,'div','','controls');
  const search=add(controls,'input');
  search.type='search';
  search.placeholder='Filter by rule or file';
  search.setAttribute('aria-label',search.placeholder);
  const level=add(controls,'select');
  level.setAttribute('aria-label','Severity');
  level.add(new Option('All levels',''));
  const order=['critical','high','medium','low','unknown'];
  for(const key of order) {
    const n=report.summary.severity[key];
    if(n) level.add(new Option(key[0].toUpperCase()+key.slice(1)+' ('+n+')',key));
  }
  const list=add(body,'div');
  function populate() {
    list.replaceChildren();
    const query=search.value.trim().toLowerCase();
    const matched=report.findings.filter(f=>(!level.value||f.severity===level.value)&&
      (f.rule+' '+f.file).toLowerCase().includes(query));
    if(!matched.length) add(list,'p',report.findings.length?'No matching findings.':'No findings reported by this suite.','notice');
    for(const f of matched.sort((a,b)=>order.indexOf(a.severity)-order.indexOf(b.severity))) {
      const details=add(list,'details');
      const line=add(details,'summary');
      add(line,'em',f.severity,f.severity);
      const title=f.rule.split('/').pop().replaceAll('-',' ');
      add(line,'span',title.charAt(0).toUpperCase()+title.slice(1));
      add(line,'code',(f.file||'No location')+(f.line?':'+f.line:''));
      add(details,'code',f.rule);
      if(git && f.file==='samples/demo/greeting.py' && f.rule==='py/unused-import')
        add(details,'p','This unused import is intentional. The regression test removes it and checks that the finding disappears.');
      for(const [source,entries] of Object.entries(f.evidence)) for(const item of entries) {
        add(details,'p',(source==='codeql'?'CodeQL':'GuardPost')+' · '+item.message.replace(/\[([^\]]+)\]\(\d+\)/g,'$1'));
        if(item.recommendation) add(details,'p',item.recommendation);
      }
    }
  }
  search.oninput=populate;
  level.onchange=populate;
  populate();
}
async function refresh(report) {
  rows = await api('scans');
  $('count').textContent=rows.length;
  $('filter').value='';
  const preferred=rows.find(r=>r.repository==='guardpost-codeql') || rows[0];
  if(preferred) render(report || await api('scans/'+preferred.scan_id));
  else { $('project').textContent='No reports yet';historyList(); $('report').textContent='Run a scan or import a report to see findings.'; }
}
$('filter').oninput=historyList;
document.querySelectorAll('[data-open]').forEach(b=>b.onclick=()=>$(b.dataset.open).showModal());
document.querySelectorAll('.close').forEach(b=>b.onclick=()=>b.closest('dialog').close());
function breakdown(panel, label, values, format) {
  const entries = Object.entries(values).sort((a,b)=>b[1]-a[1]);
  if (!entries.length) return;
  add(panel,'h4',label);
  for (const [language,size] of entries) {
    const row = add(panel,'div','','measure');
    add(row,'span',language);
    add(row,'code',format(size));
  }
}
$('lookup').onsubmit=async e=>{
  e.preventDefault();
  const clone = e.submitter?.value !== 'metadata';
  const panel = $('languages');
  const controls = [...e.target.elements];
  controls.forEach(el=>el.disabled=true);
  panel.textContent = clone ? 'Cloning the default branch…' : 'Reading GitHub metadata…';
  try {
    const data=await api(clone?'github/clone':'github',{url:$('url').value});
    panel.replaceChildren();
    add(panel,'h3',data.repository);
    if (clone) {
      const link=add(panel,'a',data.commit.slice(0,10),'commit');
      link.href='https://github.com/'+data.repository+'/commit/'+data.commit;
      link.target='_blank';
      link.rel='noopener noreferrer';
      add(panel,'small',data.files.toLocaleString()+' tracked files · Temporary clone removed');
      breakdown(panel,'Source files',data.languages,n=>n.toLocaleString());
      breakdown(panel,'Other files',data.other,n=>n.toLocaleString());
      add(panel,'p','Inventory only. No security scan was run.');
    } else {
      const total=Object.values(data.bytes).reduce((a,b)=>a+b,0);
      if(!total) add(panel,'p','No languages reported.');
      breakdown(panel,'Share of bytes',data.bytes,n=>n/total<0.0001?'<0.01%':(n/total*100).toFixed(2)+'%');
    }
  } catch(err) { panel.textContent=err.message; }
  finally { controls.forEach(el=>el.disabled=false); }
};
$('url').oninput=()=> $('languages').replaceChildren();
$('import').onsubmit=async e=>{
  e.preventDefault();
  try {
    const file=$('file').files[0];
    if(file.size>16777216) throw Error('Choose a report under 16 MB.');
    const data=JSON.parse(await file.text());
    const result=await api('scans',data.runs?{sarif:data}:data);
    $('upload').close();
    await refresh(result);
  } catch(e) { $('error').textContent=e.message; }
};
for(const action of ['live','check']) $(action).onclick=async()=>{
  $('scan').close();
  $('live').disabled=$('check').disabled=true;
  status('Running CodeQL locally. This may take several minutes.');
  try {
    await refresh(await api(action,{}));
    status('Scan complete. Report saved.');
  } catch(e) {status(e.message);}
  finally { $('live').disabled=$('check').disabled=false; }
};
api('health').then(h=>{
  $('health').textContent=h.codeql?'CodeQL ready':'CodeQL unavailable';
  if(h.codeql) $('health').className='ready';
});
refresh().catch(e=>status(e.message));
