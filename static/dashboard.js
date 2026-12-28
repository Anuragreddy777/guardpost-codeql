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
      try { render(await api('scans/'+row.scan_id)); report.scrollIntoView({block:'nearest'}); }
      catch(e) { status(e.message); }
    };
  }
  if (!nav.children.length) add(nav,'p','No matching reports');
}
function render(report) {
  selected = report.scan_id;
  historyList();
  const box = $('report');
  box.replaceChildren();
  const row = rows.find(r=>r.scan_id===selected);
  const heading = add(box,'div','','row');
  add(heading,'h2',report.repository || 'Imported report');
  if (report.repository==='Security samples') {
    add(box,'p','Built-in regression test · These findings belong to the test samples.','notice');
  }
  const downloads = add(heading,'div','','actions');
  for (const type of ['json','sarif']) {
    const link = add(downloads,'a','↓ '+type.toUpperCase());
    link.href = '/api/scans/'+selected+'/report/'+type;
  }
  const meta = add(box,'div','','meta');
  add(meta,'span',report.suite || 'Report import');
  if(row) add(meta,'span',stamp(row));
  if(report.languages) add(meta,'span',Object.keys(report.languages).join(', '));
  const stats = add(box,'div','','stats');
  const counts = report.summary.severity;
  const buckets = {Total:report.summary.total,Critical:counts.critical,High:counts.high,
    Medium:counts.medium,Low:counts.low};
  if(counts.unknown) buckets.Unknown=counts.unknown;
  for (const [label,n] of Object.entries(buckets)) {
    const block = add(stats,'div',label);
    add(block,'b',n||0);
  }
  const c = report.comparison;
  if(c) add(box,'p',c.both+' shared · '+c.codeql_only+' CodeQL only · '+c.guardpost_only+' GuardPost only');
  add(box,'h3','Findings');
  if(!report.findings.length) add(box,'p','No findings reported by this suite.');
  const order=['critical','high','medium','low','unknown'];
  for(const f of report.findings.sort((a,b)=>order.indexOf(a.severity)-order.indexOf(b.severity))) {
    const details=add(box,'details');
    const line=add(details,'summary');
    add(line,'em',f.severity,f.severity);
    const title = {
      'py/request-without-cert-validation':'Request skips certificate validation',
      'js/disabling-certificate-validation':'Certificate validation disabled',
      'py/unused-import':'Unused import'
    }[f.rule];
    add(line,'span',typeof title==='string'?title:f.rule);
    if (typeof title==='string') add(details,'code',f.rule);
    add(line,'code',(f.file||'No location')+(f.line?':'+f.line:''));
    for(const [source,entries] of Object.entries(f.evidence)) for(const item of entries) {
      add(details,'p',(source==='codeql'?'CodeQL':'GuardPost')+' · '+item.message.replace(/\[([^\]]+)\]\(\d+\)/g,'$1'));
      if(item.recommendation) add(details,'p',item.recommendation);
    }
  }
}
async function refresh(report) {
  rows = await api('scans');
  $('count').textContent=rows.length;
  $('filter').value='';
  if(rows.length) render(report || await api('scans/'+rows[0].scan_id));
  else { historyList(); $('report').textContent='Run a scan or import a report to see findings.'; }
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
