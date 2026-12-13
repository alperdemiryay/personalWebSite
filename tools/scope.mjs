import {target,dns,https} from './diagnostics.mjs?v=4';
const $=id=>document.getElementById('scope'+id);
let rows=[],controller;
const policies=['Allow','Block','Unknown'];
function parse(){
  const names=new Set(),out=[];
  for(const [i,line] of $('Source').value.split('\n').entries()){
    if(!line.trim()) continue;
    const fields=line.trim().toLowerCase().split(/\s*,\s*|\s+/);
    if(!out.length && fields[0]==='hostname' && fields[1]==='expected') continue;
    try{
      const t=target(fields[0]);
      const policy=x=>policies.find(v=>v.toLowerCase()===x);
      const expected=policy(fields[1]), observed=policy(fields[2]??'unknown');
      if(t.reverse||!expected||expected==='Unknown'||!observed||fields.length>3) throw Error();
      if(names.has(t.name)) throw Error('Duplicate hostname.');
      names.add(t.name);
      out.push({hostname:t.name,expected,observed,checkedUTC:'',A:'',AAAA:'',addresses:[],shared:[],https:'Not tested'});
    }catch(e){throw Error('Line '+(i+1)+' · '+(e.message||'Use a public hostname, Allow or Block and an optional observation.'));}
  }
  if(!out.length||out.length>50) throw Error('Enter 1–50 unique public hostnames.');
  return out;
}
function verdict(r){
  return r.observed==='Unknown'?'Unknown':r.expected===r.observed?'Pass':r.expected==='Allow'?'Overblocking':'Underblocking';
}
function add(parent,tag,text){
  const n=document.createElement(tag);n.textContent=text;parent.append(n);return n;
}
function render(){
  const counts={Pass:0,Overblocking:0,Underblocking:0,Unknown:0};
  $('List').replaceChildren();
  for(const r of rows){
    const v=verdict(r);counts[v]++;
    r.shared=r.addresses.filter(ip=>rows.some(s=>s!==r&&s.addresses.includes(ip)));
    if($('Filter').selectedIndex && $('Filter').value!==v) continue;
    const box=add($('List'),'section','');
    const head=add(box,'div','');head.className='row';
    add(head,'strong',r.hostname);
    add(head,'b',v).dataset.alert=String(v.endsWith('blocking'));
    if(r.checkedUTC){
      add(box,'p','Google DNS · '+r.checkedUTC+'\nA · '+r.A+'\nAAAA · '+r.AAAA);
      if(r.shared.length) add(box,'strong','Shared IP · '+r.shared.join(', '));
    }
    add(box,'p','Browser HTTPS · '+r.https);
    const bar=add(box,'div','');bar.className='row';
    add(bar,'span','Expected · '+r.expected);
    const label=add(bar,'label','Observed ');
    const select=add(label,'select','');
    for(const x of policies) add(select,'option',x);
    select.value=r.observed;select.disabled=!!controller;
    select.onchange=()=>{r.observed=select.value;render();};
    if(r.addresses.length){
      const a=add(bar,'a','Open site ↗');a.href='https://'+r.hostname+'/';a.target='_blank';a.rel='noopener noreferrer';
    }
  }
  if(!$('List').children.length) add($('List'),'p','No matching results.');
  $('Stats').textContent=Object.entries(counts).map(([k,n])=>n+' '+k).join(' · ');
}
function reset(){
  rows=[];$('Message').textContent='';$('Report').hidden=true;$('List').replaceChildren();
  $('Permit').checked=false;$('Run').disabled=true;
}
$('Permit').onchange=()=>{$('Run').disabled=!$('Permit').checked;};
$('Source').oninput=reset;
$('Clear').onclick=()=>{reset();$('Source').value='';};
$('Filter').onchange=render;
function review(){
  try{
    rows=parse();$('Filter').selectedIndex=0;$('Report').hidden=false;
    $('Message').textContent='';render();return true;
  }catch(e){$('Message').textContent=e.message;return false;}
}
$('Review').onclick=()=>{if(!rows.length||confirm('Reload observations from the input and discard current results?')) review();};
$('Example').onclick=()=>{
  if($('Source').value&&!confirm('Replace current inputs and results?')) return;
  reset();$('Source').value='www.example.com Allow Allow\nvideo.example.com Block Allow\nnews.example.com Allow Block\nportal.example.com Block Unknown';review();
};
function busy(value){
  for(const id of ['Source','Permit','Review','Clear','Example','CSV','JSON']) $(id).disabled=value;
  $('Run').textContent=value?'Stop':'Run network checks';
}
async function check(r,signal){
  r.checkedUTC=new Date().toISOString();
  await Promise.all(['A','AAAA'].map(async type=>{
    try{
      const answer=await dns(r.hostname,type,signal);
      r[type]=answer.label;r.addresses.push(...answer.values);
    }catch{r[type]=signal.aborted?'Cancelled':'DNS unavailable or non-public address';}
  }));
  if(signal.aborted){r.https='Cancelled';return;}
  if(!r.addresses.length){r.https='Skipped · no public address confirmed';return;}
  try{r.https=await https({name:r.hostname},signal);}
  catch{r.https=signal.aborted?'Cancelled':'Inconclusive · request failed or status unavailable';}
}
$('Run').onclick=async()=>{
  if(controller){controller.abort();return;}
  if(!$('Permit').checked) return;
  if(rows.some(r=>r.observed!=='Unknown'||r.checkedUTC)&&!confirm('Start a new test and reset previous observations?')) return;
  if(!review()) return;
  controller=new AbortController();busy(true);
  const queue=rows.slice();
  for(const r of rows){r.observed='Unknown';r.https='Queued';}
  render();
  try{
    await Promise.all([1,2,3].map(async()=>{
      while(queue.length&&!controller.signal.aborted){
        const r=queue.shift();r.https='Checking…';
        await check(r,controller.signal);render();
      }
    }));
  }finally{
    for(const r of queue) r.https='Not tested · stopped';
    controller=null;busy(false);render();
  }
};
function save(format){
  const result=rows.map(r=>({...r,result:verdict(r)}));
  const quote=x=>'"'+String(x).replace(/^[\s=+@-]/,"'$&").replaceAll('"','""')+'"';
  const content=format==='json'?JSON.stringify(result,null,2):
    [Object.keys(result[0]).join(','),...result.map(r=>Object.values(r).map(quote).join(','))].join('\r\n');
  const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([content],{type:format==='json'?'application/json':'text/csv'}));
  a.download='scope-results.'+format;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),30000);
}
$('CSV').onclick=()=>save('csv');
$('JSON').onclick=()=>save('json');
