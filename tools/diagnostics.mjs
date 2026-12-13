import {parseNetwork,format6,format4} from './subnet.mjs';

const ranges = ('0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 '+
  '192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 '+
  '203.0.113.0/24 224.0.0.0/3 2001::/23 2001:db8::/32 2002::/16 3fff::/20').split(' ').map(parseNetwork);

function ipInfo(ip) {
  const v6 = ip.includes(':');
  const {start} = parseNetwork(ip + (v6 ? '/128' : '/32'));
  if ((v6 && start >> 125n !== 1n) ||
      ranges.some(r=>r.v6===v6 && start>=r.start && start<=r.end))
    throw Error('Only public addresses are allowed.');
  const name = v6 ? format6(start) : format4(start);
  const reverse = v6 ? [...start.toString(16).padStart(32,'0')].reverse().join('.')+'.ip6.arpa' :
    name.split('.').reverse().join('.')+'.in-addr.arpa';
  return {name,reverse,v6};
}

export function target(value) {
  const name = value.toLowerCase().replace(/\.$/,'');
  if (name.includes(':') || /^[\d.]+$/.test(name)) return ipInfo(name);
  if (name.length>253 || !/\.[a-z]{2,63}$/.test(name) ||
      name.split('.').some(s=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)) ||
      /\.(localhost|internal|local|lan|corp|home|private|invalid|test|example|onion|arpa)$/.test(name))
    throw Error('Use a public hostname or IP without a URL, port or path.');
  return {name};
}

const $ = id=>document.getElementById(id);
const hosts=$('hosts'), run=$('diagRun'), status=$('diagStatus');
let controller, report=[];
const controls=['hosts','dnsCheck','bgpCheck','httpsCheck','permit','diagExample','diagClear'];
function busy(value) {
  controls.forEach(id=>$(id).disabled=value);
  run.textContent=value?'Stop':'Run checks';
  $('diagJSON').disabled=$('diagCSV').disabled=value||!report.length;
}
function reset() {
  report=[];
  $('diagResults').replaceChildren();
  status.textContent='Ready';
  $('permit').checked=false;
  busy(false);
}
async function request(url,signal,options={}) {
  const abort = AbortSignal.any([signal,AbortSignal.timeout(12000)]);
  return fetch(url,{credentials:'omit',referrerPolicy:'no-referrer',cache:'no-store',
    redirect:'error',signal:abort,...options});
}
async function json(url,signal) {
  const response=await request(url,signal);
  if (!response.ok) throw Error('Service HTTP '+response.status);
  return response.json();
}
async function dns(name,type,signal) {
  const data=await json('https://dns.google/resolve?name='+encodeURIComponent(name)+'&type='+type,signal);
  if (data.Status===3) return {label:'NXDOMAIN',values:[]};
  if (data.Status!==0 || data.TC) throw Error('DNS lookup incomplete');
  const values=[...new Set((data.Answer||[]).filter(a=>a.type===({A:1,AAAA:28,PTR:12})[type]).map(a=>a.data))];
  if (type!=='PTR') values.forEach(ipInfo);
  return {values,label:values.join('\n')||'No records'};
}
async function bgp(ip,signal) {
  const r=await json('https://stat.ripe.net/data/network-info/data.json?resource='+encodeURIComponent(ip),signal);
  if (r.status!=='ok') throw Error('RIPEstat unavailable');
  return r.data.prefix ? r.data.prefix+' · '+(r.data.asns.map(n=>'AS'+n).join(', ')||'Unknown origin') :
    'No announcement found';
}
async function https(t,signal) {
  const start=performance.now();
  const host=t.v6?'['+t.name+']':t.name;
  const r=await request('https://'+host+'/',signal,{method:'HEAD',mode:'cors',redirect:'manual'});
  const result=r.type==='opaqueredirect'?'Redirect received':r.type==='opaque'?
    'Response received · status hidden':'HTTP '+r.status;
  return result+' · '+Math.round(performance.now()-start)+' ms';
}
async function check(t,signal) {
  const entry={target:t.name,results:[]};
  const card=document.createElement('section'), title=document.createElement('h3');
  title.textContent=t.name;
  card.append(title);
  $('diagResults').append(card);
  async function line(label,fn) {
    const row=document.createElement('div'), key=document.createElement('strong'), val=document.createElement('code');
    key.textContent=label;
    val.textContent='Checking…';
    row.append(key,val);
    card.append(row);
    const item={check:label,value:''};
    entry.results.push(item);
    let answer;
    try {
      answer=await fn();
      item.value=answer.label??answer;
    } catch (err) {
      item.value=signal.aborted?'Stopped':err.name==='TimeoutError'?'Timeout · inconclusive':
        err instanceof TypeError?'Inconclusive · CORS, TLS or network':err.message;
    }
    val.textContent=item.value;
    return answer;
  }
  const tasks=[];
  let ips=[t.name];
  if (!t.reverse) {
    const answers=await Promise.all(['A','AAAA'].map(type=>line(type,()=>dns(t.name,type,signal))));
    ips=answers.flatMap(a=>a?.values.slice(0,1)||[]);
    if (answers.some(a=>!a)) ips=[];
  } else if ($('dnsCheck').checked) {
    tasks.push(line('PTR',()=>dns(t.reverse,'PTR',signal)));
  }
  if (!signal.aborted) {
    if ($('httpsCheck').checked) tasks.push(line('HTTPS',()=>ips.length?https(t,signal):'Skipped · public DNS not confirmed'));
    if ($('bgpCheck').checked) {
      if (!ips.length) tasks.push(line('BGP',()=> 'Skipped · public DNS not confirmed'));
      for (const ip of ips) tasks.push(line(ip.includes(':')?'BGP IPv6':'BGP IPv4',async()=>ip+'\n'+await bgp(ip,signal)));
    }
  }
  await Promise.all(tasks);
  if (!signal.aborted) report.push(entry);
}

run.onclick=async()=>{
  if (controller) { controller.abort(); return; }
  let targets;
  try {
    const lines=hosts.value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
    if (!lines.length||lines.length>5) throw Error('Enter 1–5 targets.');
    targets=[...new Map(lines.map((s,i)=>{
      try {const t=target(s);return [t.name,t];}
      catch(e){throw Error('Entry '+(i+1)+': '+e.message);}
    })).values()];
    if (!['dnsCheck','bgpCheck','httpsCheck'].some(id=>$(id).checked)) throw Error('Select a check.');
    if (!$('permit').checked) throw Error('Confirm authorization before starting.');
  } catch(e) { status.textContent=e.message; return; }
  report=[];
  $('diagResults').replaceChildren();
  controller=new AbortController();
  busy(true);
  try {
    for (const t of targets) {
      if (controller.signal.aborted) break;
      status.textContent='Checking '+t.name+'…';
      await check(t,controller.signal);
    }
    status.textContent=(controller.signal.aborted?'Stopped · ':'')+report.length+' of '+targets.length+' completed';
  } finally { controller=null;busy(false); }
};
hosts.oninput=reset;
for (const id of ['dnsCheck','httpsCheck','bgpCheck']) $(id).onchange=reset;
$('diagClear').onclick=()=>{hosts.value='';reset();};
$('diagExample').onclick=()=>{hosts.value='alperdemiryay.com';reset();};
function download(csv) {
  const rows=report.flatMap(r=>r.results.map(v=>[r.target,v.check,v.value]));
  const quote=s=>'"'+(/^\s*[=+@-]/.test(s)?"'":'')+s.replaceAll('"','""')+'"';
  const text=csv?['Target,Check,Result',...rows.map(r=>r.map(quote).join(','))].join('\r\n'):JSON.stringify(report,null,2);
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([text],{type:csv?'text/csv':'application/json'}));
  a.download='network-diagnostics.'+(csv?'csv':'json');
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1500);
}
$('diagCSV').onclick=()=>download(true);
$('diagJSON').onclick=()=>download(false);
