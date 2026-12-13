import {capabilities} from './dns-details.mjs?v=3';
import {measure,superonline} from './measurements.mjs?v=3';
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
const controls=['moreChecks','hosts','dnsCheck','bgpCheck','httpsCheck','permit','diagExample','diagClear'];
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
  const aliases=(data.Answer||[]).filter(a=>a.type===5).map(a=>a.name+' → '+a.data+' · TTL '+a.TTL);
  if(aliases.length) return {values,label:[...aliases,...values].join('\n')};
  return {values,label:(data.Answer||[]).filter(a=>a.type===({A:1,AAAA:28,PTR:12})[type]).map(a=>a.data+' · TTL '+a.TTL+' s').join('\n')||'No records'};
}
const codes={A:1,NS:2,CNAME:5,SOA:6,MX:15,TXT:16,AAAA:28,SVCB:64,HTTPS:65,CAA:257};
const providers=['Google','Cloudflare','Turkcell'];
async function lookup(name,type,signal,provider='Google') {
  if(provider==='Turkcell') return superonline(request,signal,name,type,$('turkcell').value);
  let r;
  {
    const base=provider==='Google'?'https://dns.google/resolve':'https://cloudflare-dns.com/dns-query';
    const url=base+'?name='+encodeURIComponent(name)+'&type='+codes[type]+'&do=1';
    const response=await request(url,signal,{headers:{Accept:'application/dns-json'}});
    if(!response.ok) throw Error('Resolver HTTP '+response.status);
    r=await response.json();
  }
  if(r.TC || r.Status!==0 && r.Status!==3) throw Error('DNS status '+r.Status+(r.TC?' · truncated':''));
  const records=(r.Answer||[]).filter(v=>v.type===codes[type]);
  const desc=records.map(v=>v.data+' · TTL '+v.TTL+' s').join('\n');
  return {records,label:r.Status===3?'NXDOMAIN':desc||'No records',ad:r.AD};
}
async function exploreDomain(name,line,signal) {
  const find=(type,provider='Google')=>lookup(name,type,signal,provider);
  const jobs=[];
  if($('echCheck').checked||$('explore').checked) {
    for(const type of ['HTTPS','SVCB']) jobs.push(()=>line(type+' RR',async()=>{
      const r=await find(type);
      return r.records.length?capabilities(r.records,true):r.label;
    }));
    jobs.push(()=>line('Legacy ESNI',async()=>{
      const r=await lookup('_esni.'+name,'TXT',signal);
      return r.records.length?'Legacy TXT present · not validated':r.label;
    }));
  }
  if($('explore').checked) {
    for(const type of ['CNAME','MX','NS','TXT','SOA','CAA']) jobs.push(()=>line(type,()=>find(type)));
    jobs.push(()=>line('DNSSEC',async()=>{
      const r=await find('A');
      return r.ad?'A response validated by Google (AD)':'AD not set · validation not confirmed';
    }));
  }
  if($('compare').checked) for(const provider of providers) jobs.push(()=>line(provider,async()=>{
    const rows=await Promise.all(['A','AAAA','HTTPS'].map(async type=>{
      try {
        const r=await find(type,provider);
        return type+': '+(type==='HTTPS'&&r.records.length?capabilities(r.records):r.label);
      } catch(e) {return type+': unavailable · '+e.message;}
    }));
    if(provider==='Turkcell') rows.unshift('Superonline · '+$('turkcell').value+' via Globalping AS34984');
    return rows.join('\n');
  }));
  while(jobs.length&&!signal.aborted) await Promise.all(jobs.splice(0,3).map(fn=>fn()));
}
async function routingInfo(ip,signal) {
  const base='https://stat.ripe.net/data/';
  const query=async (path,value)=>{
    const r=await json(base+path+'/data.json?resource='+encodeURIComponent(value),signal);
    if(r.status!=='ok') throw Error('RIPEstat unavailable');
    return r.data;
  };
  const {prefix,asns}=await query('network-info',ip);
  if(!prefix) return 'No announcement found';
  const lines=[ip,prefix+' · '+asns.map(n=>'AS'+n).join(', ')];
  if(!$('routing').checked) return lines.join('\n');
  const [info,history]=await Promise.all([
    query('routing-status',prefix).catch(()=>null),
    query('bgp-updates',prefix).catch(()=>null)
  ]);
  const utc=s=>s?s.replace('T',' ').replace(/Z$/,'')+' UTC':'unavailable';
  for(const [key,label] of [['first_seen','First seen'],['last_seen','Last seen']]) {
    const event=info?.[key];
    if(event?.time) lines.push('RIS '+label+': '+utc(event.time)+(event.prefix&&event.prefix!==prefix?' · '+event.prefix:''));
  }
  if(Array.isArray(history?.updates)) {
    const last=history.updates.findLast(u=>u.attrs?.target_prefix===prefix);
    lines.push('RIS window: '+utc(history.query_starttime)+' – '+utc(history.query_endtime));
    if(last) lines.push('Last observed update: '+utc(last.timestamp)+' · '+({A:'announcement',W:'withdrawal'}[last.type]||last.type));
    else lines.push('No exact-prefix update observed in this window.');
  } else lines.push('RIS update history unavailable.');
  const peers=info?.visibility?.[ip.includes(':')?'v6':'v4'];
  lines.push(peers?.total_ris_peers?'RIS visibility: '+peers.ris_peers_seeing+' / '+peers.total_ris_peers+' peers':'RIS visibility unavailable');
  for(const n of asns.slice(0,3)) {
    if(signal.aborted) break;
    const [org,validation]=await Promise.all([
      query('as-overview','AS'+n).catch(()=>null),
      json(base+'rpki-validation/data.json?resource=AS'+n+'&prefix='+encodeURIComponent(prefix),signal).catch(()=>null)
    ]);
    const holder=org?.holder||'Unknown organization';
    lines.push('AS'+n+' · '+holder,'RPKI: '+(validation?.data?.status||'unavailable'));
    const cdn=holder.match(/cloudflare|akamai|fastly|cloudfront|bunnycdn|edgecast/i);
    if(cdn) lines.push('Possible CDN: '+cdn[0]+' (ASN hint only)');
  }
  if(asns.length>3) lines.push('Details limited to first three origins.');
  return lines.join('\n');
}
const places=()=>Array.from(document.querySelectorAll('#locations input:checked'),e=>e.value);
function versions(t) {
  if(t.reverse) return [t.v6?6:4];
  return $('familyChoice').value==='both'?[4,6]:[Number($('familyChoice').value)];
}
function configure() {
  $('turkcellOptions').hidden=!$('compare').checked;
  $('remoteOptions').hidden=!$('remote').checked;
  $('cost').textContent='Up to '+places().length*versions({}).length+' tests · availability depends on probes. IP literals use their own family.';
  reset();
}
if(run){
$('moreChecks').onchange=configure;
configure();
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
  const sections=new Map();
  for(const heading of ['Overview','ECH & TLS','Remote reachability','Routing','DNS explorer','Resolver comparison']) {
    const group=document.createElement('details');
    group.open=true;
    group.hidden=true;
    const summary=document.createElement('summary');
    summary.textContent=heading;
    group.append(summary);
    card.append(group);
    sections.set(heading,group);
  }
  async function line(label,fn) {
    const row=document.createElement('div'), key=document.createElement('strong'), val=document.createElement('code');
    key.textContent=label;
    val.textContent='Checking…';
    row.append(key,val);
    const heading=providers.includes(label)?'Resolver comparison':
      label.startsWith('BGP')?'Routing':
      ['HTTPS RR','SVCB RR','Legacy ESNI'].includes(label)?'ECH & TLS':
      / v[46]$/.test(label)?'Remote reachability':
      ['A','AAAA','PTR','HTTPS','Domain DNS'].includes(label)?'Overview':'DNS explorer';
    const section=sections.get(heading);
    section.hidden=false;
    section.append(row);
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
    item.checkedAt=new Date().toISOString();
    val.textContent=item.value;
    const stamp=document.createElement('small');
    stamp.textContent='Checked '+item.checkedAt.slice(0,19).replace('T',' ')+' UTC';
    key.append(stamp);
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
    if (!t.reverse) tasks.push(exploreDomain(t.name,line,signal));
    else if ($('echCheck').checked||$('explore').checked||$('compare').checked)
      tasks.push(line('Domain DNS',()=> 'Use a hostname for ECH and resolver comparison.'));
    if ($('remote').checked) tasks.push((async()=>{
      const method=$('method').value;
      for (const version of versions(t)) {
        if(signal.aborted) break;
        await line(method.toUpperCase()+' v'+version,()=>{
          if(!ips.some(ip=>ip.includes(':')===(version===6))) return 'Skipped · no confirmed public address';
          return measure(request,signal,t,method,places(),version);
        });
      }
    })());
    if ($('httpsCheck').checked) tasks.push(line('HTTPS',()=>ips.length?https(t,signal):'Skipped · public DNS not confirmed'));
    if ($('bgpCheck').checked||$('routing').checked) {
      if (!ips.length) tasks.push(line('BGP',()=> 'Skipped · public DNS not confirmed'));
      for (const ip of ips) tasks.push(line(ip.includes(':')?'BGP IPv6':'BGP IPv4',()=>routingInfo(ip,signal)));
    }
  }
  await Promise.all(tasks);
  if (!signal.aborted) report.push(entry);
}

if(run){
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
    if ($('remote').checked && (targets.length!==1||!places().length)) throw Error('Remote checks need exactly one target and at least one location.');
    if (targets.every(t=>t.reverse) && !['dnsCheck','bgpCheck','routing','httpsCheck','remote'].some(id=>$(id).checked)) throw Error('Domain checks require a hostname.');
    if (!['dnsCheck','bgpCheck','httpsCheck','routing','echCheck','compare','explore','remote'].some(id=>$(id).checked)) throw Error('Select a check.');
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
  const rows=report.flatMap(r=>r.results.map(v=>[r.target,v.check,v.value,v.checkedAt]));
  const quote=s=>'"'+(/^\s*[=+@-]/.test(s)?"'":'')+s.replaceAll('"','""')+'"';
  const text=csv?['Target,Check,Result,CheckedAtUTC',...rows.map(r=>r.map(quote).join(','))].join('\r\n'):JSON.stringify(report,null,2);
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([text],{type:csv?'text/csv':'application/json'}));
  a.download='network-diagnostics.'+(csv?'csv':'json');
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1500);
}
$('diagCSV').onclick=()=>download(true);
$('diagJSON').onclick=()=>download(false);
}
export {dns, https};
