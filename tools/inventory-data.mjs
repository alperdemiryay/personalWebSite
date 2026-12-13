import {calculate} from './subnet.mjs';

export function normalize(value) {
  const name=value.trim().toLowerCase().replace(/\.$/,'');
  if(name.length>253 || !name.split('.').every((label,i)=>
    (i===0 && label==='*') || /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/.test(label)))
    throw Error('Invalid DNS name');
  return name;
}

function absolute(value,origin,zone) {
  if(value==='@') return origin;
  const n=normalize(value);
  return value.endsWith('.') || n===zone || n.endsWith('.'+zone) ? n : normalize(n+'.'+origin);
}

function csv(text) {
  const rows=[];
  let row=[], field='', quoted=false;
  for(let i=0;i<text.length;i++) {
    const ch=text[i];
    if(ch==='"') {
      if(quoted && text[i+1]==='"') { field+='"'; i++; }
      else quoted=!quoted;
    } else if(!quoted && (ch===',' || ch==='\n')) {
      row.push(field.trim()); field='';
      if(ch==='\n') { rows.push(row);row=[]; }
    } else field+=ch;
  }
  if(quoted) throw Error('Unclosed CSV quote.');
  if(field||row.length) rows.push([...row,field.trim()]);
  const keys=rows.shift().map(k=>k.toLowerCase());
  return rows.filter(r=>r.some(Boolean)).map(r=>Object.fromEntries(keys.map((k,i)=>[k,r[i]])));
}

function records(text,zone) {
  const clean=text.trim();
  if(/^[\[{]/.test(clean)) {
    let data;
    try { data=JSON.parse(clean); } catch { throw Error('Invalid JSON. Use an array or a Cloudflare result object.'); }
    const rows=Array.isArray(data)?data:data?.result;
    if(!Array.isArray(rows)) throw Error('Expected a DNS record array.');
    return rows;
  }
  if(/^(?:[^;\n]*,).*$/m.test(clean.split('\n')[0]) && /\btype\b/i.test(clean.split('\n')[0])) return csv(clean);
  let origin=zone, last='', depth=0;
  const rows=[];
  for(const line of text.split('\n')) {
    const s=line.split(';')[0];
    if(!s.trim() || s.trimStart().startsWith('#')) continue;
    const old=depth;
    const plain=s.replace(/"(?:[^"\\]|\\.)*"/g,'');
    depth+=(plain.match(/\(/g)||[]).length-(plain.match(/\)/g)||[]).length;
    if(old>0) continue;
    const parts=s.trim().split(/\s+/);
    if(parts[0].toUpperCase()==='$ORIGIN') { origin=absolute(parts[1],origin,zone); continue; }
    if(parts[0].toUpperCase()==='$TTL') continue;
    try {
      const omitted=/^\s/.test(s) && /^(?:IN|A|AAAA|CNAME|MX|TXT|NS|SOA|SRV|CAA|HTTPS|SVCB|PTR|(?:\d+[wdhms])*\d+[wdhms]?)$/i.test(parts[0]);
      if(!omitted) { last=''; const owner=parts.shift(); last=parts.length===1 && owner.includes('.') ? normalize(owner) : absolute(owner,origin,zone); }
      let ttl='';
      while(parts.length && /^(IN|(?:\d+[wdhms])*\d+[wdhms]?)$/i.test(parts[0])) {
        const item=parts.shift();
        if(item.toUpperCase()!=='IN') ttl=item;
      }
      if(parts.length===1) parts.unshift(parts[0].includes(':')?'AAAA':'A');
      const type=parts.shift(), content=parts.shift();
      if(!type||!content||!last) throw Error();
      rows.push({name:last,type,ttl,content:type.toUpperCase()==='CNAME'?absolute(content,origin,zone):content});
    } catch { rows.push(null); }
  }
  return rows;
}

export function inventory(domain,text) {
  const zone=normalize(domain);
  if(!zone.includes('.') || /[*_]/.test(zone) || !/[a-z]/.test(zone.split('.').at(-1)))
    throw Error('Enter a domain such as example.com.');
  const names=new Map();
  let invalid=0, outside=0;
  for(const r of records(text.replace(/^\uFEFF/,'').replace(/\r\n?/g,'\n'),zone)) {
    try {
      const raw=r.name??r.hostname;
      const name=raw==='@'||!raw.includes('.') ? absolute(raw,zone,zone) : normalize(raw);
      if(name!==zone && !name.endsWith('.'+zone)) { outside++; continue; }
      const type=r.type.toUpperCase();
      if(!/^(A|AAAA|CNAME|MX|TXT|SRV|NS|PTR|SOA|HTTPS|CAA|SVCB|TLSA|DS|DNSKEY|SSHFP|NAPTR|DNAME|LOC|SPF)$/.test(type)) throw Error();
      const value=r.content??r.value??r.data;
      let ip,alias;
      if(type==='A'||type==='AAAA') {
        if(typeof value!=='string' || value.includes(':')!==(type==='AAAA')) throw Error();
        ip=calculate(value.trim()+(type==='A'?'/32':'/128')).start;
      }
      if(type==='CNAME') alias=value==='@'?zone:normalize(value);
      if(!names.has(name)) names.set(name,{types:new Set(),ips:new Set(),aliases:new Set(),records:[]});
      const item=names.get(name);
      item.types.add(type);
      if(ip) item.ips.add(ip);
      if(alias) item.aliases.add(alias);
      item.records.push({type,ttl:r.ttl||null,created:r.created_on||null,modified:r.modified_on||null,proxied:r.proxied===true});
    } catch { invalid++; }
  }
  const items=[], groups=new Map();
  for(const [name,item] of names) {
    const path=[],seen=new Set([name]);
    let current=item,status='Direct';
    while(current.aliases.size) {
      if(current.aliases.size>1 || current.ips.size) { status='Conflicting records';break; }
      const next=[...current.aliases][0];
      path.push(next);
      if(seen.has(next)) { status='CNAME loop';break; }
      if(path.length>32) { status='Chain too long';break; }
      seen.add(next);
      current=names.get(next);
      if(!current) { status=next===zone||next.endsWith('.'+zone)?'Missing target':'External target'; break; }
      status='Alias';
    }
    const ips=['Direct','Alias'].includes(status)?[...current.ips]:[];
    if(!ips.length && ['Direct','Alias'].includes(status)) status='No address in file';
    const row={name,types:[...item.types],ips,path,status,records:item.records};
    items.push(row);
    for(const ip of ips) {
      if(!groups.has(ip)) groups.set(ip,[]);
      groups.get(ip).push(name);
    }
  }
  items.sort((a,b)=>a.name.localeCompare(b.name));
  return {zone,items,groups,invalid,outside};
}
