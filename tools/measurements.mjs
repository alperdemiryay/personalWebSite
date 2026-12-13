const api='https://api.globalping.io/v1/measurements';
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));

function summarize({probe,result:r},method) {
  const lines=[probe.city+', '+probe.country+' · AS'+probe.asn+' · '+probe.network,
    r.status+(r.resolvedAddress?' · '+r.resolvedAddress:'')];
  if(r.status!=='finished') lines.push((r.rawOutput||'No result').slice(0,500));
  else if(r.stats) {
    const s=r.stats;
    lines.push('RTT min / avg / max (ms): '+[s.min,s.avg,s.max].map(x=>x??'—').join(' / '),
      'Packet loss: '+s.loss+'%');
  } else if(r.statusCode) {
    lines.push(method.toUpperCase()+' '+r.statusCode, 'Timing (ms): '+JSON.stringify(r.timings||{}));
    if(r.tls?.protocol) lines.push('TLS: '+r.tls.protocol);
  } else lines.push((r.rawOutput||'No data').slice(0,16000));
  return lines.join('\n');
}

export async function measure(request,signal,target,method,locations,version) {
  const http=['http','https'].includes(method);
  const measurementOptions=http?{protocol:method.toUpperCase(),request:{method:'HEAD'}}:{};
  if(!target.reverse) measurementOptions.ipVersion=version;
  const body={target:target.name,type:http?'http':method,measurementOptions,
    locations:locations.map(country=>({country,limit:1}))};
  const results=await collect(request,signal,body);
  const missing=locations.filter(code=>!results.some(x=>x.probe?.country===code));
  return [...results.map(r=>summarize(r,method)),...missing.map(code=>code+': no probe result')].join('\n\n');
}

export async function superonline(request,signal,name,type,resolver) {
  if(!['213.74.0.1','213.74.1.1'].includes(resolver)) throw Error('Unsupported resolver');
  const [entry]=await collect(request,signal,{type:'dns',target:name,
    locations:[{country:'TR',asn:34984,limit:1}],
    measurementOptions:{protocol:'UDP',resolver,query:{type}}});
  const r=entry?.result;
  if(entry?.probe?.asn!==34984) throw Error('No completed AS34984 result');
  if(r?.status!=='finished') throw Error((r?.rawOutput?.includes('timed out')?'DNS timeout':'DNS failed')+' · '+entry.probe.city);
  if(r.resolver!==resolver) throw Error('Resolver not confirmed');
  if(r.statusCode!==0 && r.statusCode!==3) throw Error('DNS status '+r.statusCode);
  const records=(r.answers||[]).filter(a=>a.type===type).map(a=>({data:a.value,TTL:a.ttl}));
  return {records,label:r.statusCode===3?'NXDOMAIN':records.map(a=>a.data+' · TTL '+a.TTL+' s').join('\n')||'No records'};
}

async function collect(request,signal,body) {
  const created=await request(api,signal,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(created.status===429) throw Error('Globalping quota exhausted. Try later.');
  if(!created.ok) throw Error('Globalping HTTP '+created.status+' · check probe availability');
  const {id}=await created.json();
  if(!/^[a-zA-Z0-9_-]+$/.test(id)) throw Error('Invalid measurement ID');
  const deadline=Date.now()+50000;
  while(Date.now()<deadline) {
    await pause(1500);
    signal.throwIfAborted();
    const response=await request(api+'/'+id,signal);
    if(!response.ok) throw Error('Globalping HTTP '+response.status);
    const report=await response.json();
    if(report.status==='in-progress') continue;
    return report.results||[];
  }
  throw Error('Measurement timed out. No automatic retry.');
}
