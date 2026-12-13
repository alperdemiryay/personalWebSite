export async function onRequestGet({request}) {
  const host=new URL(request.url).searchParams.get('host')?.toLowerCase()||'';
  const reply=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
  if(host.length>253 || !/\.[a-z]{2,63}$/.test(host) ||
     host.split('.').some(s=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)) ||
     /\.(local|internal|lan|corp|home|localhost|test|invalid|onion|arpa)$/.test(host))
    return reply({error:'Enter a public domain without port or path.'},400);
  try {
    const r=await fetch('https://ssl.sh/api/v1/chain?host='+host,{redirect:'manual',headers:{Accept:'application/json','User-Agent':'AlperTLSInspector/1.0'}});
    if(r.status===429) return reply({error:'Lookup limit reached. Try again later.'},429);
    if(!r.ok) return reply({error:'Certificate provider returned HTTP '+r.status},424);
    const x=await r.json();
    if(x.host!==host||x.port!==443||!x.pem_fullchain?.startsWith('-----BEGIN CERTIFICATE-----')||x.pem_fullchain.length>262144) return reply({error:'Invalid chain response.'},424);
    return reply({pem:x.pem_fullchain,complete:x.chain_complete===true});
  } catch (e) {return reply({error:'Could not retrieve a public certificate chain. Retry or import the chain locally.' ,type:e.name},424);}
}
