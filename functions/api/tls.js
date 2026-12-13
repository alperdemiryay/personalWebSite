export async function onRequestGet({request}) {
  const host=new URL(request.url).searchParams.get('host')?.toLowerCase()||'';
  const reply=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
  if(host.length>253 || !/\.[a-z]{2,63}$/.test(host) ||
     host.split('.').some(s=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)) ||
     /\.(local|internal|lan|corp|home|localhost|test|invalid|onion|arpa)$/.test(host))
    return reply({error:'Enter a public domain without port or path.'},400);
  try {
    const r=await fetch('https://ssl.sh/api/v1/chain?host='+host,{redirect:'error',signal:AbortSignal.timeout(25000)});
    if(r.status===429) return reply({error:'Lookup limit reached. Try again later.'},429);
    if(!r.ok) throw Error();
    const x=await r.json();
    if(x.host!==host||x.port!==443||!x.pem_fullchain?.startsWith('-----BEGIN CERTIFICATE-----')||x.pem_fullchain.length>262144) throw Error();
    return reply({pem:x.pem_fullchain,complete:x.chain_complete===true});
  } catch {return reply({error:'Could not retrieve a public certificate chain. Retry or import the chain locally.'},502);}
}
