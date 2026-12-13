const $=id=>document.getElementById('tls'+id);
let worker,abort,timer,version=0;
function reset(){
  version++; clearTimeout(timer);abort?.abort();worker?.terminate();worker=null;
  $('Run').disabled=false;$('Status').textContent='';$('Report').hidden=true;
  $('List').replaceChildren();$('Save').onclick=$('JSON').onclick=null;
}
$('Form').onreset=$('Form').oninput=reset;
function message(text,bad=false){
  $('Status').textContent=text;$('Status').className=bad?'bad':'';
}
function save(name,content){
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([content]));a.download=name;a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),30000);
}
function add(parent,tag,text){
  const n=document.createElement(tag);n.textContent=text;parent.append(n);return n;
}
function display(data,host,source,blob){
  $('Report').hidden=false;
  $('Result').textContent=(data.valid?'Validated':'Validation failed')+' · '+host;
  $('Result').className=data.valid?'':'bad';
  $('Info').textContent=[data.reason,data.store,source,new Date(data.time).toUTCString()].filter(Boolean).join(' · ');
  const certs=[...data.certs];
  if(data.root) certs.push(data.root);
  certs.forEach((cert,i)=>{
    const d=add($('List'),'details','');d.open=!i;
    add(d,'summary',(!i?'Server':i===data.certs.length?'Trusted root':'Chain '+i)+' · '+cert.Subject.split(',')[0]);
    const dl=add(d,'dl','');
    for(const [key,value] of Object.entries(cert)){
      const div=add(dl,'div','');add(div,'dt',key);add(div,'dd',value);
    }
  });
  $('Save').onclick=()=>save(host+(blob.name?.toLowerCase().endsWith('.der')?'.der':'.crt'),blob);
  $('JSON').onclick=()=>save(host+'.json',JSON.stringify({host,source,...data},null,2));
}
async function encode(file){
  const b=new Uint8Array(await file.arrayBuffer());
  let s='';
  for(let i=0;i<b.length;i+=8192)s+=String.fromCharCode(...b.subarray(i,i+8192));
  if(s.includes('PRIVATE KEY')) throw Error('Remove private keys. Only public certificates are accepted.');
  return btoa(s);
}
$('Form').onsubmit=async e=>{
  e.preventDefault();reset();
  const id=version;
  const host=$('Host').value.trim().toLowerCase().replace(/\.$/,'');
  let blob=$('File').files[0],source='Local file';
  const files=[...$('Roots').files];
  function fail(err){if(id===version){reset();message(err.message,true);}}
  try{
    if(!host.includes('.')||host.length>253||/^[\d.]+$/.test(host)||host.split('.').some(x=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x)))
      throw Error('Enter a DNS name without a URL, port or path.');
    if(files.length>50||files.reduce((sum,f)=>sum+f.size,blob?.size||0)>2097152) throw Error('Choose up to 50 root files and 2 MB total.');
    $('Run').disabled=true;
    abort=new AbortController();
    timer=setTimeout(()=>fail(Error('Timed out. Check your connection and retry.')),150000);
    message('Reading certificates…');
    const roots=await Promise.all(files.map(encode));
    if(id!==version)return;
    if(!blob){
      message('Retrieving the certificate chain from SSL.sh…');
      const r=await fetch('/api/tls?host='+host,{signal:abort.signal,credentials:'omit',cache:'no-store'});
      if(!r.headers.get('content-type')?.includes('application/json')) throw Error('Live lookup unavailable. Try a local chain.');
      const x=await r.json();
      if(!r.ok||!x.pem)throw Error(x.error||'Lookup failed.');
      source=x.complete?'SSL.sh · server chain':'SSL.sh · incomplete server chain, may include additional intermediates';
      blob=new Blob([x.pem]);
    }
    const chain=await encode(blob);
    if(id!==version)return;
    message('Loading the verification engine and checking the chain…');
    worker=new Worker(new URL('./tls-worker.js',import.meta.url));
    worker.onerror=()=>fail(Error('Verification engine unavailable.'));
    worker.onmessage=({data})=>{
      if(id!==version)return;
      if(data.error)return fail(Error(data.error));
      clearTimeout(timer);worker.terminate();worker=null;
      $('Run').disabled=false;message('');display(data,host,source,blob);
    };
    worker.postMessage({host,chain,roots});
  }catch(e){fail(e);}
};
