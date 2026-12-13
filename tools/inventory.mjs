import {inventory} from './inventory-data.mjs';
const el=id=>document.getElementById('inv'+id);
const zone=el('Zone'), source=el('Source'), message=el('Message'), results=el('Results');
let data, filtered=[], offset=0;
const size=100;

function reset(){
  data=null; filtered=[]; results.hidden=true; message.textContent='';
  el('List').replaceChildren();
}
zone.oninput=source.oninput=reset;
el('Clear').onclick=()=>{reset(); zone.value=source.value=''; zone.focus();};
el('Load').onclick=()=>el('File').click();
el('File').onchange=async e=>{
  const file=e.target.files[0];
  if(!file) return;
  e.target.value='';
  if(source.value && !confirm('Replace the current records?')) return;
  reset();
  try {
    if(file.size>10000000) throw Error();
    source.value=await file.text();
    if(zone.value.trim()) run();
    else message.textContent='Enter the domain and build your inventory.';
  } catch {message.textContent='Choose a readable text file up to 10 MB.';}
};
el('Sample').onclick=()=>{
  if(source.value && !confirm('Replace the current records with sample data?')) return;
  zone.value='example.com';
  source.value=`$ORIGIN example.com.
@ 300 IN A 192.0.2.10
www IN CNAME example.com.
api IN A 192.0.2.20
api IN AAAA 2001:db8::20
v2.api IN CNAME api
*.dev IN A 192.0.2.30
old IN CNAME retired`;
  run();
};
function run(){
  reset();
  try {
    if(!source.value.trim()) throw Error('Import or paste DNS records first.');
    data=inventory(zone.value,source.value);
    message.textContent=[data.items.length?'':'No matching names.',data.invalid?data.invalid+' invalid rows':'',data.outside?data.outside+' outside domain':''].filter(Boolean).join(' · ');
    if(!data.items.length) return;
    el('Stats').textContent=[data.items.filter(r=>r.name!==data.zone).length+' subdomains',data.groups.size+' unique IPs',data.items.filter(r=>!r.ips.length).length+' without IP'].join(' · ');
    results.hidden=false; el('Query').value=''; el('View').selectedIndex=0; filter();
  } catch(e){message.textContent=e.message;}
}
el('Run').onclick=run;
function filter(){
  const query=el('Query').value.trim().toLowerCase();
  offset=0;
  filtered=data.items.filter(r=>[r.name,...r.path,...r.ips].some(x=>query.startsWith('=')?x===query.slice(1):x.includes(query)) &&
    [true,r.ips.some(ip=>data.groups.get(ip).length>1),!r.ips.length,r.path.length,r.name.startsWith('*.'),r.ips.some(ip=>ip.includes(':'))][el('View').selectedIndex]);
  render();
}
el('Query').oninput=el('View').onchange=filter;
function add(parent,tag,text){
  const node=document.createElement(tag);
  node.textContent=text;parent.append(node);return node;
}
function render(){
  const list=el('List'), n=filtered.length;
  list.replaceChildren();
  el('Count').textContent=n?(offset+1)+'–'+Math.min(offset+size,n)+' of '+n:'No matches';
  el('Prev').disabled=!offset;el('Next').disabled=offset+size>=n;
  el('CSV').disabled=el('JSON').disabled=!n;
  for(const r of filtered.slice(offset,offset+size)){
    const panel=add(list,'details',''), head=add(panel,'summary','');
    add(head,'strong',r.name);
    head.append(' · '+r.types.join(', ')+' · '+r.status);
    add(head,'code',r.ips.join('\n'));
    panel.ontoggle=()=>{
      if(!panel.open||panel.children.length>1) return;
      if(r.path.length) add(panel,'p',[r.name,...r.path].join(' → '));
      for(const ip of r.ips){
        const group=data.groups.get(ip);
        if(group.length>1) add(panel,'button',group.length+' names on '+ip).onclick=()=>{
          el('Query').value='='+ip;el('View').selectedIndex=0;filter();
          el('Query').focus();
        };
      }
      for(const a of r.records) add(panel,'p',[a.type,a.ttl&&'TTL '+a.ttl,a.proxied&&'Proxied',a.created&&'Created '+a.created,a.modified&&'Modified '+a.modified].filter(Boolean).join(' · '));
      if(!/[*_]/.test(r.name)) add(panel,'button','Open in diagnostics').onclick=()=>{
        const hosts=document.getElementById('hosts');
        if(hosts.disabled) {message.textContent='Wait for diagnostics to finish.';return;}
        if(hosts.value && hosts.value!==r.name && !confirm('Replace the current diagnostics input?')) return;
        hosts.value=r.name; hosts.dispatchEvent(new Event('input')); location.hash='diagnostics';
      };
    };
  }
}
for(const [id,step] of [['Prev',-1],['Next',1]]) el(id).onclick=()=>{
  offset+=step*size;render();el('Count').scrollIntoView();
};
function download(format){
  const csv=format==='csv';
  const content=csv?['Name,Types,Addresses,Alias path,Status',...filtered.map(r=>
    [r.name,r.types.join(' '),r.ips.join(' '),r.path.join(' > '),r.status].map(v=>'"'+v.replaceAll('"','""')+'"').join(','))].join('\r\n'):JSON.stringify(filtered,null,2);
  const link=document.createElement('a');
  link.href=URL.createObjectURL(new Blob([content],{type:csv?'text/csv':'application/json'}));
  link.download=data.zone+'-inventory.'+format;link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),30000);
}
el('CSV').onclick=()=>download('csv');
el('JSON').onclick=()=>download('json');
