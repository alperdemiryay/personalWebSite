const $=id=>document.getElementById(id);
const fields=['runDist','runTime','runPace'].map($);
const clock=(value,pace=false)=>{
  const n=Math.round(value),pad=x=>String(x).padStart(2,'0');
  return (pace?Math.floor(n/60):Math.floor(n/3600)+':'+pad(Math.floor(n/60)%60))+':'+pad(n%60);
};
function parse(text,i){
  if(!i)return /^\d+(?:[.,]\d+)?$/.test(text)?Number(text.replace(',','.')):NaN;
  if(!(i===1?/^(?:\d+:)?\d+:[0-5]\d$/:/^\d+:[0-5]\d$/).test(text))return NaN;
  const parts=text.split(':').map(Number);
  if(parts.length===3&&parts[1]>59)return NaN;
  return parts.reduce((total,n)=>total*60+n,0);
}
let auto=-1;
function update(changed){
  if(changed===auto) auto=changed===0?1:changed===1?2:1;
  if(auto>=0)fields[auto].value='';
  fields.forEach(f=>f.removeAttribute('data-auto'));
  $('runReport').hidden=true;
  const hint=$('paceHint');hint.textContent='';
  const raw=fields.map(f=>f.value.trim());
  const values=raw.map(parse);
  auto=raw.filter(Boolean).length===2?raw.indexOf(''):-1;
  if(values.some((v,i)=>raw[i]&&(!(v>0)||!Number.isFinite(v)))){
    hint.textContent='Enter positive values. Example: 10 km, 50:00 or 5:00 per km.';return;
  }
  if(raw.filter(Boolean).length!==2)return;
  const i=raw.indexOf('');
  values[i]=[values[1]/values[2],values[0]*values[2],values[1]/values[0]][i];
  const [d,t,p]=values;
  if(d<.0001||d>1000||t<1||p<1||t>36000000||p>36000000){
    hint.textContent='Check your values. Distance must be between 0.0001 and 1,000 km. Time and pace must each be at least one second.';return;
  }
  auto=i;fields[i].dataset.auto='';
  fields[i].value=i===0?String(+d.toFixed(4)):clock(values[i],i===2);
  $('paceAnswer').textContent=fields[i].value+[' km',' finish time',' /km'][i];
  $('runSpeed').textContent=(3600/p).toFixed(2)+' km/h · '+clock(p*1.609344,true)+' /mi · '+(d/1.609344).toFixed(2)+' miles';
  $('runReport').hidden=false;
  const rows=$('runRows');rows.replaceChildren();
  let prev=0;
  const step=+$('runStep').value;
  for(let km=step;prev<d;km+=step){
    const end=Math.min(km,d);
    const row=rows.insertRow();
    for(const v of [+end.toFixed(4),clock(Math.round(end*p)-Math.round(prev*p)),clock(end*p)])row.insertCell().textContent=v;
    prev=end;
  }
}
fields.forEach((f,i)=>f.oninput=()=>update(i));
$('runStep').onchange=()=>update(-2);
$('races').onclick=e=>{if(e.target.dataset.km){fields[0].value=e.target.dataset.km;update(0);}};
$('runClear').onclick=()=>{fields.forEach(f=>f.value='');auto=-1;update(-2);fields[0].focus();};
