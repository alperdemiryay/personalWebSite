import {melody,keys,harmony} from './harmony.mjs';
const $=id=>document.getElementById(id);
function add(parent,tag,text){
  const n=document.createElement(tag);n.textContent=text;parent.append(n);return n;
}
function diagram(parent,frets){
  const ns='http://www.w3.org/2000/svg';
  const svg=document.createElementNS(ns,'svg');svg.setAttribute('viewBox','0 0 155 132');
  svg.setAttribute('aria-hidden','true');parent.append(svg);
  function draw(tag,attrs,text=''){
    const n=document.createElementNS(ns,tag);
    for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v);
    n.textContent=text;svg.append(n);
  }
  const start=Math.max(1,Math.min(...frets.filter(x=>x!==null)));
  const label=(x,y,t)=>draw('text',{x,y,'text-anchor':'middle',fill:'currentColor','font-size':12},t);
  for(let i=0;i<=4;i++)draw('line',{x1:32,x2:142,y1:26+i*24,y2:26+i*24,stroke:'currentColor','stroke-width':!i&&start===1?4:1});
  label(13,42,start);
  frets.forEach((f,i)=>{
    const x=32+i*22;
    draw('line',{x1:x,x2:x,y1:26,y2:122,stroke:'currentColor','stroke-width':1.7-i*.18});
    if(!f)label(x,16,f===null?'×':'○');
    else draw('circle',{cx:x,cy:38+(f-start)*24,r:7,fill:'var(--primary)'});
  });
}
let context;
async function strum(frets){
  try{
    context??=new AudioContext();await context.resume();
    frets.forEach((f,i)=>{
      if(f===null)return;
      const t=context.currentTime+.045*i,osc=context.createOscillator(),gain=context.createGain();
      osc.type='triangle';osc.frequency.value=440*2**(([40,45,50,55,59,64][i]+f-69)/12);
      gain.gain.setValueAtTime(.0001,t);gain.gain.exponentialRampToValueAtTime(.09,t+.009);
      gain.gain.exponentialRampToValueAtTime(.0001,t+2);
      osc.connect(gain).connect(context.destination);osc.start(t);osc.stop(t+2.05);
    });
  }catch{$('noteHint').textContent='Audio unavailable in this browser.';}
}
let options=[],count=0;
function render(){
  const key=options[$('keyChoice').selectedIndex];
  if(!key)return;
  const chords=harmony(key,$('chordKind').selectedIndex===1);
  $('keyTitle').textContent=key.title;
  $('scaleNotes').textContent=key.scale.map(x=>x.name).join(' · ');
  $('keyInfo').textContent=key.hits+' of '+count+' distinct notes fit. '+(key.hits<count?'Some notes fall outside this scale. ':'')+'Ranked by note coverage, ending, opening and repetition. A melody alone may fit several keys.';
  const progression=key.minor?[0,5,2,6]:[0,4,5,3];
  $('progression').textContent='Try this progression · '+progression.map(i=>chords[i].name).join(' → ');
  const box=$('chords');box.replaceChildren();
  for(const chord of chords){
    if($('toneChoice').selectedIndex>0&&!chord.tones.some(n=>n.name===$('toneChoice').value))continue;
    const card=add(box,'section','');
    add(card,'strong',chord.name);
    add(card,'p',chord.degree+' · '+chord.tones.map(x=>x.name).join(' '));
    diagram(card,chord.frets);
    add(card,'code',chord.frets.map(x=>x??'X').join(' '));
    const play=add(card,'button','▶ Strum');play.setAttribute('aria-label','Strum '+chord.name);
    play.onclick=()=>strum(chord.frets);
  }
}
function changeKey(){
  const filter=$('toneChoice');filter.replaceChildren(new Option('All chords'));
  for(const note of options[$('keyChoice').selectedIndex].scale)filter.add(new Option(note.name));
  render();
}
function analyze(){
  $('songReport').hidden=true;$('noteHint').textContent='';
  try{
    const notes=melody($('melody').value);
    count=new Set(notes).size;
    if(count<2){if(notes.length)$('noteHint').textContent='Add a second distinct note to compare possible keys.';return;}
    options=keys(notes);
    const list=$('keyChoice');list.replaceChildren();
    for(const k of options)list.add(new Option(k.title+' · '+k.hits+'/'+count));
    $('songReport').hidden=false;changeKey();
  }catch(e){$('noteHint').textContent=e.message;}
}
$('melody').oninput=analyze;
$('keyChoice').onchange=changeKey;
$('toneChoice').onchange=$('chordKind').onchange=render;
$('songs').onclick=e=>{
  if(e.target.tagName!=='BUTTON')return;
  $('melody').value=e.target.id==='songClear'?'':e.target.textContent;analyze();
};
