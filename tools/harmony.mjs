const letters='CDEFGAB',natural=[0,2,4,5,7,9,11];
const names=['DO','RE','MI','FA','SOL','LA','SI'];
const pc=n=>(n+120)%12;
export function melody(input){
  const tokens=input.trim().toUpperCase().replaceAll('İ','I').replaceAll('♯','#').replaceAll('♭','B').split(/[\s,;|–-]+/).filter(Boolean);
  if(tokens.length>2000)throw Error('Enter up to 2,000 notes.');
  return tokens.map(t=>{
    const m=/^(DO|RE|MI|FA|SOL|LA|SI|TI|[A-G])([#B]?)[0-9]?$/.exec(t);
    if(!m)throw Error('Unknown note “'+t+'”. Separate notes with spaces.');
    const i=m[1]==='TI'?6:m[1].length===1?letters.indexOf(m[1]):names.indexOf(m[1]);
    return pc(natural[i]+(m[2]==='#'?1:m[2]?-1:0));
  });
}
export function keys(notes){
  const result=[],unique=[...new Set(notes)];
  for(const [base,letter] of [...'CDDEEFFGAABB'].entries()){
    const major=natural.map((n,i)=>{
      const l=(letters.indexOf(letter)+i)%7;
      const value=pc(base+n),delta=pc(value-natural[l]);
      return {value,name:letters[l]+(delta===11?'♭':delta?'♯':'')};
    });
    for(const minor of [false,true]){
      const scale=minor?[...major.slice(5),...major.slice(0,5)]:major;
      const root=scale[0].value;
      const hits=unique.filter(x=>scale.some(n=>n.value===x)).length;
      const score=hits*10+Number(notes.at(-1)===root)*4+Number(notes[0]===root)*2+notes.filter(x=>x===root).length/notes.length;
      result.push({scale,minor,hits,score,title:scale[0].name+(minor?' natural minor':' major')});
    }
  }
  return result.sort((a,b)=>b.score-a.score);
}
const forms={
  '':['022100','x02220'],m:['022000','x02210'],dim:[null,'x0121x'],
  maj7:['021100','x02120'],m7:['020000','x02010'],'7':['020100','x02020'],'m7♭5':[null,'x0101x']
};
export function harmony(key,seventh){
  return key.scale.map((root,i)=>{
    const j=(i+(key.minor?5:0))%7;
    const quality=(seventh?['maj7','m7','m7','maj7','7','m7','m7♭5']:['','m','m','','','m','dim'])[j];
    const degree=(key.minor?['i','ii°','III','iv','v','VI','VII']:['I','ii','iii','IV','V','vi','vii°'])[i];
    const tones=[0,2,4,6].slice(0,seventh?4:3).map(x=>key.scale[(i+x)%7]);
    const [e,a]=forms[quality],offsetE=pc(root.value-4),offsetA=pc(root.value-9);
    const useE=e&&offsetE<offsetA;
    const open={C:'x32010',D:'xx0232',Dm:'xx0231',G:'320003',Cmaj7:'x32000',Dmaj7:'xx0222',Dm7:'xx0211',G7:'320001',D7:'xx0212'}[root.name+quality];
    const frets=[...(open||(useE?e:a))].map(c=>c==='x'?null:Number(c)+(open?0:useE?offsetE:offsetA));
    return {name:root.name+quality,degree,tones,frets};
  });
}
