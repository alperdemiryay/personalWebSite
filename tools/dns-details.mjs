import {format6} from './subnet.mjs';

class Reader {
  constructor(bytes) { this.bytes=bytes; this.offset=0; }
  get left() { return this.bytes.length-this.offset; }
  take(n) {
    if(n>this.left) throw Error('Truncated data');
    this.offset+=n;
    return this.bytes.subarray(this.offset-n,this.offset);
  }
  byte() { return this.take(1)[0]; }
  word() { return 256*this.byte()+this.byte(); }
  vector() { return new Reader(this.take(this.word())); }
  string() { return new TextDecoder().decode(this.take(this.byte())); }
  end() { if(this.left) throw Error('Unexpected bytes'); }
}
const base64=b=>btoa(String.fromCharCode(...b));
const hex=n=>'0x'+n.toString(16).padStart(4,'0');
const kem={16:'P-256',17:'P-384',18:'P-521',32:'X25519',33:'X448'};
const kdf=['','HKDF-SHA256','HKDF-SHA384','HKDF-SHA512'];
const aead=['','AES-128-GCM','AES-256-GCM','ChaCha20-Poly1305'];

export function decodeECH(raw) {
  const packet=new Reader(Uint8Array.from(atob(raw),c=>c.charCodeAt(0)));
  const list=packet.vector(), out=[];
  packet.end();
  if(!list.left) throw Error('Empty config list');
  while(list.left) {
    const version=list.word(), config=list.vector();
    if(version!==0xfe0d) { out.push('Unknown version '+hex(version)); continue; }
    const id=config.byte(), keyType=config.word(), key=config.vector();
    const suites=config.vector(), names=[];
    while(suites.left) {
      const hash=suites.word(), cipher=suites.word();
      names.push((kdf[hash]||hex(hash))+' / '+(aead[cipher]||hex(cipher)));
    }
    const max=config.byte(), name=config.string(), ext=config.vector();
    config.end();
    if(!key.left || !names.length || !name) throw Error('Missing required field');
    out.push(['Public name: '+name,'Version: '+hex(version)+' · Config ID: '+id,
      'KEM: '+(kem[keyType]||hex(keyType)),...names,'Maximum name length: '+max,
      'Public key: '+base64(key.bytes),'Extensions: '+ext.left+' bytes'].join('\n'));
  }
  return out.join('\n\n');
}

// Read only A, AAAA and HTTPS from a Quad9 wire-format answer.
function skipName(r) {
  while(r.left) {
    const len=r.byte();
    if(len===0) return;
    if((len&192)===192) { r.byte(); return; }
    if(len>63) throw Error('Invalid label');
    r.take(len);
  }
  throw Error('Missing DNS name');
}
export async function quad9(name,type,request,signal) {
  const parts=name.split('.').flatMap(s=>[s.length,...new TextEncoder().encode(s)]);
  const query=base64([0,0,1,0,0,1,0,0,0,0,0,0,...parts,0,0,type,0,1])
    .replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
  const response=await request('https://dns.quad9.net/dns-query?dns='+query,signal,
    {headers:{Accept:'application/dns-message'}});
  if(!response.ok) throw Error('Quad9 HTTP '+response.status);
  const r=new Reader(new Uint8Array(await response.arrayBuffer()));
  r.word();
  const flags=r.word(), questions=r.word(), count=r.word(), Answer=[];
  if(!(flags&32768)||flags&512||questions!==1) throw Error('Incomplete DNS reply');
  r.take(4);skipName(r);r.take(4);
  for(let i=0;i<count;i++) {
    skipName(r);
    const kind=r.word();r.word();
    const TTL=r.word()*65536+r.word(), value=r.vector();
    if(kind!==type) continue;
    let data='';
    if(kind===1) data=value.take(4).join('.');
    if(kind===28) data=format6(value.take(16).reduce((n,b)=>(n<<8n)+BigInt(b),0n));
    if(kind===65) {
      const priority=value.word();
      skipName(value);
      data=String(priority);
      while(value.left) {
        const key=value.word(), param=value.vector();
        if(key===1) {
          const protocols=[];
          while(param.left) protocols.push(param.string());
          data+=' alpn='+protocols.join(',');
        }
        if(key===5) data+=' ech='+base64(param.bytes);
      }
    }
    Answer.push({data,type,TTL});
  }
  return {Status:flags&15,Answer,AD:Boolean(flags&32)};
}

export function capabilities(records,detail=false) {
  if(!records.length) return 'No records';
  return records.map(record=>{
    const data=record.data, raw=data.match(/(?:^|\s)ech="?([A-Za-z0-9+/=]+)"?(?:\s|$)/)?.[1];
    const protocols=data.match(/(?:^|\s)alpn="?([^"\s]+)/)?.[1];
    if(/^0\s|^0$/.test(data)) return 'Alias · check target separately\n'+data;
    let info='ECH '+(raw?'advertised':/\bech=/.test(data)?'unreadable':'not advertised')+
      ' · ALPN '+(protocols||'not listed')+' · HTTP/3 '+(protocols?.split(',').includes('h3')?'advertised':'not listed');
    if(detail && raw) {
      try { info+='\n'+decodeECH(raw); } catch { info+='\nMalformed ECH config'; }
    }
    if(detail) info+='\nTTL '+record.TTL+' s · '+data;
    return info;
  }).join('\n\n');
}
