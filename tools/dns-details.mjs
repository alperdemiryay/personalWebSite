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
