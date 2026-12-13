const base='https://cdn.jsdelivr.net/pyodide/v0.29.3/full/';
async function init(){
  importScripts(base+'pyodide.js');
  const py=await loadPyodide({indexURL:base});
  await py.loadPackage('cryptography');
  const r=await fetch('https://files.pythonhosted.org/packages/6d/39/5eec3296860b94ac20bb8ed807725b88f6adfab3f343df592afd975f5f86/certifi-2026.11.20-py3-none-any.whl');
  const bytes=await r.arrayBuffer();
  const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
  if(Array.from(hash,b=>b.toString(16).padStart(2,'0')).join('')!=='7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f')
    throw Error('Trust bundle integrity check failed.');
  py.unpackArchive(bytes,'zip');
  py.runPython(`
import json,base64,certifi,re
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.x509.verification import PolicyBuilder,Store,VerificationError
from datetime import datetime,timezone

def readcerts(blob):
    if b'-----BEGIN' not in blob:
        return [x509.load_der_x509_certificate(blob)]
    pattern=b'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----'
    if re.sub(pattern,b'',blob,flags=re.S).strip():
        raise ValueError('Only public certificates are accepted.')
    return x509.load_pem_x509_certificates(blob)

def info(c):
    key=c.public_key()
    try: sans=c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound: sans=[]
    return {'Subject':c.subject.rfc4514_string(),'Issuer':c.issuer.rfc4514_string(),
      'Valid from':c.not_valid_before_utc.isoformat(),'Expires':c.not_valid_after_utc.isoformat(),
      'DNS names':', '.join(sans) or '—','Serial':format(c.serial_number,'X'),
      'Public key':type(key).__name__+' '+str(getattr(key,'key_size','')),
      'Signature':c.signature_algorithm_oid._name,'SHA-256':c.fingerprint(hashes.SHA256()).hex(':').upper()}

def inspect(payload):
    p=json.loads(payload)
    chain=readcerts(base64.b64decode(p['chain']))
    roots=[]
    for item in p['roots']:
        roots.extend(readcerts(base64.b64decode(item)))
    if p['roots']:
        for c in roots:
            if not c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or c.subject!=c.issuer:
                raise ValueError('Expected self-signed root CA certificates.')
            c.verify_directly_issued_by(c)
    else:
        roots=x509.load_pem_x509_certificates(open(certifi.where(),'rb').read())
    now=datetime.now(timezone.utc)
    out=dict(certs=[info(c) for c in chain],time=now.isoformat(),valid=False,
      store=('Custom roots only' if p['roots'] else 'Mozilla · certifi '+certifi.__version__)+' ('+str(len(roots))+')')
    try:
        verifier=PolicyBuilder().store(Store(roots)).time(now).build_server_verifier(x509.DNSName(p['host']))
        path=verifier.verify(chain[0],chain[1:])
        out.update(valid=True,root=info(path[-1]))
    except VerificationError as e:
        out.update(reason=str(e))
    return json.dumps(out)
`);
  return py;
}
let runtime;
onmessage=async e=>{
  try{
    const py=await (runtime??=init());
    const inspect=py.globals.get('inspect');
    try{postMessage(JSON.parse(inspect(JSON.stringify(e.data))));}finally{inspect.destroy();}
  }catch(e){postMessage({error:String(e.message).split('\n').filter(Boolean).at(-1)||'Validation unavailable'});}
};
