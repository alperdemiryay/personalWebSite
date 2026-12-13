// One worker per active engine. Termination also interrupts a backtracking regex.
const base = 'https://cdn.jsdelivr.net/pyodide/v0.27.7/full/';
const wheel = 'https://files.pythonhosted.org/packages/41/a4/064536862b9228f034991648b1d92309cda21a973af260c3b0ef9367ecde/textfsm-2.1.2-py2.py3-none-any.whl';
let python;

async function init() {
  importScripts(base + 'pyodide.js');
  const runtime = await loadPyodide({indexURL:base});
  const response = await fetch(wheel);
  if (!response.ok) throw Error('TextFSM package request failed');
  const bytes = await response.arrayBuffer();
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
  if (Array.from(hash,b=>b.toString(16).padStart(2,'0')).join('') !==
      '0039e9a831691d1606270eca25648b9f7f803e65f4efdd7b08e7c5632a940481')
    throw Error('TextFSM package checksum mismatch');
  runtime.unpackArchive(bytes,'zip');
  runtime.runPython(`
import io, json, textfsm
def parse_template(template, source):
    try:
        machine = textfsm.TextFSM(io.StringIO(template))
        rows = machine.ParseText(source)
        return json.dumps(dict(headers=machine.header, rows=rows), ensure_ascii=False)
    except Exception as exc:
        return json.dumps(dict(error=str(exc)))
`);
  return runtime.globals.get('parse_template');
}

function regex(pattern,source,flags) {
  const re = new RegExp(pattern,'gu'+flags);
  const headers = ['Match'], rows = [];
  for (const match of source.matchAll(re)) {
    if (!rows.length) {
      for (let i=1;i<match.length;i++) headers.push('Group '+i);
      headers.push(...Object.keys(match.groups || {}).map(name=>'Name: '+name));
    }
    rows.push([...match,...Object.values(match.groups || {})].map(v=>v ?? null));
  }
  return {headers,rows};
}

self.onmessage = async ({data:{mode,pattern,source,flags}}) => {
  try {
    if (mode === 'fsm' && !python) python = await init();
    postMessage({ready:true});
    const result = mode === 'fsm' ? JSON.parse(python(pattern,source)) : regex(pattern,source,flags);
    postMessage(result);
  } catch (err) {
    postMessage({error:err.message});
  }
};
