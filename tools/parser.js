const el = id => document.getElementById(id);
const pattern = el('pattern'), raw = el('raw'), grid = el('grid');
const samples = {
  rx: [String.raw`(?<=IP: )\d{1,3}(?:\.\d{1,3}){3}(?= +up\b)`,
    'ge0  IP: 192.0.2.1  up\nge1  IP: 192.0.2.2  down\nge2  IP: 198.51.100.8  up'],
  fsm: [String.raw`Value Filldown Router (\S+)
Value Required Port (\S+)
Value State (up|down)

Start
  ^Device: $Router
  ^$Port\s+$State -> Record`,
    'Device: edge-01\nGi0/1  up\nGi0/2  down\nDevice: edge-02\nGi0/3  up']
};
const drafts = {};
let mode, worker, busy = false, timer, result, page;
const limit = 100;
const num = n => n.toLocaleString('en-US');
const status = (text,error=false) => {
  el('progress').textContent = text;
  el('progress').classList.toggle('error',error);
};
function finish(terminate=false) {
  clearTimeout(timer);
  if (terminate) { worker?.terminate(); worker = null; }
  busy = false;
  el('run').textContent = 'Parse ↵';
}
function reset() {
  if (busy) finish(true);
  result = null;
  grid.replaceChildren();
  el('size').textContent = num(raw.value.length) + ' characters';
  el('range').textContent = '';
  el('paging').hidden = true;
  el('copyRows').disabled = el('saveRows').disabled = true;
  status('Ctrl / ⌘ + Enter to parse');
}
function select(next) {
  if (mode === next) return;
  if (mode) drafts[mode] = [pattern.value,raw.value];
  mode = next;
  [pattern.value,raw.value] = drafts[mode] || samples[mode];
  for (const name of ['rx','fsm']) el(name).setAttribute('aria-pressed',String(name===mode));
  const fsm = mode === 'fsm';
  el('patternLabel').textContent = fsm ? '01 · TextFSM template' : '01 · Pattern';
  el('engineInfo').textContent = fsm ?
    'TextFSM 2.1.2 runs locally. First parse downloads Python and TextFSM. JSON returns a list of lists.' :
    'JavaScript regex · Global and Unicode enabled. Enter a pattern without / delimiters.';
  el('flags').hidden = fsm;
  el('view').value = 'Table';
  reset();
}
function csvCell(v) {
  let text = v == null ? '' : typeof v === 'string' ? v : JSON.stringify(v);
  if (/^\s*[=+@-]/.test(text)) text = "'" + text;
  return '"' + text.replaceAll('"','""') + '"';
}
function serialize(rows,format) {
  if (format==='JSON') return JSON.stringify(rows,null,2);
  return [result.headers,...rows].map(row=>row.map(csvCell).join(',')).join('\r\n');
}
function render() {
  if (!result) return;
  const start = page * limit, total = result.rows.length;
  const rows = result.rows.slice(start,start+limit);
  const format = el('view').value;
  grid.replaceChildren();
  if (format==='Table') {
    const table = document.createElement('table');
    const add = (parent,tag,values) => {
      const tr = parent.insertRow();
      for (const value of values) {
        const cell = document.createElement(tag);
        cell.textContent = typeof value === 'string' ? value : JSON.stringify(value);
        tr.append(cell);
      }
    };
    add(table.createTHead(),'th',['#',...result.headers]);
    const body = table.createTBody();
    rows.forEach((r,i)=>add(body,'td',[start+i+1,...r]));
    grid.append(table);
  } else {
    const pre = document.createElement('pre');
    pre.textContent = serialize(rows,format);
    grid.append(pre);
  }
  grid.scrollTop = grid.scrollLeft = 0;
  el('paging').hidden = total<=limit;
  el('prev').disabled = page===0;
  el('next').disabled = start+limit>=total;
  el('range').textContent = total ? num(start+1)+'–'+num(start+rows.length)+' of '+num(total)+
    ' · All rows exported as '+(format==='JSON'?'JSON':'CSV') : 'No records';
}
function fail(message) { finish(true); status(message,true); }
function run() {
  if (busy) { finish(true); status('Stopped'); return; }
  reset();
  if (!pattern.value || !raw.value) return status('Enter a pattern or template and input text.',true);
  busy = true;
  el('run').textContent = 'Stop';
  status(mode==='fsm'?'Preparing TextFSM…':'Parsing…');
  timer = setTimeout(()=>fail('Engine load timed out. Please retry.'),90000);
  try {
    worker ??= new Worker('/tools/parser-worker.js');
    worker.onerror = () => fail('Parser could not start. Please reload and retry.');
    worker.onmessage = ({data}) => {
      if (data.ready) {
        clearTimeout(timer);
        timer = setTimeout(()=>fail('Stopped after 30 seconds. Simplify the pattern or shorten the input.'),30000);
        status('Parsing…');
        return;
      }
      if (data.error) { finish(); status(data.error,true); return; }
      finish();
      result = data;
      page = 0;
      el('copyRows').disabled = el('saveRows').disabled = !data.rows.length;
      status(data.rows.length ? num(data.rows.length)+' '+(mode==='rx'?'matches':'records') : 'No matches');
      render();
    };
    const flags = [...document.querySelectorAll('#flags input:checked')].map(x=>x.value).join('');
    worker.postMessage({mode,pattern:pattern.value,source:raw.value,flags});
  } catch (e) { fail(e.message); }
}
function exportData() {
  const format = el('view').value==='JSON'?'JSON':'CSV';
  return {format,text:serialize(result.rows,format)};
}
el('copyRows').onclick = async () => {
  try { await navigator.clipboard.writeText(exportData().text); status('All rows copied'); }
  catch { status('Clipboard unavailable. Use Download.',true); }
};
el('saveRows').onclick = () => {
  const {format,text} = exportData();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text],{type:format==='CSV'?'text/csv;charset=utf-8':'application/json'}));
  a.download = 'parsed.'+format.toLowerCase();
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
};
el('rx').onclick = () => select('rx');
el('fsm').onclick = () => select('fsm');
el('prev').onclick = () => { page--; render(); };
el('next').onclick = () => { page++; render(); };
el('view').onchange = render;
el('run').onclick = run;
el('sample').onclick = () => { [pattern.value,raw.value] = samples[mode]; reset(); run(); };
el('resetParser').onclick = () => { pattern.value = raw.value = ''; reset(); };
el('openFile').onclick = () => el('localFile').click();
el('localFile').onchange = async e => {
  const file = e.target.files[0];
  if (!file) return;
  e.target.value = '';
  const target = mode;
  try {
    const text = await file.text();
    if (mode===target) { raw.value = text; reset(); }
  } catch { status('Could not read file.',true); }
};
el('parser').onkeydown = e => {
  if ((e.metaKey || e.ctrlKey) && e.key==='Enter') { e.preventDefault(); run(); }
};
pattern.oninput = raw.oninput = el('flags').onchange = reset;
select('rx');
