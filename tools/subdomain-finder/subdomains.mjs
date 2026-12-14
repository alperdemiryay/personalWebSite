import {parseNetwork} from '../subnet.mjs';

const $ = id => document.getElementById('sub' + id);
// Cloudflare's published ranges: https://www.cloudflare.com/ips/
const cloudflare = ('173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 ' +
     '108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 ' +
     '104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 ' +
     '2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32').split(' ').map(parseNetwork);
const reserved = ('0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 ' +
     '192.168.0.0/16 198.18.0.0/15 fc00::/7 fe80::/10 ::1/128').split(' ').map(parseNetwork);

function inside(list, ip) {
     try {
       const v6 = ip.includes(':'), {start} = parseNetwork(ip + (v6 ? '/128' : '/32'));
       return list.some(r => r.v6 === v6 && start >= r.start && start <= r.end);
     } catch { return false; }
}
const isCloudflare = ip => inside(cloudflare, ip);

let rows = [], meta = null, controller = null, pending = false;

function add(parent, tag, text, cls) {
     const n = document.createElement(tag);
     if (text !== undefined) n.textContent = text;
     if (cls) n.className = cls;
     parent.append(n);
     return n;
}

function normalize(value) {
    let d = value.trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
         .replace(/[/?#].*$/, '').replace(/:\d+$/, '').replace(/^\*\./, '').replace(/\.$/, '');
    if (d.length > 253 || !/\.[a-z][a-z0-9-]{1,62}$/.test(d) ||
           d.split('.').some(s => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)))
         throw Error('Enter a public domain such as example.com, without a path or port.');
    return d;
}

async function resolve(name, signal) {
    const ask = async type => {
         const r = await fetch('https://dns.google/resolve?name=' + encodeURIComponent(name) + '&type=' + type,
           {credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store',
            signal: AbortSignal.any([signal, AbortSignal.timeout(10000)])});
         if (!r.ok) throw Error('HTTP ' + r.status);
         return r.json();
    };
    let data = await ask('A');
    let ips = (data.Answer || []).filter(a => a.type === 1).map(a => a.data);
    const cname = (data.Answer || []).filter(a => a.type === 5).map(a => a.data.replace(/\.$/, ''));
    if (!ips.length && data.Status === 0) {
         const six = await ask('AAAA');
         ips = (six.Answer || []).filter(a => a.type === 28).map(a => a.data);
    }
    return {ips: [...new Set(ips)], cname: cname.at(-1) || '',
         status: data.Status === 3 ? 'NXDOMAIN' : data.Status === 0 ? (ips.length ? 'OK' : 'No address') : 'DNS error ' + data.Status};
}

function ipCounts() {
    const counts = new Map();
    for (const r of rows) for (const ip of r.ips) counts.set(ip, (counts.get(ip) || 0) + 1);
    return [...counts].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
}

function cfLabel(ips) {
    if (!ips.length) return '';
    const on = ips.filter(isCloudflare).length;
    return on === ips.length ? 'On' : on ? 'Partly' : 'Off';
}

function render() {
   pending = false;
   if (!meta) return;
   const resolved = rows.filter(r => r.ips.length);
   const counts = ipCounts();
   $('Title').textContent = 'Result of ' + meta.domain;
   const stats = $('Stats');
   stats.replaceChildren();
   const stat = (k, v) => { const d = add(stats, 'div'); add(d, 'dt', k); add(d, 'dd', v); };
   stat('Scan date', new Date(meta.scanned).toLocaleString());
   stat('Subdomains found', meta.total + (meta.truncated ? ' (showing first ' + rows.length + ')' : ''));
   stat('With an IP address', String(resolved.length) + (rows.some(r => r.state === 'queued' || r.state === 'checking') ? ' · resolving…' : ''));
   stat('Most used IP', counts.length ? counts[0][0] + ' (' + counts[0][1] + 'x)' : '–');
   stat('Behind Cloudflare', String(resolved.filter(r => r.ips.some(isCloudflare)).length));
   stat('Unique IPs', String(counts.length));

   const q = $('Filter').value.trim().toLowerCase();
   const list = $('List');
   list.replaceChildren();
   for (const r of rows) {
       if ($('Hide').checked && r.state === 'done' && !r.ips.length) continue;
       if (q && !r.name.includes(q) && !r.ips.some(ip => ip.includes(q)) && !r.cname.includes(q)) continue;
       const tr = add(list, 'tr');
       const a = add(add(tr, 'td'), 'a', r.name);
       a.href = 'https://' + r.name + '/'; a.target = '_blank'; a.rel = 'noopener noreferrer nofollow';
       add(tr, 'td', r.ips.length ? r.ips.map(ip => inside(reserved, ip) ? ip + ' (private)' : ip).join('\n') :
         r.state === 'done' ? r.status : r.state === 'skipped' ? 'Not resolved' : r.state === 'checking' ? 'Resolving…' : 'Queued',
         r.ips.length ? 'nw' : 'muted');
       add(tr, 'td', r.cname, 'muted');
       const cf = cfLabel(r.ips);
       add(tr, 'td', cf, cf === 'Off' ? 'muted nw' : 'on nw');
   }
   if (!list.children.length) add(add(list, 'tr'), 'td', rows.length ? 'No matching subdomains.' : 'No subdomains found.').colSpan = 4;

   const ipList = $('IPs');
   ipList.replaceChildren();
   for (const [ip, n] of counts.slice(0, 200)) {
        const tr = add(ipList, 'tr');
        add(tr, 'td', ip); add(tr, 'td', String(n));
        add(tr, 'td', isCloudflare(ip) ? 'Yes' : 'No', isCloudflare(ip) ? 'on' : 'muted');
    }
    if (!counts.length) add(add(ipList, 'tr'), 'td', 'No addresses resolved.').colSpan = 3;

    const src = $('Sources');
    src.replaceChildren();
    for (const s of meta.sources)
        add(src, 'p', s.name + ' · ' + s.status + ' · ' + (s.ms / 1000).toFixed(1) + ' s', s.ok ? '' : 'bad');
}
const schedule = () => { if (!pending) { pending = true; requestAnimationFrame(render); } };

function busy(value) {
    for (const id of ['Domain', 'Resolve', 'Fresh', 'Clear', 'CSV', 'JSON']) $(id).disabled = value;
    document.querySelectorAll('#sub [data-example]').forEach(b => b.disabled = value);
    $('Run').textContent = value ? 'Stop' : 'Find subdomains';
}

async function run() {
    if (controller) { controller.abort(); return; }
    let domain;
    try { domain = normalize($('Domain').value); }
    catch (e) { $('Status').textContent = e.message; $('Status').className = 'bad'; return; }
    $('Domain').value = domain;
    history.replaceState(null, '', '?domain=' + encodeURIComponent(domain));
    controller = new AbortController();
    const {signal} = controller;
    busy(true);
    $('Status').className = '';
    $('Status').textContent = 'Searching certificate logs and passive DNS for ' + domain + '… this can take up to 30 seconds.';
    $('Report').hidden = true;
    try {
        const r = await fetch('/api/subdomains?domain=' + encodeURIComponent(domain) + ($('Fresh').checked ? '&fresh=1' : ''),
          {signal, credentials: 'omit'});
        if (!r.headers.get('content-type')?.includes('application/json')) throw Error('Lookup service unavailable. Try again later.');
        const data = await r.json();
        if (!r.ok) throw Error(data.error || 'Lookup failed.');
        meta = data;
        const resolveIPs = $('Resolve').checked;
        rows = data.subdomains.map(s => ({name: s.name, sources: s.sources, ips: [], cname: '', status: '',
            state: resolveIPs ? 'queued' : 'skipped'}));
        $('Report').hidden = false;
        render();
        if (resolveIPs) {
            const queue = rows.slice();
            let done = 0;
            await Promise.all(Array.from({length: 8}, async () => {
              while (queue.length && !signal.aborted) {
                   const row = queue.shift();
                   row.state = 'checking';
                   try { Object.assign(row, await resolve(row.name, signal)); }
                   catch { row.status = signal.aborted ? 'Stopped' : 'Lookup failed'; }
                   row.state = 'done';
                   $('Status').textContent = 'Resolving ' + (++done) + ' / ' + rows.length + '…';
                   schedule();
              }
            }));
            for (const row of rows) if (row.state !== 'done') { row.state = 'skipped'; }
        }
        $('Status').textContent = signal.aborted ? 'Stopped.' : 'Done · ' + rows.length + ' subdomains, ' +
            rows.filter(r => r.ips.length).length + ' with an IP address.';
    } catch (e) {
        $('Status').className = 'bad';
        $('Status').textContent = signal.aborted ? 'Stopped.' : e.message || 'Lookup failed.';
    } finally {
        controller = null;
        busy(false);
        render();
    }
}

function save(format) {
    if (!meta) return;
    const data = rows.map(r => ({subdomain: r.name, ips: r.ips.join(' '), cname: r.cname,
        cloudflare: cfLabel(r.ips), dns: r.status, sources: r.sources.join(' ')}));
    const quote = x => '"' + String(x).replace(/^[\s=+@-]/, "'$&").replaceAll('"', '""') + '"';
     const content = format === 'json' ? JSON.stringify({domain: meta.domain, scanned: meta.scanned, subdomains: data}, null, 2) :
       ['subdomain,ips,cname,cloudflare,dns,sources', ...data.map(r => Object.values(r).map(quote).join(','))].join('\r\n');
     const a = document.createElement('a');
     a.href = URL.createObjectURL(new Blob([content], {type: format === 'json' ? 'application/json' : 'text/csv'}));
     a.download = 'subdomains-' + meta.domain + '.' + format;
     a.click();
     setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}

$('Form').onsubmit = e => { e.preventDefault(); run(); };
$('Form').onreset = () => {
     if (controller) controller.abort();
     rows = []; meta = null; $('Report').hidden = true; $('Status').textContent = '';
     history.replaceState(null, '', location.pathname);
};
$('Hide').onchange = render;
$('Filter').oninput = schedule;
$('CSV').onclick = () => save('csv');
$('JSON').onclick = () => save('json');
$('Link').onclick = async () => {
     try { await navigator.clipboard.writeText(location.href); $('Link').textContent = 'Copied'; }
     catch { $('Link').textContent = 'Copy failed'; }
     setTimeout(() => { $('Link').textContent = 'Copy link'; }, 1500);
};
document.querySelectorAll('#sub [data-example]').forEach(b => b.onclick = () => {
     $('Domain').value = b.dataset.example; run();
});
const initial = new URLSearchParams(location.search).get('domain');
if (initial) { $('Domain').value = initial; run(); }
