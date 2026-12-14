// Passive subdomain discovery: queries public Certificate Transparency and
// passive-DNS sources in parallel and returns a de-duplicated name list.
// DNS resolution is done in the visitor's browser (Google Public DNS),
// which keeps this function well under the Workers subrequest limit.

const SOURCES = {
     'crt.sh': d => 'https://crt.sh/?q=' + encodeURIComponent('%.' + d) + '&output=json&exclude=expired&deduplicate=Y',
     'CertSpotter': d => 'https://api.certspotter.com/v1/issuances?domain=' + d + '&include_subdomains=true&expand=dns_names',
     'HackerTarget': d => 'https://api.hackertarget.com/hostsearch/?q=' + d,
     'Anubis': d => 'https://jldc.me/anubis/subdomains/' + d,
     'AlienVault OTX': d => 'https://otx.alienvault.com/api/v1/indicators/domain/' + d + '/passive_dns',
};
const MAX_BYTES = 16 * 1024 * 1024;
const MAX_NAMES = 2000;
const TIMEOUT = 20000;
const CACHE_SECONDS = 6 * 3600;

export function normalize(input) {
     let d = String(input || '').trim().toLowerCase();
     d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '')
            .replace(/^\*\./, '').replace(/\.$/, '');
     if (d.length > 253 || !/\.[a-z][a-z0-9-]{1,62}$/.test(d) ||
           d.split('.').some(s => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)) ||
           /\.(local|internal|lan|corp|home|private|localhost|test|example|invalid|onion|arpa)$/.test(d))
         return null;
     return d;
}

export function extract(text, domain) {
     // crt.sh separates SAN entries with a JSON-escaped newline ("\n"); turn
     // escapes into spaces so the "n" is not glued to the next hostname.
     text = text.replace(/\\[nrt]/g, ' ').toLowerCase();
     const escaped = domain.replace(/\./g, '\\.');
     const re = new RegExp('(?<![a-z0-9_.-])((?:[a-z0-9_*](?:[a-z0-9_-]{0,61}[a-z0-9_])?\\.)*' + escaped + ')(?![a-z0-9_.-])', 'g');
     const out = new Set();
     for (const m of text.matchAll(re)) {
         let name = m[1].replace(/^(\*\.)+/, '');
         if (name.includes('*') || name.length > 253) continue;
         out.add(name);
     }
     return out;
}

async function query(name, url, domain) {
     const started = Date.now();
     try {
         const r = await fetch(url, {
            redirect: 'follow',
            headers: {Accept: 'application/json, text/plain', 'User-Agent': 'AlperSubdomainFinder/1.0 (+https://alperdemiryay.com/tools/subdomain-finder/)'},
            signal: AbortSignal.timeout(TIMEOUT),
         });
         if (!r.ok) return {name, ok: false, status: 'HTTP ' + r.status, ms: Date.now() - started, names: new Set()};
         const len = +r.headers.get('content-length');
         if (len > MAX_BYTES) return {name, ok: false, status: 'Response too large', ms: Date.now() - started, names: new Set()};
         const text = await r.text();
         if (text.length > MAX_BYTES) return {name, ok: false, status: 'Response too large', ms: Date.now() - started, names: new Set()};
         // HackerTarget answers 200 with a plain-text error when its quota is used up.
         if (/^(error|api count exceeded)/i.test(text.trim()))
            return {name, ok: false, status: text.trim().slice(0, 80), ms: Date.now() - started, names: new Set()};
         const names = extract(text, domain);
         return {name, ok: true, status: names.size + ' names', ms: Date.now() -started, names};
     } catch (e) {
         return {name, ok: false, status: e.name === 'TimeoutError' ? 'Timed out' : 'Unavailable', ms: Date.now() - started, names: new Set()};
     }
}

export async function onRequestGet(context) {
     const {request} = context;
     const params = new URL(request.url).searchParams;
     const reply = (data, status = 200, maxAge = 0) => Response.json(data, {status, headers: {
         'Cache-Control': maxAge ? 'public, max-age=' + maxAge : 'no-store',
         'X-Content-Type-Options': 'nosniff',
     }});
     const domain = normalize(params.get('domain'));
     if (!domain) return reply({error: 'Enter a public domain such as example.com, without a path or port.'}, 400);

     const cache = caches.default;
     const key = new Request('https://alperdemiryay.com/api/subdomains?domain=' + domain);
    if (params.get('fresh') !== '1') {
         const hit = await cache.match(key);
         if (hit) return hit;
    }

    const results = await Promise.all(Object.entries(SOURCES).map(([name, url]) => query(name, url(domain), domain)));
    const found = new Map();
    for (const r of results) for (const n of r.names) {
         if (!found.has(n)) found.set(n, []);
         found.get(n).push(r.name);
    }
    found.delete(domain);
    const names = [...found.keys()].sort((a, b) => {
         const x = a.split('.').reverse(), y = b.split('.').reverse();
         for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
         return x.length - y.length;
    });
    const body = {
         domain,
         scanned: new Date().toISOString(),
         total: names.length,
         truncated: names.length > MAX_NAMES,
         subdomains: names.slice(0, MAX_NAMES).map(n => ({name: n, sources: found.get(n)})),
         sources: results.map(({name, ok, status, ms}) => ({name, ok, status, ms})),
    };
    if (!results.some(r => r.ok)) return reply({...body, error: 'All sources failed. Try again in a few minutes.'}, 502);
    const response = reply(body, 200, CACHE_SECONDS);
    context.waitUntil?.(cache.put(key, response.clone()));
    return response;
}
