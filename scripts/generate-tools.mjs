// Run from the repository root: node scripts/generate-tools.mjs
import {readFile,writeFile} from 'node:fs/promises';
import {tools} from '../tools/shared/registry.mjs';
const posts=['/posts/sriov-bare-metal-kubernetes-cnfs','/posts/tls-1-2-vs-tls-1-3-handshake-cipher-suites-aead'];
const origin='https://alperdemiryay.com';
const url=t=>'/tools/'+t.slug+'/';
const esc=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
async function replace(path,pattern,value){const source=await readFile(path,'utf8');if(!pattern.test(source))throw Error('Missing marker: '+path);const next=source.replace(pattern,()=>value);if(next!==source)await writeFile(path,next);}
const block=(name,body)=>'<!-- '+name+':start -->\n'+body+'\n<!-- '+name+':end -->';
const pattern=name=>new RegExp('<!-- '+name+':start -->[\\s\\S]*?<!-- '+name+':end -->');
await replace('index.html',pattern('tool-links'),block('tool-links',tools.map(t=>'<a class="pill" href="'+url(t)+'">'+esc(t.title)+'</a>').join('\n')));
await replace('tools/index.html',pattern('tool-directory'),block('tool-directory',tools.map(t=>'<article><h2><a href="'+url(t)+'">'+esc(t.title)+'</a></h2><p>'+t.description+'</p></article>').join('\n')));
const directory=await readFile('tools/index.html','utf8');
const schemaPattern=/<script type="application\/ld\+json">([\s\S]*?)<\/script>/;
const schema=JSON.parse(directory.match(schemaPattern)[1]);
schema.mainEntity.itemListElement=tools.map((t,i)=>({'@type':'ListItem',position:i+1,name:t.title,url:origin+url(t)}));
await replace('tools/index.html',schemaPattern,'<script type="application/ld+json">'+JSON.stringify(schema,null,2)+'</script>');
await writeFile('sitemap.xml','<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'+['/','/tools/',...tools.map(url),...posts].map(p=>'  <url><loc>'+origin+p+'</loc></url>').join('\n')+'\n</urlset>\n');
