import {tools} from './registry.mjs';
const path = location.pathname.replace(/index\.html$/, '').replace(/\/?$/, '/');
for (const nav of document.querySelectorAll('nav[data-tools-nav]')) {
  const links = tools.map(tool => {
    const a = document.createElement('a');
    a.href = '/tools/' + tool.slug + '/';
    a.textContent = tool.label;
    if (path === a.pathname) a.setAttribute('aria-current', 'page');
    return a;
  });
  nav.replaceChildren(...links);
}
