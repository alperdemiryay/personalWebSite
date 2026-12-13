function ipv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4 || parts.some(p => !/^(0|[1-9]\d{0,2})$/.test(p) || +p > 255))
    throw Error('Use four IPv4 numbers from 0 to 255 without leading zeros.');
  return parts.reduce((n,p) => (n << 8n) | BigInt(p), 0n);
}

function ipv6(ip) {
  if (ip.includes('.')) {
    const cut = ip.lastIndexOf(':') + 1;
    const tail = ipv4(ip.slice(cut));
    ip = ip.slice(0,cut) + (tail >> 16n).toString(16) + ':' + (tail & 65535n).toString(16);
  }
  const halves = ip.split('::');
  const groups = s => s ? s.split(':') : [];
  const left = groups(halves[0]), right = groups(halves[1]);
  const gap = 8 - left.length - right.length;
  if (halves.length > 2 || (halves.length === 2 ? gap < 1 : gap !== 0) ||
      [...left,...right].some(p => !/^[a-f0-9]{1,4}$/i.test(p)))
    throw Error('Check the IPv6 groups. Use :: only once.');
  return [...left,...Array(gap).fill('0'),...right]
    .reduce((n,p) => (n << 16n) | BigInt('0x' + p), 0n);
}

export function format6(n) {
  const groups = n.toString(16).padStart(32,'0').match(/..../g).map(p => parseInt(p,16).toString(16));
  // Compress the first longest run of at least two zero groups.
  let best = -1, length = 1;
  for (let i = 0; i < 8;) {
    if (groups[i] !== '0') { i++; continue; }
    const start = i;
    while (groups[i] === '0') i++;
    if (i - start > length) { best = start; length = i - start; }
  }
  return best < 0 ? groups.join(':') :
    groups.slice(0,best).join(':') + '::' + groups.slice(best + length).join(':');
}

export function parseNetwork(input) {
  const match = /^([^/\s]+)\s*\/\s*(0|[1-9]\d{0,2})$/.exec(input.trim());
  if (!match) throw Error('Include a prefix length, for example 192.168.1.10/24 or 2001:db8::1/64.');
  const [, ip, prefix] = match;
  const v6 = ip.includes(':'), bits = v6 ? 128 : 32;
  if (+prefix > bits) throw Error('Prefix length must be between 0 and ' + bits + '.');
  const value = v6 ? ipv6(ip) : ipv4(ip);
  const total = 1n << BigInt(bits - prefix);
  const wildcard = total - 1n;
  const mask = ((1n << BigInt(bits)) - 1n) ^ wildcard;
  const start = value & mask, end = start | wildcard;
  return {v6, prefix, mask, wildcard, start, end, total};
}

export const format4 = n => [24n,16n,8n,0n].map(s => (n >> s) & 255n).join('.');

export function calculate(input) {
  const {v6, prefix, mask, wildcard, start, end, total} = parseNetwork(input);
  const format = v6 ? format6 : format4;
  const skip = v6 || +prefix >= 31 ? 0n : 1n;
  return {v6, prefix, network: format(start) + '/' + prefix, start: format(start),
    end: format(end), first: format(start + skip), last: format(end - skip),
    mask: format(mask), wildcard: format(wildcard), total, hosts: total - 2n * skip};
}
