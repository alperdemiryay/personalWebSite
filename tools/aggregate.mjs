import {parseNetwork, format4, format6} from './subnet.mjs';

function union(ranges) {
  ranges.sort((a,b) => a.start < b.start ? -1 : a.start > b.start ? 1 : 0);
  const result = [];
  for (const {start,end} of ranges) {
    const prev = result.at(-1);
    if (!prev || start > prev.end + 1n) result.push({start,end});
    else if (end > prev.end) prev.end = end;
  }
  return result;
}

function cover(range) {
  const {start,end} = range;
  if (start === end) return range;
  const size = 1n << BigInt((start ^ end).toString(2).length);
  // Prevent adjacent addresses across a major boundary from creating a huge block.
  if (size > 2n * (end - start + 1n)) return range;
  const base = start & -size;
  return {start:base,end:base + size - 1n};
}

export function aggregate(text, expand) {
  const families = [[],[]], errors = [], blocks = [];
  let count = 0, unique = 0n, covered = 0n;
  for (const [i,line] of text.split(/\r?\n/).entries()) {
    const value = line.trim();
    if (!value) continue;
    count++;
    try {
      const cidr = value.includes('/') ? value : value + (value.includes(':') ? '/128' : '/32');
      const {start,end,v6} = parseNetwork(cidr);
      families[Number(v6)].push({start,end});
    } catch (err) {
      errors.push('Line ' + (i+1) + ': ' + err.message);
    }
  }
  if (errors.length) return {errors,count};
  for (const [family,items] of families.entries()) {
    const bits = family ? 128 : 32;
    const format = family ? format6 : format4;
    const ranges = union(items);
    for (const r of ranges) unique += r.end - r.start + 1n;
    for (const {start,end} of expand ? union(ranges.map(cover)) : ranges) {
      covered += end - start + 1n;
      // Emit the largest aligned block that fits, without enumerating addresses.
      for (let pos=start; pos<=end;) {
        let size = pos ? pos & -pos : 1n << BigInt(bits);
        while (pos + size - 1n > end) size >>= 1n;
        blocks.push(format(pos) + '/' + (bits + 1 - size.toString(2).length));
        pos += size;
      }
    }
  }
  return {blocks,count,unique,extra:covered-unique};
}

if (typeof self !== 'undefined' && typeof document === 'undefined') {
  self.onmessage = ({data}) => self.postMessage(aggregate(data.text,data.expand));
}
