import { requireEvidence } from '../errors.js';

const ELF_HEADER = 64;
const PROGRAM_HEADER = 56;
const SECTION_HEADER = 64;
const SYMBOL_ENTRY = 24;
const MAX_PROGRAMS = 256;
const MAX_SECTIONS = 4096;
const MAX_SYMBOLS = 150_000;
const MAX_ADDRESS = 1n << 64n;
const EXEC = 1n << 2n;
const utf8 = new TextDecoder('utf-8', { fatal: true });

function field(condition, message, details) {
  requireEvidence(condition, 'ELF', message, details);
}

function fileRange(bytes, from, length, label) {
  field(
    from >= 0n && length >= 0n && from + length <= BigInt(bytes.length),
    label + ' lies outside ELF file',
  );
  return bytes.subarray(Number(from), Number(from + length));
}

function checkVirtual(start, size, label) {
  field(start + size <= MAX_ADDRESS, label + ' exceeds the virtual address range');
}

function parseHeader(bytes) {
  field(Buffer.isBuffer(bytes) && bytes.length >= ELF_HEADER, 'Incomplete ELF header');
  field(bytes.readUInt32BE(0) === 0x7f454c46, 'Missing ELF magic');
  field(
    bytes[4] === 2 && bytes[5] === 1 && bytes[6] === 1
      && [0, 3].includes(bytes[7]),
    'Expected ELF64 little endian System V or Linux',
  );
  const type = bytes.readUInt16LE(16);
  field(type === 3 || type === 2, 'Expected a shared object or executable ELF');
  field(bytes.readUInt16LE(18) === 62, 'Expected x86-64 ELF machine');
  field(bytes.readUInt32LE(20) === 1 && bytes.readUInt16LE(52) === ELF_HEADER, 'Invalid ELF version or header length');
  const programSize = bytes.readUInt16LE(54);
  const programCount = bytes.readUInt16LE(56);
  const sectionSize = bytes.readUInt16LE(58);
  const sectionCount = bytes.readUInt16LE(60);
  const nameIndex = bytes.readUInt16LE(62);
  const programOffset = bytes.readBigUInt64LE(32);
  const sectionOffset = bytes.readBigUInt64LE(40);
  field(
    programSize === PROGRAM_HEADER && programCount > 0 && programCount <= MAX_PROGRAMS
      && programOffset >= BigInt(ELF_HEADER),
    'Unsupported ELF program header table',
  );
  field(
    sectionCount === 0
      ? sectionOffset === 0n && nameIndex === 0 && [0, SECTION_HEADER].includes(sectionSize)
      : sectionSize === SECTION_HEADER && sectionCount <= MAX_SECTIONS
        && sectionOffset >= BigInt(ELF_HEADER) && nameIndex < sectionCount,
    'Unsupported ELF section table or extended section numbering',
  );
  return {
    type,
    entry: bytes.readBigUInt64LE(24),
    programOffset,
    programCount,
    sectionOffset,
    sectionCount,
  };
}

function executableRanges(bytes, header) {
  const table = fileRange(bytes, header.programOffset, BigInt(header.programCount * PROGRAM_HEADER), 'Program header table');
  const ranges = [];
  for (let n = 0; n < header.programCount; n += 1) {
    const row = table.subarray(n * PROGRAM_HEADER, (n + 1) * PROGRAM_HEADER);
    if (row.readUInt32LE(0) !== 1) continue;
    const flags = row.readUInt32LE(4);
    const offset = row.readBigUInt64LE(8);
    const start = row.readBigUInt64LE(16);
    const fileSize = row.readBigUInt64LE(32);
    const memSize = row.readBigUInt64LE(40);
    const align = row.readBigUInt64LE(48);
    field(fileSize <= memSize, 'ELF load segment is smaller in memory than on disk');
    field(
      align <= 1n || ((align & (align - 1n)) === 0n && start % align === offset % align),
      'Invalid ELF load segment alignment',
    );
    fileRange(bytes, offset, fileSize, 'Load segment');
    checkVirtual(start, memSize, 'Load segment');
    if ((flags & 1) && fileSize > 0n) ranges.push({ start, end: start + fileSize });
  }
  ranges.sort((a, b) => a.start < b.start ? -1 : a.start > b.start ? 1 : 0);
  field(ranges.length > 0, 'ELF has no executable file-backed ranges');
  for (let index = 1; index < ranges.length; index += 1) {
    field(ranges[index - 1].end <= ranges[index].start, 'ELF executable load segments overlap');
  }
  return ranges;
}

function sectionsFor(bytes, header) {
  if (!header.sectionCount) return [];
  const table = fileRange(bytes, header.sectionOffset, BigInt(header.sectionCount * SECTION_HEADER), 'Section header table');
  const sections = [];
  for (let index = 0; index < header.sectionCount; index += 1) {
    const row = table.subarray(index * SECTION_HEADER, (index + 1) * SECTION_HEADER);
    const type = row.readUInt32LE(4);
    const flags = row.readBigUInt64LE(8);
    const start = row.readBigUInt64LE(16);
    const offset = row.readBigUInt64LE(24);
    const size = row.readBigUInt64LE(32);
    const link = row.readUInt32LE(40);
    const entrySize = row.readBigUInt64LE(56);
    const data = type === 8 || type === 0 ? null : fileRange(bytes, offset, size, 'Section ' + index);
    if ((flags & EXEC) !== 0n) checkVirtual(start, size, 'Executable section ' + index);
    sections.push({ type, flags, start, end: start + size, link, entrySize, data });
  }
  field(sections[0].type === 0, 'The first ELF section must be null');
  return sections;
}

function symbolName(strings, offset) {
  field(offset < strings.length, 'ELF symbol name offset is outside its string table');
  const limit = Math.min(strings.length, offset + 4097);
  const relativeEnd = strings.subarray(offset, limit).indexOf(0);
  field(relativeEnd >= 0, 'ELF symbol name is unterminated or too long');
  try {
    const name = utf8.decode(strings.subarray(offset, offset + relativeEnd));
    return /[\u0000-\u001f\u007f]/u.test(name) ? null : name;
  } catch {
    return null;
  }
}

function symbolsFor(sections, ranges) {
  const symbols = new Map();
  let inspected = 0;
  for (const section of sections) {
    if (section.type !== 2 && section.type !== 11) continue;
    const strings = sections[section.link];
    field(strings?.type === 3 && strings.data?.[0] === 0, 'Invalid linked ELF symbol string table');
    field(
      section.entrySize === BigInt(SYMBOL_ENTRY) && section.data.length % SYMBOL_ENTRY === 0,
      'Invalid ELF symbol table entry size',
    );
    inspected += section.data.length / SYMBOL_ENTRY;
    field(inspected <= MAX_SYMBOLS, 'ELF exceeds symbol entry limit');
    for (let offset = 0; offset < section.data.length; offset += SYMBOL_ENTRY) {
      const row = section.data.subarray(offset, offset + SYMBOL_ENTRY);
      const kind = row[4] & 0x0f;
      const index = row.readUInt16LE(6);
      if (kind !== 2 || index === 0 || index >= 0xff00) continue;
      const target = sections[index];
      field(target, 'ELF function references a nonexistent section');
      if ((target.flags & EXEC) === 0n || target.type === 8) continue;
      const start = row.readBigUInt64LE(8);
      const size = row.readBigUInt64LE(16);
      const end = start + size;
      if (size === 0n) continue;
      field(start >= target.start && end <= target.end, 'ELF function extends beyond its section');
      field(ranges.some(range => start >= range.start && end <= range.end), 'ELF function extends beyond executable bytes');
      const name = symbolName(strings.data, row.readUInt32LE(0));
      if (!name) continue;
      const key = JSON.stringify([name, start.toString(), end.toString()]);
      symbols.set(key, { name, start, end });
    }
  }
  return [...symbols.values()];
}

export function upperBound(items, address) {
  let lower = 0;
  let upper = items.length;
  while (lower < upper) {
    const middle = lower + Math.floor((upper - lower) / 2);
    if (items[middle].start <= address) lower = middle + 1;
    else upper = middle;
  }
  return lower;
}

export function indexSymbols(symbols) {
  const sorted = [...symbols].sort((a, b) =>
    a.start < b.start ? -1 : a.start > b.start ? 1
      : a.end < b.end ? -1 : a.end > b.end ? 1
        : a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );
  let maxEnd = 0n;
  return sorted.map(symbol => {
    if (symbol.end > maxEnd) maxEnd = symbol.end;
    return { ...symbol, maxEnd };
  });
}

export function symbolsAt(image, address) {
  const found = [];
  const { symbols } = image;
  for (let i = upperBound(symbols, address) - 1; i >= 0 && symbols[i].maxEnd > address; i -= 1) {
    const candidate = symbols[i];
    if (candidate.end > address) {
      found.push({ name: candidate.name, start: candidate.start, end: candidate.end });
    }
  }
  return found.reverse();
}

export function readElf(bytes) {
  const header = parseHeader(bytes);
  const ranges = executableRanges(bytes, header);
  const sections = sectionsFor(bytes, header);
  return {
    type: header.type === 2 ? 'executable' : 'shared',
    entry: header.entry,
    ranges,
    symbols: indexSymbols(symbolsFor(sections, ranges)),
  };
}
