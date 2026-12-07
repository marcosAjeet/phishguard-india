import { classifyOmnibarInput } from './inputClassifier';

const FORMULA_PREFIX_RE = /^(?:[=+\-@\t\r]|\s+[=+\-@])/;
const RFC4180_NEEDS_QUOTE_RE = /[",\n\r]/;

/**
 * Neutralizes spreadsheet formula injection (leading =, +, -, @, \t, \r or
 * whitespace followed by =, +, -, @) and applies RFC-4180 CSV quoting.
 */
export function sanitizeCsvCell(value: unknown): string {
  if (value === null || value === undefined) return '';
  const str = String(value);
  const safe = FORMULA_PREFIX_RE.test(str) ? `'${str}` : str;
  if (RFC4180_NEEDS_QUOTE_RE.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function buildCsv(headers: string[], rows: unknown[][]): string {
  const headerLine = headers.map((h) => sanitizeCsvCell(h)).join(',');
  const rowLines = rows.map((row) => row.map((cell) => sanitizeCsvCell(cell)).join(','));
  return [headerLine, ...rowLines].join('\n');
}

export function downloadCsv(filename: string, headers: string[], rows: unknown[][]): void {
  const csv = buildCsv(headers, rows);
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  try {
    link.click();
  } finally {
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }
}

/**
 * RFC-4180 compliant CSV parser supporting UTF-8 BOM, CRLF/LF/CR,
 * quoted fields with embedded commas and newlines, and escaped `""` quotes.
 */
export function parseCsv(text: string): string[][] {
  const src = text.startsWith('\uFEFF') ? text.slice(1) : text;
  if (!src) return [];

  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  let fieldStarted = false;

  for (let i = 0; i < src.length; i++) {
    const ch = src[i];

    if (inQuotes) {
      if (ch === '"') {
        if (src[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"' && !fieldStarted) {
      inQuotes = true;
      fieldStarted = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
      fieldStarted = false;
    } else if (ch === '\r') {
      if (src[i + 1] === '\n') i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      fieldStarted = false;
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      fieldStarted = false;
    } else {
      field += ch;
      fieldStarted = true;
    }
  }

  if (inQuotes) {
    throw new Error('Malformed CSV: unclosed quoted field');
  }

  if (fieldStarted || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  return rows;
}

export function extractBatchItemsFromCsv(text: string): Array<{ url?: string; message?: string }> {
  const rows = parseCsv(text);
  if (rows.length < 2) {
    throw new Error('CSV requires a header row and at least one data row');
  }

  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const urlIdx = headers.indexOf('url');
  const messageIdx = headers.indexOf('message');
  const textIdx = headers.indexOf('text');
  const msgIdx = messageIdx !== -1 ? messageIdx : textIdx;
  const inputIdx = headers.indexOf('input');

  if (urlIdx === -1 && msgIdx === -1 && inputIdx === -1) {
    throw new Error('CSV needs a "url", "message", or "input" column');
  }

  const items: Array<{ url?: string; message?: string }> = [];
  for (let i = 1; i < rows.length; i++) {
    const row = rows[i];
    const urlVal = urlIdx >= 0 ? (row[urlIdx] ?? '').trim() : '';
    const msgVal = msgIdx >= 0 ? (row[msgIdx] ?? '').trim() : '';
    const rawInput = inputIdx >= 0 ? (row[inputIdx] ?? '').trim() : '';

    if (urlVal) {
      items.push({ url: urlVal });
    } else if (msgVal) {
      items.push({ message: msgVal });
    } else if (rawInput) {
      items.push(
        classifyOmnibarInput(rawInput) === 'url'
          ? { url: rawInput }
          : { message: rawInput }
      );
    }
  }

  if (items.length === 0) {
    throw new Error('CSV contains no valid URL or message rows');
  }
  if (items.length > 1000) {
    throw new Error('Batch limit is 1,000 rows per upload');
  }

  return items;
}
