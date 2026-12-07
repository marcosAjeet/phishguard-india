import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  sanitizeCsvCell,
  buildCsv,
  downloadCsv,
  parseCsv,
  extractBatchItemsFromCsv,
} from '../utils/csv';

describe('sanitizeCsvCell', () => {
  it('neutralizes spreadsheet formula-leading payloads', () => {
    expect(sanitizeCsvCell('=CMD()')).toBe("'=CMD()");
    expect(sanitizeCsvCell('+1+1')).toBe("'+1+1");
    expect(sanitizeCsvCell('-100')).toBe("'-100");
    expect(sanitizeCsvCell('@SUM(A1:A2)')).toBe("'@SUM(A1:A2)");
    expect(sanitizeCsvCell('\t=1')).toBe("'\t=1");
    expect(sanitizeCsvCell('\r=1')).toBe('"\'\r=1"');
    expect(sanitizeCsvCell(' =1+1')).toBe("' =1+1");
  });

  it('preserves normal strings including # fragments and quotes RFC-4180 delimiters', () => {
    expect(sanitizeCsvCell(null)).toBe('');
    expect(sanitizeCsvCell(undefined)).toBe('');
    expect(sanitizeCsvCell('https://sbi.co.in/#top')).toBe('https://sbi.co.in/#top');
    expect(sanitizeCsvCell('Safe')).toBe('Safe');
    expect(sanitizeCsvCell(92)).toBe('92');
    expect(sanitizeCsvCell('hello, "world"')).toBe('"hello, ""world"""');
    expect(sanitizeCsvCell('line1\nline2')).toBe('"line1\nline2"');
  });
});

describe('parseCsv & extractBatchItemsFromCsv', () => {
  it('parses RFC-4180 quoted commas, escaped quotes, multiline cells, BOM, CRLF, and quoted headers', () => {
    const raw =
      '\uFEFF"url","message"\r\n' +
      ',"Dear Customer, ""OTP"" is 1234\r\nDo not share"\r\n' +
      'https://onlinesbi.sbi.bank.in/#login,\r\n';

    const rows = parseCsv(raw);
    expect(rows).toEqual([
      ['url', 'message'],
      ['', 'Dear Customer, "OTP" is 1234\r\nDo not share'],
      ['https://onlinesbi.sbi.bank.in/#login', ''],
    ]);

    const items = extractBatchItemsFromCsv(raw);
    expect(items).toEqual([
      { message: 'Dear Customer, "OTP" is 1234\r\nDo not share' },
      { url: 'https://onlinesbi.sbi.bank.in/#login' },
    ]);
  });

  it('supports text and input header aliases and skips blank rows', () => {
    const raw = 'input\nsbi-kyc-update.top/login\n\nhttps://evil.com your KYC blocked\n';
    expect(extractBatchItemsFromCsv(raw)).toEqual([
      { url: 'sbi-kyc-update.top/login' },
      { message: 'https://evil.com your KYC blocked' },
    ]);

    const textAlias = 'text\n"Urgent, verify PAN"\n';
    expect(extractBatchItemsFromCsv(textAlias)).toEqual([
      { message: 'Urgent, verify PAN' },
    ]);
  });

  it('throws on unclosed quoted field', () => {
    expect(() => parseCsv('url\n"https://example.com')).toThrow(/unclosed quoted field/i);
  });

  it('rejects missing columns, header-only CSVs, and >1000 row uploads', () => {
    expect(() => extractBatchItemsFromCsv('foo,bar\n1,2\n')).toThrow(/url.*message/i);
    expect(() => extractBatchItemsFromCsv('url\n')).toThrow(/header row/i);
    expect(() => extractBatchItemsFromCsv('url\n   \n')).toThrow(/no valid/i);

    const manyRows = ['url', ...Array.from({ length: 1001 }, (_, i) => `https://example${i}.com`)].join('\n');
    expect(() => extractBatchItemsFromCsv(manyRows)).toThrow(/1,000/);
  });
});

describe('buildCsv & downloadCsv', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('creates a Blob, clicks anchor, and revokes the object URL', () => {
    const createSpy = vi.fn(() => 'blob:test-url');
    const revokeSpy = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { value: createSpy, writable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: revokeSpy, writable: true });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const csv = buildCsv(['ID', 'Input'], [[1, '=CMD()']]);
    expect(csv).toBe("ID,Input\n1,'=CMD()");

    downloadCsv('audit.csv', ['ID', 'Input'], [[1, '=CMD()']]);
    expect(createSpy).toHaveBeenCalledTimes(1);
    const blobArg = (createSpy.mock.calls[0] as unknown[])[0];
    expect(blobArg).toBeInstanceOf(Blob);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(revokeSpy).toHaveBeenCalledWith('blob:test-url');
  });
});
