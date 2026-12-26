import { describe, test, expect } from '@jest/globals';
import {
  SecurePDF,
  computeContentHash,
  verifyContentHash,
  extractContentHash,
  verifyPDF,
  buildVerifyUrl,
} from '../../src/index.js';

function pageCount(buffer) {
  const match = buffer.toString('latin1').match(/\/Type \/Pages[\s\S]*?\/Count (\d+)/);
  return match ? Number(match[1]) : null;
}

describe('v1.1 encryption', () => {
  test('encrypt() produces AES-256 (V5/R5), not RC4', async () => {
    const pdf = new SecurePDF();
    pdf.addText('secret content').encrypt('correct horse battery');
    const { buffer } = await pdf.toBuffer();
    const text = buffer.toString('latin1');
    expect(text).toContain('/V 5');
    expect(text).toContain('/R 5');
    expect(text).toContain('AESV3');
    expect(text).not.toContain('/V 1');
  });

  test('permissions() without encrypt() still encrypts (owner-only)', async () => {
    const pdf = new SecurePDF();
    pdf.addText('restricted').permissions({ copying: false, printing: false });
    const { buffer } = await pdf.toBuffer();
    const text = buffer.toString('latin1');
    expect(text).toContain('/Encrypt');
    expect(text).toContain('/V 5');
  });

  test('short passwords are rejected', () => {
    const pdf = new SecurePDF();
    expect(() => pdf.encrypt('short')).toThrow('at least 8 characters');
  });

  test('owner password must differ from user password', () => {
    const pdf = new SecurePDF();
    expect(() =>
      pdf.encrypt('same-password', { ownerPassword: 'same-password' }),
    ).toThrow('must differ');
  });

  test('custom owner password is accepted', async () => {
    const pdf = new SecurePDF();
    pdf
      .addText('owned')
      .encrypt('user-password', { ownerPassword: 'owner-password' })
      .permissions({ copying: false });
    const { buffer } = await pdf.toBuffer();
    expect(buffer.toString('latin1')).toContain('/V 5');
  });
});

describe('v1.1 tamper detection', () => {
  test('hash parts are unambiguous', () => {
    expect(computeContentHash(['ab', 'c'])).not.toBe(computeContentHash(['a', 'bc']));
  });

  test('secret produces an HMAC that a plain hash cannot forge', () => {
    const parts = ['hello'];
    const hmac = computeContentHash(parts, { secret: 'top-secret' });
    expect(hmac).not.toBe(computeContentHash(parts));
    expect(verifyContentHash(hmac, parts, { secret: 'top-secret' }).valid).toBe(true);
    expect(verifyContentHash(hmac, parts, { secret: 'wrong-secret' }).valid).toBe(false);
    expect(verifyContentHash(hmac, parts).valid).toBe(false);
  });

  test('verifyPDF reads the embedded hash back out of the PDF', async () => {
    const pdf = new SecurePDF();
    pdf.addText('hello world').tamperDetect('my-salt');
    const { buffer, contentHash } = await pdf.toBuffer();

    expect(extractContentHash(buffer)).toBe(contentHash);
    expect(verifyPDF(buffer, ['hello world'], 'my-salt').valid).toBe(true);
    expect(verifyPDF(buffer, ['tampered'], 'my-salt').valid).toBe(false);
  });

  test('extractContentHash returns null for encrypted PDFs', async () => {
    const pdf = new SecurePDF();
    pdf.addText('hello').tamperDetect(true).encrypt('a-strong-password');
    const { buffer } = await pdf.toBuffer();
    expect(extractContentHash(buffer)).toBeNull();
    expect(verifyPDF(buffer, ['hello']).valid).toBe(false);
  });

  test('invalid tamperDetect options are rejected', () => {
    const pdf = new SecurePDF();
    expect(() => pdf.tamperDetect({ bogus: 'x' })).toThrow('Unknown tamperDetect option');
    expect(() => pdf.tamperDetect(42)).toThrow('tamperDetect expects');
  });
});

describe('v1.1 page overlays', () => {
  test('tracking + forensic + expiration do not add blank pages', async () => {
    const pdf = new SecurePDF();
    pdf
      .addText('one page only')
      .track('TRK-1')
      .forensicWatermark({ userId: 'user-1', timestamp: true })
      .expire('2099-12-31')
      .watermark('DRAFT');
    const { buffer } = await pdf.toBuffer();
    expect(pageCount(buffer)).toBe(1);
  });

  test('expiration script is embedded once across pages', async () => {
    const pdf = new SecurePDF();
    pdf.addText('page one').addPage().addText('page two').expire('2099-12-31');
    const { buffer } = await pdf.toBuffer();
    const occurrences = buffer.toString('latin1').split('SecurePDF_Expiry').length - 1;
    expect(occurrences).toBe(1);
    expect(pageCount(buffer)).toBe(2);
  });
});

describe('v1.1 QR verification URL', () => {
  test('preserves an existing query string and adds hash + doc', () => {
    const url = buildVerifyUrl('https://verify.example.com/check?src=qr', {
      hash: 'abc123',
      documentId: 'SPDOC-1',
    });
    const parsed = new URL(url);
    expect(parsed.searchParams.get('src')).toBe('qr');
    expect(parsed.searchParams.get('hash')).toBe('abc123');
    expect(parsed.searchParams.get('doc')).toBe('SPDOC-1');
    expect(url.split('?').length).toBe(2);
  });

  test('non-http verification URLs are rejected', () => {
    const pdf = new SecurePDF();
    expect(() => pdf.qrVerify('javascript:alert(1)')).toThrow('http or https');
  });
});

describe('v1.1 streaming output', () => {
  test('createStream yields a complete PDF', async () => {
    const pdf = new SecurePDF();
    pdf.addText('streamed content').tamperDetect(true);
    const { stream, done } = pdf.createStream();
    const chunks = [];
    for await (const chunk of stream) chunks.push(chunk);
    const meta = await done;
    const buffer = Buffer.concat(chunks);
    expect(buffer.subarray(0, 5).toString()).toBe('%PDF-');
    expect(meta.contentHash).toMatch(/^[a-f0-9]{64}$/);
    expect(meta.documentId).toBe(pdf.documentId);
  });
});

describe('v1.1 branch coverage', () => {
  test('forensic timestamp accepts a specific date and rejects garbage', async () => {
    const pdf = new SecurePDF();
    pdf.addText('x').forensicWatermark({ userId: 'u', timestamp: '2026-01-15T00:00:00Z' });
    const { buffer } = await pdf.toBuffer();
    expect(buffer.subarray(0, 5).toString()).toBe('%PDF-');

    const bad = new SecurePDF();
    expect(() => bad.forensicWatermark({ timestamp: 'not-a-date' })).toThrow('valid date');
    expect(() => bad.forensicWatermark({ userId: 42 })).toThrow('must be a string');
  });

  test('metadata producer defaults to secure-pdf and can be overridden', async () => {
    const a = new SecurePDF();
    a.addText('x').metadata({ title: 'T' });
    const ra = await a.toBuffer();
    expect(ra.buffer.toString('latin1')).toContain('(secure-pdf)');

    const b = new SecurePDF();
    b.addText('x').metadata({ title: 'T', producer: 'MyApp' });
    const rb = await b.toBuffer();
    expect(rb.buffer.toString('latin1')).toContain('(MyApp)');
  });

  test('buildVerifyUrl without hash or doc leaves the URL alone', () => {
    expect(buildVerifyUrl('https://example.com/verify')).toBe('https://example.com/verify');
    expect(buildVerifyUrl('https://example.com/v', { hash: 'h' })).toContain('hash=h');
  });

  test('extractContentHash handles non-PDF input', () => {
    expect(extractContentHash(Buffer.from('not a pdf'))).toBeNull();
    expect(extractContentHash('nope')).toBeNull();
    expect(extractContentHash(null)).toBeNull();
  });

  test('tamper hash covers table cells and metadata', async () => {
    const make = (cell, title) => {
      const pdf = new SecurePDF();
      pdf.addTable([['H'], [cell]]).metadata({ title }).tamperDetect(true);
      return pdf.toBuffer();
    };
    const base = await make('one', 'Title');
    const diffCell = await make('two', 'Title');
    const diffMeta = await make('one', 'Other');
    expect(diffCell.contentHash).not.toBe(base.contentHash);
    expect(diffMeta.contentHash).not.toBe(base.contentHash);
  });

  test('owner password via permissions() only, and validation branches', async () => {
    const pdf = new SecurePDF();
    pdf.addText('x').permissions({ copying: false }, { ownerPassword: 'owner-pass-1' });
    const { buffer } = await pdf.toBuffer();
    expect(buffer.toString('latin1')).toContain('/V 5');

    expect(() => new SecurePDF().encrypt('long-enough', { ownerPassword: 'short' })).toThrow(
      'at least 8 characters',
    );
    expect(() => new SecurePDF().tamperDetect({ secret: '' })).toThrow('non-empty string');
    expect(() => new SecurePDF().qrVerify('ftp://example.com')).toThrow('http or https');
  });
});
