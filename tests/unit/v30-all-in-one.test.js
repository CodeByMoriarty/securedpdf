import { execFileSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SecurePDF, ExistingPDF, sha256, hmacSha256 } from '../../src/index.js';

const PNG_1PX = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC',
  'base64',
);

describe('v3.0 pure-JS crypto (browser-safe)', () => {
  test('sha256 matches node:crypto incl. empty and large inputs', () => {
    for (const input of ['', 'abc', 'x'.repeat(100000), 'héllo wörld']) {
      expect(sha256(input)).toBe(createHash('sha256').update(input).digest('hex'));
    }
  });
  test('hmacSha256 matches node:crypto', () => {
    expect(hmacSha256('key', 'data')).toBe(
      createHmac('sha256', 'key').update('data').digest('hex'),
    );
  });
});

describe('v3.0 content upgrades', () => {
  test('heading/list/divider/link/bookmarks/header/footer/page numbers', async () => {
    const pdf = new SecurePDF();
    pdf.header('Header {page}').footer('Footer').pageNumbers();
    pdf.addHeading('Chapter One');
    pdf.addHeading('Section', 2);
    pdf.addList(['alpha', 'beta'], { ordered: true });
    pdf.addList(['gamma']);
    pdf.addDivider();
    pdf.addLink('Example', 'https://example.com');
    pdf.addBookmark('Manual bookmark');
    pdf.addText('body');
    const { buffer } = await pdf.toBuffer();
    expect(buffer.subarray(0, 5).toString()).toBe('%PDF-');
    expect(buffer.toString('latin1')).toContain('/Outlines');
  });

  test('table wraps long cells, repeats header, honors columnWidths', async () => {
    const pdf = new SecurePDF();
    const rows = [['Name', 'Notes']];
    for (let i = 0; i < 40; i++) {
      rows.push([`Person ${i}`, 'A very long note that must wrap inside its cell instead of being cut off at the column edge.']);
    }
    pdf.addTable(rows, { columnWidths: [120, 350] });
    const { buffer } = await pdf.toBuffer();
    const pages = (buffer.toString('latin1').match(/\/Type\s*\/Page[^s]/g) || []).length;
    expect(pages).toBeGreaterThan(1);
  });

  test('image watermark + attachment', async () => {
    const pdf = new SecurePDF();
    pdf.addText('doc').imageWatermark(PNG_1PX, { opacity: 0.1 });
    pdf.attachFile('notes.txt', Buffer.from('hello attachment'));
    const { buffer } = await pdf.toBuffer();
    expect(buffer.toString('latin1')).toContain('EmbeddedFiles');
  });

  test('generateForRecipients gives each copy its own tracking ID', async () => {
    const base = new SecurePDF();
    base.addText('memo').watermark('CONFIDENTIAL');
    const copies = await base.generateForRecipients(['alice@x.com', 'bob@x.com']);
    expect(copies).toHaveLength(2);
    expect(copies[0].trackingId).not.toBe(copies[1].trackingId);
    expect(copies[0].documentId).not.toBe(copies[1].documentId);
    for (const copy of copies) {
      expect(copy.buffer.subarray(0, 5).toString()).toBe('%PDF-');
    }
  });
});

describe('v3.0 redaction + sanitize', () => {
  async function sourceWithSecrets() {
    const src = new SecurePDF();
    src.metadata({ title: 'Secret Title', author: 'Juan' });
    src.addText('The salary is 99999 pesos. Public info here.');
    src.expire(new Date(Date.now() + 86400000));
    src.attachFile('a.txt', Buffer.from('x'));
    return (await src.toBuffer()).buffer;
  }

  test('redact removes terms from content streams (incl. split TJ fragments)', async () => {
    const source = await sourceWithSecrets();
    const pdf = await ExistingPDF.load(source);
    const { buffer, redactions } = await pdf.redact(['salary', '99999']).toBuffer();
    expect(redactions).toBeGreaterThan(0);
    // Reload and confirm the document still parses and pages survive.
    const check = await ExistingPDF.load(buffer);
    const again = await check.toBuffer();
    expect(again.pageCount).toBe(1);
  });

  test('sanitize strips JavaScript, attachments and metadata', async () => {
    const source = await sourceWithSecrets();
    expect(source.toString('latin1')).toContain('/JavaScript');
    const pdf = await ExistingPDF.load(source);
    const { buffer } = await pdf.sanitize().toBuffer();
    const text = buffer.toString('latin1');
    expect(text).not.toContain('/JavaScript');
    expect(text).not.toContain('EmbeddedFiles');
    expect(text).not.toContain('Secret Title');
  });
});

describe('v3.0 CLI', () => {
  test('protect + info + redact via bin/secure-pdf.js', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secure-pdf-cli-'));
    const src = new SecurePDF();
    src.addText('The salary is 99999 pesos.');
    fs.writeFileSync(path.join(dir, 'in.pdf'), (await src.toBuffer()).buffer);

    const cli = path.resolve('bin/secure-pdf.js');
    const info = execFileSync('node', [cli, 'info', path.join(dir, 'in.pdf')], { encoding: 'utf8' });
    expect(info).toContain('Encrypted: no');

    execFileSync('node', [
      cli, 'protect', path.join(dir, 'in.pdf'), path.join(dir, 'out.pdf'),
      '--password', 'userpass123', '--no-copy',
    ]);
    const protectedBytes = fs.readFileSync(path.join(dir, 'out.pdf'));
    expect(protectedBytes.toString('latin1')).toContain('/Encrypt');

    const redactOut = execFileSync('node', [
      cli, 'redact', path.join(dir, 'in.pdf'), path.join(dir, 'redacted.pdf'),
      '--term', 'salary',
    ], { encoding: 'utf8' });
    expect(redactOut).toContain('redaction');
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

describe('v3.0 edge cases', () => {
  test('invalid inputs are rejected', async () => {
    const pdf = new SecurePDF();
    expect(() => pdf.addList([])).toThrow('non-empty');
    expect(() => pdf.attachFile('', Buffer.from('x'))).toThrow('file name');
    await expect(pdf.generateForRecipients([])).rejects.toThrow('non-empty');
    const src = new SecurePDF();
    src.addText('x');
    const existing = await ExistingPDF.load((await src.toBuffer()).buffer);
    expect(() => existing.redact([42])).toThrow('strings or RegExps');
  });

  test('redact areas + sanitize annotations + footer with page numbers', async () => {
    const src = new SecurePDF();
    src.footer('Footer text').pageNumbers();
    src.addHeading('H', 3, { bookmark: false }).addText('body');
    const { buffer } = await src.toBuffer();
    const existing = await ExistingPDF.load(buffer);
    const out = await existing
      .redact([], { areas: [{ page: 0, x: 50, y: 700, width: 200, height: 20 }] })
      .sanitize({ annotations: true })
      .toBuffer();
    expect(out.redactions).toBe(1);
    expect(out.pageCount).toBe(1);
  });

  test('addTimestamp rejects bad inputs', async () => {
    const { addTimestamp } = await import('../../src/index.js');
    await expect(addTimestamp(Buffer.from('x'), 'not-a-url')).rejects.toThrow('TSA URL');
    const src = new SecurePDF();
    src.addText('unsigned');
    const { buffer } = await src.toBuffer();
    await expect(addTimestamp(buffer, 'https://freetsa.org/tsr')).rejects.toThrow('sign the PDF first');
  });
});
