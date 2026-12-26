import { describe, test, expect, beforeAll } from '@jest/globals';
import {
  SecurePDF,
  ExistingPDF,
  generateSelfSignedCertificate,
  signPDFBuffer,
  verifySignature,
} from '../../src/index.js';

let p12;
let sourceBuffer;

beforeAll(async () => {
  ({ p12 } = await generateSelfSignedCertificate({
    commonName: 'Kai Test',
    passphrase: 'testpass',
  }));
  const src = new SecurePDF();
  src
    .addText('Existing report content', { fontSize: 16 })
    .metadata({ title: 'Quarterly Report', author: 'Someone Else' });
  sourceBuffer = (await src.toBuffer()).buffer;
}, 30000);

describe('digital signatures', () => {
  test('generateSelfSignedCertificate returns a PKCS#12 bundle', () => {
    expect(Buffer.isBuffer(p12)).toBe(true);
    expect(p12.length).toBeGreaterThan(500);
  });

  test('generated PDF can be signed and verifies', async () => {
    const pdf = new SecurePDF();
    pdf
      .addText('Contract terms')
      .sign({ p12, passphrase: 'testpass', name: 'Kai Test', reason: 'I agree' });
    const { buffer, signed } = await pdf.toBuffer();
    expect(signed).toBe(true);

    const result = await verifySignature(buffer);
    expect(result.valid).toBe(true);
    expect(result.signer).toBe('Kai Test');
    expect(result.reason).toBe('I agree');
    expect(result.totalDocumentSigned).toBe(true);
    expect(result.digestMatches).toBe(true);
    expect(result.signatureValid).toBe(true);
  });

  test('tampering after signing invalidates verification', async () => {
    const pdf = new SecurePDF();
    pdf.addText('Original').sign({ p12, passphrase: 'testpass', name: 'Kai Test' });
    const { buffer } = await pdf.toBuffer();
    const tampered = Buffer.from(buffer);
    tampered[200] ^= 1;
    const result = await verifySignature(tampered);
    expect(result.valid).toBe(false);
    expect(result.digestMatches).toBe(false);
  });

  test('unsigned PDF reports no signature', async () => {
    const result = await verifySignature(sourceBuffer);
    expect(result.signed).toBe(false);
    expect(result.valid).toBe(false);
  });

  test('sign + encrypt combined works (v2.1)', async () => {
    const pdf = new SecurePDF();
    pdf.addText('x').encrypt('userpass123').sign({ p12, passphrase: 'testpass' });
    const { buffer, signed } = await pdf.toBuffer();
    expect(signed).toBe(true);
    expect(buffer.toString('latin1')).toContain('/Encrypt');
    const result = await verifySignature(buffer);
    expect(result.valid).toBe(true);
  });

  test('signing an encrypted buffer works (v2.1)', async () => {
    const pdf = new SecurePDF();
    pdf.addText('x').encrypt('userpass123');
    const { buffer } = await pdf.toBuffer();
    const signed = await signPDFBuffer(buffer, { p12, passphrase: 'testpass' });
    expect(signed.toString('latin1')).toContain('/Encrypt');
    expect((await verifySignature(signed)).valid).toBe(true);
  });

  test('sign() without a certificate is rejected', () => {
    expect(() => new SecurePDF().sign({})).toThrow('p12');
  });
});

describe('existing PDF protection', () => {
  test('encrypts an existing PDF with AES-256 and permissions', async () => {
    const pdf = await ExistingPDF.load(sourceBuffer);
    const { buffer, encrypted } = await pdf
      .watermark('CONFIDENTIAL')
      .encrypt('userpass123', { ownerPassword: 'ownerpass456' })
      .permissions({ copying: false, printing: false })
      .toBuffer();
    expect(encrypted).toBe(true);
    const text = buffer.toString('latin1');
    expect(text).toContain('/V 5');
    expect(text).toContain('AESV3');
  });

  test('permissions-only protection encrypts with an empty user password', async () => {
    const pdf = await ExistingPDF.load(sourceBuffer);
    const { buffer } = await pdf.permissions({ copying: false }).toBuffer();
    expect(buffer.toString('latin1')).toContain('/Encrypt');
  });

  test('signs an existing PDF with a visible appearance', async () => {
    const pdf = await ExistingPDF.load(sourceBuffer);
    const { buffer, signed } = await pdf
      .watermark('APPROVED')
      .sign({ p12, passphrase: 'testpass', name: 'Kai Test', reason: 'Approved' })
      .toBuffer();
    expect(signed).toBe(true);
    const result = await verifySignature(buffer);
    expect(result.valid).toBe(true);
    expect(result.signer).toBe('Kai Test');
  });

  test('encrypt + sign combined works (v2.1)', async () => {
    const pdf = await ExistingPDF.load(sourceBuffer);
    const { buffer, encrypted, signed } = await pdf
      .encrypt('userpass123')
      .sign({ p12, passphrase: 'testpass' })
      .toBuffer();
    expect(encrypted).toBe(true);
    expect(signed).toBe(true);
    expect(buffer.toString('latin1')).toContain('/Encrypt');
  });

  test('scrubMetadata clears identifying fields', async () => {
    const pdf = await ExistingPDF.load(sourceBuffer);
    const { buffer } = await pdf.scrubMetadata().toBuffer();
    const text = buffer.toString('latin1');
    expect(text).not.toContain('Quarterly Report');
    expect(text).not.toContain('Someone Else');
  });

  test('loads an encrypted source with its password and re-protects it', async () => {
    const first = await ExistingPDF.load(sourceBuffer);
    const { buffer: encrypted } = await first.encrypt('userpass123').toBuffer();

    await expect(ExistingPDF.load(encrypted).then((p) => p.toBuffer())).rejects.toThrow(
      'Could not load',
    );

    const second = await ExistingPDF.load(encrypted, { password: 'userpass123' });
    const { buffer } = await second.watermark('REISSUED').toBuffer();
    expect(buffer.subarray(0, 5).toString()).toBe('%PDF-');
  });

  test('rejects non-PDF input', async () => {
    await expect(ExistingPDF.load(Buffer.from('not a pdf'))).rejects.toThrow(
      'does not look like a PDF',
    );
  });
});

describe('v2.0 branch coverage', () => {
  test('validation branches', async () => {
    await expect(generateSelfSignedCertificate({})).rejects.toThrow('commonName');
    await expect(verifySignature('nope')).rejects.toThrow('Buffer');
    expect(() => new SecurePDF().sign({ p12, widgetRect: [1, 2] })).toThrow('widgetRect');
    await expect(ExistingPDF.load(42)).rejects.toThrow('file path or Buffer');
  });

  test('existing PDF metadata, tracking, invisible signature, save to disk', async () => {
    const fs = await import('node:fs');
    const os = await import('node:os');
    const path = await import('node:path');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secure-pdf-'));
    const srcPath = path.join(dir, 'in.pdf');
    fs.writeFileSync(srcPath, sourceBuffer);

    const pdf = await ExistingPDF.load(srcPath);
    const outPath = path.join(dir, 'out.pdf');
    const result = await pdf
      .metadata({ title: 'New Title', author: 'Kai', keywords: ['a', 'b'] })
      .track('RECIPIENT-1')
      .sign({ p12, passphrase: 'testpass', name: 'Kai Test', visible: false })
      .save(outPath);
    expect(result.signed).toBe(true);
    expect(result.size).toBeGreaterThan(0);
    expect(fs.existsSync(outPath)).toBe(true);
    const check = await verifySignature(fs.readFileSync(outPath));
    expect(check.valid).toBe(true);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});
