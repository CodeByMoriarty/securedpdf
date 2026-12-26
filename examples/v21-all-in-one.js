import { SecurePDF, ExistingPDF, generateSelfSignedCertificate, verifySignature } from '../src/index.js';

// Content + per-recipient copies
const memo = new SecurePDF();
memo
  .header('ACME Corp — Internal')
  .footer('Confidential')
  .pageNumbers({ format: '{page} / {total}' })
  .addHeading('Quarterly Report')
  .addText('Revenue grew this quarter.')
  .addList(['Sales up 12%', 'Costs down 4%'], { ordered: true })
  .addDivider()
  .addTable([
    ['Region', 'Notes'],
    ['North', 'Strong growth across all product lines this quarter.'],
    ['South', 'New branch opened.'],
  ], { columnWidths: [120, 350] })
  .watermark('CONFIDENTIAL')
  .tamperDetect({ secret: 'change-me' });

const copies = await memo.generateForRecipients(['alice@example.com', 'bob@example.com']);
for (const copy of copies) {
  console.log(copy.recipient, copy.trackingId, copy.buffer.length, 'bytes');
}

// Sign + encrypt + timestamp an existing PDF, then redact a copy
const { p12 } = await generateSelfSignedCertificate({ commonName: 'Juan Dela Cruz' });
const signed = await (await ExistingPDF.load(copies[0].buffer))
  .encrypt('userpass123', { ownerPassword: 'ownerpass123' })
  .sign({ p12, passphrase: '', reason: 'Approved', name: 'Juan Dela Cruz' })
  .toBuffer();
console.log('signed+encrypted valid:', (await verifySignature(signed.buffer)).valid);

const redacted = await (await ExistingPDF.load(copies[0].buffer))
  .redact(['Revenue'])
  .sanitize()
  .toBuffer();
console.log('redactions:', redacted.redactions);
