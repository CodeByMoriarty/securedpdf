import fs from 'node:fs';
import {
  SecurePDF,
  ExistingPDF,
  generateSelfSignedCertificate,
  verifySignature,
} from '../src/index.js';

// Requires the optional peer dependencies:
//   npm install @cantoo/pdf-lib @signpdf/signpdf @signpdf/signer-p12 \
//               @signpdf/placeholder-plain node-forge

fs.mkdirSync('examples/output', { recursive: true });

// 1. A certificate to sign with (self-signed = for testing/internal use;
//    readers show "issuer unknown". Use a CA certificate for public trust.)
const { p12 } = await generateSelfSignedCertificate({
  commonName: 'Andrew Lacambra',
  organization: 'CodeByMoriarty',
  country: 'PH',
  passphrase: 'demo-passphrase',
});
fs.writeFileSync('examples/output/demo-cert.p12', p12);

// 2. Generate + sign in one fluent chain
const contract = new SecurePDF();
contract
  .addText('Service Agreement', { fontSize: 24, bold: true })
  .moveDown(1)
  .addText('This agreement is digitally signed. Any edit after signing invalidates the signature.')
  .sign({
    p12,
    passphrase: 'demo-passphrase',
    name: 'Andrew Lacambra',
    reason: 'I agree to the terms',
    location: 'Manila, Philippines',
  });
const signed = await contract.save('examples/output/signed-contract.pdf');
console.log('Signed contract:', signed.path);

const check = await verifySignature(fs.readFileSync(signed.path));
console.log('Verification:', check.valid, '-', check.message);
console.log('Signer:', check.signer, '| Signed at:', check.signingTime);

// 3. Protect a PDF that already exists: watermark + AES-256 + permissions
const report = new SecurePDF();
report.addText('Quarterly numbers that already exist as a PDF.');
const reportBuffer = (await report.toBuffer()).buffer;

const protectedPdf = await ExistingPDF.load(reportBuffer);
const result = await protectedPdf
  .watermark('CONFIDENTIAL')
  .track('RECIPIENT-0042')
  .encrypt('report-password', { ownerPassword: 'owner-password' })
  .permissions({ copying: false, printing: false, modifying: false })
  .save('examples/output/protected-existing.pdf');
console.log('Protected existing PDF:', result.path, `(${result.size} bytes)`);
console.log('Open it with password: report-password');
