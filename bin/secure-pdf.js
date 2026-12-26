#!/usr/bin/env node
/**
 * secure-pdf CLI
 *
 *   secure-pdf protect in.pdf out.pdf --password secret123 [--owner owner123]
 *                                     [--no-print] [--no-copy] [--no-modify]
 *                                     [--watermark CONFIDENTIAL] [--track ID]
 *   secure-pdf sign in.pdf out.pdf --p12 cert.p12 [--passphrase x]
 *                                  [--reason Approved] [--name "Juan"]
 *                                  [--timestamp https://freetsa.org/tsr]
 *   secure-pdf verify in.pdf [--password secret123]
 *   secure-pdf scrub in.pdf out.pdf [--annotations]
 *   secure-pdf redact in.pdf out.pdf --term salary --term 123-45-6789
 *   secure-pdf info in.pdf
 *
 * Passwords can also come from SECURE_PDF_PASSWORD / SECURE_PDF_OWNER_PASSWORD
 * so they stay out of shell history.
 */
import fs from 'node:fs';
import { ExistingPDF, verifySignature, verifyPDF, extractContentHash } from '../src/index.js';

const [command, input, output, ...rest] = process.argv.slice(2);
const flags = {};
for (let i = 0; i < rest.length; i++) {
  const arg = rest[i];
  if (!arg.startsWith('--')) continue;
  const key = arg.slice(2);
  const next = rest[i + 1];
  if (next === undefined || next.startsWith('--')) flags[key] = true;
  else {
    if (key === 'term') (flags.term ??= []).push(next);
    else flags[key] = next;
    i++;
  }
}

const usage = () => {
  console.error('Usage: secure-pdf <protect|sign|verify|scrub|redact|info> in.pdf [out.pdf] [options]');
  process.exit(1);
};
if (!command || !input) usage();

const password = flags.password || process.env.SECURE_PDF_PASSWORD;
const ownerPassword = flags.owner || process.env.SECURE_PDF_OWNER_PASSWORD;

try {
  if (command === 'verify') {
    const buffer = fs.readFileSync(input);
    const sig = await verifySignature(buffer);
    console.log(sig.signed
      ? `Signature: ${sig.valid ? 'VALID' : 'INVALID'} — signer ${sig.signer ?? 'unknown'}, signed ${sig.signingTime ?? 'unknown'}`
      : 'Signature: none');
    const hash = extractContentHash(buffer);
    console.log(hash ? `Content hash: ${hash} (verify with verifyPDF in code)` : 'Content hash: none');
    process.exit(sig.signed && !sig.valid ? 2 : 0);
  }

  if (command === 'info') {
    const buffer = fs.readFileSync(input);
    const text = buffer.toString('latin1');
    const pages = (text.match(/\/Type\s*\/Page[^s]/g) || []).length;
    console.log(`File: ${input} (${buffer.length} bytes)`);
    console.log(`Pages: ${pages || 'unknown'}`);
    console.log(`Encrypted: ${text.includes('/Encrypt') ? 'yes' : 'no'}`);
    console.log(`Signed: ${text.includes('/ByteRange') ? 'yes' : 'no'}`);
    console.log(`JavaScript: ${text.includes('/JavaScript') ? 'yes' : 'no'}`);
    process.exit(0);
  }

  if (!output) usage();
  const pdf = await ExistingPDF.load(input, { password: flags['in-password'] });

  if (command === 'protect') {
    if (flags.watermark) pdf.watermark(String(flags.watermark));
    if (flags.track) pdf.track(String(flags.track));
    const permissions = {};
    if (flags['no-print']) permissions.printing = false;
    if (flags['no-copy']) permissions.copying = false;
    if (flags['no-modify']) permissions.modifying = false;
    if (flags['no-annotate']) permissions.annotating = false;
    if (Object.keys(permissions).length) pdf.permissions(permissions, { ownerPassword });
    if (password) pdf.encrypt(password, { ownerPassword });
    if (!password && !Object.keys(permissions).length) {
      console.error('protect needs --password and/or --no-print/--no-copy/--no-modify');
      process.exit(1);
    }
  } else if (command === 'sign') {
    if (!flags.p12) { console.error('sign needs --p12 cert.p12'); process.exit(1); }
    if (password) pdf.encrypt(password, { ownerPassword });
    pdf.sign({
      p12: fs.readFileSync(flags.p12),
      passphrase: flags.passphrase || '',
      reason: flags.reason,
      name: flags.name,
      location: flags.location,
      timestampUrl: flags.timestamp,
    });
  } else if (command === 'scrub') {
    pdf.sanitize({ annotations: Boolean(flags.annotations) });
  } else if (command === 'redact') {
    if (!flags.term?.length) { console.error('redact needs at least one --term'); process.exit(1); }
    pdf.redact(flags.term);
  } else {
    usage();
  }

  const result = await pdf.save(output);
  console.log(`Wrote ${result.path} (${result.size} bytes, ${result.pageCount} page(s)` +
    `${result.encrypted ? ', encrypted' : ''}${result.signed ? ', signed' : ''}` +
    `${result.redactions ? `, ${result.redactions} redaction(s)` : ''})`);
} catch (err) {
  console.error(`secure-pdf: ${err.message}`);
  process.exit(1);
}
