import { sha256Bytes, randomBytesCompat, bytesToHex } from '../utils/crypto.js';
import { FeatureError, ValidationError } from '../utils/errors.js';

/**
 * Digital signatures (PKCS#7 detached, adbe.pkcs7.detached) and
 * signature verification.
 *
 * The signing stack is an optional peer dependency so the core package
 * stays light; it is loaded lazily and a clear error is thrown when it
 * is not installed:
 *
 *   npm install @signpdf/signpdf @signpdf/signer-p12 \
 *               @signpdf/placeholder-plain node-forge
 */

async function loadSigningStack() {
  try {
    const [{ plainAddPlaceholder }, { SignPdf }, { P12Signer }] = await Promise.all([
      import('@signpdf/placeholder-plain'),
      import('@signpdf/signpdf'),
      import('@signpdf/signer-p12'),
    ]);
    return { plainAddPlaceholder, SignPdf, P12Signer };
  } catch {
    throw new FeatureError(
      'signing',
      'Digital signing requires optional peer dependencies. Install them with: ' +
        'npm install @signpdf/signpdf @signpdf/signer-p12 @signpdf/placeholder-plain node-forge',
    );
  }
}

async function loadForge() {
  try {
    const mod = await import('node-forge');
    return mod.default ?? mod;
  } catch {
    throw new FeatureError(
      'signing',
      'This feature requires the optional peer dependency node-forge. ' +
        'Install it with: npm install node-forge',
    );
  }
}

export function validateSignOptions(options = {}) {
  if (!options || typeof options !== 'object') {
    throw new ValidationError('sign() expects an options object.', 'sign');
  }
  if (!options.p12) {
    throw new ValidationError(
      'sign() requires { p12 } — a PKCS#12 (.p12/.pfx) certificate as a Buffer or file path. ' +
        'Use generateSelfSignedCertificate() for testing.',
      'sign.p12',
    );
  }
  if (
    options.widgetRect !== undefined &&
    (!Array.isArray(options.widgetRect) || options.widgetRect.length !== 4)
  ) {
    throw new ValidationError('sign.widgetRect must be [x1, y1, x2, y2].', 'sign.widgetRect');
  }
}

/**
 * Sign PDF bytes with a PKCS#12 certificate. The signature covers the
 * whole document (ByteRange), so any later edit invalidates it — this
 * is the tamper-evidence Acrobat and other readers verify natively.
 *
 * Encrypted PDFs can be signed too (encrypt first, then sign — the
 * order Acrobat uses). Encrypting AFTER signing rewrites the file and
 * invalidates the signature.
 */
export async function signPDFBuffer(buffer, options = {}) {
  validateSignOptions(options);
  if (!Buffer.isBuffer(buffer) || buffer.subarray(0, 5).toString() !== '%PDF-') {
    throw new ValidationError('signPDFBuffer expects PDF bytes as a Buffer.', 'sign');
  }
  const { plainAddPlaceholder, SignPdf, P12Signer } = await loadSigningStack();

  let withPlaceholder = plainAddPlaceholder({
    pdfBuffer: buffer,
    reason: options.reason || 'Signed with secure-pdf',
    contactInfo: options.contactInfo || '',
    name: options.name || '',
    location: options.location || '',
    signingTime: options.signingTime || new Date(),
    widgetRect: options.widgetRect || [50, 50, 250, 110],
    // Room for an RFC 3161 timestamp token when one is requested.
    signatureLength: options.signatureLength ?? (options.timestampUrl ? 20000 : undefined),
    appName: 'secure-pdf',
  });

  // Signing an encrypted PDF (v2.1): plainAddPlaceholder writes a new
  // trailer without /Encrypt and /ID, which would leave the encrypted
  // content unreadable. Restore both from the original trailer BEFORE
  // signing (the trailer is inside the signed ByteRange). The signature
  // /Contents string is exempt from encryption per ISO 32000, so readers
  // validate the signature over the encrypted bytes as-is. Verified with
  // pdfsig + pdfinfo on an AES-256 document.
  const originalText = buffer.toString('latin1');
  const encryptRef = originalText.match(/\/Encrypt\s+(\d+\s+0\s+R)/)?.[1];
  if (encryptRef) {
    const id = originalText.match(/\/ID\s*(\[[^\]]*\])/)?.[1];
    let text = withPlaceholder.toString('latin1');
    const trailerAt = text.lastIndexOf('trailer');
    const tail = text
      .slice(trailerAt)
      .replace('/Prev', `/Encrypt ${encryptRef}\n${id ? `/ID ${id}\n` : ''}/Prev`);
    withPlaceholder = Buffer.from(text.slice(0, trailerAt) + tail, 'latin1');
  }

  const signer = new P12Signer(options.p12, { passphrase: options.passphrase || '' });
  let signed = Buffer.from(await new SignPdf().sign(withPlaceholder, signer));
  if (options.timestampUrl) {
    signed = await addTimestamp(signed, options.timestampUrl);
  }
  return signed;
}

/**
 * Generate a self-signed certificate as a PKCS#12 bundle, for testing
 * and internal documents. Readers will show the signature as valid but
 * the issuer as untrusted — for public trust, use a certificate from a
 * real CA.
 *
 * Returns { p12: Buffer, certificatePem: string }.
 */
export async function generateSelfSignedCertificate(options = {}) {
  const commonName = options.commonName;
  if (!commonName || typeof commonName !== 'string') {
    throw new ValidationError(
      'generateSelfSignedCertificate requires { commonName }.',
      'certificate.commonName',
    );
  }
  const forge = await loadForge();

  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = bytesToHex(randomBytesCompat(8));
  const now = new Date();
  cert.validity.notBefore = now;
  cert.validity.notAfter = new Date(
    now.getTime() + (options.validityDays ?? 365) * 24 * 60 * 60 * 1000,
  );

  const attrs = [{ name: 'commonName', value: commonName }];
  if (options.organization) attrs.push({ name: 'organizationName', value: options.organization });
  if (options.country) attrs.push({ name: 'countryName', value: options.country });
  if (options.email) attrs.push({ name: 'emailAddress', value: options.email });
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, nonRepudiation: true },
    { name: 'extKeyUsage', codeSigning: true, emailProtection: true },
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());

  const p12Asn1 = forge.pkcs12.toPkcs12Asn1(keys.privateKey, cert, options.passphrase || '', {
    algorithm: '3des',
  });
  const p12 = Buffer.from(forge.asn1.toDer(p12Asn1).getBytes(), 'binary');

  return { p12, certificatePem: forge.pki.certificateToPem(cert) };
}

function parsePdfLiteral(text, key) {
  const match = text.match(new RegExp(`/${key}\\s*\\(((?:\\\\.|[^\\\\()])*)\\)`));
  if (!match) return null;
  return match[1].replace(/\\([nrtbf()\\])/g, (_, c) =>
    ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' })[c] || c,
  );
}

/**
 * Verify the (first) digital signature in a PDF buffer: recomputes the
 * SHA-256 digest over the signed ByteRange, compares it with the
 * messageDigest inside the PKCS#7 signature, and verifies the RSA
 * signature over the authenticated attributes with the signer's
 * certificate.
 *
 * This proves the document was not altered after signing and that the
 * signature matches the embedded certificate. It does NOT prove the
 * certificate chains to a trusted CA — check `signer` against a
 * certificate you trust.
 */
export async function verifySignature(buffer) {
  if (!Buffer.isBuffer(buffer)) {
    throw new ValidationError('verifySignature expects PDF bytes as a Buffer.', 'verifySignature');
  }
  const text = buffer.toString('latin1');
  const byteRangeMatch = text.match(
    /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g,
  );
  if (!byteRangeMatch) {
    return {
      valid: false,
      signed: false,
      signatureCount: 0,
      signer: null,
      message: 'No digital signature found in this PDF.',
    };
  }

  const [a, b, c, d] = byteRangeMatch[0]
    .match(/\d+/g)
    .map(Number);
  const signedContent = Buffer.concat([buffer.subarray(a, a + b), buffer.subarray(c, c + d)]);
  const contentDigest = Buffer.from(sha256Bytes(signedContent));

  const contentsMatch = text.match(/\/Contents\s*<([0-9a-fA-F\s]+)>/);
  if (!contentsMatch) {
    return {
      valid: false,
      signed: true,
      signatureCount: byteRangeMatch.length,
      signer: null,
      message: 'Signature dictionary found but its Contents are unreadable.',
    };
  }
  const sigHex = contentsMatch[1].replace(/\s/g, '').replace(/(00)+$/, '');
  const sigDer = Buffer.from(sigHex, 'hex');

  const forge = await loadForge();
  let p7;
  try {
    const asn1 = forge.asn1.fromDer(forge.util.createBuffer(sigDer.toString('binary')));
    p7 = forge.pkcs7.messageFromAsn1(asn1);
  } catch (err) {
    return {
      valid: false,
      signed: true,
      signatureCount: byteRangeMatch.length,
      signer: null,
      message: `Could not parse PKCS#7 signature: ${err.message}`,
    };
  }

  const cert = p7.certificates?.[0] ?? null;
  const signer =
    cert?.subject?.attributes?.find((attr) => attr.name === 'commonName')?.value ?? null;

  // messageDigest authenticated attribute (OID 1.2.840.113549.1.9.4)
  const attrs = p7.rawCapture?.authenticatedAttributes ?? [];
  let embeddedDigest = null;
  let signingTime = null;
  for (const attr of attrs) {
    const oid = forge.asn1.derToOid(attr.value[0].value);
    const value = attr.value[1].value[0];
    if (oid === '1.2.840.113549.1.9.4') {
      embeddedDigest = Buffer.from(value.value, 'binary');
    } else if (oid === '1.2.840.113549.1.9.5') {
      signingTime = parseUtcTime(value.value);
    }
  }

  const digestMatches =
    embeddedDigest !== null &&
    embeddedDigest.length === contentDigest.length &&
    embeddedDigest.every((byte, i) => byte === contentDigest[i]);

  let signatureValid = false;
  if (cert && attrs.length > 0 && p7.rawCapture?.signature) {
    try {
      const attrsAsn1 = forge.asn1.create(
        forge.asn1.Class.UNIVERSAL,
        forge.asn1.Type.SET,
        true,
        attrs,
      );
      const md = forge.md.sha256.create();
      md.update(forge.asn1.toDer(attrsAsn1).getBytes());
      signatureValid = cert.publicKey.verify(md.digest().bytes(), p7.rawCapture.signature);
    } catch {
      signatureValid = false;
    }
  }

  const valid = digestMatches && signatureValid;
  return {
    valid,
    signed: true,
    signatureCount: byteRangeMatch.length,
    signer,
    signingTime,
    reason: parsePdfLiteral(text, 'Reason'),
    location: parsePdfLiteral(text, 'Location'),
    byteRange: [a, b, c, d],
    totalDocumentSigned: a === 0 && c + d === buffer.length,
    digestMatches,
    signatureValid,
    message: valid
      ? 'Signature is valid and the document has not been altered since signing.'
      : !digestMatches
        ? 'Document content does not match the signed digest — it was altered after signing.'
        : 'Signature does not verify against the embedded certificate.',
  };
}

/** UTCTime (YYMMDDHHmmssZ) -> ISO string, or the raw value if unparsable. */
function parseUtcTime(value) {
  const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(String(value));
  if (!m) return value;
  const [, yy, mo, dd, hh, mi, ss] = m;
  const year = Number(yy) < 50 ? 2000 + Number(yy) : 1900 + Number(yy);
  return new Date(Date.UTC(year, mo - 1, dd, hh, mi, ss)).toISOString();
}

/**
 * Add an RFC 3161 timestamp (from a TSA such as https://freetsa.org/tsr
 * or your CA's TSA) to an already-signed PDF, as an unsigned attribute
 * of the signature. The timestamp proves the signature existed at that
 * time, even after the signing certificate expires.
 *
 * The signature placeholder must have room for the token: sign with
 * { timestampUrl } (which enlarges the placeholder automatically) or
 * pass a large signatureLength when signing.
 */
export async function addTimestamp(signedBuffer, timestampUrl) {
  if (!Buffer.isBuffer(signedBuffer)) {
    throw new ValidationError('addTimestamp expects PDF bytes as a Buffer.', 'timestamp');
  }
  if (!timestampUrl || !/^https?:\/\//.test(timestampUrl)) {
    throw new ValidationError('addTimestamp requires an http(s) TSA URL.', 'timestampUrl');
  }
  const forge = await loadForge();
  const { asn1 } = forge;
  const text = signedBuffer.toString('latin1');
  const contentsMatch = text.match(/\/Contents\s*<([0-9a-fA-F\s]+)>/);
  if (!contentsMatch) {
    throw new FeatureError('timestamp', 'No signature Contents found — sign the PDF first.');
  }
  const placeholderHexLength = contentsMatch[1].replace(/\s/g, '').length;
  const sigHex = contentsMatch[1].replace(/\s/g, '').replace(/(00)+$/, '');
  const sigDer = Buffer.from(sigHex, 'hex');

  const contentInfo = asn1.fromDer(forge.util.createBuffer(sigDer.toString('binary')));
  const signedData = contentInfo.value[1].value[0];
  const signerInfos = signedData.value[signedData.value.length - 1];
  const signerInfo = signerInfos.value[0];
  // SignerInfo ::= SEQ { version, issuerAndSerial, digestAlg,
  //   [0] authenticatedAttributes, encryptionAlg, signature, [1] unauthenticatedAttributes? }
  const signatureOctets = signerInfo.value.find(
    (el, i) => i > 3 && el.type === asn1.Type.OCTETSTRING,
  );
  if (!signatureOctets) {
    throw new FeatureError('timestamp', 'Could not locate the signature value to timestamp.');
  }
  const imprint = sha256Bytes(Buffer.from(signatureOctets.value, 'binary'));

  const req = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, String.fromCharCode(1)),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
        asn1.create(
          asn1.Class.UNIVERSAL,
          asn1.Type.OID,
          false,
          asn1.oidToDer('2.16.840.1.101.3.4.2.1').getBytes(),
        ),
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.NULL, false, ''),
      ]),
      asn1.create(
        asn1.Class.UNIVERSAL,
        asn1.Type.OCTETSTRING,
        false,
        Buffer.from(imprint).toString('binary'),
      ),
    ]),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.BOOLEAN, false, String.fromCharCode(0xff)),
  ]);

  let response;
  try {
    response = await fetch(timestampUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/timestamp-query' },
      body: Buffer.from(asn1.toDer(req).getBytes(), 'binary'),
      signal: AbortSignal.timeout(30000),
    });
  } catch (err) {
    throw new FeatureError('timestamp', `TSA request to ${timestampUrl} failed: ${err.message}`);
  }
  if (!response.ok) {
    throw new FeatureError('timestamp', `TSA request failed: HTTP ${response.status}`);
  }
  const respDer = Buffer.from(await response.arrayBuffer());
  const resp = asn1.fromDer(forge.util.createBuffer(respDer.toString('binary')));
  const status = resp.value[0]?.value?.[0]?.value?.charCodeAt(0);
  if (status !== 0 && status !== 1) {
    throw new FeatureError('timestamp', `TSA rejected the request (status ${status}).`);
  }
  const token = resp.value[1];
  if (!token) throw new FeatureError('timestamp', 'TSA response contained no timestamp token.');

  const unsignedAttr = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(
      asn1.Class.UNIVERSAL,
      asn1.Type.OID,
      false,
      asn1.oidToDer('1.2.840.113549.1.9.16.2.14').getBytes(),
    ),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SET, true, [token]),
  ]);
  signerInfo.value.push(
    asn1.create(asn1.Class.CONTEXT_SPECIFIC, 1, true, [unsignedAttr]),
  );

  const newDer = Buffer.from(asn1.toDer(contentInfo).getBytes(), 'binary');
  const newHex = newDer.toString('hex');
  if (newHex.length > placeholderHexLength) {
    throw new FeatureError(
      'timestamp',
      'Timestamp token does not fit the signature placeholder. Re-sign with ' +
        '{ timestampUrl } or a larger signatureLength.',
    );
  }
  const padded = newHex.padEnd(placeholderHexLength, '0');
  const start = contentsMatch.index + contentsMatch[0].indexOf('<') + 1;
  const rawHex = contentsMatch[1];
  // Replace only the hex digits, preserving the original layout/length.
  let i = 0;
  const replaced = rawHex.replace(/[0-9a-fA-F]/g, () => padded[i++]);
  return Buffer.concat([
    signedBuffer.subarray(0, start),
    Buffer.from(replaced, 'latin1'),
    signedBuffer.subarray(start + rawHex.length),
  ]);
}
