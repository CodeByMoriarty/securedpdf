import QRCode from 'qrcode';

/**
 * Build the verification URL encoded in the QR code. Uses the URL API so
 * an existing query string in baseUrl is preserved (v1.0.x appended a
 * second '?'), and includes the document ID alongside the content hash.
 */
export function buildVerifyUrl(baseUrl, { hash = '', documentId = '' } = {}) {
  const url = new URL(baseUrl);
  if (hash) url.searchParams.set('hash', hash);
  if (documentId) url.searchParams.set('doc', documentId);
  return url.toString();
}

export async function renderQRVerification(doc, baseUrl, options = {}) {
  const docHash = doc.info['ContentHash'] || doc.info['TrackingID'] || '';
  const verifyUrl = buildVerifyUrl(baseUrl, {
    hash: docHash,
    documentId: options.documentId || '',
  });

  const size = options.size ?? 80;
  const { width, height } = doc.page;
  const x = options.x ?? width - size - 40;
  const y = options.y ?? height - size - 80;

  const qrBuffer = await QRCode.toBuffer(verifyUrl, {
    type: 'png',
    width: size * 3,
    margin: 1,
    errorCorrectionLevel: 'H',
  });

  doc.image(qrBuffer, x, y, { width: size, height: size });

  doc.save();
  doc.fontSize(6);
  doc.font('Helvetica');
  doc.fillColor('#666666');
  doc.text('Scan to verify authenticity', x - 5, y + size + 3, {
    width: size + 10,
    align: 'center',
    lineBreak: true,
  });
  doc.restore();

  return verifyUrl;
}
