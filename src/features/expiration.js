import { toISODate } from '../utils/date.js';
import { sha256 } from '../utils/crypto.js';

/**
 * Render the expiration notice on the current page and (once per
 * document) embed the expiry JavaScript + metadata.
 *
 * Pass { embedScript: false } for pages after the first: the script and
 * metadata only need embedding once, and re-embedding per page (the
 * v1.0.x behavior) piled up duplicate name trees.
 *
 * Note: PDF JavaScript only runs in some viewers (mainly Adobe
 * Acrobat). This is a deterrent, not enforcement — anyone can open an
 * expired document in a viewer that ignores the script.
 */
export function applyExpiration(doc, date, options = {}) {
  const isoDate = toISODate(date);
  if (!isoDate) return;

  if (options.embedScript !== false) {
    embedExpirationJS(doc, isoDate);
    doc.info['ExpirationDate'] = isoDate;
    doc.info['ExpirationHash'] = sha256(`expire:${isoDate}`);
  }
  renderExpirationNotice(doc, isoDate);
}

function embedExpirationJS(doc, isoDate) {
  const script = [
    `var expDate = new Date("${isoDate}T23:59:59Z");`,
    `if (new Date() > expDate) {`,
    `  app.alert("This document expired on ${isoDate}. It is no longer valid.", 1);`,
    `  this.closeDoc(true);`,
    `}`,
  ].join('\n');

  try {
    const actionRef = doc.ref({
      Type: 'Action',
      S: 'JavaScript',
      JS: new String(script),
    });
    actionRef.end();

    const nameTreeRef = doc.ref({
      Names: [new String('SecurePDF_Expiry'), actionRef],
    });
    nameTreeRef.end();

    // Merge into any existing Names dictionary instead of replacing it,
    // so other name trees (attachments, embedded files) survive.
    const existing = doc._root.data.Names;
    if (existing && existing.data && typeof existing.data === 'object') {
      existing.data.JavaScript = nameTreeRef;
    } else {
      const namesRef = doc.ref({ JavaScript: nameTreeRef });
      namesRef.end();
      doc._root.data.Names = namesRef;
    }
  } catch {
    // pdfkit internals may change; the visible notice serves as fallback
  }
}

function renderExpirationNotice(doc, isoDate) {
  const { width, height } = doc.page;

  doc.save();
  doc.fontSize(9);
  doc.font('Helvetica-Bold');
  doc.fillColor('#cc0000');
  doc.text(
    `THIS DOCUMENT EXPIRES ON ${isoDate}. After this date it is no longer valid.`,
    40,
    height - 55,
    { width: width - 80, align: 'center', lineBreak: true },
  );
  doc.restore();
}
