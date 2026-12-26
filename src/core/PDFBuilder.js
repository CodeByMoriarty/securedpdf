import PDFDocument from 'pdfkit';
import { BuildError } from '../utils/errors.js';
import { applyEncryption } from '../features/encryption.js';
import { buildPermissionFlags } from '../features/permissions.js';
import { applyMetadata, serializeMetadata } from '../features/metadata.js';
import { renderWatermark } from '../features/watermark.js';
import { applyExpiration } from '../features/expiration.js';
import { embedTracking, renderTrackingLayer } from '../features/tracking.js';
import { renderForensicWatermark } from '../features/forensics.js';
import { renderQRVerification } from '../features/qr-verification.js';
import {
  computeContentHash,
  embedContentHash,
  renderIntegritySeal,
} from '../features/tamper-detection.js';

export class PDFBuilder {
  #config;
  #contentQueue;

  constructor(config, contentQueue) {
    this.#config = config;
    this.#contentQueue = contentQueue;
  }

  /**
   * Build the PDF. With an onChunk callback, chunks are handed off as
   * they are produced (streaming) and no full buffer is retained;
   * without one, resolves with the complete buffer.
   */
  async build(onChunk) {
    await this.#preloadImageHashes();
    const docOptions = this.#prepareDocOptions();
    const doc = new PDFDocument(docOptions);
    const chunks = [];

    doc.on('data', (chunk) => {
      if (onChunk) onChunk(chunk);
      else chunks.push(chunk);
    });

    if (this.#config.metadata) {
      applyMetadata(doc, this.#config.metadata);
    }

    if (this.#config.trackingId) {
      embedTracking(doc, this.#config.trackingId);
    }

    for (const att of this.#config.attachments ?? []) {
      doc.file(att.data, { name: att.name, type: att.type, description: att.description });
    }

    let contentParts;
    try {
      contentParts = this.#renderContent(doc);
    } catch (err) {
      throw new BuildError(`PDF generation failed: ${err.message}`);
    }
    let contentHash = null;

    if (this.#config.tamperDetect) {
      const parts = [...contentParts];
      if (this.#config.metadata) {
        parts.push(`metadata:${serializeMetadata(this.#config.metadata)}`);
      }
      contentHash = computeContentHash(parts, this.#config.tamperOptions ?? '');
      embedContentHash(doc, contentHash);
    }

    this.#applyPageFeatures(doc, contentHash);

    if (this.#config.qrUrl) {
      const pageCount = doc.bufferedPageRange().count;
      doc.switchToPage(pageCount - 1);
      await this.#renderOverlay(doc, () =>
        renderQRVerification(doc, this.#config.qrUrl, {
          ...this.#config.qrOptions,
          documentId: this.#config.documentId,
        }),
      );
    }

    return new Promise((resolve, reject) => {
      doc.on('end', () =>
        resolve({ buffer: onChunk ? null : Buffer.concat(chunks), contentHash }),
      );
      doc.on('error', (err) => reject(new BuildError(`PDF generation failed: ${err.message}`)));
      doc.end();
    });
  }

  #imageHashes = new Map();

  /** Read image files up front (Node only) so their bytes join the tamper hash. */
  async #preloadImageHashes() {
    const paths = this.#contentQueue
      .filter((i) => i.type === 'image' && typeof i.data.source === 'string')
      .map((i) => i.data.source);
    if (paths.length === 0) return;
    try {
      const fs = await import('node:fs');
      for (const path of paths) {
        try { this.#imageHashes.set(path, fs.readFileSync(path)); } catch { /* hashed by path */ }
      }
    } catch { /* browser: image paths are hashed by name only */ }
  }

  #prepareDocOptions() {
    const opts = {
      size: this.#config.pageSize || 'A4',
      margins: this.#config.margins || { top: 50, bottom: 50, left: 50, right: 50 },
      bufferPages: true,
      autoFirstPage: true,
      info: {},
    };

    // Permissions only exist inside the encryption dictionary, so
    // permissions() without encrypt() still encrypts — with an empty
    // user password (document opens freely, restrictions apply).
    // Before v1.1 this combination silently did nothing.
    if (this.#config.password || this.#config.permissions) {
      const permFlags = this.#config.permissions
        ? buildPermissionFlags(this.#config.permissions)
        : {};
      applyEncryption(
        opts,
        this.#config.password ?? '',
        permFlags,
        this.#config.ownerPassword,
      );
    }

    return opts;
  }

  #renderContent(doc) {
    const contentParts = [];

    for (const item of this.#contentQueue) {
      switch (item.type) {
        case 'text':
          this.#renderText(doc, item.data, contentParts);
          break;
        case 'page':
          doc.addPage(item.options || {});
          break;
        case 'image':
          this.#renderImage(doc, item.data, contentParts);
          break;
        case 'table':
          this.#renderTable(doc, item.data, contentParts);
          break;
        case 'font':
          doc.registerFont(item.data.name, item.data.path);
          doc.font(item.data.name);
          break;
        case 'moveDown':
          doc.moveDown(item.data || 1);
          break;
        case 'heading':
          this.#renderHeading(doc, item.data, contentParts);
          break;
        case 'list':
          this.#renderList(doc, item.data, contentParts);
          break;
        case 'divider':
          this.#renderDivider(doc, item.data);
          break;
        case 'link':
          this.#renderLink(doc, item.data, contentParts);
          break;
        case 'bookmark':
          this.#addBookmark(doc, item.data.title, item.data.level ?? 1);
          contentParts.push(item.data.title);
          break;
      }
    }

    return contentParts;
  }

  #renderText(doc, data, contentParts) {
    const { text, options = {} } = data;

    if (options.font) doc.font(options.font);
    else if (options.bold && options.italic) doc.font('Helvetica-BoldOblique');
    else if (options.bold) doc.font('Helvetica-Bold');
    else if (options.italic) doc.font('Helvetica-Oblique');

    if (options.fontSize) doc.fontSize(options.fontSize);
    if (options.color) doc.fillColor(options.color);

    const pdfkitOpts = {};
    if (options.align) pdfkitOpts.align = options.align;
    if (options.width) pdfkitOpts.width = options.width;
    if (options.lineBreak !== undefined) pdfkitOpts.lineBreak = options.lineBreak;
    if (options.underline) pdfkitOpts.underline = true;
    if (options.link) pdfkitOpts.link = options.link;
    if (options.indent) pdfkitOpts.indent = options.indent;

    doc.text(text, pdfkitOpts);

    // Reset to default after styled text so styles do not leak into
    // the next addText() call.
    if (options.bold || options.italic || options.font) doc.font('Helvetica');
    if (options.fontSize) doc.fontSize(12);
    if (options.color) doc.fillColor('#000000');

    contentParts.push(text);
  }


  #outlineStack = [];

  #addBookmark(doc, title, level = 1) {
    const parent =
      level > 1 && this.#outlineStack[level - 2] ? this.#outlineStack[level - 2] : doc.outline;
    const item = parent.addItem(title);
    this.#outlineStack[level - 1] = item;
    this.#outlineStack.length = level;
  }

  #renderHeading(doc, data, contentParts) {
    const sizes = { 1: 22, 2: 17, 3: 14 };
    const level = Math.min(3, Math.max(1, data.level ?? 1));
    if (doc.y > doc.page.margins.top) doc.moveDown(0.6);
    doc.font('Helvetica-Bold').fontSize(data.options?.fontSize ?? sizes[level]);
    if (data.options?.color) doc.fillColor(data.options.color);
    doc.text(data.text);
    doc.font('Helvetica').fontSize(12).fillColor('#000000');
    doc.moveDown(0.4);
    if (data.options?.bookmark !== false) this.#addBookmark(doc, data.text, level);
    contentParts.push(data.text);
  }

  #renderList(doc, data, contentParts) {
    const { items, options = {} } = data;
    const indent = options.indent ?? 18;
    doc.fontSize(options.fontSize ?? 12);
    items.forEach((item, i) => {
      const marker = options.ordered ? `${i + 1}.` : (options.marker ?? '•');
      const y = doc.y;
      doc.text(marker, doc.page.margins.left, y, { width: indent, lineBreak: false });
      doc.text(String(item), doc.page.margins.left + indent, y, {
        width: doc.page.width - doc.page.margins.left - doc.page.margins.right - indent,
      });
      doc.x = doc.page.margins.left;
      contentParts.push(String(item));
    });
    doc.fontSize(12);
    doc.moveDown(0.4);
  }

  #renderDivider(doc, options = {}) {
    doc.moveDown(0.5);
    const y = doc.y;
    doc.save();
    doc
      .strokeColor(options.color ?? '#cccccc')
      .lineWidth(options.thickness ?? 0.7)
      .moveTo(doc.page.margins.left, y)
      .lineTo(doc.page.width - doc.page.margins.right, y)
      .stroke();
    doc.restore();
    doc.y = y + 8;
    doc.x = doc.page.margins.left;
  }

  #renderLink(doc, data, contentParts) {
    doc.fillColor(data.options?.color ?? '#0066cc');
    doc.text(data.text, {
      link: data.url,
      underline: data.options?.underline !== false,
      fontSize: data.options?.fontSize,
    });
    doc.fillColor('#000000');
    contentParts.push(`${data.text} ${data.url}`);
  }

  #renderImage(doc, data, contentParts) {
    const { source, options = {} } = data;

    // Cover images in the tamper hash (v1.0.x hashed text only).
    if (Buffer.isBuffer(source)) {
      contentParts.push(Buffer.concat([Buffer.from('image:'), source]));
    } else {
      const bytes = this.#imageHashes.get(source);
      if (bytes) contentParts.push(Buffer.concat([Buffer.from('image:'), bytes]));
      else contentParts.push(`image-path:${source}`);
    }
    const imgOpts = {};

    if (options.width) imgOpts.width = options.width;
    if (options.height) imgOpts.height = options.height;
    if (options.fit) imgOpts.fit = options.fit;
    if (options.align) imgOpts.align = options.align;
    if (options.valign) imgOpts.valign = options.valign;

    if (options.x !== undefined && options.y !== undefined) {
      doc.image(source, options.x, options.y, imgOpts);
    } else {
      doc.image(source, imgOpts);
    }
  }

  /**
   * Tables (v2.1): cell text wraps (row height grows to fit), the header
   * row repeats on every new page, and columnWidths (points) or
   * columnWidth (uniform) control column sizes.
   */
  #renderTable(doc, data, contentParts) {
    const { rows, options = {} } = data;
    if (!rows || rows.length === 0) return;

    const fontSize = options.fontSize ?? 10;
    const headerBg = options.headerBackground ?? '#eeeeee';
    const headerColor = options.headerColor ?? '#333333';
    const cellColor = options.cellColor ?? '#000000';
    const borderColor = options.borderColor ?? '#cccccc';
    const repeatHeader = options.repeatHeader !== false;
    const hasHeader = options.header !== false && rows.length > 1;
    const colCount = Math.max(...rows.map((r) => r.length));
    const tableWidth = doc.page.width - doc.page.margins.left - doc.page.margins.right;
    const widths =
      options.columnWidths?.length === colCount
        ? options.columnWidths
        : Array(colCount).fill(options.columnWidth ?? tableWidth / colCount);
    const totalWidth = widths.reduce((a, b) => a + b, 0);
    const startX = doc.page.margins.left;
    const bottomLimit = () => doc.page.height - doc.page.margins.bottom;
    let cursorY = doc.y + 5;

    const rowHeightFor = (row, isHeader) => {
      doc.font(isHeader ? 'Helvetica-Bold' : 'Helvetica').fontSize(fontSize);
      let max = fontSize + 10;
      row.forEach((cell, ci) => {
        const h = doc.heightOfString(String(cell), { width: widths[ci] - 10 });
        max = Math.max(max, h + 10);
      });
      return max;
    };

    const drawRow = (row, isHeader) => {
      const rowHeight = rowHeightFor(row, isHeader);
      if (isHeader) {
        doc.save();
        doc.rect(startX, cursorY, totalWidth, rowHeight).fillColor(headerBg).fill();
        doc.restore();
      }
      let cellX = startX;
      row.forEach((cell, ci) => {
        doc.fillColor(isHeader ? headerColor : cellColor);
        doc.font(isHeader ? 'Helvetica-Bold' : 'Helvetica').fontSize(fontSize);
        doc.text(String(cell), cellX + 5, cursorY + 5, { width: widths[ci] - 10 });
        cellX += widths[ci];
      });
      doc.save();
      doc.strokeColor(borderColor).lineWidth(0.5);
      doc.rect(startX, cursorY, totalWidth, rowHeight).stroke();
      let lineX = startX;
      for (let ci = 0; ci < colCount - 1; ci++) {
        lineX += widths[ci];
        doc.moveTo(lineX, cursorY).lineTo(lineX, cursorY + rowHeight).stroke();
      }
      doc.restore();
      cursorY += rowHeight;
    };

    rows.forEach((row, ri) => {
      const isHeader = hasHeader && ri === 0;
      row.forEach((cell) => contentParts.push(String(cell)));
      const needed = rowHeightFor(row, isHeader);
      if (cursorY + needed > bottomLimit() && ri > 0) {
        doc.addPage();
        cursorY = doc.page.margins.top;
        if (hasHeader && repeatHeader && !isHeader) drawRow(rows[0], true);
      }
      drawRow(row, isHeader);
    });

    doc.x = doc.page.margins.left;
    doc.y = cursorY + 10;
    doc.font('Helvetica').fontSize(12).fillColor('#000000');
  }

  /**
   * Render overlay content (watermarks, notices, QR) without letting
   * pdfkit's text flow add pages: overlay text near the bottom margin
   * used to spill onto a new blank page (a 1-page document came out
   * as 2-3 pages when tracking/forensic/expiration were enabled).
   */
  async #renderOverlay(doc, render) {
    const margins = doc.page.margins;
    const originalBottom = margins.bottom;
    margins.bottom = -10000;
    try {
      return await render();
    } finally {
      margins.bottom = originalBottom;
    }
  }

  #applyPageFeatures(doc, contentHash) {
    const { count } = doc.bufferedPageRange();

    for (let i = 0; i < count; i++) {
      doc.switchToPage(i);
      const margins = doc.page.margins;
      const originalBottom = margins.bottom;
      margins.bottom = -10000;
      try {
        this.#renderPageFeatures(doc, contentHash, i);
      } finally {
        margins.bottom = originalBottom;
      }
    }
  }

  #renderPageFeatures(doc, contentHash, pageIndex) {
    const i = pageIndex;

    if (this.#config.watermark) {
      renderWatermark(doc, this.#config.watermark.text, this.#config.watermark.options);
    }

    if (this.#config.imageWatermark) {
      const { source, options = {} } = this.#config.imageWatermark;
      const width = options.width ?? doc.page.width * 0.55;
      doc.save();
      doc.opacity(options.opacity ?? 0.12);
      doc.image(source, (doc.page.width - width) / 2, (doc.page.height - width) / 2, { width });
      doc.restore();
    }

    const totalPages = doc.bufferedPageRange().count;
    const substitute = (template) =>
      String(template)
        .replaceAll('{page}', String(i + 1))
        .replaceAll('{total}', String(totalPages))
        .replaceAll('{documentId}', this.#config.documentId ?? '');

    if (this.#config.header) {
      const { text, options = {} } = this.#config.header;
      doc.font('Helvetica').fontSize(options.fontSize ?? 9).fillColor(options.color ?? '#666666');
      doc.text(substitute(text), doc.page.margins.left, 28, {
        width: doc.page.width - doc.page.margins.left - doc.page.margins.right,
        align: options.align ?? 'center',
        lineBreak: false,
      });
    }

    if (this.#config.footer || this.#config.pageNumbers) {
      const footerText = this.#config.footer
        ? substitute(this.#config.footer.text)
        : substitute(this.#config.pageNumbers.format ?? 'Page {page} of {total}');
      const options = this.#config.footer?.options ?? this.#config.pageNumbers ?? {};
      doc.font('Helvetica').fontSize(options.fontSize ?? 9).fillColor(options.color ?? '#666666');
      doc.text(footerText, doc.page.margins.left, doc.page.height - 38, {
        width: doc.page.width - doc.page.margins.left - doc.page.margins.right,
        align: options.align ?? 'center',
        lineBreak: false,
      });
      if (this.#config.footer && this.#config.pageNumbers) {
        doc.text(
          substitute(this.#config.pageNumbers.format ?? 'Page {page} of {total}'),
          doc.page.margins.left,
          doc.page.height - 38,
          {
            width: doc.page.width - doc.page.margins.left - doc.page.margins.right,
            align: 'right',
            lineBreak: false,
          },
        );
      }
    }
    doc.font('Helvetica').fontSize(12).fillColor('#000000');

    if (this.#config.trackingId) {
      renderTrackingLayer(doc, this.#config.trackingId);
    }

    if (this.#config.forensic) {
      renderForensicWatermark(doc, this.#config.forensic);
    }

    if (this.#config.tamperDetect && contentHash && i === 0) {
      renderIntegritySeal(doc, contentHash);
    }

    if (this.#config.expirationDate) {
      // Script + metadata embed once; the notice renders per page.
      applyExpiration(doc, this.#config.expirationDate, { embedScript: i === 0 });
    }
  }
}
