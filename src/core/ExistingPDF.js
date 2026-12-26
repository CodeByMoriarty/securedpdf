import { ValidationEngine } from './ValidationEngine.js';
import { buildPermissionFlags } from '../features/permissions.js';
import { signPDFBuffer, validateSignOptions } from '../features/signing.js';
import { FeatureError, ValidationError } from '../utils/errors.js';
import { generateDocumentId, secureRandom } from '../utils/crypto.js';

/**
 * Protect a PDF that already exists: watermark, tracking layer,
 * metadata set/scrub, AES-256 encryption with permissions, and/or a
 * digital signature — the operations SecurePDF does at generation
 * time, applied to someone else's file.
 *
 *   const pdf = await ExistingPDF.load('report.pdf');
 *   const { buffer } = await pdf
 *     .watermark('CONFIDENTIAL')
 *     .encrypt('user-password', { ownerPassword: 'owner-password' })
 *     .permissions({ copying: false, printing: false })
 *     .toBuffer();
 *
 * Powered by the optional peer dependency @cantoo/pdf-lib (loaded
 * lazily):  npm install @cantoo/pdf-lib
 *
 * Signing + encryption CAN be combined (v2.1): the document is
 * encrypted first, then signed over the encrypted bytes.
 */
export class ExistingPDF {
  #sourceBytes;
  #loadPassword;
  #watermark = null;
  #trackingId = null;
  #metadata = null;
  #scrub = false;
  #password = null;
  #ownerPassword = null;
  #permissions = null;
  #signOptions = null;
  #redactions = null;
  #sanitize = null;
  #documentId;

  constructor(sourceBytes, options = {}) {
    this.#sourceBytes = sourceBytes;
    this.#loadPassword = options.password;
    this.#documentId = options.documentId || generateDocumentId();
  }

  /**
   * Load an existing PDF from a file path or Buffer. Pass
   * { password } when the source document is encrypted.
   */
  static async load(source, options = {}) {
    let bytes;
    if (typeof source === 'string') {
      ValidationEngine.filePath(source);
      const fs = await import('node:fs');
      bytes = await fs.promises.readFile(source);
    } else if (Buffer.isBuffer(source) || source instanceof Uint8Array) {
      bytes = Buffer.from(source);
    } else {
      throw new ValidationError(
        'ExistingPDF.load expects a file path or Buffer.',
        'source',
      );
    }
    if (bytes.subarray(0, 5).toString() !== '%PDF-') {
      throw new ValidationError('Source does not look like a PDF file.', 'source');
    }
    return new ExistingPDF(bytes, options);
  }

  get documentId() {
    return this.#documentId;
  }

  watermark(text, options = {}) {
    ValidationEngine.watermark(text);
    this.#watermark = { text, options };
    return this;
  }

  track(id) {
    ValidationEngine.trackingId(id);
    this.#trackingId = id;
    return this;
  }

  metadata(config) {
    ValidationEngine.metadata(config);
    this.#metadata = config;
    return this;
  }

  /** Clear title/author/subject/keywords/creator and reset dates. */
  scrubMetadata() {
    this.#scrub = true;
    return this;
  }

  encrypt(password, options = {}) {
    ValidationEngine.password(password);
    ValidationEngine.ownerPassword(options.ownerPassword, password);
    this.#password = password;
    if (options.ownerPassword) this.#ownerPassword = options.ownerPassword;
    return this;
  }

  permissions(config, options = {}) {
    ValidationEngine.permissions(config);
    ValidationEngine.ownerPassword(options.ownerPassword, this.#password);
    this.#permissions = config;
    if (options.ownerPassword) this.#ownerPassword = options.ownerPassword;
    return this;
  }

  /**
   * Digitally sign with a PKCS#12 certificate:
   * sign({ p12, passphrase, reason, name, location, contactInfo,
   *        widgetRect, visible })
   */
  sign(options) {
    validateSignOptions(options);
    this.#signOptions = options;
    return this;
  }

  /**
   * True redaction: remove the given terms from the page content
   * streams themselves (not just a black box on top — the text is
   * gone from the file), and optionally paint black boxes over areas.
   *
   *   .redact(['salary', /\b\d{3}-\d{2}-\d{4}\b/])
   *   .redact([], { areas: [{ page: 0, x: 50, y: 700, width: 200, height: 20 }] })
   *
   * Area coordinates are PDF points from the bottom-left of the page.
   * Note: text drawn as vector outlines or inside images cannot be
   * removed this way; check the result before distributing.
   */
  redact(terms = [], options = {}) {
    const list = Array.isArray(terms) ? terms : [terms];
    for (const term of list) {
      if (typeof term !== 'string' && !(term instanceof RegExp)) {
        throw new ValidationError('redact terms must be strings or RegExps.', 'redact');
      }
    }
    this.#redactions = { terms: list, areas: options.areas ?? [] };
    return this;
  }

  /**
   * Strip active/dangerous content before sharing: embedded JavaScript,
   * OpenAction/additional actions, file attachments, and metadata.
   * Pass { annotations: true } to also remove all annotations.
   */
  sanitize(options = {}) {
    this.#sanitize = options;
    this.#scrub = true;
    return this;
  }

  async #loadPdfLib() {
    try {
      return await import('@cantoo/pdf-lib');
    } catch {
      throw new FeatureError(
        'existing-pdf',
        'Protecting existing PDFs requires the optional peer dependency @cantoo/pdf-lib. ' +
          'Install it with: npm install @cantoo/pdf-lib',
      );
    }
  }

  async toBuffer() {
    const wantsEncryption = Boolean(this.#password || this.#permissions);

    const { PDFDocument, StandardFonts, degrees, rgb } = await this.#loadPdfLib();

    let doc;
    try {
      doc = await PDFDocument.load(this.#sourceBytes, {
        password: this.#loadPassword,
        ignoreEncryption: false,
      });
    } catch (err) {
      throw new FeatureError(
        'existing-pdf',
        `Could not load the source PDF (encrypted? pass { password } to ExistingPDF.load): ${err.message}`,
      );
    }

    if (this.#scrub) {
      // Rebuild into a fresh document: merely clearing the Info fields
      // leaves the old strings orphaned in the file bytes, readable by
      // anyone who opens it in a text editor. Copying the pages into a
      // new document drops the old metadata (and attachments/forms)
      // entirely.
      const fresh = await PDFDocument.create();
      const copied = await fresh.copyPages(doc, doc.getPageIndices());
      for (const page of copied) fresh.addPage(page);
      doc = fresh;
      doc.setProducer('secure-pdf');
      const epoch = new Date(0);
      doc.setCreationDate(epoch);
      doc.setModificationDate(epoch);
    }

    if (this.#sanitize) await this.#applySanitize(doc);
    let redactionCount = 0;
    if (this.#redactions) redactionCount = await this.#applyRedactions(doc);

    const pages = doc.getPages();
    const font = await doc.embedFont(StandardFonts.Helvetica);
    const boldFont = await doc.embedFont(StandardFonts.HelveticaBold);

    for (const page of pages) {
      const { width, height } = page.getSize();

      if (this.#watermark) {
        const opts = this.#watermark.options;
        const fontSize = opts.fontSize ?? 60;
        const textWidth = boldFont.widthOfTextAtSize(this.#watermark.text, fontSize);
        page.drawText(this.#watermark.text, {
          x: width / 2 - textWidth / 2,
          y: height / 2,
          size: fontSize,
          font: boldFont,
          color: hexToRgb(rgb, opts.color ?? '#cccccc'),
          opacity: opts.opacity ?? 0.15,
          rotate: degrees(opts.angle ?? -45),
        });
      }

      if (this.#trackingId) {
        for (let y = 50; y < height - 40; y += 130) {
          for (let x = 30; x < width - 30; x += 140) {
            page.drawText(`TRK:${this.#trackingId}`, {
              x,
              y,
              size: 6,
              font,
              color: rgb(0.67, 0.67, 0.67),
              opacity: 0.015,
            });
          }
        }
      }
    }

    if (this.#metadata) {
      const m = this.#metadata;
      if (m.title) doc.setTitle(m.title);
      if (m.author) doc.setAuthor(m.author);
      if (m.subject) doc.setSubject(m.subject);
      if (m.keywords) doc.setKeywords(Array.isArray(m.keywords) ? m.keywords : [m.keywords]);
      if (m.creator) doc.setCreator(m.creator);
      if (m.producer) doc.setProducer(m.producer);
    }

    if (this.#trackingId) {
      doc.setKeywords([
        ...(doc.getKeywords() ? doc.getKeywords().split(',').map((k) => k.trim()) : []),
        `TRK:${this.#trackingId}`,
      ]);
    }

    if (this.#signOptions && this.#signOptions.visible !== false) {
      this.#drawSignatureAppearance(doc, pages[pages.length - 1], font, rgb);
    }

    if (wantsEncryption) {
      doc.encrypt({
        userPassword: this.#password ?? '',
        ownerPassword: this.#ownerPassword ?? secureRandom(32),
        permissions: this.#permissions ? buildPermissionFlags(this.#permissions) : undefined,
        algorithm: 'AES-256',
      });
    }

    // Object streams would hide the xref the signature placeholder
    // step needs to parse, so always write a plain xref table.
    let buffer = Buffer.from(await doc.save({ useObjectStreams: false }));

    if (this.#signOptions) {
      buffer = await signPDFBuffer(buffer, this.#signOptions);
    }

    return {
      buffer,
      documentId: this.#documentId,
      trackingId: this.#trackingId,
      pageCount: pages.length,
      signed: Boolean(this.#signOptions),
      encrypted: wantsEncryption,
      redactions: redactionCount,
    };
  }


  async #applySanitize(doc) {
    const { PDFName } = await this.#loadPdfLib();
    const catalog = doc.catalog;
    for (const key of ['OpenAction', 'AA', 'Perms']) {
      catalog.delete(PDFName.of(key));
    }
    const names = catalog.lookup(PDFName.of('Names'));
    if (names && typeof names.delete === 'function') {
      names.delete(PDFName.of('JavaScript'));
      names.delete(PDFName.of('EmbeddedFiles'));
    }
    const acroForm = catalog.lookup(PDFName.of('AcroForm'));
    if (acroForm && typeof acroForm.delete === 'function') {
      acroForm.delete(PDFName.of('XFA'));
    }
    if (this.#sanitize.annotations) {
      for (const page of doc.getPages()) page.node.delete(PDFName.of('Annots'));
    } else {
      // Keep annotations, strip their JavaScript/additional actions.
      for (const page of doc.getPages()) {
        const annots = page.node.lookup(PDFName.of('Annots'));
        if (!annots || typeof annots.asArray !== 'function') continue;
        for (const ref of annots.asArray()) {
          const annot = doc.context.lookup(ref);
          if (annot && typeof annot.delete === 'function') {
            annot.delete(PDFName.of('A'));
            annot.delete(PDFName.of('AA'));
          }
        }
      }
    }
  }

  async #applyRedactions(doc) {
    const { PDFName, PDFRawStream, decodePDFRawStream, rgb } = await this.#loadPdfLib();
    const { terms, areas } = this.#redactions;
    let removed = 0;

    const matches = (text) =>
      terms.some((t) => (t instanceof RegExp ? t.test(text) : text.includes(t)));
    const scrubText = (text) => {
      let out = text;
      for (const t of terms) {
        if (t instanceof RegExp) {
          out = out.replace(new RegExp(t.source, t.flags.includes('g') ? t.flags : t.flags + 'g'),
            (m) => ' '.repeat(m.length));
        } else if (t) {
          out = out.split(t).join(' '.repeat(t.length));
        }
      }
      return out;
    };

    for (const page of doc.getPages()) {
      const contents = page.node.get(PDFName.of('Contents'));
      const refs = [];
      const resolved = doc.context.lookup(contents);
      if (resolved && typeof resolved.asArray === 'function') refs.push(...resolved.asArray());
      else if (contents) refs.push(contents);

      const newStreams = [];
      let changed = false;
      for (const ref of refs) {
        const stream = doc.context.lookup(ref);
        if (!(stream instanceof PDFRawStream)) { newStreams.push(ref); continue; }
        let text;
        try {
          text = Buffer.from(decodePDFRawStream(stream).decode()).toString('latin1');
        } catch {
          newStreams.push(ref);
          continue;
        }
        const original = text;
        // TJ arrays: text is often split into kerned fragments
        // ([<5468652073616c6172> -30 <79206973...>] TJ), so a term can
        // span fragments. Decode the joined text, scrub, and rewrite
        // as a single hex string (kerning is lost on redacted lines).
        text = text.replace(/\[(?:[^\[\]]|\((?:\\.|[^\\()])*\))*\]\s*TJ/g, (whole) => {
          const parts = [];
          const partRe = /<([0-9a-fA-F\s]+)>|\((?:\\.|[^\\()])*\)/g;
          let m;
          while ((m = partRe.exec(whole)) !== null) {
            if (m[1] !== undefined) {
              const clean = m[1].replace(/\s/g, '');
              parts.push(Buffer.from(clean.length % 2 ? clean + '0' : clean, 'hex').toString('latin1'));
            } else {
              parts.push(m[0].slice(1, -1).replace(/\\([nrtbf()\\])/g, (_, c) =>
                ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' })[c] || c));
            }
          }
          const joined = parts.join('');
          if (!matches(joined)) return whole;
          removed += 1;
          return `[<${Buffer.from(scrubText(joined), 'latin1').toString('hex')}> 0] TJ`;
        });
        // Literal strings: ( ... ) with escapes
        text = text.replace(/\((?:\\.|[^\\()])*\)/g, (whole) => {
          const inner = whole.slice(1, -1).replace(/\\([nrtbf()\\])/g, (_, c) =>
            ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' })[c] || c);
          if (!matches(inner)) return whole;
          removed += 1;
          return `(${scrubText(inner).replace(/([()\\])/g, '\\$1')})`;
        });
        // Hex strings: <...>
        text = text.replace(/<([0-9a-fA-F\s]{4,})>/g, (whole, hex) => {
          const clean = hex.replace(/\s/g, '');
          if (clean.length % 2) return whole;
          const decoded = Buffer.from(clean, 'hex').toString('latin1');
          if (!matches(decoded)) return whole;
          removed += 1;
          return `<${Buffer.from(scrubText(decoded), 'latin1').toString('hex')}>`;
        });
        if (text !== original) {
          changed = true;
          newStreams.push(doc.context.register(doc.context.flateStream(Buffer.from(text, 'latin1'))));
        } else {
          newStreams.push(ref);
        }
      }
      if (changed) {
        page.node.set(
          PDFName.of('Contents'),
          newStreams.length === 1 ? newStreams[0] : doc.context.obj(newStreams),
        );
      }
    }

    for (const area of areas) {
      const page = doc.getPage(area.page ?? 0);
      page.drawRectangle({
        x: area.x,
        y: area.y,
        width: area.width,
        height: area.height,
        color: rgb(0, 0, 0),
      });
      removed += 1;
    }
    return removed;
  }

  #drawSignatureAppearance(doc, page, font, rgb) {
    const opts = this.#signOptions;
    const [x1, y1, x2, y2] = opts.widgetRect || [50, 50, 250, 110];
    page.drawRectangle({
      x: x1,
      y: y1,
      width: x2 - x1,
      height: y2 - y1,
      borderColor: rgb(0.2, 0.4, 0.8),
      borderWidth: 1,
      color: rgb(0.95, 0.97, 1),
      opacity: 0.9,
    });
    const lines = [
      `Signed by ${opts.name || 'secure-pdf'}`,
      opts.reason || 'Signed with secure-pdf',
      new Date().toISOString().slice(0, 10),
    ];
    lines.forEach((line, i) => {
      page.drawText(line, {
        x: x1 + 8,
        y: y2 - 18 - i * 14,
        size: 9,
        font,
        color: rgb(0.1, 0.1, 0.1),
      });
    });
  }

  async save(filePath) {
    ValidationEngine.filePath(filePath);
    const [fs, path] = await Promise.all([import('node:fs'), import('node:path')]);
    const resolved = path.resolve(filePath);
    await fs.promises.mkdir(path.dirname(resolved), { recursive: true });
    const result = await this.toBuffer();
    await fs.promises.writeFile(resolved, result.buffer);
    return { ...result, buffer: undefined, path: resolved, size: result.buffer.length };
  }
}

function hexToRgb(rgb, hex) {
  const match = /^#?([0-9a-f]{6})$/i.exec(String(hex));
  if (!match) return rgb(0.8, 0.8, 0.8);
  const n = parseInt(match[1], 16);
  return rgb(((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255);
}
