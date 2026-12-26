import { PDFBuilder } from './PDFBuilder.js';
import { ValidationEngine } from './ValidationEngine.js';
import { generateDocumentId } from '../utils/crypto.js';
import { signPDFBuffer, validateSignOptions } from '../features/signing.js';
import { FeatureError } from '../utils/errors.js';

export class SecurePDF {
  #contentQueue = [];
  #password = null;
  #ownerPassword = null;
  #permissions = null;
  #metadata = null;
  #watermark = null;
  #expirationDate = null;
  #trackingId = null;
  #forensic = null;
  #qrUrl = null;
  #qrOptions = {};
  #tamperDetect = false;
  #tamperOptions = '';
  #signOptions = null;
  #header = null;
  #footer = null;
  #pageNumbers = null;
  #imageWatermark = null;
  #attachments = [];
  #pageSize = 'A4';
  #margins = { top: 50, bottom: 50, left: 50, right: 50 };
  #documentId;

  constructor(options = {}) {
    this.#documentId = options.documentId || generateDocumentId();
    if (options.pageSize) this.#pageSize = options.pageSize;
    if (options.margins) this.#margins = { ...this.#margins, ...options.margins };
  }

  get documentId() {
    return this.#documentId;
  }

  // --- Content ---

  addText(text, options = {}) {
    ValidationEngine.text(text, options);
    this.#contentQueue.push({ type: 'text', data: { text, options } });
    return this;
  }

  addPage(options = {}) {
    this.#contentQueue.push({ type: 'page', options });
    return this;
  }

  addImage(source, options = {}) {
    ValidationEngine.imageSource(source);
    this.#contentQueue.push({ type: 'image', data: { source, options } });
    return this;
  }

  addTable(rows, options = {}) {
    ValidationEngine.tableData(rows);
    this.#contentQueue.push({ type: 'table', data: { rows, options } });
    return this;
  }

  setFont(name, fontPath) {
    this.#contentQueue.push({ type: 'font', data: { name, path: fontPath } });
    return this;
  }

  moveDown(lines = 1) {
    this.#contentQueue.push({ type: 'moveDown', data: lines });
    return this;
  }

  /** Heading (level 1-3); also adds a PDF bookmark unless { bookmark: false }. */
  addHeading(text, level = 1, options = {}) {
    ValidationEngine.text(text, {});
    this.#contentQueue.push({ type: 'heading', data: { text, level, options } });
    return this;
  }

  /** Bulleted list, or numbered with { ordered: true }. */
  addList(items, options = {}) {
    if (!Array.isArray(items) || items.length === 0) {
      throw new FeatureError('list', 'addList expects a non-empty array of items.');
    }
    this.#contentQueue.push({ type: 'list', data: { items, options } });
    return this;
  }

  addDivider(options = {}) {
    this.#contentQueue.push({ type: 'divider', data: options });
    return this;
  }

  addLink(text, url, options = {}) {
    ValidationEngine.url(url);
    this.#contentQueue.push({ type: 'link', data: { text, url, options } });
    return this;
  }

  /** Bookmark/outline entry at the current position. */
  addBookmark(title, level = 1) {
    this.#contentQueue.push({ type: 'bookmark', data: { title, level } });
    return this;
  }

  /** Header on every page. Supports {page}, {total}, {documentId}. */
  header(text, options = {}) {
    this.#header = { text, options };
    return this;
  }

  /** Footer on every page. Supports {page}, {total}, {documentId}. */
  footer(text, options = {}) {
    this.#footer = { text, options };
    return this;
  }

  /** Page numbers, e.g. pageNumbers() or pageNumbers({ format: '{page} / {total}' }). */
  pageNumbers(options = {}) {
    this.#pageNumbers = options === true ? {} : options;
    return this;
  }

  /** Image watermark centered on every page (Buffer or path). */
  imageWatermark(source, options = {}) {
    ValidationEngine.imageSource(source);
    this.#imageWatermark = { source, options };
    return this;
  }

  /** Embed a file attachment (Buffer or, in Node, a file path read at build time). */
  attachFile(name, data, options = {}) {
    if (!name || typeof name !== 'string') {
      throw new FeatureError('attachment', 'attachFile(name, data) requires a file name.');
    }
    this.#attachments.push({ name, data, type: options.type, description: options.description });
    return this;
  }

  // --- Security ---

  /**
   * Password-protect the document (AES-256). Pass
   * { ownerPassword } to control permission overrides yourself;
   * otherwise a random owner password is generated and discarded.
   */
  encrypt(password, options = {}) {
    ValidationEngine.password(password);
    ValidationEngine.ownerPassword(options.ownerPassword, password);
    this.#password = password;
    if (options.ownerPassword) this.#ownerPassword = options.ownerPassword;
    return this;
  }

  /**
   * Restrict printing/copying/modifying/etc. Works with or without
   * encrypt(): without a user password the document still opens freely
   * and compliant viewers enforce the restrictions (owner-only
   * protection). Pass { ownerPassword } to be able to lift them later.
   */
  permissions(config, options = {}) {
    ValidationEngine.permissions(config);
    ValidationEngine.ownerPassword(options.ownerPassword, this.#password);
    this.#permissions = config;
    if (options.ownerPassword) this.#ownerPassword = options.ownerPassword;
    return this;
  }

  metadata(config) {
    ValidationEngine.metadata(config);
    this.#metadata = config;
    return this;
  }

  watermark(text, options = {}) {
    ValidationEngine.watermark(text);
    this.#watermark = { text, options };
    return this;
  }

  expire(date) {
    ValidationEngine.expirationDate(date);
    this.#expirationDate = date;
    return this;
  }

  track(id) {
    ValidationEngine.trackingId(id);
    this.#trackingId = id;
    return this;
  }

  forensicWatermark(config = {}) {
    ValidationEngine.forensicConfig(config);
    this.#forensic = config;
    return this;
  }

  qrVerify(url, options = {}) {
    ValidationEngine.url(url);
    this.#qrUrl = url;
    this.#qrOptions = options;
    return this;
  }

  /**
   * Embed a content hash for tamper detection. Accepts true, a salt
   * string, or { salt, secret }. With a secret the hash is
   * HMAC-SHA256, so an editor cannot recompute a matching hash.
   */
  tamperDetect(enableOrOptions = true) {
    ValidationEngine.tamperOptions(enableOrOptions);
    this.#tamperDetect = true;
    this.#tamperOptions = enableOrOptions === true ? '' : enableOrOptions;
    return this;
  }

  /**
   * Digitally sign the generated document with a PKCS#12 certificate:
   * sign({ p12, passphrase, reason, name, location, contactInfo,
   *        widgetRect })
   * Can be combined with encrypt()/permissions() (v2.1): the document
   * is encrypted first, then signed over the encrypted bytes.
   */
  sign(options) {
    validateSignOptions(options);
    this.#signOptions = options;
    return this;
  }

  // --- Output ---

  async toBuffer() {
    await this.#resolveAttachments();
    const builder = new PDFBuilder(this.#buildConfig(), this.#contentQueue);
    let { buffer, contentHash } = await builder.build();
    if (this.#signOptions) {
      buffer = await signPDFBuffer(buffer, this.#signOptions);
    }
    return {
      buffer,
      contentHash,
      trackingId: this.#trackingId,
      documentId: this.#documentId,
      signed: Boolean(this.#signOptions),
    };
  }

  /**
   * Stream the PDF as it is generated instead of buffering it whole.
   * Returns { stream, done }: stream is a web ReadableStream (v2.1;
   * was a Node PassThrough in 2.0) and done resolves to the same
   * metadata as toBuffer() (minus the buffer).
   */
  createStream() {
    if (this.#signOptions) {
      throw new FeatureError(
        'signing',
        'createStream() cannot sign: the signature covers the finished file. Use toBuffer() or save().',
      );
    }
    let controller;
    const stream = new ReadableStream({
      start(c) {
        controller = c;
      },
    });
    const builder = new PDFBuilder(this.#buildConfig(), this.#contentQueue);
    const done = this.#resolveAttachments()
      .then(() => builder.build((chunk) => controller.enqueue(new Uint8Array(chunk))))
      .then(({ contentHash }) => {
        controller.close();
        return { contentHash, trackingId: this.#trackingId, documentId: this.#documentId };
      })
      .catch((err) => {
        controller.error(err);
        throw err;
      });
    return { stream, done };
  }

  async save(filePath) {
    ValidationEngine.filePath(filePath);
    const [fs, path] = await Promise.all([import('node:fs'), import('node:path')]);
    const resolved = path.resolve(filePath);
    const dir = path.dirname(resolved);

    await fs.promises.mkdir(dir, { recursive: true });

    const result = await this.toBuffer();
    await fs.promises.writeFile(resolved, result.buffer);

    return {
      path: resolved,
      size: result.buffer.length,
      documentId: this.#documentId,
      contentHash: result.contentHash,
      trackingId: result.trackingId,
    };
  }

  /**
   * Generate one copy per recipient, each with its own tracking ID and
   * forensic watermark naming the recipient — if a copy leaks, you know
   * whose it was. Returns [{ recipient, buffer, trackingId, documentId,
   * contentHash }]. The base document's other settings (encryption,
   * watermark, signature, ...) apply to every copy.
   */
  async generateForRecipients(recipients) {
    if (!Array.isArray(recipients) || recipients.length === 0) {
      throw new FeatureError('recipients', 'generateForRecipients expects a non-empty array.');
    }
    const results = [];
    for (const recipient of recipients) {
      const copy = this.#clone();
      const trackingId = `RCPT-${generateDocumentId().slice(6)}`;
      copy.track(trackingId);
      copy.forensicWatermark({ userId: String(recipient), timestamp: true });
      const result = await copy.toBuffer();
      results.push({ recipient, trackingId, ...result });
    }
    return results;
  }

  #clone() {
    const copy = new SecurePDF({
      documentId: generateDocumentId(),
      pageSize: this.#pageSize,
      margins: this.#margins,
    });
    copy.#contentQueue = [...this.#contentQueue];
    copy.#password = this.#password;
    copy.#ownerPassword = this.#ownerPassword;
    copy.#permissions = this.#permissions;
    copy.#metadata = this.#metadata;
    copy.#watermark = this.#watermark;
    copy.#expirationDate = this.#expirationDate;
    copy.#qrUrl = this.#qrUrl;
    copy.#qrOptions = this.#qrOptions;
    copy.#tamperDetect = this.#tamperDetect;
    copy.#tamperOptions = this.#tamperOptions;
    copy.#signOptions = this.#signOptions;
    copy.#header = this.#header;
    copy.#footer = this.#footer;
    copy.#pageNumbers = this.#pageNumbers;
    copy.#imageWatermark = this.#imageWatermark;
    copy.#attachments = [...this.#attachments];
    return copy;
  }

  async #resolveAttachments() {
    for (const att of this.#attachments) {
      if (typeof att.data === 'string') {
        const fs = await import('node:fs');
        att.data = fs.readFileSync(att.data);
      }
    }
  }

  // --- Internal ---

  #buildConfig() {
    return {
      pageSize: this.#pageSize,
      margins: this.#margins,
      password: this.#password,
      ownerPassword: this.#ownerPassword,
      permissions: this.#permissions,
      metadata: this.#metadata,
      watermark: this.#watermark,
      expirationDate: this.#expirationDate,
      trackingId: this.#trackingId,
      forensic: this.#forensic,
      qrUrl: this.#qrUrl,
      qrOptions: this.#qrOptions,
      tamperDetect: this.#tamperDetect,
      tamperOptions: this.#tamperOptions,
      documentId: this.#documentId,
      header: this.#header,
      footer: this.#footer,
      pageNumbers: this.#pageNumbers,
      imageWatermark: this.#imageWatermark,
      attachments: this.#attachments,
    };
  }
}
