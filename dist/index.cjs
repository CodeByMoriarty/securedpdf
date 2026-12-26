"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.js
var index_exports = {};
__export(index_exports, {
  BuildError: () => BuildError,
  EncryptionError: () => EncryptionError,
  ExistingPDF: () => ExistingPDF,
  FeatureError: () => FeatureError,
  PDFBuilder: () => PDFBuilder,
  SecurePDF: () => SecurePDF,
  SecurePDFError: () => SecurePDFError,
  ValidationEngine: () => ValidationEngine,
  ValidationError: () => ValidationError,
  addTimestamp: () => addTimestamp,
  applyEncryption: () => applyEncryption,
  applyExpiration: () => applyExpiration,
  applyMetadata: () => applyMetadata,
  buildPermissionFlags: () => buildPermissionFlags,
  buildVerifyUrl: () => buildVerifyUrl,
  computeContentHash: () => computeContentHash,
  embedContentHash: () => embedContentHash,
  embedTracking: () => embedTracking,
  extractContentHash: () => extractContentHash,
  generateDocumentId: () => generateDocumentId,
  generateSelfSignedCertificate: () => generateSelfSignedCertificate,
  hmacSha256: () => hmacSha256,
  hmacSha256Multi: () => hmacSha256Multi,
  renderForensicWatermark: () => renderForensicWatermark,
  renderIntegritySeal: () => renderIntegritySeal,
  renderQRVerification: () => renderQRVerification,
  renderTrackingLayer: () => renderTrackingLayer,
  renderWatermark: () => renderWatermark,
  serializeMetadata: () => serializeMetadata,
  sha256: () => sha256,
  sha256Multi: () => sha256Multi,
  signPDFBuffer: () => signPDFBuffer,
  verifyContentHash: () => verifyContentHash,
  verifyPDF: () => verifyPDF,
  verifySignature: () => verifySignature
});
module.exports = __toCommonJS(index_exports);

// src/core/PDFBuilder.js
var import_pdfkit = __toESM(require("pdfkit"), 1);

// src/utils/errors.js
var SecurePDFError = class extends Error {
  constructor(message, code) {
    super(message);
    this.name = "SecurePDFError";
    this.code = code;
  }
};
var ValidationError = class extends SecurePDFError {
  constructor(message, field) {
    super(message, "VALIDATION_ERROR");
    this.name = "ValidationError";
    this.field = field;
  }
};
var EncryptionError = class extends SecurePDFError {
  constructor(message) {
    super(message, "ENCRYPTION_ERROR");
    this.name = "EncryptionError";
  }
};
var BuildError = class extends SecurePDFError {
  constructor(message) {
    super(message, "BUILD_ERROR");
    this.name = "BuildError";
  }
};
var FeatureError = class extends SecurePDFError {
  constructor(feature, message) {
    super(`[${feature}] ${message}`, "FEATURE_ERROR");
    this.name = "FeatureError";
    this.feature = feature;
  }
};

// src/utils/crypto.js
var K = [
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
];
var rotr = (x, n) => x >>> n | x << 32 - n;
function toBytes(data) {
  if (data instanceof Uint8Array) return data;
  return new TextEncoder().encode(String(data));
}
function sha256Bytes(data) {
  const bytes = toBytes(data);
  const bitLen = bytes.length * 8;
  const paddedLen = bytes.length + 9 + 63 >> 6 << 6;
  const msg = new Uint8Array(paddedLen);
  msg.set(bytes);
  msg[bytes.length] = 128;
  const view = new DataView(msg.buffer);
  view.setUint32(paddedLen - 4, bitLen >>> 0);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 4294967296));
  let h0 = 1779033703, h1 = 3144134277, h2 = 1013904242, h3 = 2773480762;
  let h4 = 1359893119, h5 = 2600822924, h6 = 528734635, h7 = 1541459225;
  const w = new Uint32Array(64);
  for (let block = 0; block < paddedLen; block += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(block + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ w[i - 15] >>> 3;
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ w[i - 2] >>> 10;
      w[i] = w[i - 16] + s0 + w[i - 7] + s1 >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = e & f ^ ~e & g;
      const t1 = h + S1 + ch + K[i] + w[i] >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = a & b ^ a & c ^ b & c;
      const t2 = S0 + maj >>> 0;
      h = g;
      g = f;
      f = e;
      e = d + t1 >>> 0;
      d = c;
      c = b;
      b = a;
      a = t1 + t2 >>> 0;
    }
    h0 = h0 + a >>> 0;
    h1 = h1 + b >>> 0;
    h2 = h2 + c >>> 0;
    h3 = h3 + d >>> 0;
    h4 = h4 + e >>> 0;
    h5 = h5 + f >>> 0;
    h6 = h6 + g >>> 0;
    h7 = h7 + h >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => ov.setUint32(i * 4, v));
  return out;
}
function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
function sha256(data) {
  return bytesToHex(sha256Bytes(data));
}
function concatBytes(chunks) {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}
function framedParts(parts, salt = "") {
  const chunks = [];
  if (salt) {
    const s = toBytes(salt);
    chunks.push(toBytes(`salt:${s.length}:`), s);
  }
  for (const part of parts) {
    const buf = toBytes(part);
    chunks.push(toBytes(`part:${buf.length}:`), buf);
  }
  return concatBytes(chunks);
}
function sha256Multi(parts, salt = "") {
  return sha256(framedParts(parts, salt));
}
function hmacSha256Bytes(key, data) {
  let keyBytes = toBytes(key);
  if (keyBytes.length > 64) keyBytes = sha256Bytes(keyBytes);
  const ipad = new Uint8Array(64);
  const opad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) {
    const k = i < keyBytes.length ? keyBytes[i] : 0;
    ipad[i] = k ^ 54;
    opad[i] = k ^ 92;
  }
  return sha256Bytes(concatBytes([opad, sha256Bytes(concatBytes([ipad, toBytes(data)]))]));
}
function hmacSha256(key, data) {
  return bytesToHex(hmacSha256Bytes(key, data));
}
function hmacSha256Multi(secret, parts, salt = "") {
  return hmacSha256(String(secret), framedParts(parts, salt));
}
function randomBytesCompat(bytes = 32) {
  const out = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(out);
  return out;
}
function secureRandom(bytes = 32) {
  return bytesToHex(randomBytesCompat(bytes));
}
function constantTimeCompare(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = toBytes(a);
  const bufB = toBytes(b);
  if (bufA.length !== bufB.length) return false;
  let diff = 0;
  for (let i = 0; i < bufA.length; i++) diff |= bufA[i] ^ bufB[i];
  return diff === 0;
}
function generateDocumentId() {
  const timestamp = Date.now().toString(36);
  const random = bytesToHex(randomBytesCompat(8));
  return `SPDOC-${timestamp}-${random}`.toUpperCase();
}

// src/features/encryption.js
function applyEncryption(docOptions, password, permissionFlags, ownerPassword) {
  docOptions.userPassword = password ?? "";
  docOptions.ownerPassword = ownerPassword || secureRandom(32);
  docOptions.pdfVersion = "1.7ext3";
  if (permissionFlags && Object.keys(permissionFlags).length > 0) {
    docOptions.permissions = { ...permissionFlags };
  }
  return docOptions;
}

// src/features/permissions.js
var DEFAULTS = {
  printing: "highResolution",
  modifying: true,
  copying: true,
  annotating: true,
  fillingForms: true,
  contentAccessibility: true,
  documentAssembly: true
};
function buildPermissionFlags(config = {}) {
  return {
    printing: config.printing ?? DEFAULTS.printing,
    modifying: config.modifying ?? DEFAULTS.modifying,
    copying: config.copying ?? DEFAULTS.copying,
    annotating: config.annotating ?? DEFAULTS.annotating,
    fillingForms: config.fillingForms ?? DEFAULTS.fillingForms,
    contentAccessibility: config.contentAccessibility ?? DEFAULTS.contentAccessibility,
    documentAssembly: config.documentAssembly ?? DEFAULTS.documentAssembly
  };
}

// src/features/metadata.js
function applyMetadata(doc, config = {}) {
  if (config.title) doc.info.Title = config.title;
  if (config.author) doc.info.Author = config.author;
  if (config.subject) doc.info.Subject = config.subject;
  if (config.creator) doc.info.Creator = config.creator;
  if (config.producer) doc.info.Producer = config.producer;
  if (config.keywords) {
    doc.info.Keywords = Array.isArray(config.keywords) ? config.keywords.join(", ") : config.keywords;
  }
  if (config.company) doc.info["Company"] = config.company;
  if (config.classification) doc.info["Classification"] = config.classification;
  doc.info.CreationDate = /* @__PURE__ */ new Date();
  doc.info.ModDate = /* @__PURE__ */ new Date();
  if (!config.producer) doc.info.Producer = "secure-pdf";
}
function serializeMetadata(config = {}) {
  const keys = Object.keys(config).sort();
  const normalized = {};
  for (const key of keys) {
    normalized[key] = Array.isArray(config[key]) ? config[key].join(",") : config[key];
  }
  return JSON.stringify(normalized);
}

// src/features/watermark.js
var WATERMARK_DEFAULTS = {
  fontSize: 60,
  color: "#cccccc",
  opacity: 0.15,
  angle: -45,
  font: "Helvetica"
};
function renderWatermark(doc, text, options = {}) {
  const config = { ...WATERMARK_DEFAULTS, ...options };
  const { width, height } = doc.page;
  doc.save();
  doc.opacity(config.opacity);
  doc.fontSize(config.fontSize);
  doc.font(config.font);
  doc.fillColor(config.color);
  const textWidth = doc.widthOfString(text);
  const textHeight = doc.currentLineHeight();
  const cx = width / 2;
  const cy = height / 2;
  doc.translate(cx, cy);
  doc.rotate(config.angle, { origin: [0, 0] });
  doc.text(text, -textWidth / 2, -textHeight / 2, { lineBreak: false });
  doc.restore();
}

// src/utils/date.js
function parseDate(input) {
  if (input instanceof Date) return input;
  const parsed = new Date(input);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed;
}
function isFutureDate(input) {
  const date = parseDate(input);
  return date !== null && date > /* @__PURE__ */ new Date();
}
function toISODate(input) {
  const date = parseDate(input);
  return date?.toISOString().split("T")[0] ?? null;
}

// src/features/expiration.js
function applyExpiration(doc, date, options = {}) {
  const isoDate = toISODate(date);
  if (!isoDate) return;
  if (options.embedScript !== false) {
    embedExpirationJS(doc, isoDate);
    doc.info["ExpirationDate"] = isoDate;
    doc.info["ExpirationHash"] = sha256(`expire:${isoDate}`);
  }
  renderExpirationNotice(doc, isoDate);
}
function embedExpirationJS(doc, isoDate) {
  const script = [
    `var expDate = new Date("${isoDate}T23:59:59Z");`,
    `if (new Date() > expDate) {`,
    `  app.alert("This document expired on ${isoDate}. It is no longer valid.", 1);`,
    `  this.closeDoc(true);`,
    `}`
  ].join("\n");
  try {
    const actionRef = doc.ref({
      Type: "Action",
      S: "JavaScript",
      JS: new String(script)
    });
    actionRef.end();
    const nameTreeRef = doc.ref({
      Names: [new String("SecurePDF_Expiry"), actionRef]
    });
    nameTreeRef.end();
    const existing = doc._root.data.Names;
    if (existing && existing.data && typeof existing.data === "object") {
      existing.data.JavaScript = nameTreeRef;
    } else {
      const namesRef = doc.ref({ JavaScript: nameTreeRef });
      namesRef.end();
      doc._root.data.Names = namesRef;
    }
  } catch {
  }
}
function renderExpirationNotice(doc, isoDate) {
  const { width, height } = doc.page;
  doc.save();
  doc.fontSize(9);
  doc.font("Helvetica-Bold");
  doc.fillColor("#cc0000");
  doc.text(
    `THIS DOCUMENT EXPIRES ON ${isoDate}. After this date it is no longer valid.`,
    40,
    height - 55,
    { width: width - 80, align: "center", lineBreak: true }
  );
  doc.restore();
}

// src/features/tracking.js
function embedTracking(doc, trackingId) {
  doc.info["TrackingID"] = trackingId;
  doc.info["SecurePDF-Track"] = trackingId;
}
function renderTrackingLayer(doc, trackingId) {
  const { width, height } = doc.page;
  doc.save();
  doc.opacity(0.015);
  doc.fontSize(6);
  doc.font("Helvetica");
  doc.fillColor("#aaaaaa");
  const stepX = 140;
  const stepY = 130;
  for (let y = 50; y < height - 40; y += stepY) {
    for (let x = 30; x < width - 30; x += stepX) {
      doc.text(`TRK:${trackingId}`, x, y, { lineBreak: false, continued: false });
    }
  }
  doc.restore();
  doc.save();
  doc.opacity(8e-3);
  doc.fontSize(3);
  doc.font("Helvetica");
  doc.fillColor("#ffffff");
  doc.text(`[TRACK:${trackingId}]`, 5, height - 8, {
    width: width - 10,
    align: "left",
    lineBreak: false
  });
  doc.restore();
}

// src/features/forensics.js
function renderForensicWatermark(doc, config = {}) {
  const { width, height } = doc.page;
  const userId = config.userId || "unknown";
  let now = "";
  if (config.timestamp === true) {
    now = (/* @__PURE__ */ new Date()).toISOString();
  } else if (config.timestamp) {
    const parsed = new Date(config.timestamp);
    now = Number.isNaN(parsed.getTime()) ? "" : parsed.toISOString();
  }
  const payload = `${userId}|${now}|${sha256(userId + now).slice(0, 12)}`;
  doc.save();
  doc.opacity(0.018);
  doc.fontSize(4);
  doc.font("Helvetica");
  doc.fillColor("#888888");
  const cols = Math.floor((width - 40) / 100);
  const rows = Math.floor((height - 60) / 80);
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      const x = 20 + c * 100 + r % 2 * 30;
      const y = 30 + r * 80;
      doc.text(payload, x, y, { lineBreak: false, continued: false });
    }
  }
  const markerText = `F:${userId}`;
  const corners = [
    [6, 6],
    [width - 60, 6],
    [6, height - 10],
    [width - 60, height - 10]
  ];
  doc.opacity(0.012);
  doc.fontSize(3);
  for (const [mx, my] of corners) {
    doc.text(markerText, mx, my, { lineBreak: false, continued: false });
  }
  doc.restore();
}

// src/features/qr-verification.js
var import_qrcode = __toESM(require("qrcode"), 1);
function buildVerifyUrl(baseUrl, { hash = "", documentId = "" } = {}) {
  const url = new URL(baseUrl);
  if (hash) url.searchParams.set("hash", hash);
  if (documentId) url.searchParams.set("doc", documentId);
  return url.toString();
}
async function renderQRVerification(doc, baseUrl, options = {}) {
  const docHash = doc.info["ContentHash"] || doc.info["TrackingID"] || "";
  const verifyUrl = buildVerifyUrl(baseUrl, {
    hash: docHash,
    documentId: options.documentId || ""
  });
  const size = options.size ?? 80;
  const { width, height } = doc.page;
  const x = options.x ?? width - size - 40;
  const y = options.y ?? height - size - 80;
  const qrBuffer = await import_qrcode.default.toBuffer(verifyUrl, {
    type: "png",
    width: size * 3,
    margin: 1,
    errorCorrectionLevel: "H"
  });
  doc.image(qrBuffer, x, y, { width: size, height: size });
  doc.save();
  doc.fontSize(6);
  doc.font("Helvetica");
  doc.fillColor("#666666");
  doc.text("Scan to verify authenticity", x - 5, y + size + 3, {
    width: size + 10,
    align: "center",
    lineBreak: true
  });
  doc.restore();
  return verifyUrl;
}

// src/features/tamper-detection.js
function normalizeOptions(saltOrOptions) {
  if (!saltOrOptions) return { salt: "", secret: null };
  if (typeof saltOrOptions === "string") return { salt: saltOrOptions, secret: null };
  return { salt: saltOrOptions.salt || "", secret: saltOrOptions.secret || null };
}
function computeContentHash(contentParts, saltOrOptions = "") {
  const { salt, secret } = normalizeOptions(saltOrOptions);
  return secret ? hmacSha256Multi(secret, contentParts, salt) : sha256Multi(contentParts, salt);
}
function embedContentHash(doc, hash) {
  doc.info["ContentHash"] = hash;
  doc.info["SecurePDF-Integrity"] = hash;
}
function renderIntegritySeal(doc, hash) {
  const { width } = doc.page;
  const shortHash = hash.slice(0, 16);
  doc.save();
  doc.fontSize(6);
  doc.font("Helvetica");
  doc.fillColor("#999999");
  doc.text(`Integrity: ${shortHash}...`, 40, 18, {
    width: width - 80,
    align: "right",
    lineBreak: false
  });
  doc.restore();
}
function verifyContentHash(expected, contentParts, saltOrOptions = "") {
  const actual = computeContentHash(contentParts, saltOrOptions);
  const match = constantTimeCompare(expected, actual);
  return {
    valid: match,
    expected,
    actual,
    message: match ? "Document integrity verified." : "Document has been tampered with."
  };
}
function extractContentHash(buffer) {
  if (!Buffer.isBuffer(buffer)) return null;
  const text = buffer.toString("latin1");
  if (text.includes("/Encrypt")) return null;
  const refMatch = text.match(/\/ContentHash\s+(\d+)\s+0\s+R/);
  if (!refMatch) return null;
  const objPattern = new RegExp(`\\n${refMatch[1]} 0 obj\\s*\\(([a-f0-9]{64})\\)`);
  const objMatch = text.match(objPattern);
  return objMatch ? objMatch[1] : null;
}
function verifyPDF(buffer, contentParts, saltOrOptions = "") {
  const embedded = extractContentHash(buffer);
  if (!embedded) {
    return {
      valid: false,
      expected: null,
      actual: computeContentHash(contentParts, saltOrOptions),
      message: "No readable ContentHash found in this PDF (missing, or the document is encrypted)."
    };
  }
  return verifyContentHash(embedded, contentParts, saltOrOptions);
}

// src/core/PDFBuilder.js
var PDFBuilder = class {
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
    const doc = new import_pdfkit.default(docOptions);
    const chunks = [];
    doc.on("data", (chunk) => {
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
      contentHash = computeContentHash(parts, this.#config.tamperOptions ?? "");
      embedContentHash(doc, contentHash);
    }
    this.#applyPageFeatures(doc, contentHash);
    if (this.#config.qrUrl) {
      const pageCount = doc.bufferedPageRange().count;
      doc.switchToPage(pageCount - 1);
      await this.#renderOverlay(
        doc,
        () => renderQRVerification(doc, this.#config.qrUrl, {
          ...this.#config.qrOptions,
          documentId: this.#config.documentId
        })
      );
    }
    return new Promise((resolve, reject) => {
      doc.on(
        "end",
        () => resolve({ buffer: onChunk ? null : Buffer.concat(chunks), contentHash })
      );
      doc.on("error", (err) => reject(new BuildError(`PDF generation failed: ${err.message}`)));
      doc.end();
    });
  }
  #imageHashes = /* @__PURE__ */ new Map();
  /** Read image files up front (Node only) so their bytes join the tamper hash. */
  async #preloadImageHashes() {
    const paths = this.#contentQueue.filter((i) => i.type === "image" && typeof i.data.source === "string").map((i) => i.data.source);
    if (paths.length === 0) return;
    try {
      const fs = await import("node:fs");
      for (const path of paths) {
        try {
          this.#imageHashes.set(path, fs.readFileSync(path));
        } catch {
        }
      }
    } catch {
    }
  }
  #prepareDocOptions() {
    const opts = {
      size: this.#config.pageSize || "A4",
      margins: this.#config.margins || { top: 50, bottom: 50, left: 50, right: 50 },
      bufferPages: true,
      autoFirstPage: true,
      info: {}
    };
    if (this.#config.password || this.#config.permissions) {
      const permFlags = this.#config.permissions ? buildPermissionFlags(this.#config.permissions) : {};
      applyEncryption(
        opts,
        this.#config.password ?? "",
        permFlags,
        this.#config.ownerPassword
      );
    }
    return opts;
  }
  #renderContent(doc) {
    const contentParts = [];
    for (const item of this.#contentQueue) {
      switch (item.type) {
        case "text":
          this.#renderText(doc, item.data, contentParts);
          break;
        case "page":
          doc.addPage(item.options || {});
          break;
        case "image":
          this.#renderImage(doc, item.data, contentParts);
          break;
        case "table":
          this.#renderTable(doc, item.data, contentParts);
          break;
        case "font":
          doc.registerFont(item.data.name, item.data.path);
          doc.font(item.data.name);
          break;
        case "moveDown":
          doc.moveDown(item.data || 1);
          break;
        case "heading":
          this.#renderHeading(doc, item.data, contentParts);
          break;
        case "list":
          this.#renderList(doc, item.data, contentParts);
          break;
        case "divider":
          this.#renderDivider(doc, item.data);
          break;
        case "link":
          this.#renderLink(doc, item.data, contentParts);
          break;
        case "bookmark":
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
    else if (options.bold && options.italic) doc.font("Helvetica-BoldOblique");
    else if (options.bold) doc.font("Helvetica-Bold");
    else if (options.italic) doc.font("Helvetica-Oblique");
    if (options.fontSize) doc.fontSize(options.fontSize);
    if (options.color) doc.fillColor(options.color);
    const pdfkitOpts = {};
    if (options.align) pdfkitOpts.align = options.align;
    if (options.width) pdfkitOpts.width = options.width;
    if (options.lineBreak !== void 0) pdfkitOpts.lineBreak = options.lineBreak;
    if (options.underline) pdfkitOpts.underline = true;
    if (options.link) pdfkitOpts.link = options.link;
    if (options.indent) pdfkitOpts.indent = options.indent;
    doc.text(text, pdfkitOpts);
    if (options.bold || options.italic || options.font) doc.font("Helvetica");
    if (options.fontSize) doc.fontSize(12);
    if (options.color) doc.fillColor("#000000");
    contentParts.push(text);
  }
  #outlineStack = [];
  #addBookmark(doc, title, level = 1) {
    const parent = level > 1 && this.#outlineStack[level - 2] ? this.#outlineStack[level - 2] : doc.outline;
    const item = parent.addItem(title);
    this.#outlineStack[level - 1] = item;
    this.#outlineStack.length = level;
  }
  #renderHeading(doc, data, contentParts) {
    const sizes = { 1: 22, 2: 17, 3: 14 };
    const level = Math.min(3, Math.max(1, data.level ?? 1));
    if (doc.y > doc.page.margins.top) doc.moveDown(0.6);
    doc.font("Helvetica-Bold").fontSize(data.options?.fontSize ?? sizes[level]);
    if (data.options?.color) doc.fillColor(data.options.color);
    doc.text(data.text);
    doc.font("Helvetica").fontSize(12).fillColor("#000000");
    doc.moveDown(0.4);
    if (data.options?.bookmark !== false) this.#addBookmark(doc, data.text, level);
    contentParts.push(data.text);
  }
  #renderList(doc, data, contentParts) {
    const { items, options = {} } = data;
    const indent = options.indent ?? 18;
    doc.fontSize(options.fontSize ?? 12);
    items.forEach((item, i) => {
      const marker = options.ordered ? `${i + 1}.` : options.marker ?? "\u2022";
      const y = doc.y;
      doc.text(marker, doc.page.margins.left, y, { width: indent, lineBreak: false });
      doc.text(String(item), doc.page.margins.left + indent, y, {
        width: doc.page.width - doc.page.margins.left - doc.page.margins.right - indent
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
    doc.strokeColor(options.color ?? "#cccccc").lineWidth(options.thickness ?? 0.7).moveTo(doc.page.margins.left, y).lineTo(doc.page.width - doc.page.margins.right, y).stroke();
    doc.restore();
    doc.y = y + 8;
    doc.x = doc.page.margins.left;
  }
  #renderLink(doc, data, contentParts) {
    doc.fillColor(data.options?.color ?? "#0066cc");
    doc.text(data.text, {
      link: data.url,
      underline: data.options?.underline !== false,
      fontSize: data.options?.fontSize
    });
    doc.fillColor("#000000");
    contentParts.push(`${data.text} ${data.url}`);
  }
  #renderImage(doc, data, contentParts) {
    const { source, options = {} } = data;
    if (Buffer.isBuffer(source)) {
      contentParts.push(Buffer.concat([Buffer.from("image:"), source]));
    } else {
      const bytes = this.#imageHashes.get(source);
      if (bytes) contentParts.push(Buffer.concat([Buffer.from("image:"), bytes]));
      else contentParts.push(`image-path:${source}`);
    }
    const imgOpts = {};
    if (options.width) imgOpts.width = options.width;
    if (options.height) imgOpts.height = options.height;
    if (options.fit) imgOpts.fit = options.fit;
    if (options.align) imgOpts.align = options.align;
    if (options.valign) imgOpts.valign = options.valign;
    if (options.x !== void 0 && options.y !== void 0) {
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
    const headerBg = options.headerBackground ?? "#eeeeee";
    const headerColor = options.headerColor ?? "#333333";
    const cellColor = options.cellColor ?? "#000000";
    const borderColor = options.borderColor ?? "#cccccc";
    const repeatHeader = options.repeatHeader !== false;
    const hasHeader = options.header !== false && rows.length > 1;
    const colCount = Math.max(...rows.map((r) => r.length));
    const tableWidth = doc.page.width - doc.page.margins.left - doc.page.margins.right;
    const widths = options.columnWidths?.length === colCount ? options.columnWidths : Array(colCount).fill(options.columnWidth ?? tableWidth / colCount);
    const totalWidth = widths.reduce((a, b) => a + b, 0);
    const startX = doc.page.margins.left;
    const bottomLimit = () => doc.page.height - doc.page.margins.bottom;
    let cursorY = doc.y + 5;
    const rowHeightFor = (row, isHeader) => {
      doc.font(isHeader ? "Helvetica-Bold" : "Helvetica").fontSize(fontSize);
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
        doc.font(isHeader ? "Helvetica-Bold" : "Helvetica").fontSize(fontSize);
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
    doc.font("Helvetica").fontSize(12).fillColor("#000000");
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
    margins.bottom = -1e4;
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
      margins.bottom = -1e4;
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
    const substitute = (template) => String(template).replaceAll("{page}", String(i + 1)).replaceAll("{total}", String(totalPages)).replaceAll("{documentId}", this.#config.documentId ?? "");
    if (this.#config.header) {
      const { text, options = {} } = this.#config.header;
      doc.font("Helvetica").fontSize(options.fontSize ?? 9).fillColor(options.color ?? "#666666");
      doc.text(substitute(text), doc.page.margins.left, 28, {
        width: doc.page.width - doc.page.margins.left - doc.page.margins.right,
        align: options.align ?? "center",
        lineBreak: false
      });
    }
    if (this.#config.footer || this.#config.pageNumbers) {
      const footerText = this.#config.footer ? substitute(this.#config.footer.text) : substitute(this.#config.pageNumbers.format ?? "Page {page} of {total}");
      const options = this.#config.footer?.options ?? this.#config.pageNumbers ?? {};
      doc.font("Helvetica").fontSize(options.fontSize ?? 9).fillColor(options.color ?? "#666666");
      doc.text(footerText, doc.page.margins.left, doc.page.height - 38, {
        width: doc.page.width - doc.page.margins.left - doc.page.margins.right,
        align: options.align ?? "center",
        lineBreak: false
      });
      if (this.#config.footer && this.#config.pageNumbers) {
        doc.text(
          substitute(this.#config.pageNumbers.format ?? "Page {page} of {total}"),
          doc.page.margins.left,
          doc.page.height - 38,
          {
            width: doc.page.width - doc.page.margins.left - doc.page.margins.right,
            align: "right",
            lineBreak: false
          }
        );
      }
    }
    doc.font("Helvetica").fontSize(12).fillColor("#000000");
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
      applyExpiration(doc, this.#config.expirationDate, { embedScript: i === 0 });
    }
  }
};

// src/core/ValidationEngine.js
var PRINTING_VALUES = /* @__PURE__ */ new Set(["highResolution", "lowResolution", true, false]);
var PERMISSION_KEYS = /* @__PURE__ */ new Set(["printing", "modifying", "copying", "annotating", "fillingForms", "contentAccessibility", "documentAssembly"]);
var METADATA_KEYS = /* @__PURE__ */ new Set(["title", "author", "subject", "keywords", "creator", "producer", "company", "classification"]);
var ValidationEngine = class _ValidationEngine {
  static text(value, options = {}) {
    if (typeof value !== "string" || value.length === 0) {
      throw new ValidationError("Text content must be a non-empty string.", "text");
    }
    if (options.fontSize !== void 0 && (typeof options.fontSize !== "number" || options.fontSize <= 0)) {
      throw new ValidationError("fontSize must be a positive number.", "fontSize");
    }
  }
  static password(value, field = "password") {
    if (typeof value !== "string" || value.length === 0) {
      throw new ValidationError("Password must be a non-empty string.", field);
    }
    if (value.length < 8) {
      throw new ValidationError("Password must be at least 8 characters.", field);
    }
  }
  static ownerPassword(value, userPassword) {
    if (value === void 0 || value === null) return;
    _ValidationEngine.password(value, "ownerPassword");
    if (userPassword && value === userPassword) {
      throw new ValidationError(
        "Owner password must differ from the user password, otherwise permissions cannot be enforced.",
        "ownerPassword"
      );
    }
  }
  static tamperOptions(value) {
    if (value === true || value === void 0) return;
    if (typeof value === "string") return;
    if (!value || typeof value !== "object") {
      throw new ValidationError(
        "tamperDetect expects true, a salt string, or { salt, secret }.",
        "tamperDetect"
      );
    }
    for (const key of Object.keys(value)) {
      if (key !== "salt" && key !== "secret") {
        throw new ValidationError(`Unknown tamperDetect option: "${key}".`, "tamperDetect");
      }
      if (typeof value[key] !== "string" || value[key].length === 0) {
        throw new ValidationError(`tamperDetect.${key} must be a non-empty string.`, "tamperDetect");
      }
    }
  }
  static permissions(config) {
    if (!config || typeof config !== "object") {
      throw new ValidationError("Permissions must be an object.", "permissions");
    }
    for (const key of Object.keys(config)) {
      if (!PERMISSION_KEYS.has(key)) {
        throw new ValidationError(`Unknown permission: "${key}".`, "permissions");
      }
    }
    if (config.printing !== void 0 && !PRINTING_VALUES.has(config.printing)) {
      throw new ValidationError(
        'printing must be "highResolution", "lowResolution", true, or false.',
        "permissions.printing"
      );
    }
    for (const key of ["modifying", "copying", "annotating", "fillingForms", "contentAccessibility", "documentAssembly"]) {
      if (config[key] !== void 0 && typeof config[key] !== "boolean") {
        throw new ValidationError(`${key} must be a boolean.`, `permissions.${key}`);
      }
    }
  }
  static metadata(config) {
    if (!config || typeof config !== "object") {
      throw new ValidationError("Metadata must be an object.", "metadata");
    }
    for (const key of Object.keys(config)) {
      if (!METADATA_KEYS.has(key)) {
        throw new ValidationError(`Unknown metadata field: "${key}".`, "metadata");
      }
    }
    if (config.keywords && !Array.isArray(config.keywords) && typeof config.keywords !== "string") {
      throw new ValidationError("keywords must be a string or string array.", "metadata.keywords");
    }
  }
  static expirationDate(value) {
    const date = parseDate(value);
    if (!date) {
      throw new ValidationError(`Invalid date: "${value}".`, "expire");
    }
    if (!isFutureDate(value)) {
      throw new ValidationError("Expiration date must be in the future.", "expire");
    }
  }
  static trackingId(value) {
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new ValidationError("Tracking ID must be a non-empty string.", "track");
    }
  }
  static url(value) {
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new ValidationError("URL must be a non-empty string.", "url");
    }
    let parsed;
    try {
      parsed = new URL(value);
    } catch {
      throw new ValidationError(`Invalid URL: "${value}".`, "url");
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new ValidationError("Verification URL must use http or https.", "url");
    }
  }
  static filePath(value) {
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new ValidationError("File path must be a non-empty string.", "filePath");
    }
  }
  static imageSource(value) {
    if (!value) {
      throw new ValidationError("Image source is required.", "image");
    }
    if (typeof value !== "string" && !Buffer.isBuffer(value)) {
      throw new ValidationError("Image source must be a file path or Buffer.", "image");
    }
  }
  static tableData(rows) {
    if (!Array.isArray(rows) || rows.length === 0) {
      throw new ValidationError("Table requires a non-empty array of rows.", "table");
    }
    for (const row of rows) {
      if (!Array.isArray(row)) {
        throw new ValidationError("Each table row must be an array.", "table");
      }
    }
  }
  static watermark(text) {
    if (typeof text !== "string" || text.trim().length === 0) {
      throw new ValidationError("Watermark text must be a non-empty string.", "watermark");
    }
  }
  static forensicConfig(config) {
    if (!config || typeof config !== "object") {
      throw new ValidationError("Forensic watermark config must be an object.", "forensicWatermark");
    }
    if (config.userId !== void 0 && typeof config.userId !== "string") {
      throw new ValidationError("forensicWatermark.userId must be a string.", "forensicWatermark");
    }
    if (config.timestamp !== void 0 && typeof config.timestamp !== "boolean" && Number.isNaN(new Date(config.timestamp).getTime())) {
      throw new ValidationError(
        "forensicWatermark.timestamp must be a boolean or a valid date.",
        "forensicWatermark"
      );
    }
  }
};

// src/features/signing.js
async function loadSigningStack() {
  try {
    const [{ plainAddPlaceholder }, { SignPdf }, { P12Signer }] = await Promise.all([
      import("@signpdf/placeholder-plain"),
      import("@signpdf/signpdf"),
      import("@signpdf/signer-p12")
    ]);
    return { plainAddPlaceholder, SignPdf, P12Signer };
  } catch {
    throw new FeatureError(
      "signing",
      "Digital signing requires optional peer dependencies. Install them with: npm install @signpdf/signpdf @signpdf/signer-p12 @signpdf/placeholder-plain node-forge"
    );
  }
}
async function loadForge() {
  try {
    const mod = await import("node-forge");
    return mod.default ?? mod;
  } catch {
    throw new FeatureError(
      "signing",
      "This feature requires the optional peer dependency node-forge. Install it with: npm install node-forge"
    );
  }
}
function validateSignOptions(options = {}) {
  if (!options || typeof options !== "object") {
    throw new ValidationError("sign() expects an options object.", "sign");
  }
  if (!options.p12) {
    throw new ValidationError(
      "sign() requires { p12 } \u2014 a PKCS#12 (.p12/.pfx) certificate as a Buffer or file path. Use generateSelfSignedCertificate() for testing.",
      "sign.p12"
    );
  }
  if (options.widgetRect !== void 0 && (!Array.isArray(options.widgetRect) || options.widgetRect.length !== 4)) {
    throw new ValidationError("sign.widgetRect must be [x1, y1, x2, y2].", "sign.widgetRect");
  }
}
async function signPDFBuffer(buffer, options = {}) {
  validateSignOptions(options);
  if (!Buffer.isBuffer(buffer) || buffer.subarray(0, 5).toString() !== "%PDF-") {
    throw new ValidationError("signPDFBuffer expects PDF bytes as a Buffer.", "sign");
  }
  const { plainAddPlaceholder, SignPdf, P12Signer } = await loadSigningStack();
  let withPlaceholder = plainAddPlaceholder({
    pdfBuffer: buffer,
    reason: options.reason || "Signed with secure-pdf",
    contactInfo: options.contactInfo || "",
    name: options.name || "",
    location: options.location || "",
    signingTime: options.signingTime || /* @__PURE__ */ new Date(),
    widgetRect: options.widgetRect || [50, 50, 250, 110],
    // Room for an RFC 3161 timestamp token when one is requested.
    signatureLength: options.signatureLength ?? (options.timestampUrl ? 2e4 : void 0),
    appName: "secure-pdf"
  });
  const originalText = buffer.toString("latin1");
  const encryptRef = originalText.match(/\/Encrypt\s+(\d+\s+0\s+R)/)?.[1];
  if (encryptRef) {
    const id = originalText.match(/\/ID\s*(\[[^\]]*\])/)?.[1];
    let text = withPlaceholder.toString("latin1");
    const trailerAt = text.lastIndexOf("trailer");
    const tail = text.slice(trailerAt).replace("/Prev", `/Encrypt ${encryptRef}
${id ? `/ID ${id}
` : ""}/Prev`);
    withPlaceholder = Buffer.from(text.slice(0, trailerAt) + tail, "latin1");
  }
  const signer = new P12Signer(options.p12, { passphrase: options.passphrase || "" });
  let signed = Buffer.from(await new SignPdf().sign(withPlaceholder, signer));
  if (options.timestampUrl) {
    signed = await addTimestamp(signed, options.timestampUrl);
  }
  return signed;
}
async function generateSelfSignedCertificate(options = {}) {
  const commonName = options.commonName;
  if (!commonName || typeof commonName !== "string") {
    throw new ValidationError(
      "generateSelfSignedCertificate requires { commonName }.",
      "certificate.commonName"
    );
  }
  const forge = await loadForge();
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = bytesToHex(randomBytesCompat(8));
  const now = /* @__PURE__ */ new Date();
  cert.validity.notBefore = now;
  cert.validity.notAfter = new Date(
    now.getTime() + (options.validityDays ?? 365) * 24 * 60 * 60 * 1e3
  );
  const attrs = [{ name: "commonName", value: commonName }];
  if (options.organization) attrs.push({ name: "organizationName", value: options.organization });
  if (options.country) attrs.push({ name: "countryName", value: options.country });
  if (options.email) attrs.push({ name: "emailAddress", value: options.email });
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    { name: "basicConstraints", cA: false },
    { name: "keyUsage", digitalSignature: true, nonRepudiation: true },
    { name: "extKeyUsage", codeSigning: true, emailProtection: true }
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  const p12Asn1 = forge.pkcs12.toPkcs12Asn1(keys.privateKey, cert, options.passphrase || "", {
    algorithm: "3des"
  });
  const p12 = Buffer.from(forge.asn1.toDer(p12Asn1).getBytes(), "binary");
  return { p12, certificatePem: forge.pki.certificateToPem(cert) };
}
function parsePdfLiteral(text, key) {
  const match = text.match(new RegExp(`/${key}\\s*\\(((?:\\\\.|[^\\\\()])*)\\)`));
  if (!match) return null;
  return match[1].replace(
    /\\([nrtbf()\\])/g,
    (_, c) => ({ n: "\n", r: "\r", t: "	", b: "\b", f: "\f" })[c] || c
  );
}
async function verifySignature(buffer) {
  if (!Buffer.isBuffer(buffer)) {
    throw new ValidationError("verifySignature expects PDF bytes as a Buffer.", "verifySignature");
  }
  const text = buffer.toString("latin1");
  const byteRangeMatch = text.match(
    /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g
  );
  if (!byteRangeMatch) {
    return {
      valid: false,
      signed: false,
      signatureCount: 0,
      signer: null,
      message: "No digital signature found in this PDF."
    };
  }
  const [a, b, c, d] = byteRangeMatch[0].match(/\d+/g).map(Number);
  const signedContent = Buffer.concat([buffer.subarray(a, a + b), buffer.subarray(c, c + d)]);
  const contentDigest = Buffer.from(sha256Bytes(signedContent));
  const contentsMatch = text.match(/\/Contents\s*<([0-9a-fA-F\s]+)>/);
  if (!contentsMatch) {
    return {
      valid: false,
      signed: true,
      signatureCount: byteRangeMatch.length,
      signer: null,
      message: "Signature dictionary found but its Contents are unreadable."
    };
  }
  const sigHex = contentsMatch[1].replace(/\s/g, "").replace(/(00)+$/, "");
  const sigDer = Buffer.from(sigHex, "hex");
  const forge = await loadForge();
  let p7;
  try {
    const asn1 = forge.asn1.fromDer(forge.util.createBuffer(sigDer.toString("binary")));
    p7 = forge.pkcs7.messageFromAsn1(asn1);
  } catch (err) {
    return {
      valid: false,
      signed: true,
      signatureCount: byteRangeMatch.length,
      signer: null,
      message: `Could not parse PKCS#7 signature: ${err.message}`
    };
  }
  const cert = p7.certificates?.[0] ?? null;
  const signer = cert?.subject?.attributes?.find((attr) => attr.name === "commonName")?.value ?? null;
  const attrs = p7.rawCapture?.authenticatedAttributes ?? [];
  let embeddedDigest = null;
  let signingTime = null;
  for (const attr of attrs) {
    const oid = forge.asn1.derToOid(attr.value[0].value);
    const value = attr.value[1].value[0];
    if (oid === "1.2.840.113549.1.9.4") {
      embeddedDigest = Buffer.from(value.value, "binary");
    } else if (oid === "1.2.840.113549.1.9.5") {
      signingTime = parseUtcTime(value.value);
    }
  }
  const digestMatches = embeddedDigest !== null && embeddedDigest.length === contentDigest.length && embeddedDigest.every((byte, i) => byte === contentDigest[i]);
  let signatureValid = false;
  if (cert && attrs.length > 0 && p7.rawCapture?.signature) {
    try {
      const attrsAsn1 = forge.asn1.create(
        forge.asn1.Class.UNIVERSAL,
        forge.asn1.Type.SET,
        true,
        attrs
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
    reason: parsePdfLiteral(text, "Reason"),
    location: parsePdfLiteral(text, "Location"),
    byteRange: [a, b, c, d],
    totalDocumentSigned: a === 0 && c + d === buffer.length,
    digestMatches,
    signatureValid,
    message: valid ? "Signature is valid and the document has not been altered since signing." : !digestMatches ? "Document content does not match the signed digest \u2014 it was altered after signing." : "Signature does not verify against the embedded certificate."
  };
}
function parseUtcTime(value) {
  const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(String(value));
  if (!m) return value;
  const [, yy, mo, dd, hh, mi, ss] = m;
  const year = Number(yy) < 50 ? 2e3 + Number(yy) : 1900 + Number(yy);
  return new Date(Date.UTC(year, mo - 1, dd, hh, mi, ss)).toISOString();
}
async function addTimestamp(signedBuffer, timestampUrl) {
  if (!Buffer.isBuffer(signedBuffer)) {
    throw new ValidationError("addTimestamp expects PDF bytes as a Buffer.", "timestamp");
  }
  if (!timestampUrl || !/^https?:\/\//.test(timestampUrl)) {
    throw new ValidationError("addTimestamp requires an http(s) TSA URL.", "timestampUrl");
  }
  const forge = await loadForge();
  const { asn1 } = forge;
  const text = signedBuffer.toString("latin1");
  const contentsMatch = text.match(/\/Contents\s*<([0-9a-fA-F\s]+)>/);
  if (!contentsMatch) {
    throw new FeatureError("timestamp", "No signature Contents found \u2014 sign the PDF first.");
  }
  const placeholderHexLength = contentsMatch[1].replace(/\s/g, "").length;
  const sigHex = contentsMatch[1].replace(/\s/g, "").replace(/(00)+$/, "");
  const sigDer = Buffer.from(sigHex, "hex");
  const contentInfo = asn1.fromDer(forge.util.createBuffer(sigDer.toString("binary")));
  const signedData = contentInfo.value[1].value[0];
  const signerInfos = signedData.value[signedData.value.length - 1];
  const signerInfo = signerInfos.value[0];
  const signatureOctets = signerInfo.value.find(
    (el, i2) => i2 > 3 && el.type === asn1.Type.OCTETSTRING
  );
  if (!signatureOctets) {
    throw new FeatureError("timestamp", "Could not locate the signature value to timestamp.");
  }
  const imprint = sha256Bytes(Buffer.from(signatureOctets.value, "binary"));
  const req = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, String.fromCharCode(1)),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
        asn1.create(
          asn1.Class.UNIVERSAL,
          asn1.Type.OID,
          false,
          asn1.oidToDer("2.16.840.1.101.3.4.2.1").getBytes()
        ),
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.NULL, false, "")
      ]),
      asn1.create(
        asn1.Class.UNIVERSAL,
        asn1.Type.OCTETSTRING,
        false,
        Buffer.from(imprint).toString("binary")
      )
    ]),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.BOOLEAN, false, String.fromCharCode(255))
  ]);
  let response;
  try {
    response = await fetch(timestampUrl, {
      method: "POST",
      headers: { "Content-Type": "application/timestamp-query" },
      body: Buffer.from(asn1.toDer(req).getBytes(), "binary"),
      signal: AbortSignal.timeout(3e4)
    });
  } catch (err) {
    throw new FeatureError("timestamp", `TSA request to ${timestampUrl} failed: ${err.message}`);
  }
  if (!response.ok) {
    throw new FeatureError("timestamp", `TSA request failed: HTTP ${response.status}`);
  }
  const respDer = Buffer.from(await response.arrayBuffer());
  const resp = asn1.fromDer(forge.util.createBuffer(respDer.toString("binary")));
  const status = resp.value[0]?.value?.[0]?.value?.charCodeAt(0);
  if (status !== 0 && status !== 1) {
    throw new FeatureError("timestamp", `TSA rejected the request (status ${status}).`);
  }
  const token = resp.value[1];
  if (!token) throw new FeatureError("timestamp", "TSA response contained no timestamp token.");
  const unsignedAttr = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(
      asn1.Class.UNIVERSAL,
      asn1.Type.OID,
      false,
      asn1.oidToDer("1.2.840.113549.1.9.16.2.14").getBytes()
    ),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SET, true, [token])
  ]);
  signerInfo.value.push(
    asn1.create(asn1.Class.CONTEXT_SPECIFIC, 1, true, [unsignedAttr])
  );
  const newDer = Buffer.from(asn1.toDer(contentInfo).getBytes(), "binary");
  const newHex = newDer.toString("hex");
  if (newHex.length > placeholderHexLength) {
    throw new FeatureError(
      "timestamp",
      "Timestamp token does not fit the signature placeholder. Re-sign with { timestampUrl } or a larger signatureLength."
    );
  }
  const padded = newHex.padEnd(placeholderHexLength, "0");
  const start = contentsMatch.index + contentsMatch[0].indexOf("<") + 1;
  const rawHex = contentsMatch[1];
  let i = 0;
  const replaced = rawHex.replace(/[0-9a-fA-F]/g, () => padded[i++]);
  return Buffer.concat([
    signedBuffer.subarray(0, start),
    Buffer.from(replaced, "latin1"),
    signedBuffer.subarray(start + rawHex.length)
  ]);
}

// src/core/SecurePDF.js
var SecurePDF = class _SecurePDF {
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
  #tamperOptions = "";
  #signOptions = null;
  #header = null;
  #footer = null;
  #pageNumbers = null;
  #imageWatermark = null;
  #attachments = [];
  #pageSize = "A4";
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
    this.#contentQueue.push({ type: "text", data: { text, options } });
    return this;
  }
  addPage(options = {}) {
    this.#contentQueue.push({ type: "page", options });
    return this;
  }
  addImage(source, options = {}) {
    ValidationEngine.imageSource(source);
    this.#contentQueue.push({ type: "image", data: { source, options } });
    return this;
  }
  addTable(rows, options = {}) {
    ValidationEngine.tableData(rows);
    this.#contentQueue.push({ type: "table", data: { rows, options } });
    return this;
  }
  setFont(name, fontPath) {
    this.#contentQueue.push({ type: "font", data: { name, path: fontPath } });
    return this;
  }
  moveDown(lines = 1) {
    this.#contentQueue.push({ type: "moveDown", data: lines });
    return this;
  }
  /** Heading (level 1-3); also adds a PDF bookmark unless { bookmark: false }. */
  addHeading(text, level = 1, options = {}) {
    ValidationEngine.text(text, {});
    this.#contentQueue.push({ type: "heading", data: { text, level, options } });
    return this;
  }
  /** Bulleted list, or numbered with { ordered: true }. */
  addList(items, options = {}) {
    if (!Array.isArray(items) || items.length === 0) {
      throw new FeatureError("list", "addList expects a non-empty array of items.");
    }
    this.#contentQueue.push({ type: "list", data: { items, options } });
    return this;
  }
  addDivider(options = {}) {
    this.#contentQueue.push({ type: "divider", data: options });
    return this;
  }
  addLink(text, url, options = {}) {
    ValidationEngine.url(url);
    this.#contentQueue.push({ type: "link", data: { text, url, options } });
    return this;
  }
  /** Bookmark/outline entry at the current position. */
  addBookmark(title, level = 1) {
    this.#contentQueue.push({ type: "bookmark", data: { title, level } });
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
    if (!name || typeof name !== "string") {
      throw new FeatureError("attachment", "attachFile(name, data) requires a file name.");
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
    this.#tamperOptions = enableOrOptions === true ? "" : enableOrOptions;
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
      signed: Boolean(this.#signOptions)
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
        "signing",
        "createStream() cannot sign: the signature covers the finished file. Use toBuffer() or save()."
      );
    }
    let controller;
    const stream = new ReadableStream({
      start(c) {
        controller = c;
      }
    });
    const builder = new PDFBuilder(this.#buildConfig(), this.#contentQueue);
    const done = this.#resolveAttachments().then(() => builder.build((chunk) => controller.enqueue(new Uint8Array(chunk)))).then(({ contentHash }) => {
      controller.close();
      return { contentHash, trackingId: this.#trackingId, documentId: this.#documentId };
    }).catch((err) => {
      controller.error(err);
      throw err;
    });
    return { stream, done };
  }
  async save(filePath) {
    ValidationEngine.filePath(filePath);
    const [fs, path] = await Promise.all([import("node:fs"), import("node:path")]);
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
      trackingId: result.trackingId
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
      throw new FeatureError("recipients", "generateForRecipients expects a non-empty array.");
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
    const copy = new _SecurePDF({
      documentId: generateDocumentId(),
      pageSize: this.#pageSize,
      margins: this.#margins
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
      if (typeof att.data === "string") {
        const fs = await import("node:fs");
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
      attachments: this.#attachments
    };
  }
};

// src/core/ExistingPDF.js
var ExistingPDF = class _ExistingPDF {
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
    if (typeof source === "string") {
      ValidationEngine.filePath(source);
      const fs = await import("node:fs");
      bytes = await fs.promises.readFile(source);
    } else if (Buffer.isBuffer(source) || source instanceof Uint8Array) {
      bytes = Buffer.from(source);
    } else {
      throw new ValidationError(
        "ExistingPDF.load expects a file path or Buffer.",
        "source"
      );
    }
    if (bytes.subarray(0, 5).toString() !== "%PDF-") {
      throw new ValidationError("Source does not look like a PDF file.", "source");
    }
    return new _ExistingPDF(bytes, options);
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
      if (typeof term !== "string" && !(term instanceof RegExp)) {
        throw new ValidationError("redact terms must be strings or RegExps.", "redact");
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
      return await import("@cantoo/pdf-lib");
    } catch {
      throw new FeatureError(
        "existing-pdf",
        "Protecting existing PDFs requires the optional peer dependency @cantoo/pdf-lib. Install it with: npm install @cantoo/pdf-lib"
      );
    }
  }
  async toBuffer() {
    const wantsEncryption = Boolean(this.#password || this.#permissions);
    const { PDFDocument: PDFDocument2, StandardFonts, degrees, rgb } = await this.#loadPdfLib();
    let doc;
    try {
      doc = await PDFDocument2.load(this.#sourceBytes, {
        password: this.#loadPassword,
        ignoreEncryption: false
      });
    } catch (err) {
      throw new FeatureError(
        "existing-pdf",
        `Could not load the source PDF (encrypted? pass { password } to ExistingPDF.load): ${err.message}`
      );
    }
    if (this.#scrub) {
      const fresh = await PDFDocument2.create();
      const copied = await fresh.copyPages(doc, doc.getPageIndices());
      for (const page of copied) fresh.addPage(page);
      doc = fresh;
      doc.setProducer("secure-pdf");
      const epoch = /* @__PURE__ */ new Date(0);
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
          color: hexToRgb(rgb, opts.color ?? "#cccccc"),
          opacity: opts.opacity ?? 0.15,
          rotate: degrees(opts.angle ?? -45)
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
              opacity: 0.015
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
        ...doc.getKeywords() ? doc.getKeywords().split(",").map((k) => k.trim()) : [],
        `TRK:${this.#trackingId}`
      ]);
    }
    if (this.#signOptions && this.#signOptions.visible !== false) {
      this.#drawSignatureAppearance(doc, pages[pages.length - 1], font, rgb);
    }
    if (wantsEncryption) {
      doc.encrypt({
        userPassword: this.#password ?? "",
        ownerPassword: this.#ownerPassword ?? secureRandom(32),
        permissions: this.#permissions ? buildPermissionFlags(this.#permissions) : void 0,
        algorithm: "AES-256"
      });
    }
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
      redactions: redactionCount
    };
  }
  async #applySanitize(doc) {
    const { PDFName } = await this.#loadPdfLib();
    const catalog = doc.catalog;
    for (const key of ["OpenAction", "AA", "Perms"]) {
      catalog.delete(PDFName.of(key));
    }
    const names = catalog.lookup(PDFName.of("Names"));
    if (names && typeof names.delete === "function") {
      names.delete(PDFName.of("JavaScript"));
      names.delete(PDFName.of("EmbeddedFiles"));
    }
    const acroForm = catalog.lookup(PDFName.of("AcroForm"));
    if (acroForm && typeof acroForm.delete === "function") {
      acroForm.delete(PDFName.of("XFA"));
    }
    if (this.#sanitize.annotations) {
      for (const page of doc.getPages()) page.node.delete(PDFName.of("Annots"));
    } else {
      for (const page of doc.getPages()) {
        const annots = page.node.lookup(PDFName.of("Annots"));
        if (!annots || typeof annots.asArray !== "function") continue;
        for (const ref of annots.asArray()) {
          const annot = doc.context.lookup(ref);
          if (annot && typeof annot.delete === "function") {
            annot.delete(PDFName.of("A"));
            annot.delete(PDFName.of("AA"));
          }
        }
      }
    }
  }
  async #applyRedactions(doc) {
    const { PDFName, PDFRawStream, decodePDFRawStream, rgb } = await this.#loadPdfLib();
    const { terms, areas } = this.#redactions;
    let removed = 0;
    const matches = (text) => terms.some((t) => t instanceof RegExp ? t.test(text) : text.includes(t));
    const scrubText = (text) => {
      let out = text;
      for (const t of terms) {
        if (t instanceof RegExp) {
          out = out.replace(
            new RegExp(t.source, t.flags.includes("g") ? t.flags : t.flags + "g"),
            (m) => " ".repeat(m.length)
          );
        } else if (t) {
          out = out.split(t).join(" ".repeat(t.length));
        }
      }
      return out;
    };
    for (const page of doc.getPages()) {
      const contents = page.node.get(PDFName.of("Contents"));
      const refs = [];
      const resolved = doc.context.lookup(contents);
      if (resolved && typeof resolved.asArray === "function") refs.push(...resolved.asArray());
      else if (contents) refs.push(contents);
      const newStreams = [];
      let changed = false;
      for (const ref of refs) {
        const stream = doc.context.lookup(ref);
        if (!(stream instanceof PDFRawStream)) {
          newStreams.push(ref);
          continue;
        }
        let text;
        try {
          text = Buffer.from(decodePDFRawStream(stream).decode()).toString("latin1");
        } catch {
          newStreams.push(ref);
          continue;
        }
        const original = text;
        text = text.replace(/\[(?:[^\[\]]|\((?:\\.|[^\\()])*\))*\]\s*TJ/g, (whole) => {
          const parts = [];
          const partRe = /<([0-9a-fA-F\s]+)>|\((?:\\.|[^\\()])*\)/g;
          let m;
          while ((m = partRe.exec(whole)) !== null) {
            if (m[1] !== void 0) {
              const clean = m[1].replace(/\s/g, "");
              parts.push(Buffer.from(clean.length % 2 ? clean + "0" : clean, "hex").toString("latin1"));
            } else {
              parts.push(m[0].slice(1, -1).replace(/\\([nrtbf()\\])/g, (_, c) => ({ n: "\n", r: "\r", t: "	", b: "\b", f: "\f" })[c] || c));
            }
          }
          const joined = parts.join("");
          if (!matches(joined)) return whole;
          removed += 1;
          return `[<${Buffer.from(scrubText(joined), "latin1").toString("hex")}> 0] TJ`;
        });
        text = text.replace(/\((?:\\.|[^\\()])*\)/g, (whole) => {
          const inner = whole.slice(1, -1).replace(/\\([nrtbf()\\])/g, (_, c) => ({ n: "\n", r: "\r", t: "	", b: "\b", f: "\f" })[c] || c);
          if (!matches(inner)) return whole;
          removed += 1;
          return `(${scrubText(inner).replace(/([()\\])/g, "\\$1")})`;
        });
        text = text.replace(/<([0-9a-fA-F\s]{4,})>/g, (whole, hex) => {
          const clean = hex.replace(/\s/g, "");
          if (clean.length % 2) return whole;
          const decoded = Buffer.from(clean, "hex").toString("latin1");
          if (!matches(decoded)) return whole;
          removed += 1;
          return `<${Buffer.from(scrubText(decoded), "latin1").toString("hex")}>`;
        });
        if (text !== original) {
          changed = true;
          newStreams.push(doc.context.register(doc.context.flateStream(Buffer.from(text, "latin1"))));
        } else {
          newStreams.push(ref);
        }
      }
      if (changed) {
        page.node.set(
          PDFName.of("Contents"),
          newStreams.length === 1 ? newStreams[0] : doc.context.obj(newStreams)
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
        color: rgb(0, 0, 0)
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
      opacity: 0.9
    });
    const lines = [
      `Signed by ${opts.name || "secure-pdf"}`,
      opts.reason || "Signed with secure-pdf",
      (/* @__PURE__ */ new Date()).toISOString().slice(0, 10)
    ];
    lines.forEach((line, i) => {
      page.drawText(line, {
        x: x1 + 8,
        y: y2 - 18 - i * 14,
        size: 9,
        font,
        color: rgb(0.1, 0.1, 0.1)
      });
    });
  }
  async save(filePath) {
    ValidationEngine.filePath(filePath);
    const [fs, path] = await Promise.all([import("node:fs"), import("node:path")]);
    const resolved = path.resolve(filePath);
    await fs.promises.mkdir(path.dirname(resolved), { recursive: true });
    const result = await this.toBuffer();
    await fs.promises.writeFile(resolved, result.buffer);
    return { ...result, buffer: void 0, path: resolved, size: result.buffer.length };
  }
};
function hexToRgb(rgb, hex) {
  const match = /^#?([0-9a-f]{6})$/i.exec(String(hex));
  if (!match) return rgb(0.8, 0.8, 0.8);
  const n = parseInt(match[1], 16);
  return rgb((n >> 16 & 255) / 255, (n >> 8 & 255) / 255, (n & 255) / 255);
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  BuildError,
  EncryptionError,
  ExistingPDF,
  FeatureError,
  PDFBuilder,
  SecurePDF,
  SecurePDFError,
  ValidationEngine,
  ValidationError,
  addTimestamp,
  applyEncryption,
  applyExpiration,
  applyMetadata,
  buildPermissionFlags,
  buildVerifyUrl,
  computeContentHash,
  embedContentHash,
  embedTracking,
  extractContentHash,
  generateDocumentId,
  generateSelfSignedCertificate,
  hmacSha256,
  hmacSha256Multi,
  renderForensicWatermark,
  renderIntegritySeal,
  renderQRVerification,
  renderTrackingLayer,
  renderWatermark,
  serializeMetadata,
  sha256,
  sha256Multi,
  signPDFBuffer,
  verifyContentHash,
  verifyPDF,
  verifySignature
});
