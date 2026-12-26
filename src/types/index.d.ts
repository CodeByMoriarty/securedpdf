// --- Errors ---

export declare class SecurePDFError extends Error {
  code: string;
  constructor(message: string, code: string);
}

export declare class ValidationError extends SecurePDFError {
  field: string;
  constructor(message: string, field: string);
}

export declare class EncryptionError extends SecurePDFError {
  constructor(message: string);
}

export declare class BuildError extends SecurePDFError {
  constructor(message: string);
}

export declare class FeatureError extends SecurePDFError {
  feature: string;
  constructor(feature: string, message: string);
}

// --- Options ---

export interface TextOptions {
  fontSize?: number;
  font?: string;
  bold?: boolean;
  italic?: boolean;
  underline?: boolean;
  color?: string;
  align?: 'left' | 'center' | 'right' | 'justify';
  width?: number;
  lineBreak?: boolean;
  link?: string;
  indent?: number;
}

export interface ImageOptions {
  x?: number;
  y?: number;
  width?: number;
  height?: number;
  fit?: [number, number];
  align?: 'left' | 'center' | 'right';
  valign?: 'top' | 'center' | 'bottom';
}

export interface TableOptions {
  fontSize?: number;
  columnWidth?: number;
  /** Per-column widths in points (v2.1) */
  columnWidths?: number[];
  /** Repeat the header row on each new page (default true, v2.1) */
  repeatHeader?: boolean;
  /** Treat the first row as a header (default true) */
  header?: boolean;
  headerBackground?: string;
  headerColor?: string;
  cellColor?: string;
  borderColor?: string;
}

export interface WatermarkOptions {
  fontSize?: number;
  color?: string;
  opacity?: number;
  angle?: number;
  font?: string;
}

export type PrintingPermission = 'highResolution' | 'lowResolution' | boolean;

export interface PermissionsConfig {
  printing?: PrintingPermission;
  modifying?: boolean;
  copying?: boolean;
  annotating?: boolean;
  fillingForms?: boolean;
  contentAccessibility?: boolean;
  documentAssembly?: boolean;
}

export interface MetadataConfig {
  title?: string;
  author?: string;
  subject?: string;
  keywords?: string | string[];
  creator?: string;
  producer?: string;
  company?: string;
  classification?: string;
}

export interface ForensicConfig {
  userId?: string;
  /** true = generation time; a Date/string/number is embedded as given */
  timestamp?: boolean | Date | string | number;
}

export interface EncryptOptions {
  /** Owner password controlling permission overrides (min 8 chars,
   *  must differ from the user password). Random when omitted. */
  ownerPassword?: string;
}

export interface TamperOptions {
  salt?: string;
  /** When set, the content hash is HMAC-SHA256 keyed with this secret */
  secret?: string;
}

export interface SignOptions {
  /** PKCS#12 (.p12/.pfx) certificate: Buffer, Uint8Array, or file path */
  p12: Buffer | Uint8Array | string;
  passphrase?: string;
  reason?: string;
  name?: string;
  location?: string;
  contactInfo?: string;
  /** Signature field rectangle [x1, y1, x2, y2] in PDF points */
  widgetRect?: [number, number, number, number];
  signingTime?: Date;
  /** ExistingPDF only: draw a visible signature box (default true) */
  visible?: boolean;
  /** RFC 3161 TSA URL for a trusted timestamp (v2.1) */
  timestampUrl?: string;
  /** Signature placeholder size in bytes (auto-enlarged with timestampUrl) */
  signatureLength?: number;
}

export interface HeaderFooterOptions {
  fontSize?: number;
  color?: string;
  align?: 'left' | 'center' | 'right';
}

export interface RedactArea {
  /** 0-based page index */
  page?: number;
  /** PDF points from the bottom-left of the page */
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface RecipientCopy extends BufferResult {
  recipient: string;
  trackingId: string;
}

export interface SignatureVerification {
  valid: boolean;
  signed: boolean;
  signatureCount: number;
  signer: string | null;
  signingTime?: string | null;
  reason?: string | null;
  location?: string | null;
  byteRange?: [number, number, number, number];
  totalDocumentSigned?: boolean;
  digestMatches?: boolean;
  signatureValid?: boolean;
  message: string;
}

export interface ExistingPDFResult {
  buffer: Buffer;
  documentId: string;
  trackingId: string | null;
  pageCount: number;
  signed: boolean;
  encrypted: boolean;
  redactions: number;
}

export interface StreamResult {
  /** Web ReadableStream (v2.1; was a Node PassThrough in 2.0) */
  stream: ReadableStream<Uint8Array>;
  done: Promise<{
    contentHash: string | null;
    trackingId: string | null;
    documentId: string;
  }>;
}

export interface QROptions {
  x?: number;
  y?: number;
  size?: number;
}

export interface SecurePDFOptions {
  documentId?: string;
  pageSize?: string;
  margins?: {
    top?: number;
    bottom?: number;
    left?: number;
    right?: number;
  };
}

export interface SaveResult {
  path: string;
  size: number;
  documentId: string;
  contentHash: string | null;
  trackingId: string | null;
}

export interface BufferResult {
  buffer: Buffer;
  contentHash: string | null;
  trackingId: string | null;
  documentId: string;
  signed: boolean;
}

export interface VerificationResult {
  valid: boolean;
  expected: string;
  actual: string;
  message: string;
}

// --- Main Class ---

export declare class SecurePDF {
  readonly documentId: string;

  constructor(options?: SecurePDFOptions);

  addText(text: string, options?: TextOptions): this;
  addHeading(text: string, level?: 1 | 2 | 3, options?: { bookmark?: boolean; fontSize?: number; color?: string }): this;
  addList(items: string[], options?: { ordered?: boolean; marker?: string; indent?: number; fontSize?: number }): this;
  addDivider(options?: { color?: string; thickness?: number }): this;
  addLink(text: string, url: string, options?: { color?: string; underline?: boolean; fontSize?: number }): this;
  addBookmark(title: string, level?: number): this;
  header(text: string, options?: HeaderFooterOptions): this;
  footer(text: string, options?: HeaderFooterOptions): this;
  pageNumbers(options?: HeaderFooterOptions & { format?: string }): this;
  imageWatermark(source: string | Buffer, options?: { opacity?: number; width?: number }): this;
  attachFile(name: string, data: Buffer | Uint8Array | string, options?: { type?: string; description?: string }): this;
  generateForRecipients(recipients: string[]): Promise<RecipientCopy[]>;
  addPage(options?: Record<string, unknown>): this;
  addImage(source: string | Buffer, options?: ImageOptions): this;
  addTable(rows: string[][], options?: TableOptions): this;
  setFont(name: string, fontPath: string): this;
  moveDown(lines?: number): this;

  encrypt(password: string, options?: EncryptOptions): this;
  permissions(config: PermissionsConfig, options?: EncryptOptions): this;
  metadata(config: MetadataConfig): this;
  watermark(text: string, options?: WatermarkOptions): this;
  expire(date: string | Date): this;
  track(id: string): this;
  forensicWatermark(config?: ForensicConfig): this;
  qrVerify(url: string, options?: QROptions): this;
  tamperDetect(enableOrOptions?: boolean | string | TamperOptions): this;
  sign(options: SignOptions): this;

  toBuffer(): Promise<BufferResult>;
  createStream(): StreamResult;
  save(filePath: string): Promise<SaveResult>;
}

// --- PDFBuilder ---

export declare class PDFBuilder {
  constructor(config: Record<string, unknown>, contentQueue: unknown[]);
  build(
    onChunk?: (chunk: Buffer) => void,
  ): Promise<{ buffer: Buffer | null; contentHash: string | null }>;
}

// --- ValidationEngine ---

export declare class ValidationEngine {
  static text(value: string, options?: TextOptions): void;
  static password(value: string, field?: string): void;
  static ownerPassword(value: string | undefined | null, userPassword?: string | null): void;
  static tamperOptions(value: boolean | string | TamperOptions): void;
  static permissions(config: PermissionsConfig): void;
  static metadata(config: MetadataConfig): void;
  static expirationDate(value: string | Date): void;
  static trackingId(value: string): void;
  static url(value: string): void;
  static filePath(value: string): void;
  static imageSource(value: string | Buffer): void;
  static tableData(rows: unknown[][]): void;
  static watermark(text: string): void;
  static forensicConfig(config: ForensicConfig): void;
}

// --- Feature Exports ---

export declare function applyEncryption(
  docOptions: Record<string, unknown>,
  password: string,
  permissionFlags?: Record<string, unknown>,
  ownerPassword?: string,
): Record<string, unknown>;

export declare function buildPermissionFlags(
  config?: PermissionsConfig,
): Record<string, unknown>;

export declare function renderWatermark(
  doc: unknown,
  text: string,
  options?: WatermarkOptions,
): void;

export declare function applyMetadata(doc: unknown, config?: MetadataConfig): void;
export declare function serializeMetadata(config?: MetadataConfig): string;

export declare function applyExpiration(
  doc: unknown,
  date: string | Date,
  options?: { embedScript?: boolean },
): void;

export declare function embedTracking(doc: unknown, trackingId: string): void;
export declare function renderTrackingLayer(doc: unknown, trackingId: string): void;

export declare function renderForensicWatermark(
  doc: unknown,
  config?: ForensicConfig,
): void;

export declare function renderQRVerification(
  doc: unknown,
  baseUrl: string,
  options?: QROptions & { documentId?: string },
): Promise<string>;
export declare function buildVerifyUrl(
  baseUrl: string,
  params?: { hash?: string; documentId?: string },
): string;

export declare function computeContentHash(
  contentParts: (string | Buffer)[],
  saltOrOptions?: string | TamperOptions,
): string;
export declare function embedContentHash(doc: unknown, hash: string): void;
export declare function renderIntegritySeal(doc: unknown, hash: string): void;
export declare function verifyContentHash(
  expected: string,
  contentParts: (string | Buffer)[],
  saltOrOptions?: string | TamperOptions,
): VerificationResult;
export declare function extractContentHash(buffer: Buffer): string | null;
export declare function verifyPDF(
  buffer: Buffer,
  contentParts: (string | Buffer)[],
  saltOrOptions?: string | TamperOptions,
): VerificationResult;

// --- Crypto Utilities ---

export declare function sha256(data: string): string;
export declare function sha256Multi(parts: (string | Buffer)[], salt?: string): string;
export declare function hmacSha256(key: string, data: string): string;
export declare function hmacSha256Multi(
  secret: string,
  parts: (string | Buffer)[],
  salt?: string,
): string;
export declare function generateDocumentId(): string;

// --- Existing PDF protection & signatures (v2.0) ---

export declare class ExistingPDF {
  readonly documentId: string;
  static load(
    source: string | Buffer | Uint8Array,
    options?: { password?: string; documentId?: string },
  ): Promise<ExistingPDF>;
  watermark(text: string, options?: WatermarkOptions): this;
  track(id: string): this;
  metadata(config: MetadataConfig): this;
  scrubMetadata(): this;
  encrypt(password: string, options?: EncryptOptions): this;
  permissions(config: PermissionsConfig, options?: EncryptOptions): this;
  sign(options: SignOptions): this;
  redact(terms?: (string | RegExp)[], options?: { areas?: RedactArea[] }): this;
  sanitize(options?: { annotations?: boolean }): this;
  toBuffer(): Promise<ExistingPDFResult>;
  save(
    filePath: string,
  ): Promise<Omit<ExistingPDFResult, 'buffer'> & { path: string; size: number }>;
}

export declare function signPDFBuffer(
  buffer: Buffer,
  options: SignOptions,
): Promise<Buffer>;

export declare function generateSelfSignedCertificate(options: {
  commonName: string;
  organization?: string;
  country?: string;
  email?: string;
  validityDays?: number;
  passphrase?: string;
}): Promise<{ p12: Buffer; certificatePem: string }>;

export declare function verifySignature(
  buffer: Buffer,
): Promise<SignatureVerification>;

/** Add an RFC 3161 timestamp token to a signed PDF (v2.1). */
export declare function addTimestamp(
  signedBuffer: Buffer,
  timestampUrl: string,
): Promise<Buffer>;
