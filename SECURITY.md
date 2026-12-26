# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| 2.1.x | Yes |
| 2.0.x / 1.1.x | Not published to npm, use 2.1.x |
| 1.0.x | No |

Note: 1.0.x used RC4 40-bit encryption. 2.1.x uses AES-256
(V5/R5 for generated PDFs, V5/R6 for existing PDFs). Upgrading is
recommended.

## Reporting a Vulnerability

Please do not open a public GitHub issue for security problems.
Report them by email instead:

**Email:** [alacambradev@gmail.com](mailto:alacambradev@gmail.com)

Please include:

- A description of the problem
- Steps to reproduce it
- The impact you identified
- A suggested fix, if you have one

### Response Timeline

| Stage | Timeframe |
|---|---|
| Acknowledgement | Within 48 hours |
| Initial assessment | Within 5 business days |
| Patch / fix release | Within 30 days (critical: faster) |

You will be credited in the release notes unless you prefer to remain anonymous.

## Security Scope

This policy covers:

- The `securedpdf` npm package source code (`src/`, `bin/`, `dist/`)
- Cryptographic utilities (`src/utils/crypto.js`)
- Encryption (`src/features/encryption.js`, `ExistingPDF.encrypt()`)
- Signing and verification (`src/features/signing.js`)
- Tamper detection (`src/features/tamper-detection.js`)
- Redaction and sanitize (`ExistingPDF.redact()` / `ExistingPDF.sanitize()`)
- The CLI (`bin/secure-pdf.js`)

Out of scope:

- Bugs in dependencies (`pdfkit`, `qrcode`, and the optional peers `@cantoo/pdf-lib`, `@signpdf/*`, `node-forge`) — report those to their maintainers
- PDF readers that execute embedded PDF JavaScript
- The `examples/` and `tests/` directories
- The TSA or CA you choose to use with `timestampUrl` or your signing certificate

## Security Design Notes

- Encryption is AES-256: V5/R5 for generated PDFs (pdfkit), V5/R6 for existing PDFs (`@cantoo/pdf-lib`). User passwords must be at least 8 characters, and the owner password must differ from the user password. If no owner password is given, a random one is generated with WebCrypto `crypto.getRandomValues` and discarded. It is not derived from the user password.
- Permissions without a user password only work in viewers that enforce the restriction flags. Other tools can ignore them. Use a user password if the content must stay confidential.
- SHA-256 and HMAC-SHA256 are implemented in plain JavaScript, checked against Node's `crypto` and the standard test vectors, so the same code runs in Node and the browser. Tamper-detection hashes are length-prefixed, and `tamperDetect({ secret })` uses HMAC-SHA256 so an editor cannot recompute a matching hash. Hash comparisons are constant-time.
- Signatures are PKCS#7 detached and cover the whole document ByteRange. Signing and encryption can be combined (encrypt first, then sign). `verifySignature()` checks that the document was not changed after signing and that the signature matches the embedded certificate. It does not check whether the certificate chains to a trusted CA. Certificates from `generateSelfSignedCertificate()` give valid signatures with an untrusted issuer.
- Redaction removes matched terms from page content streams, including text split across kerned TJ fragments and hex strings. It cannot remove text drawn as vector outlines or inside images. Check the output before sharing it.
- Sanitize removes embedded JavaScript, OpenAction/additional actions, attachments, XFA, and metadata. It does not guarantee that a hostile PDF is safe to open.
- Expiration, tracking, and forensic watermarks are deterrents and tracing aids. Most viewers ignore the expiration script, and tracking/forensic IDs are in the text layer where they can be found and removed. They do not replace access control.
- The optional peer dependencies (`@cantoo/pdf-lib`, `@signpdf/*`, `node-forge`) are loaded only when signing or existing-PDF features are used. The core install is `pdfkit` and `qrcode`.
- CLI passwords can be set with the `SECURE_PDF_PASSWORD` and `SECURE_PDF_OWNER_PASSWORD` environment variables instead of command-line flags.

## Disclosure Policy

We follow [Coordinated Vulnerability Disclosure (CVD)](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html). Please give us a reasonable window to address the issue before public disclosure.
