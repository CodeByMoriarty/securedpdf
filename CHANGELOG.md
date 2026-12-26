# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.2] - 2026-12-26

- Updated README and package description.

## [1.0.1] - 2026-12-26

- Updated README and package description.
- Added `securedpdf` CLI alias.

## [1.0.0] - 2026-12-26

### Added
- Initial release of `securedpdf`.
- Secure PDF generation with AES-256 encryption, user and owner passwords, and granular permissions.
- Digital signatures (PKCS#7) with optional RFC 3161 timestamps, including sign + encrypt in one pass.
- Protection for existing PDFs: watermark, tracking, metadata scrubbing, encryption, and signing.
- True redaction and sanitize for existing PDFs.
- Visible and forensic watermarking, expiration notices, distribution tracing, QR verification, and tamper detection.
- Content features: headings with bookmarks, lists, dividers, links, header/footer, page numbers, wrapping tables, image watermarks, file attachments, and per-recipient copies.
- CLI: `securedpdf protect|sign|verify|scrub|redact|info`.
- ESM, CommonJS, and browser builds. TypeScript type definitions included.
