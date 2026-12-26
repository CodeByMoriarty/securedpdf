import { secureRandom } from '../utils/crypto.js';

/**
 * Configure AES-256 (PDF 1.7 Extension Level 3, security handler V5/R5)
 * encryption on pdfkit document options.
 *
 * pdfkit selects the security handler from the `pdfVersion` string:
 * '1.7ext3' is the only value that produces AES-256. Passing the number
 * 1.7 (as v1.0.x did) silently fell back to RC4 40-bit (V1/R2).
 *
 * @param {object} docOptions pdfkit document options (mutated)
 * @param {string} password user password required to open the document;
 *   pass an empty string for owner-only protection (document opens
 *   freely, permissions are enforced by compliant viewers)
 * @param {object} [permissionFlags] flags from buildPermissionFlags()
 * @param {string} [ownerPassword] owner password controlling permission
 *   overrides; a random one is generated when omitted
 */
export function applyEncryption(docOptions, password, permissionFlags, ownerPassword) {
  docOptions.userPassword = password ?? '';
  docOptions.ownerPassword = ownerPassword || secureRandom(32);
  docOptions.pdfVersion = '1.7ext3';

  if (permissionFlags && Object.keys(permissionFlags).length > 0) {
    docOptions.permissions = { ...permissionFlags };
  }

  return docOptions;
}
