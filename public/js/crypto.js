/**
 * LockWa — Client-side encryption module (Web Crypto API)
 *
 * All encryption/decryption happens in the browser.
 * The server only ever sees ciphertext.
 *
 * Algorithm: AES-256-GCM
 * Key material: random 256-bit key encoded as base64 in the URL fragment
 *
 * Note: No PBKDF2/salt needed — the key is a full-entropy random 256-bit
 * value, not derived from a password.
 */

const LockwaCrypto = (() => {
  const ALGO = "AES-GCM";
  const KEY_LENGTH = 256;
  const IV_LENGTH = 12; // 96 bits recommended for GCM

  /**
   * Generate a random base64url-encoded key (32 bytes = 256 bits).
   */
  function generateKey() {
    const raw = crypto.getRandomValues(new Uint8Array(32));
    return _bufToBase64Url(raw);
  }

  /**
   * Encrypt plaintext with a base64url key.
   * Returns { ciphertext, iv, salt } all as base64 strings.
   */
  async function encrypt(plaintext, base64Key) {
    const keyBytes = _base64UrlToBuf(base64Key);
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: ALGO },
      false,
      ["encrypt"]
    );

    const encoded = new TextEncoder().encode(plaintext);
    const ciphertextBuf = await crypto.subtle.encrypt(
      { name: ALGO, iv },
      cryptoKey,
      encoded
    );

    return {
      ciphertext: _bufToBase64(new Uint8Array(ciphertextBuf)),
      iv: _bufToBase64(iv),
    };
  }

  /**
   * Decrypt ciphertext (base64) with iv (base64) using base64url key.
   * Returns the plaintext string.
   */
  async function decrypt(ciphertextB64, ivB64, base64Key) {
    const keyBytes = _base64UrlToBuf(base64Key);
    const iv = _base64ToBuf(ivB64);
    const ciphertext = _base64ToBuf(ciphertextB64);

    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: ALGO },
      false,
      ["decrypt"]
    );

    const decryptedBuf = await crypto.subtle.decrypt(
      { name: ALGO, iv },
      cryptoKey,
      ciphertext
    );

    return new TextDecoder().decode(decryptedBuf);
  }

  // -- Helpers ---------------------------------------------------------------

  function _bufToBase64(buf) {
    let binary = "";
    for (const byte of buf) {
      binary += String.fromCharCode(byte);
    }
    return btoa(binary);
  }

  function _base64ToBuf(b64) {
    const binary = atob(b64);
    const buf = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      buf[i] = binary.charCodeAt(i);
    }
    return buf;
  }

  function _bufToBase64Url(buf) {
    return _bufToBase64(buf)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  }

  function _base64UrlToBuf(b64url) {
    let b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4 !== 0) b64 += "=";
    return _base64ToBuf(b64);
  }

  return { generateKey, encrypt, decrypt };
})();
