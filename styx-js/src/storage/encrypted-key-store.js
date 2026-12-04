// styx-js/src/storage/encrypted-key-store.js
// Password-protected identity storage: encrypts a secret at rest with a key
// derived from the user's password (PBKDF2-SHA256 → AES-GCM-256, via WebCrypto).
// Backend-agnostic: persists a JSON-serializable record through a KV backend.

import { bytesToBase64, base64ToBytes, randomBytes } from '../utils.js';

const RECORD_KEY = 'styx:identity';
const RECORD_VERSION = 1;
const PBKDF2_ITERATIONS = 210000; // OWASP 2023 guidance for PBKDF2-SHA256
const SALT_LENGTH = 16;
const IV_LENGTH = 12;

export const IDENTITY_PASSWORD_MIN = 15;
export const IDENTITY_PASSWORD_MAX = 1024;

function policyError() {
  return Object.assign(new Error('Password must contain 15–1024 Unicode characters'), {
    code: 'IDENTITY_PASSWORD_POLICY',
  });
}

/** Validate input without trimming or changing the password bytes. */
export function assertIdentityPassword(password, { existing = false } = {}) {
  // Bound UTF-16 before counting Unicode code points or encoding UTF-8.
  if (typeof password !== 'string' || password.length > IDENTITY_PASSWORD_MAX * 2) throw policyError();
  // Count scalar values and reject lone surrogates on every supported runtime,
  // including Node 18 where String.prototype.isWellFormed is unavailable.
  let length = 0;
  for (let index = 0; index < password.length; index += 1) {
    const unit = password.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      index += 1;
      const low = password.charCodeAt(index);
      if (!(low >= 0xdc00 && low <= 0xdfff)) throw policyError();
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw policyError();
    }
    length += 1;
  }
  if (length > IDENTITY_PASSWORD_MAX || (!existing && (length < IDENTITY_PASSWORD_MIN || !/\S/u.test(password)))) {
    throw policyError();
  }
}


/** Validate the bounded historical v1 record before decoding or KDF work. */
function readIdentityRecord(record) {
  const invalid = () => Object.assign(new Error('Invalid identity record'), { code: 'IDENTITY_RECORD_INVALID' });
  if (record === null || typeof record !== 'object' || Array.isArray(record)) throw invalid();
  const fields = ['v', 'iterations', 'salt', 'iv', 'ct'];
  const descriptors = Object.getOwnPropertyDescriptors(record);
  if (Reflect.ownKeys(descriptors).length !== fields.length
      || fields.some((field) => !descriptors[field] || !Object.hasOwn(descriptors[field], 'value'))) throw invalid();
  const snapshot = Object.fromEntries(fields.map((field) => [field, descriptors[field].value]));
  if (snapshot.v !== RECORD_VERSION || !Number.isSafeInteger(snapshot.iterations)
      || snapshot.iterations !== PBKDF2_ITERATIONS) throw invalid();
  const decode = (value, min, max) => {
    if (typeof value !== 'string' || value.length > Math.ceil(max / 3) * 4
        || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw invalid();
    const bytes = base64ToBytes(value);
    if (bytes.length < min || bytes.length > max || bytesToBase64(bytes) !== value) throw invalid();
    return bytes;
  };
  return {
    salt: decode(snapshot.salt, SALT_LENGTH, SALT_LENGTH),
    iv: decode(snapshot.iv, IV_LENGTH, IV_LENGTH),
    ciphertext: decode(snapshot.ct, 17, 1040),
    iterations: snapshot.iterations,
  };
}

/**
 * Encrypted, password-protected store for a single identity secret.
 */
export class EncryptedKeyStore {
  /**
   * @param {object} options
   * @param {{get: Function, set: Function, delete: Function}} options.backend
   *   Async KV backend. `get(key)` returns the stored value or null.
   */
  constructor({ backend }) {
    if (!backend) throw new Error('EncryptedKeyStore requires a backend');
    this._backend = backend;
  }

  /**
   * Whether an identity record already exists.
   * @returns {Promise<boolean>}
   */
  async hasIdentity() {
    const record = await this._backend.get(RECORD_KEY);
    return record != null;
  }

  /**
   * Encrypt and persist the secret under the given password.
   * @param {object} options
   * @param {string} options.password
   * @param {Uint8Array} options.secret
   * @throws {Error} if an identity already exists.
   */
  async initialize({ password, secret }) {
    assertIdentityPassword(password);
    if (!(secret instanceof Uint8Array) || secret.length < 1 || secret.length > 1024) {
      throw Object.assign(new Error('Identity secret must contain 1–1024 bytes'), { code: 'IDENTITY_SECRET_INVALID' });
    }
    if (await this.hasIdentity()) {
      throw new Error('Identity already initialized');
    }
    const record = await this._encryptRecord(password, secret);
    await this._backend.set(RECORD_KEY, record);
  }

  /**
   * Decrypt and return the stored secret.
   * @param {object} options
   * @param {string} options.password
   * @returns {Promise<Uint8Array>}
   * @throws {Error} if not initialized or the password is wrong.
   */
  async unlock({ password }) {
    const record = await this._backend.get(RECORD_KEY);
    if (record == null) throw new Error('Identity not initialized');
    return this._decryptRecord(password, record);
  }

  /**
   * Re-encrypt the stored secret under a new password.
   * @param {object} options
   * @param {string} options.oldPassword
   * @param {string} options.newPassword
   * @throws {Error} if not initialized or the old password is wrong.
   */
  async changePassword({ oldPassword, newPassword }) {
    assertIdentityPassword(newPassword);
    const secret = await this.unlock({ password: oldPassword });
    const record = await this._encryptRecord(newPassword, secret);
    await this._backend.set(RECORD_KEY, record);
  }

  /** @private */
  async _encryptRecord(password, secret) {
    const salt = randomBytes(SALT_LENGTH);
    const iv = randomBytes(IV_LENGTH);
    const key = await this._deriveKey(password, salt);
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, secret),
    );
    return {
      v: RECORD_VERSION,
      iterations: PBKDF2_ITERATIONS,
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      ct: bytesToBase64(ciphertext),
    };
  }

  /** @private */
  async _decryptRecord(password, record) {
    assertIdentityPassword(password, { existing: true });
    const { salt, iv, ciphertext, iterations } = readIdentityRecord(record);
    const key = await this._deriveKey(password, salt, iterations);
    let plaintext;
    try {
      plaintext = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv },
        key,
        ciphertext,
      );
    } catch {
      throw new Error('Invalid password');
    }
    return new Uint8Array(plaintext);
  }

  /** @private */
  async _deriveKey(password, salt, iterations = PBKDF2_ITERATIONS) {
    const baseKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(password),
      'PBKDF2',
      false,
      ['deriveKey'],
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  }
}
