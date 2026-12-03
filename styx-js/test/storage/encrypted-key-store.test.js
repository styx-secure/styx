// test/storage/encrypted-key-store.test.js
import { describe, test, expect, beforeEach, jest } from '@jest/globals';
import { EncryptedKeyStore, assertIdentityPassword } from '../../src/storage/encrypted-key-store.js';

/** Minimal in-memory KV backend for tests. */
function memoryBackend() {
  const map = new Map();
  return {
    async get(key) {
      return map.has(key) ? map.get(key) : null;
    },
    async set(key, value) {
      map.set(key, value);
    },
    async delete(key) {
      map.delete(key);
    },
  };
}

describe('EncryptedKeyStore', () => {
  let store;

  beforeEach(() => {
    store = new EncryptedKeyStore({ backend: memoryBackend() });
  });

  test('new passwords below fifteen code points are rejected without storage', async () => {
    await expect(store.initialize({ password: 'a'.repeat(14), secret: new Uint8Array([1]) }))
      .rejects.toMatchObject({ code: 'IDENTITY_PASSWORD_POLICY' });
    expect(await store.hasIdentity()).toBe(false);
  });

  test.each(['initialize', 'unlock legacy', 'changePassword'])(
    'supports %s without String.prototype.isWellFormed', async (operation) => {
      const secret = new Uint8Array([7]);
      const password = '😀'.repeat(15);
      if (operation !== 'initialize') {
        await store._backend.set('styx:identity', await store._encryptRecord('pw', secret));
      }
      const descriptor = Object.getOwnPropertyDescriptor(String.prototype, 'isWellFormed');
      delete String.prototype.isWellFormed;
      try {
        if (operation === 'initialize') {
          await store.initialize({ password, secret });
        } else if (operation === 'changePassword') {
          await store.changePassword({ oldPassword: 'pw', newPassword: password });
        }
        expect(await store.unlock({ password: operation === 'unlock legacy' ? 'pw' : password }))
          .toEqual(secret);
        for (const invalid of ['\ud800', '\udc00', 'a\ud800b', '\udc00\ud800']) {
          expect(() => assertIdentityPassword(invalid, { existing: true }))
            .toThrow(expect.objectContaining({ code: 'IDENTITY_PASSWORD_POLICY' }));
        }
      } finally {
        if (descriptor) Object.defineProperty(String.prototype, 'isWellFormed', descriptor);
      }
    },
  );

  test('untrusted iterations reject before WebCrypto derivation', async () => {
    await store.initialize({ password: 'a unique long passphrase', secret: new Uint8Array([1]) });
    const record = await store._backend.get('styx:identity');
    record.iterations = 1;
    await expect(store.unlock({ password: 'a unique long passphrase' }))
      .rejects.toMatchObject({ code: 'IDENTITY_RECORD_INVALID' });
  });

  test('initialize then unlock returns the same secret', async () => {
    const secret = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    await store.initialize({ password: 'correct horse battery staple', secret });

    const recovered = await store.unlock({ password: 'correct horse battery staple' });

    expect(recovered).toEqual(secret);
  });

  test('unlock with the wrong password throws Invalid password', async () => {
    await store.initialize({
      password: 'correct horse battery staple',
      secret: new Uint8Array([9, 9, 9]),
    });

    await expect(store.unlock({ password: 'wrong' })).rejects.toThrow(
      'Invalid password',
    );
  });

  test('unlock before initialize throws not initialized', async () => {
    await expect(store.unlock({ password: 'x' })).rejects.toThrow(
      'not initialized',
    );
  });

  test('hasIdentity reflects whether an identity exists', async () => {
    expect(await store.hasIdentity()).toBe(false);
    await store.initialize({
      password: 'fixture passphrase number one',
      secret: new Uint8Array([1]),
    });
    expect(await store.hasIdentity()).toBe(true);
  });

  test('initialize twice throws already initialized', async () => {
    await store.initialize({ password: 'fixture passphrase number one', secret: new Uint8Array([1]) });

    await expect(
      store.initialize({ password: 'fixture passphrase number one', secret: new Uint8Array([2]) }),
    ).rejects.toThrow('already initialized');
  });

  test('changePassword: old password stops working, new one unlocks', async () => {
    const secret = new Uint8Array([4, 2, 4, 2]);
    await store.initialize({ password: 'old-pw unique passphrase', secret });

    await store.changePassword({ oldPassword: 'old-pw unique passphrase', newPassword: 'new-pw unique passphrase' });

    await expect(store.unlock({ password: 'old-pw unique passphrase' })).rejects.toThrow(
      'Invalid password',
    );
    expect(await store.unlock({ password: 'new-pw unique passphrase' })).toEqual(secret);
  });

  test('changePassword with wrong old password throws', async () => {
    await store.initialize({ password: 'old-pw unique passphrase', secret: new Uint8Array([1]) });

    await expect(
      store.changePassword({ oldPassword: 'nope', newPassword: 'new-pw unique passphrase' }),
    ).rejects.toThrow('Invalid password');
  });

  test('secret bounds reject before derivation or persistence', async () => {
    const derive = jest.spyOn(store, '_deriveKey');
    for (const secret of [new Uint8Array(), new Uint8Array(1025), 'not bytes']) {
      await expect(store.initialize({ password: 'valid unique passphrase', secret }))
        .rejects.toMatchObject({ code: 'IDENTITY_SECRET_INVALID' });
    }
    expect(derive).not.toHaveBeenCalled();
    expect(await store.hasIdentity()).toBe(false);
  });

  test.each(['', ' '.repeat(15), 'a'.repeat(14), 'a'.repeat(1025), '😀'.repeat(1025), '\ud800'.repeat(15), null, 123])(
    'invalid new password %p is rejected without crypto or mutation', async (password) => {
      const derive = jest.spyOn(store, '_deriveKey');
      await expect(store.initialize({ password, secret: new Uint8Array([1]) }))
        .rejects.toMatchObject({ code: 'IDENTITY_PASSWORD_POLICY' });
      expect(derive).not.toHaveBeenCalled();
      expect(await store.hasIdentity()).toBe(false);
    },
  );

  test.each(['a'.repeat(15), '😀'.repeat(15), '😀'.repeat(1024), 'a'.repeat(1024), '  a passphrase with spaces  '])(
    'bounded Unicode password round-trips exactly', async (password) => {
      await store.initialize({ password, secret: new Uint8Array([42]) });
      expect(await store.unlock({ password })).toEqual(new Uint8Array([42]));
    },
  );

  test('an invalid replacement leaves the original record unchanged without decrypting', async () => {
    await store.initialize({ password: 'original valid passphrase', secret: new Uint8Array([1]) });
    const before = structuredClone(await store._backend.get('styx:identity'));
    const derive = jest.spyOn(store, '_deriveKey');
    await expect(store.changePassword({ oldPassword: 'original valid passphrase', newPassword: 'short' }))
      .rejects.toMatchObject({ code: 'IDENTITY_PASSWORD_POLICY' });
    expect(derive).not.toHaveBeenCalled();
    expect(await store._backend.get('styx:identity')).toEqual(before);
  });

  test('a real legacy short-password v1 record remains unlockable and can be rewrapped', async () => {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode('pw'), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 210000, hash: 'SHA-256' }, baseKey,
      { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new Uint8Array([7])));
    const b64 = (bytes) => Buffer.from(bytes).toString('base64');
    await store._backend.set('styx:identity', { v: 1, iterations: 210000, salt: b64(salt), iv: b64(iv), ct: b64(ct) });
    expect(await store.unlock({ password: 'pw' })).toEqual(new Uint8Array([7]));
    await store.changePassword({ oldPassword: 'pw', newPassword: 'new unique long passphrase' });
    expect(await store.unlock({ password: 'new unique long passphrase' })).toEqual(new Uint8Array([7]));
  });

  test('every unsupported stored KDF value fails before derivation', async () => {
    await store.initialize({ password: 'record bounds passphrase', secret: new Uint8Array([7]) });
    const good = structuredClone(await store._backend.get('styx:identity'));
    const derive = jest.spyOn(store, '_deriveKey');
    for (const iterations of [undefined, null, 0, 1, -1, 210000.5, '210000', 210001, 2 ** 32, Number.MAX_SAFE_INTEGER, Infinity, NaN]) {
      await store._backend.set('styx:identity', { ...good, iterations });
      await expect(store.unlock({ password: 'record bounds passphrase' }))
        .rejects.toMatchObject({ code: 'IDENTITY_RECORD_INVALID' });
    }
    expect(derive).not.toHaveBeenCalled();
  });

  test('malformed or oversized identity records fail before derivation', async () => {
    await store.initialize({ password: 'record bounds passphrase', secret: new Uint8Array([7]) });
    const good = structuredClone(await store._backend.get('styx:identity'));
    const derive = jest.spyOn(store, '_deriveKey');
    for (const delta of [{ v: 2 }, { v: '1' }, { salt: ' ' + good.salt }, { salt: '' }, { iv: '' }, { ct: '' }, { ct: 'A'.repeat(1392) }, { extra: 1 }]) {
      await store._backend.set('styx:identity', { ...good, ...delta });
      await expect(store.unlock({ password: 'record bounds passphrase' }))
        .rejects.toMatchObject({ code: 'IDENTITY_RECORD_INVALID' });
    }
    expect(derive).not.toHaveBeenCalled();
    // This remains only an unlock-input bound; do not impose new-password minima.
    expect(() => assertIdentityPassword('pw', { existing: true })).not.toThrow();
    expect(() => assertIdentityPassword('😀'.repeat(1025), { existing: true })).toThrow();
  });

  test('each initialize uses a fresh random salt and IV', async () => {
    // Encrypt the same secret+password twice in independent stores and
    // confirm the ciphertext records differ (salt/iv are random).
    const s1 = new EncryptedKeyStore({ backend: memoryBackend() });
    const s2 = new EncryptedKeyStore({ backend: memoryBackend() });
    const secret = new Uint8Array([7, 7, 7]);
    await s1.initialize({ password: 'same unique passphrase', secret });
    await s2.initialize({ password: 'same unique passphrase', secret });
    const r1 = await s1._backend.get('styx:identity');
    const r2 = await s2._backend.get('styx:identity');
    expect(r1.salt).not.toEqual(r2.salt);
    expect(r1.iv).not.toEqual(r2.iv);
    expect(r1.ct).not.toEqual(r2.ct);
  });
});
