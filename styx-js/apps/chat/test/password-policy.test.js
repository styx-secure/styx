import { describe, test, expect } from '@jest/globals';
import { readFileSync } from 'node:fs';
import { assertIdentityPassword } from '../../../src/storage/encrypted-key-store.js';
import { describeUnlockError } from '../src/lib/unlock-errors.js';

const screen = readFileSync(new URL('../src/components/UnlockScreen.jsx', import.meta.url), 'utf8');

describe('reference chat password policy wiring', () => {
  test('the screen validates through the same bounded SDK policy before unlock', () => {
    const submit = screen.slice(screen.indexOf('const submit ='), screen.indexOf('if (firstRun === null)'));
    expect(submit.indexOf('assertIdentityPassword(password')).toBeGreaterThan(-1);
    expect(submit.indexOf('assertIdentityPassword(password')).toBeLessThan(submit.indexOf('await onUnlock'));
    expect(screen).toContain('maxLength={2048}');
    expect(screen).not.toContain('minLength='); // browser lengths are UTF-16, not code points
  });

  test('short legacy passwords are not treated as new passwords', () => {
    expect(() => assertIdentityPassword('pw', { existing: true })).not.toThrow();
    expect(() => assertIdentityPassword('pw')).toThrow();
    expect(screen).toContain('existing: !firstRun');
  });

  test('safe coded errors do not display untrusted details', () => {
    const result = describeUnlockError({ code: 'IDENTITY_PASSWORD_POLICY', message: '<hostile>', details: 'secret' });
    expect(result.message).toContain('15');
    expect(result.message).toContain('1024');
    expect(result.message).not.toContain('hostile');
    expect(describeUnlockError({ code: 'IDENTITY_RECORD_INVALID' }).message).toContain('identità');
  });

  test('the screen discloses local plaintext and avoids irreversible history promises', () => {
    expect(screen).toContain('messaggi, rubrica e stato delle conversazioni non sono ancora cifrati');
    expect(screen).not.toContain('il passato resta illeggibile');
    expect(screen).toContain('parole scelte casualmente');
  });
});
