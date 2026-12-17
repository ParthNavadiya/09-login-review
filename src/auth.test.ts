import { createHash } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthError, AuthService } from './auth';
import { FakeDatabase } from './fake-db';
import samples from '../fixtures/users-sample.json';

const PASSWORD = 'correct horse battery staple';
const INVALID_CREDENTIALS = 'Invalid email or password';
const DUPLICATE_EMAIL = 'An account with this email already exists';
const SCRYPT_HASH = /^scrypt-v1\$[a-f0-9]{32}\$[a-f0-9]{64}$/;
const LEGACY_PASSWORD = 'old-secret';

describe('AuthService', () => {
  let db: FakeDatabase;
  let auth: AuthService;

  beforeEach(() => {
    db = new FakeDatabase();
    auth = new AuthService(db);
  });

  function seedLegacyUser(password = LEGACY_PASSWORD) {
    const { id, email } = samples[1];
    const row = { id, email, password_hash: createHash('sha256').update(password).digest('hex') };
    db.users.push(row);
    return row;
  }

  it('signs up a new user and returns only public fields', async () => {
    await expect(auth.signup('ana@example.com', PASSWORD))
      .resolves.toEqual({ id: 1, email: 'ana@example.com' });
  });

  it('stores salted scrypt hashes and gives identical passwords different salts', async () => {
    await auth.signup('ana@example.com', PASSWORD);
    await auth.signup('ben@example.com', PASSWORD);

    const [first, second] = db.users.map((user) => user.password_hash);
    expect(first).toMatch(SCRYPT_HASH);
    expect(second).toMatch(SCRYPT_HASH);
    expect(first.split('$')[1]).not.toBe(second.split('$')[1]);
  });

  it('rejects an invalid email', async () => {
    await expect(auth.signup('not-an-email', PASSWORD)).rejects.toBeInstanceOf(AuthError);
  });

  it('rejects short and oversized new passwords before querying the database', async () => {
    for (const password of ['x'.repeat(14), '🔑'.repeat(257)]) {
      await expect(auth.signup('ana@example.com', password)).rejects.toBeInstanceOf(AuthError);
    }
    expect(db.log).toHaveLength(0);
  });

  it('returns a single account for concurrent signups of the same email', async () => {
    const results = await Promise.allSettled([
      auth.signup('ana@example.com', PASSWORD),
      auth.signup('ANA@Example.com', PASSWORD),
    ]);

    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    expect(results).toContainEqual({ status: 'rejected', reason: new AuthError(DUPLICATE_EMAIL) });
    expect(db.users).toHaveLength(1);
  });

  it('preserves and binds an address with an apostrophe as data', async () => {
    const email = "o'neil@example.com";
    const user = await auth.signup(email, PASSWORD);
    await expect(auth.login(email, PASSWORD)).resolves.toEqual(user);
    const [insert, lookup] = db.log;
    expect(insert.sql).not.toContain(email);
    expect(insert.params[0]).toBe(email);
    expect(lookup.sql).toContain('lower($1)');
    expect(lookup.sql).not.toContain(email);
    expect(lookup.params).toEqual([email]);
  });

  it('uses the same login error for wrong passwords, unknown accounts, and malformed hashes', async () => {
    const { email } = await auth.signup('ana@example.com', PASSWORD);
    await expect(auth.login(email, 'wrong')).rejects.toThrow(INVALID_CREDENTIALS);
    await expect(auth.login('nobody@example.com', PASSWORD)).rejects.toThrow(INVALID_CREDENTIALS);
    db.users[0].password_hash = 'scrypt-v1$bad$bad';
    await expect(auth.login(email, PASSWORD)).rejects.toThrow(INVALID_CREDENTIALS);
  });

  it('accepts a legacy password and upgrades its hash without changing the stored email', async () => {
    const row = seedLegacyUser();
    const email = row.email.toLowerCase();
    const originalHash = row.password_hash;

    await expect(auth.login(email, LEGACY_PASSWORD)).resolves.toEqual({ id: row.id, email: row.email });
    expect(row.password_hash).toMatch(SCRYPT_HASH);
    expect(row.password_hash).not.toBe(originalHash);

    const upgradedHash = row.password_hash;
    await expect(auth.login(email, LEGACY_PASSWORD)).resolves.toEqual({ id: row.id, email: row.email });
    expect(row.password_hash).toBe(upgradedHash);
    await expect(auth.signup(email, PASSWORD)).rejects.toThrow(DUPLICATE_EMAIL);
  });

  it('leaves a legacy hash intact after a wrong password', async () => {
    const row = seedLegacyUser();
    const originalHash = row.password_hash;

    await expect(auth.login(row.email, 'wrong')).rejects.toThrow(INVALID_CREDENTIALS);
    expect(row.password_hash).toBe(originalHash);
    expect(db.log).toHaveLength(1);
  });

  it('rejects ambiguous legacy identities before any password upgrade', async () => {
    const row = seedLegacyUser();
    db.users.push({ ...row, id: 999, email: row.email.toLowerCase() });

    await expect(auth.login(row.email, LEGACY_PASSWORD)).rejects.toThrow(INVALID_CREDENTIALS);
    expect(db.log).toHaveLength(1);
  });

  it('allows concurrent legacy logins when another request upgrades the same password first', async () => {
    const row = seedLegacyUser();

    const results = await Promise.all([
      auth.login(row.email, LEGACY_PASSWORD),
      auth.login(row.email, LEGACY_PASSWORD),
    ]);
    expect(results).toEqual([
      { id: row.id, email: row.email },
      { id: row.id, email: row.email },
    ]);
    expect(row.password_hash).toMatch(SCRYPT_HASH);
  });

  it('preserves a concurrent password reset and rejects the superseded password', async () => {
    const row = seedLegacyUser();
    await auth.signup('ana@example.com', PASSWORD);
    const resetHash = db.users.find((user) => user.email === 'ana@example.com')!.password_hash;
    const query = db.query.bind(db);
    vi.spyOn(db, 'query').mockImplementation(async (sql, params) => {
      if (sql.startsWith('UPDATE')) row.password_hash = resetHash;
      return query(sql, params);
    });

    await expect(auth.login(row.email, LEGACY_PASSWORD)).rejects.toThrow(INVALID_CREDENTIALS);
    expect(row.password_hash).toBe(resetHash);
    await expect(auth.login(row.email, PASSWORD)).resolves.toEqual({ id: row.id, email: row.email });
  });
});
