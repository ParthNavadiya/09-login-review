import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';

export type Row = Record<string, unknown>;

export interface Database {
  query(sql: string, params?: unknown[]): Promise<Row[]>;
}

export interface User {
  id: number;
  email: string;
}

export class AuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthError';
  }
}

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const LEGACY_HASH_PATTERN = /^[0-9a-f]{64}$/i;
const SCRYPT_HASH_PATTERN = /^scrypt-v1\$([0-9a-f]{32})\$([0-9a-f]{64})$/;
const INVALID_CREDENTIALS = 'Invalid email or password';

function derivePasswordKey(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, 32, { N: 2 ** 15, r: 8, p: 3, maxmem: 64 * 1024 ** 2 }, (error, key) => {
      if (error) reject(error);
      else resolve(key);
    });
  });
}

function encodePasswordHash(salt: Buffer, key: Buffer): string {
  return `scrypt-v1$${salt.toString('hex')}$${key.toString('hex')}`;
}

async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  return encodePasswordHash(salt, await derivePasswordKey(password, salt));
}

async function passwordMatches(password: string, storedHash: unknown): Promise<boolean> {
  const parts = typeof storedHash === 'string' ? SCRYPT_HASH_PATTERN.exec(storedHash) : null;
  // Spend comparable work for missing accounts and unrecognized records.
  const salt = parts ? Buffer.from(parts[1], 'hex') : Buffer.alloc(16);
  const key = await derivePasswordKey(password, salt);
  return parts !== null && timingSafeEqual(key, Buffer.from(parts[2], 'hex'));
}

export class AuthService {
  constructor(private readonly db: Database) {}

  private async findByEmail(email: string): Promise<Row | undefined> {
    const rows = await this.db.query(
      'SELECT id, email, password_hash FROM users WHERE lower(email) = lower($1) LIMIT 2',
      [email],
    );
    return rows.length === 1 ? rows[0] : undefined;
  }

  async signup(email: string, password: string): Promise<User> {
    if (typeof email !== 'string' || !EMAIL_PATTERN.test(email) || email.includes('\0')) {
      throw new AuthError('Invalid email address');
    }
    if (typeof password !== 'string' || Buffer.byteLength(password) > 1024 || [...password].length < 15) {
      throw new AuthError('Use at least 15 characters and at most 1024 UTF-8 bytes');
    }

    const rows = await this.db.query(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) ON CONFLICT (lower(email)) DO NOTHING RETURNING id, email',
      [email, await hashPassword(password)],
    );
    if (rows.length === 0) {
      throw new AuthError('An account with this email already exists');
    }

    return { id: Number(rows[0].id), email: String(rows[0].email) };
  }

  async login(email: string, password: string): Promise<User> {
    if (typeof email !== 'string' || email.includes('\0') || typeof password !== 'string') {
      throw new AuthError(INVALID_CREDENTIALS);
    }
    const user = await this.findByEmail(email);

    const storedHash = user?.password_hash;
    if (user && typeof storedHash === 'string' && LEGACY_HASH_PATTERN.test(storedHash)) {
      const legacyKey = createHash('sha256').update(password).digest();
      const matches = timingSafeEqual(legacyKey, Buffer.from(storedHash, 'hex'));
      const replacement = await hashPassword(password);
      if (!matches) throw new AuthError(INVALID_CREDENTIALS);

      const updated = await this.db.query(
        'UPDATE users SET password_hash = $1 WHERE id = $2 AND password_hash = $3 RETURNING id',
        [replacement, user.id, storedHash],
      );
      if (updated.length === 0) {
        const current = await this.findByEmail(email);
        // A concurrent login can upgrade the hash, while a password reset can change it.
        if (!current || current.id !== user.id || !(await passwordMatches(password, current.password_hash))) {
          throw new AuthError(INVALID_CREDENTIALS);
        }
      }
    } else {
      const matches = await passwordMatches(password, storedHash);
      if (!user || !matches) throw new AuthError(INVALID_CREDENTIALS);
    }

    return { id: Number(user.id), email: String(user.email) };
  }
}
