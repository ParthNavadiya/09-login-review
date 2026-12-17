import type { Database, Row } from './auth';

interface UserRecord {
  id: number;
  email: string;
  password_hash: string;
}

export class FakeDatabase implements Database {
  readonly users: UserRecord[] = [];
  readonly log: { sql: string; params: unknown[] }[] = [];
  private nextId = 1;

  async query(sql: string, params: unknown[] = []): Promise<Row[]> {
    this.log.push({ sql, params });
    const text = sql.trim().replace(/\s+/g, ' ');

    if (/^SELECT id, email, password_hash FROM users WHERE lower\(email\) = lower\(\$1\) LIMIT 2$/i.test(text)) {
      const email = String(params[0]).toLowerCase();
      return this.users.filter((user) => user.email.toLowerCase() === email).slice(0, 2)
        .map((user) => ({ ...user }));
    }

    if (/^INSERT INTO users \(email, password_hash\) VALUES \(\$1, \$2\) ON CONFLICT \(lower\(email\)\) DO NOTHING RETURNING id, email$/i.test(text)) {
      const [email, passwordHash] = params as [string, string];
      if (this.users.some((user) => user.email.toLowerCase() === email.toLowerCase())) {
        return [];
      }
      while (this.users.some((user) => user.id === this.nextId)) this.nextId++;
      const id = this.nextId++;
      this.users.push({ id, email, password_hash: passwordHash });
      return [{ id, email }];
    }

    if (/^UPDATE users SET password_hash = \$1 WHERE id = \$2 AND password_hash = \$3 RETURNING id$/i.test(text)) {
      const [replacement, id, previous] = params as [string, number, string];
      const user = this.users.find((row) => row.id === id && row.password_hash === previous);
      if (!user) return [];
      user.password_hash = replacement;
      return [{ id }];
    }

    throw new Error(`FakeDatabase: unsupported query: ${sql}`);
  }
}
