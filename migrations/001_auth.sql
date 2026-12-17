-- Run as separate, autocommitted statements before deploying the login module.
ALTER TABLE users ALTER COLUMN password_hash TYPE text;

CREATE UNIQUE INDEX CONCURRENTLY users_lower_email_unique ON users (lower(email));
