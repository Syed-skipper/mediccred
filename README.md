# Medical Accreditation Backend (Node.js + PostgreSQL)

Hardened Node.js backend (`>=22.12`) powered by built-in `node:http`, `node:crypto`, and native **PostgreSQL (`pg`)** for both local Windows development and production.

## Security & Sync Architecture

- **PostgreSQL single source of truth** (`DATABASE_URL` + SQL migrations in `migrations/`).
- **Strong password hashing**: `crypto.scrypt` (`N=16384, r=8, p=1, keylen=64`) with per-user CSPRNG salt and `crypto.timingSafeEqual`.
- **Short-lived HS256 JWT + Rotating Refresh Tokens**:
  - 15-minute access tokens verified strictly for `alg=HS256`, `iss`, `aud`, `exp`, `nbf`, and `token_version`.
  - 7-day opaque refresh tokens stored HMAC-SHA256-hashed with **reuse detection** (replay revokes the entire token family).
- **Brute-Force & Rate Limiting**: Sliding-window per-IP rate limiting + account lockout after 5 failed logins.
- **Keyset-Paginated Incremental Sync (`GET /api/v1/sync/questions`)**: Scales to 50,000+ questions using `(updated_at, id)` cursor pagination and batched option hydration.
- **Conflict Resolution & Idempotency**:
  - Question bank uses server-wins versioning (`revision`, `updated_at`, `ARCHIVED` pruning).
  - Study progress (`POST /api/v1/study/sync`) resolves per-question conflicts via newest `updatedAt` timestamp.
  - Mock test submissions (`POST /api/v1/attempts`) are idempotent on client-generated attempt IDs so retry queues never duplicate records.

## Local Setup (Native Windows PostgreSQL)

1. Install dependencies:
   ```powershell
   npm install
   ```
2. Create the local database in PostgreSQL (e.g. via `psql` or pgAdmin):
   ```sql
   CREATE DATABASE mediaccred;
   ```
3. Copy `.env.example` to `.env` and set `DATABASE_URL`, `JWT_ACCESS_SECRET`, and `JWT_REFRESH_PEPPER`:
   ```powershell
   copy .env.example .env
   node -e "console.log(require('node:crypto').randomBytes(48).toString('hex'))"
   ```
4. Run database migrations:
   ```powershell
   npm run migrate
   ```
5. Bootstrap your initial `SUPER_ADMIN` account:
   ```powershell
   npm run create-admin -- --email admin@yourdomain.com --password "YourStrongPassword123" --name "Super Admin"
   ```
6. Start the API server:
   ```powershell
   npm start
   ```
7. Run tests (`DATABASE_URL` optional; uses an in-memory test harness if unset):
   ```powershell
   npm test
   ```
