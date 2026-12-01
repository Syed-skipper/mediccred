# Medical Accreditation Backend (Node.js)

Zero-dependency, hardened Node.js backend (`>=22.12`) powered by built-in `node:http`, `node:crypto`, and `node:sqlite`.

## Security Architecture

- **Zero external runtime dependencies**: Eliminates third-party `npm` supply-chain CVEs.
- **Strong password hashing**: `crypto.scrypt` (`N=16384, r=8, p=1, keylen=64`) with per-user CSPRNG salt and `crypto.timingSafeEqual` verification, plus constant-time dummy verification for unknown emails.
- **Short-lived HS256 JWT + Rotating Refresh Tokens**:
  - 15-minute access tokens verified strictly for `alg=HS256`, `iss`, `aud`, `exp`, `nbf`, and `token_version`.
  - 7-day opaque refresh tokens stored HMAC-SHA256-hashed in SQLite with **reuse detection** (replay revokes the entire token family and bumps `token_version`).
- **Brute-Force & Rate Limiting**: Sliding-window per-IP rate limiting + account lockout after 5 failed logins.
- **Injection & Prototype Pollution Defense**: 100% parameterized SQLite prepared statements, strict `Content-Type: application/json`, payload size limits, and recursive `__proto__` / `constructor` / `prototype` key stripping.
- **Role-Based Access Control (RBAC)** + **Single-Device Binding** + **Audit Logging**.

## Quick Start

1. Copy `.env.example` to `.env`:
   ```powershell
   copy .env.example .env
   ```
2. Generate two distinct 64+ character secrets for `JWT_ACCESS_SECRET` and `JWT_REFRESH_PEPPER`:
   ```powershell
   node -e "console.log(require('node:crypto').randomBytes(48).toString('hex'))"
   ```
3. Bootstrap your initial `SUPER_ADMIN` user (no public admin-creation endpoint exists):
   ```powershell
   npm run create-admin -- --email admin@yourdomain.com --password "YourStrongPassword123" --name "Super Admin"
   ```
4. Start the server:
   ```powershell
   npm start
   ```
5. Run the security & API test suite:
   ```powershell
   npm test
   ```

## Production Deployment Checklist

- Place behind a **TLS-terminating reverse proxy** (Caddy, Nginx, or Cloudflare) using HTTPS (`TRUST_PROXY=true`, `NODE_ENV=production`).
- Set `CORS_ORIGINS` strictly to your trusted domain(s).
- Configure automated encrypted backups of `DB_PATH` (`./data/mediaccred.sqlite`).
- Point the mobile app's `EXPO_PUBLIC_API_URL` in `project/.env` to `https://api.yourdomain.com`.
