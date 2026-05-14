# Secure Document Vault — Backend

## Project Structure
```
secure-vault/
├── src/
│   ├── app.js                    ← Express entry point
│   ├── config/
│   │   ├── database.js           ← MySQL connection pool
│   │   └── passport.js           ← GitHub & Google OAuth strategies
│   ├── controllers/
│   │   ├── authController.js     ← Register, Login, 2FA, OAuth, Tokens
│   │   └── adminController.js    ← User/Role management, Audit logs
│   ├── middleware/
│   │   └── authMiddleware.js     ← JWT verify + RBAC
│   ├── models/
│   │   └── userModel.js          ← All DB queries for users
│   ├── routes/
│   │   ├── authRoutes.js
│   │   └── adminRoutes.js
│   └── utils/
│       ├── authUtils.js          ← bcrypt, JWT, password policy
│       └── twoFactorUtils.js     ← TOTP (speakeasy) + AES encryption
├── database.sql                  ← Run this first
├── .env.example                  ← Copy to .env and fill in values
└── package.json
```

## Setup Instructions

### 1. Database
```sql
-- In MySQL client:
source database.sql
```

### 2. Environment
```bash
cp .env.example .env
# Edit .env with your values:
# - DB_USER, DB_PASSWORD
# - JWT_SECRET (use a long random string)
# - GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET
# - GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET
# - ENCRYPTION_KEY (exactly 32 characters)
```

### 3. Install & Run
```bash
npm install
npm run dev       # development (needs: npm install -g nodemon)
npm start         # production
```

---

## API Endpoints

### Auth — `/api/auth`

| Method | Path | Description | Auth |
|--------|------|-------------|------|
| POST | `/register` | Register new user | ❌ |
| POST | `/login` | Login with email + password | ❌ |
| POST | `/login/2fa` | Complete login when 2FA enabled | ❌ |
| POST | `/refresh` | Get new access token | ❌ |
| POST | `/logout` | Revoke refresh token | ✅ |
| GET  | `/profile` | Get current user info | ✅ |
| POST | `/2fa/setup` | Get QR code for 2FA | ✅ |
| POST | `/2fa/confirm` | Verify code and activate 2FA | ✅ |
| POST | `/2fa/disable` | Disable 2FA | ✅ |
| GET  | `/github` | Start GitHub OAuth | ❌ |
| GET  | `/github/callback` | GitHub callback | ❌ |
| GET  | `/google` | Start Google OAuth | ❌ |
| GET  | `/google/callback` | Google callback | ❌ |

### Admin — `/api/admin` (admin role only)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/users` | List all users |
| PATCH | `/users/:id/role` | Change user role |
| PATCH | `/users/:id/status` | Activate / Deactivate user |
| GET | `/roles` | List all roles |
| GET | `/audit-logs` | View audit logs |

---

## Security Features Implemented

### Phase 3 — Document Security & HTTPS
- ✅ **Document Encryption**: Files are encrypted using **AES-256-CBC** before storage.
- ✅ **Data Integrity**: SHA-256 hashing for every document to detect tampering.
- ✅ **Digital Signatures**: HMAC-based signatures to verify document authenticity.
- ✅ **Secure Communication**: Full **HTTPS** support with self-signed certificates.
- ✅ **Secure Storage**: Files are stored with encrypted names and separate IVs.
- ✅ **File Validation**: Strict validation of file types and sizes (max 10MB).

## Security Features Implemented

### Phase 1 — Authentication
- ✅ Password hashing with **bcrypt** (12 rounds)
- ✅ Password policy: min 8 chars, uppercase, lowercase, digit, symbol
- ✅ **JWT** access tokens (1h) + refresh tokens (7d)
- ✅ Account lockout after 5 failed attempts (15 min)
- ✅ Refresh token stored as SHA-256 hash (never plain)
- ✅ Rate limiting on auth endpoints (10 req / 15 min)

### Phase 2 — RBAC + OAuth + 2FA
- ✅ **RBAC**: admin / manager / user roles
- ✅ **GitHub OAuth** via passport-github2
- ✅ **Google OAuth** via passport-google-oauth20
- ✅ **TOTP 2FA** via speakeasy (Google Authenticator compatible)
- ✅ 2FA secret stored **encrypted** (AES-256-CBC) in DB
- ✅ QR code generation for authenticator apps

---

## OAuth Setup

### GitHub
1. Go to GitHub → Settings → Developer settings → OAuth Apps → New
2. Set callback URL: `http://localhost:3000/api/auth/github/callback`
3. Copy Client ID & Secret to `.env`

### Google
1. Go to [console.cloud.google.com](https://console.cloud.google.com)
2. Create OAuth 2.0 credentials
3. Add authorized redirect URI: `http://localhost:3000/api/auth/google/callback`
4. Copy Client ID & Secret to `.env`
