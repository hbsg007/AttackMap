## AttackMap — Real-Time CVE Threat Intelligence Platform

AttackMap is a full-stack threat-intelligence dashboard. Search any product, vendor, or technology and it pulls **live vulnerability data from the U.S. National Vulnerability Database (NVD)**, ranks it by CVSS severity, visualizes the severity distribution, and generates plain-language AI summaries that explain each threat to non-technical readers.

All vulnerability data is real and authoritative — there is no mock threat data. The NVD API is the canonical U.S. government source for CVEs.

**Stack:** React + TypeScript (frontend) · Node.js + Express + TypeScript (backend) · SQLite (dev) / PostgreSQL-ready (prod) · Docker · Jest.

---

### What it demonstrates

- **Full-stack engineering** — typed end to end, REST API, React SPA.
- **Security engineering** — JWT authentication, bcrypt password hashing, role-based access control (RBAC), input validation with zod, rate limiting, request body caps, and a security audit log.
- **API integration** — live NVD threat feed with response caching to respect upstream rate limits.
- **Data visualization** — severity analytics and per-CVE detail.
- **AI integration** — structured-data threat summarization (OpenAI, with a deterministic rule-based fallback).
- **DevOps** — Docker multi-stage build, docker-compose, automated tests, and an AWS deployment path.

---

### Architecture

```
React + TS (Vite)           Node + Express + TS                External
┌──────────────┐  REST   ┌───────────────────────────┐    ┌──────────────┐
│  Dashboard   │ ─────►  │  /api/threats  /api/auth   │    │   NVD CVE    │
│  Search · KPIs│        │  ┌─────────────────────┐   │ ─► │     API      │
│  Charts · AI  │ ◄───── │  │ middleware:          │   │    └──────────────┘
└──────────────┘  JSON   │  │  rate-limit, JWT,    │   │    ┌──────────────┐
                         │  │  RBAC, validation    │   │ ─► │  OpenAI      │
                         │  └─────────────────────┘   │    │  (optional)  │
                         │  services: threatIntel, ai │    └──────────────┘
                         │  SQLite (cache, users,     │
                         │  watchlist, audit_log)     │
                         └───────────────────────────┘
```

### Project layout

```
attackmap/
├── backend/
│   ├── src/
│   │   ├── server.ts              # Express app: CORS, rate limiting, logging, routes
│   │   ├── db/index.ts            # SQLite schema (users, cve_cache, watchlist, audit_log)
│   │   ├── services/
│   │   │   ├── threatIntel.ts     # live NVD client + caching + severity analytics
│   │   │   └── aiInsight.ts       # AI summary (OpenAI + rule-based fallback)
│   │   ├── middleware/auth.ts     # JWT auth + RBAC
│   │   └── routes/
│   │       ├── auth.ts            # register / login (bcrypt + zod validation)
│   │       └── threats.ts         # search / cve detail / watchlist / admin audit
│   ├── tests/api.test.ts          # Jest + supertest: auth, validation, RBAC
│   ├── Dockerfile
│   └── .env.example
├── frontend/
│   └── src/
│       ├── App.tsx                # search, severity KPIs, chart, CVE list
│       ├── CveModal.tsx           # CVE detail + AI threat summary
│       └── types.ts
└── docker-compose.yml
```

---

### Run locally

**Backend** (terminal 1):
```bash
cd backend
npm install
cp .env.example .env        # optional: set JWT_SECRET / OPENAI_API_KEY
npm run dev                 # http://localhost:4000
```

**Frontend** (terminal 2):
```bash
cd frontend
npm install
npm run dev                 # http://localhost:5174
```

Open `http://localhost:5174` and search a technology (try `openssl`, `log4j`, `kubernetes`). Click any CVE for its AI summary.

**Run the tests:**
```bash
cd backend && npm test
```

**Run with Docker:**
```bash
docker compose up --build   # API on :4000
```

---

### API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| GET | `/api/health` | — | Liveness |
| POST | `/api/auth/register` | — | Create account (bcrypt-hashed) |
| POST | `/api/auth/login` | — | Issue JWT |
| GET | `/api/threats/search?q=openssl` | — | Live CVE search + severity breakdown |
| GET | `/api/threats/cve/:id` | — | One CVE + AI summary |
| GET | `/api/threats/watchlist` | JWT | User's saved terms |
| POST | `/api/threats/watchlist` | JWT | Add a term |
| GET | `/api/threats/audit` | JWT + admin | Security audit log (RBAC) |

---

### Security notes

- Passwords are hashed with **bcrypt**; plaintext is never stored.
- All routes are rate-limited; auth routes have a stricter limit to blunt brute-force / credential stuffing.
- All user input is validated with **zod** before use (the search route rejects injection-style input; CVE IDs must match `CVE-YYYY-NNNN`).
- The admin audit route is gated by **RBAC** — a valid token alone is not enough; the user must hold the `admin` role.
- Sensitive actions are written to an **audit log** with the actor and source IP.
- Set a strong `JWT_SECRET` in production; the dev default is intentionally insecure and must be overridden.

---

### Deploying to AWS (reference)

- **Database:** move from SQLite to **Amazon RDS for PostgreSQL**. The schema in `db/index.ts` is standard SQL and ports directly (`AUTOINCREMENT` → `SERIAL`, text timestamps → `TIMESTAMPTZ`); swap `node-sqlite3-wasm` for `pg`.
- **Backend:** build the Docker image and deploy to **AWS App Runner** or **ECS Fargate**; store `JWT_SECRET` and `OPENAI_API_KEY` in **AWS Secrets Manager**.
- **Frontend:** `npm run build`, then host the static `dist/` on **S3 + CloudFront** (or **AWS Amplify**); point it at the API's public URL.
- **Logs/metrics:** ship container logs to **CloudWatch**.

---

### Notes & honest scope

This is a focused, fully-working slice of a threat-intelligence platform. CVE data is 100% live from NVD. Live *global attack-map* feeds (streaming attacks by geography) are largely proprietary/paid, so AttackMap deliberately centers on the authoritative, free CVE corpus rather than simulating attack traffic. The AI layer analyzes structured CVE fields — it is not a free-form chatbot. SQLite is used for zero-config local runs; the code is written to port to PostgreSQL for production.
