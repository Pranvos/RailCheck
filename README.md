<div align="center">

# 🛡️🚂🛤️ RailCheck

**Pre-launch web security scanner and interactive AppSec playground for developers and students.**

[![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![React](https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-38B2AC?style=for-the-badge&logo=tailwind-css&logoColor=white)](https://tailwindcss.com/)

[Overview](#-overview) • [Core Features](#-core-features) • [Tech Stack](#-tech-stack) • [Project Structure](#-project-structure) • [Getting Started](#-getting-started) • [Roadmap](#-roadmap) • [Ethical Disclaimer](#%EF%B8%8F-ethical--legal-disclaimer)

</div>

---

## 📖 Overview

**RailCheck** helps student builders, indie hackers, and web developers find and fix common security mistakes on their own websites before shipping to production. Instead of burying beginners in dense enterprise logs, RailCheck grades your site's security posture (`A` through `F`), flags actionable misconfigurations, and pairs every finding with copy-pasteable code fixes.

---

##  Core Features

###  Domain Ownership Verification
* Prevents unauthorized scanning by verifying domain ownership before running active probes.
* Supports **DNS TXT record checks** (`railcheck-verify=<token>`) via `dnspython` and **well-known file verification** (`/.well-known/railcheck.txt`).

###  Passive Security Audits
* **HTTP Security Headers & Cookies:** Inspects responses for missing `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, and `X-Frame-Options`, wildcard CORS (`*`), and cookies missing `HttpOnly`, `Secure`, or `SameSite` flags.
* **SSL / TLS Inspection:** Checks certificate expiration dates, issuers, and deprecated TLS versions (`TLS 1.0` / `1.1`).
* **Live CVE & Advisory Feed:** Pulls real-time vulnerabilities from CISA KEV and NVD filtered for web development stacks.

###  Secret & Dependency Scanning
* **Public JS Bundle Secret Scanner:** Parses linked `<script>` assets and scans for exposed AWS keys, Stripe tokens, and Firebase credentials using regex and Shannon entropy analysis.
* **Dependency Vulnerability Check (prototype):** The current backend accepts pinned PyPI requirements lines (`name==version`) and queries the [OSV.dev](https://osv.dev/) API. It does not currently scan `package.json`, general lockfiles, or SBOMs.

#### Current OSV checker behavior and limitations

The implementation in `backend/dependency_checker.py` makes one remote OSV `/v1/query` request per recognized pinned requirement. An OSV/network/HTTP error is returned as an API error (HTTP 502); invalid UTF-8 uploads are rejected (HTTP 400). There is no local ecosystem database or offline fallback, so an unavailable OSV service must not be interpreted as a clean scan.

This is not yet a production or CI-ready scanner:

* The parser only recognizes `name==version` lines. Other lines are ignored, including unsupported lockfile/SBOM formats; if no pinned lines are recognized, the endpoint returns HTTP 400. A file with both recognized and unrecognized lines can produce a partial result without warning.
* Only the PyPI ecosystem is queried. Package names are sent as supplied, and the checker does not resolve source/binary naming differences (for example, Linux distribution packages).
* The checker does not follow OSV `next_page_token` values. OSV documents pagination for large `/v1/query` results; results may therefore be incomplete when a response is paginated. See the [OSV query API pagination documentation](https://google.github.io/osv.dev/post-v1-query/#pagination).
* The response is not schema-validated. A successful response without a `vulns` field currently defaults to an empty list, which can look like zero advisories. Empty results should not be considered authoritative until this is fixed.
* There is no retry/backoff or distinct rate-limit handling. HTTP errors, including rate-limit responses, surface as HTTP 502 rather than as findings.
* No CI exit-code or merge policy is implemented. A future CI integration must choose whether to fail on any advisory, only newly introduced advisories, or warn while reporting parser/operational errors.

Treat results as preliminary until response validation, pagination, complete input parsing, and an explicit CI policy are implemented.

###  Safe Active Probes & Student Sandbox
* **Non-Destructive Probing:** Tests verified staging endpoints for reflected XSS using benign canary strings and checks for raw SQL error disclosures without mutating database state.
* **Rate-Limit Tester:** Sends controlled request bursts to `/login` or `/api/` endpoints to verify `429 Too Many Requests` enforcement.
* **Interactive "Break & Fix" Lab:** Hands-on playground where students test vulnerable SQLi and XSS snippets and toggle on parameterized queries and HTML escaping.

---

## 🛠️ Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend prototype** | React, TypeScript, Vite, CSS |
| **Backend** | Python 3.12+, FastAPI, Uvicorn, Pydantic |
| **Database** | PostgreSQL (Neon / Supabase), `psycopg` 3 (async raw SQL) / SQLAlchemy |
| **Security & Network** | `httpx`, `dnspython`, `BeautifulSoup4`, Python `ssl` & `cryptography` |
| **Auth & Protection** | PyJWT, Passlib (`bcrypt`), SlowAPI |

---

## 📂 Project Structure

```text
railcheck/
├── backend/
│   ├── .env                 # Environment variables (DATABASE_URL, JWT secrets)
│   ├── requirements.txt     # Python dependencies
│   ├── schema.sql           # Relational PostgreSQL table definitions
│   ├── db.py                # Async psycopg connection pool
│   ├── models.py            # Pydantic request/response schemas
│   ├── scanner.py           # Passive HTTP header, CORS, and cookie checks
│   └── main.py              # FastAPI routes and CORS configuration
└── frontend/
    ├── src/
    │   ├── lib/api.ts       # Typed client for the FastAPI endpoints
    │   ├── App.tsx          # Low-fidelity scan and dependency-check workspace
    │   └── App.css          # Prototype layout and responsive styles
    ├── package.json       # Vite, React, TypeScript scripts and dependencies
    └── .env.example       # Example backend URL configuration
```

## Run the frontend prototype

Start the backend from `backend/` with `uvicorn main:app --reload`, then start
the frontend in another terminal:

```powershell
cd frontend
npm install
npm run dev
```

The backend also needs a working PostgreSQL `DATABASE_URL` and the tables from
`backend/schema.sql` created in that database.

Open the Vite URL (usually `http://localhost:5173`). The frontend calls the
health, scan, saved-report, and dependency-check endpoints. Configure
`VITE_API_BASE_URL` in `frontend/.env` if the backend is hosted elsewhere.

## Run the backend (Git Bash)

From the `backend/` directory:

```bash
source venv/Scripts/activate
python -m uvicorn main:app --reload
```
