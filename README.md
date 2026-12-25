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
* **Dependency Vulnerability Check:** Audits `package.json` and `requirements.txt` files against the [OSV.dev](https://osv.dev/) database.

###  Safe Active Probes & Student Sandbox
* **Non-Destructive Probing:** Tests verified staging endpoints for reflected XSS using benign canary strings and checks for raw SQL error disclosures without mutating database state.
* **Rate-Limit Tester:** Sends controlled request bursts to `/login` or `/api/` endpoints to verify `429 Too Many Requests` enforcement.
* **Interactive "Break & Fix" Lab:** Hands-on playground where students test vulnerable SQLi and XSS snippets and toggle on parameterized queries and HTML escaping.

---

## 🛠️ Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React, TypeScript, Vite, Tailwind CSS, shadcn/ui, Lucide Icons, TanStack Query, Recharts |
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
│   ├── db.py                # Async psycopg connection pool & schema runner
│   ├── models.py            # Pydantic request/response schemas
│   ├── scanner.py           # Passive header, cookie, TLS, and secret scanners
│   └── main.py              # FastAPI routes and CORS configuration
└── frontend/
    ├── src/
    │   ├── api/             # Typed API client hooks
    │   ├── components/      # Grade ring, header audit table, CVE cards, labs
    │   └── pages/           # Dashboard, Domain Verification, Break & Fix Sandbox
    └── package.json
