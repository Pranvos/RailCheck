# RailCheck frontend prototype

## Run locally

```powershell
npm install
npm run dev
```

The app expects the API at `http://localhost:8000` by default. Override it with
`VITE_API_BASE_URL` in a local `.env` file when needed.

The prototype uses the health, website scan, saved scan, and dependency upload
endpoints. Dependency checks currently support pinned PyPI requirements lines
only; treat empty results as preliminary.
