#central traffic controller (API SERVER) for backend
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
from db import pool, init_db, close_db
from scanner import run_passive_scan
from dependency_checker import router as dependency_checker_router

#Opens supabase connection pool when the 
# server boots(init_db) and closes it cleanly 
# when the server is stopped(close_db)
@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield
    await close_db()

#Instantiates the FastAPI application and authorizes React dev server
app = FastAPI(title="RailCheck API", lifespan=lifespan)
app.include_router(dependency_checker_router, prefix="/api")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(dependency_router, prefix="/api")

#ScanRequest validates incoming JSON before code is executed. 
class ScanRequest(BaseModel):
    target_url: HttpUrl

# Registers an HTTP GET endpoint at "/api/health" on the FastAPI app
@app.get("/api/health")
# Defines an asynchronous route handler so the server stays non-blocking during database I/O
async def health_check():
    # Borrows an active connection from the pool and returns it automatically when the block exits
    async with pool.connection() as conn:
        # Opens an asynchronous database cursor to execute SQL statements and read results
        async with conn.cursor() as cur:
            # Sends a lightweight query to PostgreSQL to verify the database responds
            await cur.execute("SELECT 1;")
            # Retrieves the first row returned by the query as a tuple, such as (1,)
            row = await cur.fetchone()
    # Returns a JSON response confirming whether the first column equals 1
    return {"database_connected": row[0] == 1}

#exutes security scan, writes the results to PostgreSQL, and returns the report to React
@app.post("/api/scans")
async def create_scan(payload: ScanRequest):
    url_str = str(payload.target_url)

    try:
        result = await run_passive_scan(url_str)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Scan failed: {exc}")

    async with pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO scans (target_url, score, grade)
                VALUES (%s, %s, %s)
                RETURNING id, created_at;
                """,
                (url_str, result["score"], result["grade"])
            )
            scan_id, created_at = await cur.fetchone()

            for item in result["findings"]:
                await cur.execute(
                    """
                    INSERT INTO findings (scan_id, severity, category, title, description, fix_snippet)
                    VALUES (%s, %s, %s, %s, %s, %s);
                    """,
                    (
                        scan_id,
                        item["severity"],
                        item["category"],
                        item["title"],
                        item["description"],
                        item["fix_snippet"]
                    )
                )

    return {
        "scan_id": scan_id,
        "target_url": url_str,
        "score": result["score"],
        "grade": result["grade"],
        "created_at": created_at,
        "findings": result["findings"]
    }

#Fetches a completed scan and its findings by ID so users view saved reports
@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: int):
    async with pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT id, target_url, score, grade, created_at FROM scans WHERE id = %s;",
                (scan_id,)
            )
            scan = await cur.fetchone()
            if not scan:
                raise HTTPException(status_code=404, detail="Scan not found")

            await cur.execute(
                """
                SELECT severity, category, title, description, fix_snippet
                FROM findings
                WHERE scan_id = %s;
                """,
                (scan_id,)
            )
            rows = await cur.fetchall()

    findings = [
        {
            "severity": r[0],
            "category": r[1],
            "title": r[2],
            "description": r[3],
            "fix_snippet": r[4]
        }
        for r in rows
    ]

    return {
        "scan_id": scan[0],
        "target_url": scan[1],
        "score": scan[2],
        "grade": scan[3],
        "created_at": scan[4],
        "findings": findings
    }