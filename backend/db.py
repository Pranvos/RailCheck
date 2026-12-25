import os

# Loads key-value pairs from a local .env file into the environment
from dotenv import load_dotenv

# Manages reusable asynchronous PostgreSQL database connections
from psycopg_pool import AsyncConnectionPool

# Reads the .env file so DATABASE_URL becomes accessible via os.getenv
load_dotenv()

# Retrieves the PostgreSQL connection string stored in .env
DATABASE_URL = os.getenv("DATABASE_URL")

# Configures the connection pool without opening connections until server startup
pool = AsyncConnectionPool(conninfo=DATABASE_URL, open=False)

# Opens the database connection pool when the FastAPI app starts
async def init_db():
    await pool.open()

# Closes all active database connections cleanly when the FastAPI app shuts down
async def close_db():
    await pool.close()