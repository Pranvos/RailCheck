from fastapi import FastAPI
from dependency_checker import router

app = FastAPI()
app.include_router(router)