from fastapi import FastAPI
from backend.routers import scan, auth
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="OJS Security Scanner")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # untuk demo (bebas)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scan.router, prefix="/scan", tags=["Scan"])
app.include_router(auth.router, prefix="/auth", tags=["Auth"])


@app.on_event("startup")
def startup():
    from backend.database import engine, Base
    Base.metadata.create_all(bind=engine)


@app.get("/")
def root():
    return {"message": "OJS Security Scanner API"}