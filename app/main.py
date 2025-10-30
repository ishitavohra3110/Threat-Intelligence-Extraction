from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .database import Base, engine
from .routes import documents, threat_actors, cves

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="Threat Intelligence Extraction Service",
    description="AI-powered extraction of threat actors and CVEs from PDFs",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(documents.router)
app.include_router(threat_actors.router)
app.include_router(cves.router)

@app.get("/")
def root():
    return {"service": "Threat Intelligence Extraction Service", "status": "operational", "docs": "/docs"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
