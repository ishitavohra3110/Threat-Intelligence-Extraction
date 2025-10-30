from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.orm import Session
import json

from ..database import SessionLocal
from ..models.threat_actor import ThreatActorResponse, ThreatActor
from ..models.document import PDFDocument

router = APIRouter(prefix="/api/v1", tags=["Threat Actors"])

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@router.get("/threat-actors", response_model=list[ThreatActorResponse])
def list_threat_actors(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    actors = db.query(ThreatActor).order_by(ThreatActor.extracted_at.desc()).offset(skip).limit(limit).all()
    return [
        ThreatActorResponse(
            id=ta.id,
            name=ta.name,
            aliases=json.loads(ta.aliases) if ta.aliases else [],
            description=ta.description
        )
        for ta in actors
    ]

@router.get("/threat-actors/search", response_model=list[ThreatActorResponse])
def search_threat_actors(name: str = Query(...), db: Session = Depends(get_db)):
    actors = db.query(ThreatActor).filter(ThreatActor.name.ilike(f"%{name}%")).all()
    return [
        ThreatActorResponse(
            id=ta.id,
            name=ta.name,
            aliases=json.loads(ta.aliases) if ta.aliases else [],
            description=ta.description
        )
        for ta in actors
    ]

@router.get("/documents/{pdf_id}/threat-actors", response_model=list[ThreatActorResponse])
def get_document_threat_actors(pdf_id: str, db: Session = Depends(get_db)):
    # ensure document exists
    doc = db.query(PDFDocument).filter(PDFDocument.id == pdf_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")

    actors = db.query(ThreatActor).filter(ThreatActor.pdf_id == pdf_id).all()
    return [
        ThreatActorResponse(
            id=ta.id,
            name=ta.name,
            aliases=json.loads(ta.aliases) if ta.aliases else [],
            description=ta.description
        )
        for ta in actors
    ]
