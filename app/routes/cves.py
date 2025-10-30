from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.orm import Session

from ..database import SessionLocal
from ..models.cve import CVEResponse, CVE
from ..models.document import PDFDocument

router = APIRouter(prefix="/api/v1", tags=["CVEs"])

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@router.get("/cves", response_model=list[CVEResponse])
def list_cves(skip: int = 0, limit: int = 100, severity: str | None = None, db: Session = Depends(get_db)):
    query = db.query(CVE)
    if severity:
        query = query.filter(CVE.severity == severity.upper())
    cves = query.order_by(CVE.extracted_at.desc()).offset(skip).limit(limit).all()
    return cves

@router.get("/cves/search", response_model=list[CVEResponse])
def search_cves(cve_id: str = Query(...), db: Session = Depends(get_db)):
    cves = db.query(CVE).filter(CVE.cve_id.ilike(f"%{cve_id}%")).all()
    return cves

@router.get("/documents/{pdf_id}/cves", response_model=list[CVEResponse])
def get_document_cves(pdf_id: str, db: Session = Depends(get_db)):
    doc = db.query(PDFDocument).filter(PDFDocument.id == pdf_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")
    cves = db.query(CVE).filter(CVE.pdf_id == pdf_id).all()
    return cves
