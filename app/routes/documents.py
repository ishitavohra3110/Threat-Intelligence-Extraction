from fastapi import APIRouter, UploadFile, File, HTTPException, BackgroundTasks, Depends, Query
from pathlib import Path
import uuid
from sqlalchemy.orm import Session

from app.services.pdf_extraction import extract_text_from_pdf, compute_text_hash
from ..database import get_db
from ..models.document import PDFDocument
from ..services.processing import process_document
from ..config import UPLOAD_DIR, MAX_UPLOAD_SIZE

router = APIRouter(prefix="/api/v1/documents", tags=["Documents"])

@router.post("/upload")
async def upload_pdf(background_tasks: BackgroundTasks, file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not file.filename.endswith('.pdf'):
        raise HTTPException(400, "Only PDF files allowed")

    file_id = str(uuid.uuid4())
    file_path = Path(UPLOAD_DIR) / f"{file_id}.pdf"

    content = await file.read()
    if len(content) > MAX_UPLOAD_SIZE:
        raise HTTPException(400, "File too large (max 10MB)")
    file_path.write_bytes(content)


    try:
        text = extract_text_from_pdf(str(file_path))
        text_hash = compute_text_hash(text)
    except Exception as e:
        raise HTTPException(500, f"Failed to extract text: {e}")

    # Check if this document (by hash) already exists
    existing = db.query(PDFDocument).filter(PDFDocument.text_hash == text_hash).first()
    if existing and existing.processing_status == "completed":
        return {
            "message": "Document already processed",
            "pdf_id": existing.id,
            "status": existing.processing_status,
        }

    # Create new DB entry
    doc = PDFDocument(
        id=file_id,
        filename=file.filename,
        file_path=str(file_path),
        text_hash=text_hash,
        processing_status="pending",
    )
    db.add(doc)
    db.commit()
    db.refresh(doc)

    # Background async processing
    background_tasks.add_task(process_document, doc.id)

    return {
        "pdf_id": doc.id,
        "filename": doc.filename,
        "status": doc.processing_status,
        "message": "Processing in background",
    }