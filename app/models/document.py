from sqlalchemy import Column, String, DateTime, Text
from sqlalchemy.orm import relationship
from datetime import datetime
import uuid
from ..database import Base
from pydantic import BaseModel
from datetime import datetime

class PDFDocument(Base):
    __tablename__ = "pdf_documents"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    filename = Column(String, nullable=False)
    file_path = Column(String, nullable=False)
    uploaded_at = Column(DateTime, default=datetime.utcnow)
    processed_at = Column(DateTime, nullable=True)
    processing_status = Column(String, default="pending")
    error_message = Column(Text, nullable=True)
    text_hash = Column(String, nullable=True)
    threat_actors = relationship("ThreatActor", back_populates="pdf", cascade="all, delete-orphan")
    cves = relationship("CVE", back_populates="pdf", cascade="all, delete-orphan")


class DocumentResponse(BaseModel):
    id: str
    filename: str
    processing_status: str
    uploaded_at: datetime
    threat_actor_count: int = 0
    cve_count: int = 0

    class Config:
        from_attributes = True
