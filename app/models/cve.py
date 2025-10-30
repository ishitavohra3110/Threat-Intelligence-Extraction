from sqlalchemy import Column, String, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from datetime import datetime
import uuid
from ..database import Base
from pydantic import BaseModel
from typing import Optional

class CVE(Base):
    __tablename__ = "cves"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    pdf_id = Column(String, ForeignKey("pdf_documents.id", ondelete="CASCADE"), nullable=False)
    cve_id = Column(String, nullable=False, index=True)
    description = Column(Text, nullable=True)
    severity = Column(String, nullable=True)
    extracted_at = Column(DateTime, default=datetime.utcnow)

    pdf = relationship("PDFDocument", back_populates="cves")


class CVEResponse(BaseModel):
    id: str
    cve_id: str
    description: Optional[str] = None
    severity: Optional[str] = None

    class Config:
        from_attributes = True
