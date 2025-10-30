from sqlalchemy import Column, String, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from datetime import datetime
import uuid
from ..database import Base
from pydantic import BaseModel
from typing import List, Optional

class ThreatActor(Base):
    __tablename__ = "threat_actors"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    pdf_id = Column(String, ForeignKey("pdf_documents.id", ondelete="CASCADE"), nullable=False)
    name = Column(String, nullable=False, index=True)
    aliases = Column(Text, nullable=True)
    description = Column(Text, nullable=True)
    extracted_at = Column(DateTime, default=datetime.utcnow)

    pdf = relationship("PDFDocument", back_populates="threat_actors")



class ThreatActorResponse(BaseModel):
    id: str
    name: str
    aliases: Optional[List[str]] = None
    description: Optional[str] = None

    class Config:
        from_attributes = True
