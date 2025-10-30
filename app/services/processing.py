import json
from datetime import datetime
import logging
from sqlalchemy.orm import Session
from ..database import SessionLocal
from ..models.document import PDFDocument
from ..models.threat_actor import ThreatActor
from ..models.cve import CVE
from .pdf_extraction import extract_text_from_pdf
from .ai_extraction import extract_with_ai

logger = logging.getLogger(__name__)

def process_document(pdf_id: str):
    db: Session = SessionLocal()
    try:
        doc = db.query(PDFDocument).filter(PDFDocument.id == pdf_id).first()
        if not doc:
            logger.warning("Document not found: %s", pdf_id)
            return

        doc.processing_status = "processing"
        db.commit()

        text = extract_text_from_pdf(doc.file_path)

        result = extract_with_ai(text)

        # Store threat actors
        for actor in result.get("threat_actors", []):
            if actor.get("name"):
                ta = ThreatActor(
                    pdf_id=pdf_id,
                    name=actor["name"],
                    aliases=json.dumps(actor.get("aliases", [])),
                    description=actor.get("description")
                )
                db.add(ta)

        # Store CVEs
        for cve in result.get("cves", []):
            if cve.get("cve_id") and str(cve["cve_id"]).upper().startswith("CVE-"):
                c = CVE(
                    pdf_id=pdf_id,
                    cve_id=cve["cve_id"],
                    description=cve.get("description"),
                    severity=cve.get("severity", "UNKNOWN")
                )
                db.add(c)

        # If there are actor→CVE relations we do not create a separate table now,
        # but we log them for potential KG construction. If you want to persist relations,
        # add a join/relations table (actor_cve) to the DB schema.
        relations = result.get("actor_cve_relations", [])
        if relations:
            logger.info("Found %d actor→CVE relations (not persisted): %s", len(relations), relations)
            # Optionally persist relationships later.

        doc.processing_status = "completed"
        doc.processed_at = datetime.utcnow()
        db.commit()
        logger.info("Processed %s: actors=%d cves=%d", pdf_id, len(result.get("threat_actors", [])), len(result.get("cves", [])))

    except Exception:
        logger.exception("Processing failed for %s", pdf_id)
        try:
            if doc:
                doc.processing_status = "failed"
                doc.error_message = "Processing exception (see server logs)"
                db.commit()
        except Exception:
            logger.exception("Failed to mark document failed")
    finally:
        db.close()
