"""
Tests for content-based deduplication and async processing features
"""

import pytest
import asyncio
from unittest.mock import Mock, patch, AsyncMock
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
import sys, os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.main import app
from app.database import Base, get_db
from app.models.document import PDFDocument
from app.models.threat_actor import ThreatActor
from app.models.cve import CVE
from app.services.pdf_extraction import compute_text_hash
from reportlab.pdfgen import canvas
import io


# ==========================
# FIXTURES
# ==========================

@pytest.fixture(scope="function")
def test_db():
    """Create test database"""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    connection = engine.connect()

    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=connection)
    #assert "pdf_documents" in inspector.get_table_names()
    def override_get_db():
        try:
            db = TestingSessionLocal()
            yield db
        finally:
            db.close()
    
    app.dependency_overrides[get_db] = override_get_db
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        connection.close()
        Base.metadata.drop_all(bind=engine)
        app.dependency_overrides.clear()


@pytest.fixture
def client():
    return TestClient(app)





# ==========================
# CONTENT HASH TESTS
# ==========================

class TestContentHash:
    """Test content hash generation and normalization"""
    
    def test_compute_hash_basic(self):
        """Test basic hash computation"""
        text = "APT28 exploited CVE-2023-12345"
        hash1 = compute_text_hash(text)
        
        assert hash1 is not None
        assert len(hash1) == 64  # SHA-256 produces 64 hex characters
    
    def test_compute_hash_deterministic(self):
        """Test that same content produces same hash"""
        text = "APT28 exploited CVE-2023-12345"
        hash1 = compute_text_hash(text)
        hash2 = compute_text_hash(text)
        
        assert hash1 == hash2
    
    
       
    def test_compute_hash_different_content(self):
        """Test that different content produces different hashes"""
        text1 = "APT28 exploited CVE-2023-12345"
        text2 = "APT29 exploited CVE-2023-54321"

        hash1 = compute_text_hash(text1)
        hash2 = compute_text_hash(text2)

        assert hash1 != hash2
    
    def test_compute_hash_unicode(self):
        """Test hash computation with Unicode characters"""
        text = "APT28 🇷🇺 exploited CVE-2023-12345"
        hash_result = compute_text_hash(text)
        
        assert hash_result is not None
        assert len(hash_result) == 64


class TestDuplicateDetection:
    """Test duplicate document detection"""

    def check_duplicate_document(self, content_hash, db):
        existing = db.query(PDFDocument).filter(PDFDocument.text_hash == content_hash).first()
        if existing and existing.processing_status == "completed":
            return {
            "is_duplicate": True,
            "existing_document": existing,
            "threat_actors": existing.threat_actors,
            "cves": existing.cves
        }
        return {"is_duplicate": False, "existing_document": None, "threat_actors": [], "cves": []}
    def test_check_duplicate_no_existing(self, test_db):
        """Test when no duplicate exists"""
        content_hash = "abc123def456"
        result = self.check_duplicate_document(content_hash, test_db)
        
        assert result['is_duplicate'] is False
        assert result['existing_document'] is None
        assert result['threat_actors'] == []
        assert result['cves'] == []
    
    def test_check_duplicate_existing_completed(self, test_db):
        """Test when completed duplicate exists"""
        # Create existing document
        content_hash = "abc123def456"
        existing_doc = PDFDocument(
            filename="original.pdf",
            file_path="/tmp/original.pdf",
            text_hash=content_hash,
            processing_status="completed"
        )
        test_db.add(existing_doc)
        test_db.commit()
        
        # Add threat actors and CVEs
        ta = ThreatActor(pdf_id=existing_doc.id, name="APT28", aliases="[]")
        cve = CVE(pdf_id=existing_doc.id, cve_id="CVE-2023-12345", severity="HIGH")
        test_db.add_all([ta, cve])
        test_db.commit()
        
        # Check for duplicate
        result = self.check_duplicate_document(content_hash, test_db)
        
        assert result['is_duplicate'] is True
        assert result['existing_document'].id == existing_doc.id
        assert len(result['threat_actors']) == 1
        assert len(result['cves']) == 1
    
    def test_check_duplicate_ignores_failed(self, test_db):
        """Test that failed documents are not considered duplicates"""
        content_hash = "abc123def456"
        failed_doc = PDFDocument(
            filename="failed.pdf",
            file_path="/tmp/failed.pdf",
            text_hash=content_hash,
            processing_status="failed"
        )
        test_db.add(failed_doc)
        test_db.commit()

        result = self.check_duplicate_document(content_hash, test_db)

        assert result['is_duplicate'] is False
    
    def test_check_duplicate_ignores_processing(self, test_db):
        """Test that documents still processing are not considered duplicates"""
        content_hash = "abc123def456"
        processing_doc = PDFDocument(
            filename="processing.pdf",
            file_path="/tmp/processing.pdf",
            text_hash=content_hash,
            processing_status="processing"
        )
        test_db.add(processing_doc)
        test_db.commit()

        result = self.check_duplicate_document(content_hash, test_db)

        assert result['is_duplicate'] is False


# ==========================
# UPLOAD & DEDUPLICATION TESTS
# ==========================


def string_to_valid_pdf_bytes(text: str) -> bytes:
    """
    Convert a string into a fully valid in-memory PDF and return as bytes.
    Works with real PDF parsers like PyMuPDF, pdfminer, PyPDF2, etc.
    """
    buffer = io.BytesIO()
    c = canvas.Canvas(buffer)
    c.drawString(72, 800, text)
    c.save()
    buffer.seek(0)
    return buffer.read()

@pytest.fixture
def mock_pdf_bytes():
    """Provide a minimal valid PDF binary content for testing"""
    return (
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        b"xref\n0 2\n0000000000 65535 f \n0000000010 00000 n \n"
        b"trailer\n<< /Root 1 0 R >>\nstartxref\n29\n%%EOF"
    )


class TestUploadWithDeduplication:
    """Integration-style tests for document upload and deduplication"""

    def test_upload_new_document(self, client, test_db, mock_pdf_bytes):
        """Upload a brand new PDF and verify DB entry is created"""
        response = client.post(
            "/api/v1/documents/upload",
            files={"file": ("new_report.pdf", io.BytesIO(mock_pdf_bytes), "application/pdf")},
        )

        assert response.status_code == 200, response.text
        data = response.json()

        # API response checks
        assert data["status"] in ("pending", "processing", "completed")
        assert data["pdf_id"] is not None

        # Verify DB entry
        doc = test_db.query(PDFDocument).filter(PDFDocument.id == data["pdf_id"]).first()
        assert doc is not None
        assert doc.text_hash or doc.content_hash

    def test_upload_duplicate_document(self, client, test_db):
        
        """Upload a document that already exists (duplicate detection)"""
        # Simulate previously processed document

        text_content = "APT28 threat intelligence report, CVE-2023-12345 has high severity."
        content_hash = compute_text_hash(text_content)

        existing_doc = PDFDocument(
            filename="original.pdf",
            file_path="/tmp/original.pdf",
            text_hash=content_hash,
            processing_status="completed",
        )
        test_db.add(existing_doc)
        test_db.commit()

        # Add extracted entities
        ta = ThreatActor(pdf_id=existing_doc.id, name="APT28", aliases="[]")
        cve = CVE(pdf_id=existing_doc.id, cve_id="CVE-2023-12345", severity="HIGH")
        test_db.add_all([ta, cve])
        test_db.commit()

        # Upload new file that yields same content hash
        mock_pdf_bytes = string_to_valid_pdf_bytes(text_content)

        response = client.post(
            "/api/v1/documents/upload",
            files={"file": ("duplicate.pdf", mock_pdf_bytes, "application/pdf")},
        )

        assert response.status_code == 200, response.text
        data = response.json()


        # API response checks
        assert data["status"] == "completed"
        assert data["pdf_id"] == existing_doc.id
        assert data["message"] == "Document already processed"
        ta_count = test_db.query(ThreatActor).filter(ThreatActor.pdf_id == existing_doc.id).count()
        cve_count = test_db.query(CVE).filter(CVE.pdf_id == existing_doc.id).count()
        assert ta_count == 1
        assert cve_count == 1


# ==========================
# INTEGRATION TESTS
# ==========================

class TestEndToEndDeduplication:
    """Test complete deduplication workflow"""
    
    def test_full_deduplication_workflow(self, client):
        """Test complete workflow: upload -> process -> re-upload -> instant results"""
        text_content = "APT28 threat intelligence report, CVE-2023-12345 has high severity."
        mock_pdf_bytes = string_to_valid_pdf_bytes(text_content)
     
        
        # First upload
        response1 = client.post(
            "/api/v1/documents/upload",
            files={"file": ("report1.pdf", io.BytesIO(mock_pdf_bytes), "application/pdf")}
        )
        assert response1.status_code == 200
        doc1 = response1.json()
        
        # Manually process (simulate background completion)
        from app.services.processing import process_document
        process_document(doc1["pdf_id"])
        
        # Second upload (same content, different filename)
        response2 = client.post(
            "/api/v1/documents/upload",
            files={"file": ("report2.pdf", io.BytesIO(mock_pdf_bytes), "application/pdf")}
        )
        assert response2.status_code == 200
        doc2 = response2.json()
        
        # Should be marked as duplicate with immediate results
        assert doc2["status"] == "completed"
        assert doc2["pdf_id"] == doc1["pdf_id"]

