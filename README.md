# Threat Intelligence Extractor

A FastAPI-based application that extracts threat actors and CVEs from threat intelligence PDF reports using local LLM processing via Ollama.

## Features

- 📄 PDF upload and processing with chunk-by-chunk analysis
- 🤖 Local LLM-powered extraction using Ollama (llama3)
- 🔍 Extracts threat actors with aliases and descriptions
- 🛡️ Identifies CVEs with severity levels
- 🔗 Maps relationships between threat actors and CVEs
- ✨ Automatic deduplication across document chunks
- 📊 Interactive API documentation via Swagger UI

## Prerequisites

- Python 3.8+
- Ollama installed and running locally
- llama3 model downloaded in Ollama

## Installation

### 1. Install Python Dependencies

```bash
pip install -r requirements.txt
```

### 2. Install and Run Ollama

If you haven't installed Ollama yet:

**macOS/Linux:**
```bash
curl -fsSL https://ollama.com/install.sh | sh
```

**Windows:**
Download from [ollama.com](https://ollama.com)

### 3. Pull the llama3 Model

```bash
ollama pull llama3:latest
```

Verify the model is available:
```bash
ollama list
```

### 4. Start Ollama Service

Make sure Ollama is running:
```bash
ollama serve
```

## Running the Application
Create uploads directory and also an empty database
```bash
mkdir -p uploads
touch threat_intel.db
```

Start the FastAPI server with auto-reload:


```bash
uvicorn app.main:app --reload
```

The server will start at `http://localhost:8000`

## Usage

### 1. Access the Interactive API Documentation

Open your browser and navigate to:
```
http://localhost:8000/docs
```

### 2. Upload PDF Reports

1. In the Swagger UI, find the PDF upload endpoint
2. Click "Try it out"
3. Select your threat intelligence PDF file
4. Click "Execute"

The application will:
- Extract text from the PDF
- Split content into overlapping chunks (4000 characters with 500 character overlap)
- Process each chunk through the LLM
- Extract and deduplicate threat actors and CVEs

### 3. View Extracted Intelligence

The API response will contain:

```json
{
  "threat_actors": [
    {
      "name": "APT28",
      "aliases": ["Fancy Bear", "Sofacy"],
      "description": "Russian state-sponsored threat group..."
    }
  ],
  "cves": [
    {
      "cve_id": "CVE-2024-12345",
      "description": "Remote code execution vulnerability...",
      "severity": "HIGH"
    }
  ],
  "actor_cve_relations": [
    {
      "threat_actor_name": "APT28",
      "cve_id": "CVE-2024-12345"
    }
  ]
}
```

## How It Works

### Extraction Process

The application uses a sophisticated prompt-based extraction system:

1. **Text Chunking**: Large documents are split into 4000-character chunks with 500-character overlaps to preserve context

2. **LLM Extraction**: Each chunk is processed with a structured prompt that instructs the model to:
   - Extract threat actor names, aliases, and descriptions
   - Identify CVE IDs with severity levels (CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN)
   - Map relationships between actors and CVEs
   - Return strict JSON output with no additional commentary

3. **Deduplication**: Results from all chunks are merged:
   - Threat actors are deduplicated by name (case-insensitive)
   - Aliases are merged across occurrences
   - CVEs are deduplicated by CVE ID

### Extraction Rules

The LLM follows strict rules:
- ✅ Only extracts explicitly stated information
- ✅ Returns valid JSON only
- ✅ Uses UNKNOWN severity when not specified
- ❌ Does not infer or guess information
- ❌ Does not confuse malware names with threat actors


#### Run all tests
```
bash 
pytest -v
```

The test suite validates:

#### 1. **Content Hash Tests** (`TestContentHash`)
- ✅ Basic SHA-256 hash generation (64 hex characters)
- ✅ Deterministic hashing (same content = same hash)
- ✅ Hash uniqueness (different content = different hash)
- ✅ Unicode character handling in hashes

#### 2. **Duplicate Detection Tests** (`TestDuplicateDetection`)
- ✅ No false positives when document doesn't exist
- ✅ Correct duplicate detection for completed documents
- ✅ Ignores failed documents (not considered duplicates)
- ✅ Ignores documents still processing
- ✅ Returns associated threat actors and CVEs for duplicates

#### 3. **Upload & Deduplication Tests** (`TestUploadWithDeduplication`)
- ✅ New document upload creates database entry
- ✅ Duplicate upload returns existing results instantly
- ✅ No reprocessing of duplicate content
- ✅ Proper status tracking (pending/processing/completed)

#### 4. **End-to-End Integration Tests** (`TestEndToEndDeduplication`)
- ✅ Complete workflow: upload → process → re-upload
- ✅ Instant results for duplicate documents
- ✅ Data integrity across multiple uploads

## Troubleshooting

### Ollama Connection Error
```
Error: Failed to connect to Ollama
```
**Solution**: Ensure Ollama is running with `ollama serve`

### Model Not Found
```
Error: Model 'llama3:latest' not found
```
**Solution**: Pull the model with `ollama pull llama3:latest`

### JSON Parsing Error
```
Error: Failed to parse JSON from model output
```
**Solution**: The model output may be malformed. Check logs for raw output. Consider using a more capable model or adjusting the prompt.

## Performance Notes

- Processing time depends on document size and your hardware
- Typical processing: ~2-5 seconds per chunk
- GPU acceleration significantly improves speed if available with Ollama

