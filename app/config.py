import os
from pathlib import Path

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./threat_intel.db")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "gemma3")  # change to the model you pulled e.g. 'gemma3' or 'llama3.2'
UPLOAD_DIR = os.getenv("UPLOAD_DIR", "./uploads")
MAX_UPLOAD_SIZE = int(os.getenv("MAX_UPLOAD_SIZE", 16 * 1024 * 1024))  # 16MB

Path(UPLOAD_DIR).mkdir(exist_ok=True)
