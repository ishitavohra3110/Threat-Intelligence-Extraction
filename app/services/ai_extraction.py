import json
import logging

import ollama
from ..config import OLLAMA_MODEL
from typing import List, Dict
from itertools import chain

logger = logging.getLogger(__name__)

# KG-inspired extraction prompt (STRICT JSON output)
EXTRACTION_PROMPT = """You are a cybersecurity intelligence analyst.
You will be given a textual excerpt from a threat intelligence report. Your job is to extract
only the information explicitly stated in the text and return valid JSON (no extra text).

Extraction targets:
  1) Threat Actors: groups or campaigns (NOT malware names unless the malware *is* the actor name).
     For each threat actor extract:
       - name (string)
       - aliases (array of strings, exact aliases explicitly present in the text)
       - description (short string summary as stated)

  2) CVEs: vulnerabilities explicitly mentioned.
     For each CVE extract:
       - cve_id (string, format CVE-YYYY-NNNNN... — must match text exactly)
       - description (short string)
       - severity (one of CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN — use UNKNOWN if not stated)

  3) Actor→CVE relations (OPTIONAL): when the text explicitly links an actor to a CVE
     (e.g., 'APT28 exploited CVE-2024-12345'), extract that relation as:
       - threat_actor_name (string)
       - cve_id (string)

Rules:
- ONLY extract things that are explicitly stated in the input text. Do NOT infer, guess, or invent.
- Strictly return JSON and VALID JSON only. No commentary, no markdown, no surrounding text.
- If there is no data, return this EXACT string:
  {{"threat_actors": [], "cves": [], "actor_cve_relations": []}}
- Do not include any prefix, suffix, or commentary. 
- Keep descriptions short and verbatim where possible.
- The JSON must start with '{{' and end with '}}'.

Output schema (example):
{{
  "threat_actors": [
    {{"name": "APT28", "aliases": ["Fancy Bear"], "description": "..."}}
  ],
  "cves": [
    {{"cve_id": "CVE-2024-12345", "description": "...", "severity": "HIGH"}}
  ],
  "actor_cve_relations": [
    {{"threat_actor_name": "APT28", "cve_id": "CVE-2024-12345"}}
  ]
}}

Now extract from the following text:

{text}

Return only the JSON. (no explanations, no notes, no markdown).
"""
CHUNK_SIZE = 4000  # characters per chunk
OVERLAP = 500      # small overlap between chunks to preserve context
def chunk_text(text: str, size: int = CHUNK_SIZE, overlap: int = OVERLAP) -> List[str]:
    """Split text into overlapping chunks for large documents."""
    chunks = []
    start = 0
    while start < len(text):
        end = start + size
        chunks.append(text[start:end])
        start += size - overlap
    return chunks
def extract_from_chunk(text_chunk: str) -> Dict:
    """Extract structured threat intel from one chunk using Ollama."""
    try:
        prompt = EXTRACTION_PROMPT.format(text=text_chunk)
        response = ollama.chat(model="llama3:latest", messages=[
            {"role": "system", "content": "You are a cybersecurity data extraction agent."},
            {"role": "user", "content": prompt}
        ])
        result = response["message"]["content"].strip()
        result = result.replace("```json", "").replace("```", "").strip()
        print("Model output:", result)
        data = json.loads(result)
        return {
            "threat_actors": data.get("threat_actors", []),
            "cves": data.get("cves", [])
        }
    except Exception as e:
        logger.error(f"AI extraction failed for chunk: {e}")
        return {"threat_actors": [], "cves": []}
    
def deduplicate_entities(results: List[Dict]) -> Dict:
    """Merge and deduplicate entities across chunks."""
    print(results)
    all_actors = list(chain.from_iterable(r["threat_actors"] for r in results))
    all_cves = list(chain.from_iterable(r["cves"] for r in results))

    unique_actors = {}
    for a in all_actors:
        if not a or a.get("name") is None:
            continue
        key = a["name"].lower().strip()
        if key not in unique_actors:
            unique_actors[key] = a
        else:
            # merge aliases if seen again
            existing_aliases = set(unique_actors[key].get("aliases", []))
            new_aliases = set(a.get("aliases", []))
            unique_actors[key]["aliases"] = list(existing_aliases | new_aliases)

    unique_cves = {c["cve_id"]: c for c in all_cves if "cve_id" in c}

    return {
        "threat_actors": list(unique_actors.values()),
        "cves": list(unique_cves.values())
    }

def extract_with_ai(text: str) -> dict:
    """
    Use Ollama (local) to run the model and parse JSON output.
    Requires 'ollama' python package and Ollama daemon running with the chosen model.
    """
    try:
        # lazy import; makes tests easier to run without Ollama
        from ollama import chat  # type: ignore

        chunks = chunk_text(text)

        results = []
        for idx, chunk in enumerate(chunks):
            print("Processing chunk", idx+1, len(chunks))
            result = extract_from_chunk(chunk)
            results.append(result)

        # Deduplicate entities across chunks
        deduplicated = deduplicate_entities(results)
        return deduplicated

    except json.JSONDecodeError as e:
        logger.exception("Failed to parse JSON from model output: %s", e)
        return {"threat_actors": [], "cves": [], "actor_cve_relations": []}
    except Exception as e:
        logger.exception("AI extraction (Ollama) failed: %s", e)
        return {"threat_actors": [], "cves": [], "actor_cve_relations": []}


        # Ollama chat API: returns ChatResponse with message.content
        response = chat(model=model, messages=[{"role": "user", "content": prompt}])

        # response may be ChatResponse / dict-like
        # Most useful fields: response['message']['content'] or response.message.content
        result_text = None
        try:
            result_text = response['message']['content']
        except Exception:
            try:
                result_text = response.message.content  # fallback attribute access
            except Exception:
                # last resort: string repr
                result_text = str(response)

        if not result_text:
            logger.warning("Ollama returned empty content")
            return {"threat_actors": [], "cves": [], "actor_cve_relations": []}

        # strip code fences, etc.
        result_text = result_text.replace("```json", "").replace("```", "").strip()

        # parse JSON
        parsed = json.loads(result_text)
        # normalize keys if missing
        parsed.setdefault("threat_actors", [])
        parsed.setdefault("cves", [])
        parsed.setdefault("actor_cve_relations", [])
        return parsed

    except json.JSONDecodeError as e:
        logger.exception("Failed to parse JSON from model output: %s", e)
        return {"threat_actors": [], "cves": [], "actor_cve_relations": []}
    except Exception as e:
        logger.exception("AI extraction (Ollama) failed: %s", e)
        return {"threat_actors": [], "cves": [], "actor_cve_relations": []}
