"""
Document loader: reads raw content from different sources.

Design: kept intentionally simple — a thin interface so future loaders
(PDF, DOCX, Drive API) can be added without touching the pipeline.
"""

from pathlib import Path


def load_text(content: str) -> str:
    """
    Accepts pre-loaded text content (e.g., from an API request body).
    Strips leading/trailing whitespace; preserves internal structure.
    """
    return content.strip()


def load_file(path: str | Path) -> str:
    """
    Reads a plain-text or Markdown file from disk.
    Raises FileNotFoundError if the path does not exist.
    """
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Document file not found: {path}")
    return file_path.read_text(encoding="utf-8").strip()
