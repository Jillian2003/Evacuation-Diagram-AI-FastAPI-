from __future__ import annotations

from pathlib import Path


def render_pdf_first_page_to_png(pdf_path: Path, out_png_path: Path) -> None:
    """Render the first page of a PDF to a PNG file.

    Uses PyMuPDF (fitz). This avoids requiring external tools like poppler.
    """

    try:
        import fitz  # type: ignore
    except Exception as exc:  # pragma: no cover
        raise RuntimeError(
            "PDF upload requires PyMuPDF. Install it with: pip install pymupdf"
        ) from exc

    out_png_path.parent.mkdir(parents=True, exist_ok=True)

    doc = fitz.open(str(pdf_path))
    try:
        if doc.page_count < 1:
            raise ValueError("PDF has no pages")

        page = doc.load_page(0)
        # Moderate scale for readability without huge files
        mat = fitz.Matrix(2, 2)
        pix = page.get_pixmap(matrix=mat, alpha=False)
        pix.save(str(out_png_path))
    finally:
        doc.close()
