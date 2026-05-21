from __future__ import annotations

import shutil
from datetime import date
from pathlib import Path

DOCUMENT_TYPES = [
    "Aadhaar",
    "PAN",
    "bank statement",
    "passbook",
    "cheque",
    "salary slip",
    "address proof",
    "passport",
    "voter ID",
    "driving licence",
    "rent agreement",
    "utility bill",
    "photograph",
    "signature",
]


def watermark_copy(input_path: str | Path, output_path: str | Path, purpose: str) -> Path:
    src = Path(input_path)
    dst = Path(output_path)
    if src.resolve() == dst.resolve():
        raise ValueError("Refusing to overwrite original document.")
    dst.parent.mkdir(parents=True, exist_ok=True)
    suffix = src.suffix.lower()
    if suffix in {".jpg", ".jpeg", ".png", ".webp"}:
        image_watermark(src, dst, purpose)
    elif suffix == ".pdf":
        pdf_watermark(src, dst, purpose)
    elif suffix in {".txt", ".md", ".csv"}:
        dst.write_text(src.read_text(encoding="utf-8") + f"\n\nWATERMARK: For {purpose} only.\n", encoding="utf-8")
    else:
        shutil.copy2(src, dst)
        sidecar = dst.with_suffix(dst.suffix + ".watermark.txt")
        sidecar.write_text(f"Suggested visible watermark: For {purpose} only.\nWarning: binary file was copied unchanged in dependency-light mode.\n", encoding="utf-8")
    return dst


def preview_metadata(input_path: str | Path, purpose: str) -> dict[str, str]:
    src = Path(input_path)
    return {
        "input": str(src),
        "suffix": src.suffix.lower(),
        "output_required": "separate file; originals are never overwritten",
        "watermark_text": f"For {purpose} only, {date.today().isoformat()}",
        "metadata_policy": "image output is re-encoded to reduce metadata; PDF output receives visible watermark",
        "warning": "Some entities may reject modified documents.",
    }


def batch_watermark(files: list[str | Path], output_dir: str | Path, purpose: str) -> list[Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    results = []
    for file in files:
        src = Path(file)
        results.append(watermark_copy(src, out / f"{src.stem}.watermarked{src.suffix}", purpose))
    return results


def image_watermark(src: Path, dst: Path, purpose: str) -> None:
    from PIL import Image, ImageDraw, ImageFont

    with Image.open(src) as img:
        clean = Image.new("RGB", img.size, "white")
        clean.paste(img.convert("RGB"))
        overlay = Image.new("RGBA", clean.size, (255, 255, 255, 0))
        draw = ImageDraw.Draw(overlay)
        text = f"For {purpose} only, {date.today().isoformat()}"
        try:
            font = ImageFont.truetype("arial.ttf", max(18, clean.width // 28))
        except Exception:
            font = ImageFont.load_default()
        for y in range(-clean.height, clean.height * 2, max(80, clean.height // 5)):
            draw.text((20, y), text, fill=(220, 0, 0, 110), font=font)
        watermarked = Image.alpha_composite(clean.convert("RGBA"), overlay).convert("RGB")
        watermarked.save(dst)


def pdf_watermark(src: Path, dst: Path, purpose: str) -> None:
    from io import BytesIO

    from pypdf import PdfReader, PdfWriter
    from reportlab.lib.colors import Color
    from reportlab.pdfgen import canvas

    reader = PdfReader(str(src))
    writer = PdfWriter()
    text = f"For {purpose} only, {date.today().isoformat()}"
    for page in reader.pages:
        width = float(page.mediabox.width)
        height = float(page.mediabox.height)
        packet = BytesIO()
        c = canvas.Canvas(packet, pagesize=(width, height))
        c.setFillColor(Color(1, 0, 0, alpha=0.18))
        c.setFont("Helvetica-Bold", max(18, width / 24))
        c.saveState()
        c.translate(width / 2, height / 2)
        c.rotate(35)
        c.drawCentredString(0, 0, text)
        c.restoreState()
        c.save()
        packet.seek(0)
        watermark = PdfReader(packet).pages[0]
        page.merge_page(watermark)
        writer.add_page(page)
    with dst.open("wb") as handle:
        writer.write(handle)
