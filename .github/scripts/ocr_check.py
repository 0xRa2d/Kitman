"""Run Kitman's own OCR function against the bundled Tesseract (path as argument)."""
import sys
from pathlib import Path

import pytesseract
from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import Kitman  # noqa: E402

img = Image.new("RGB", (1400, 140), "white")
font = ImageFont.truetype("C:/Windows/Fonts/arial.ttf", 40)
ImageDraw.Draw(img).text((20, 35), "Failed login from 10.20.30.40 for admin", fill="black", font=font)

exe = Path(sys.argv[1] if len(sys.argv) > 1 else "dist/Kitman/Tesseract-OCR/tesseract.exe").resolve()
text = Kitman.ocr_image(img, "eng+ara", str(exe))
print(repr(text))
if "10.20.30.40" not in text or "login" not in text.lower():
    sys.exit("OCR check failed")

# ocr_image falls back to English quietly, so make sure Arabic really loads
pytesseract.pytesseract.tesseract_cmd = str(exe)
pytesseract.image_to_string(img, lang="ara")
print("OCR works with the bundled Tesseract (eng + ara)")
