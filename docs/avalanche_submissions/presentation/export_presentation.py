"""
Export SentinelAgent Presentation to PDF and Slide Images
Generates high-res PNGs and a contact sheet for visual inspection.
"""

import os
import sys
import win32com.client
from PIL import Image

PRESENTATION_DIR = os.path.abspath(os.path.dirname(__file__))
PPTX_PATH = os.path.join(PRESENTATION_DIR, "SentinelAgent_AVALANCHE_2026_CSET201_Pranav_Omkar.pptx")
PDF_PATH = os.path.join(PRESENTATION_DIR, "SentinelAgent_AVALANCHE_2026_CSET201_Pranav_Omkar.pdf")
SLIDES_DIR = os.path.join(PRESENTATION_DIR, "slides")
CONTACT_SHEET_PATH = os.path.join(PRESENTATION_DIR, "contact_sheet.png")

def main():
    if not os.path.exists(PPTX_PATH):
        print(f"Error: {PPTX_PATH} does not exist. Run generate_presentation.py first.")
        sys.exit(1)

    os.makedirs(SLIDES_DIR, exist_ok=True)

    print("Initializing PowerPoint Application via COM...")
    ppt_app = win32com.client.Dispatch("PowerPoint.Application")
    # Keep it invisible or minimized
    # ppt_app.Visible = True

    try:
        print(f"Opening presentation: {PPTX_PATH}")
        presentation = ppt_app.Presentations.Open(PPTX_PATH, WithWindow=False)

        # 1. Export to PDF (ppSaveAsPDF = 32 or ExportAsFixedFormat 2)
        print(f"Exporting to PDF: {PDF_PATH}")
        presentation.ExportAsFixedFormat(
            PDF_PATH,
            FixedFormatType=2, # ppFixedFormatTypePDF
            PrintRange=None,
            Intent=2 # ppFixedFormatIntentPrint
        )
        print("PDF export complete.")

        # 2. Export individual slides to high-res PNGs
        slide_count = presentation.Slides.Count
        print(f"Exporting {slide_count} slides to PNG in {SLIDES_DIR}...")
        slide_images = []
        for i in range(1, slide_count + 1):
            slide = presentation.Slides(i)
            png_name = f"slide_{i:02d}.png"
            png_path = os.path.join(SLIDES_DIR, png_name)
            # Export width=1920, height=1080 (16:9 1080p)
            slide.Export(png_path, "PNG", 1920, 1080)
            print(f"  Exported Slide {i:02d}: {png_name}")
            slide_images.append(png_path)

        presentation.Close()
        print("PowerPoint presentation closed.")

    finally:
        ppt_app.Quit()
        print("PowerPoint Application terminated.")

    # 3. Create Contact Sheet Montage (Grid of 4 columns x 4 rows)
    print("Generating contact sheet montage...")
    if slide_images:
        thumb_w = 640
        thumb_h = 360
        cols = 4
        rows = (len(slide_images) + cols - 1) // cols
        sheet_w = cols * thumb_w + (cols + 1) * 20
        sheet_h = rows * thumb_h + (rows + 1) * 20 + 80

        contact_sheet = Image.new("RGB", (sheet_w, sheet_h), color=(11, 17, 32))

        for idx, img_path in enumerate(slide_images):
            c = idx % cols
            r = idx // cols
            x = 20 + c * (thumb_w + 20)
            y = 80 + r * (thumb_h + 20)

            with Image.open(img_path) as im:
                im_thumb = im.resize((thumb_w, thumb_h), Image.Resampling.LANCZOS)
                contact_sheet.paste(im_thumb, (x, y))

        contact_sheet.save(CONTACT_SHEET_PATH, "PNG", quality=95)
        print(f"Contact sheet saved to: {CONTACT_SHEET_PATH}")

if __name__ == "__main__":
    main()
