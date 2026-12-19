import fitz
from pathlib import Path

src = Path(r"C:\Users\SKYTOP\Downloads\AndroGoat_Static_Analysis_Final_Report.pdf")
out = Path(r"D:\SANS SEC 511\_report_build\figures")
out.mkdir(parents=True, exist_ok=True)
doc = fitz.open(src)
seen = set()
for i, p in enumerate(doc):
    n = 0
    for img in p.get_images(full=True):
        xref = img[0]
        info = doc.extract_image(xref)
        n += 1
        name = f"p{i+1:02d}_{n}_{info['width']}x{info['height']}.{info['ext']}"
        if xref not in seen:
            (out / name).write_bytes(info["image"])
            seen.add(xref)
        print(f"p{i+1:02d} xref={xref} {info['width']}x{info['height']} {info['ext']} {len(info['image'])//1024}KB -> {name}")
print("unique", len(seen))
