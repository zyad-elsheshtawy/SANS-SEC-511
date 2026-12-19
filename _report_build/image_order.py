import fitz
doc = fitz.open(r"C:\Users\SKYTOP\Downloads\AndroGoat_Static_Analysis_Final_Report.pdf")
for i, p in enumerate(doc):
    infos = p.get_image_info(xrefs=True)
    if not infos:
        continue
    infos = sorted(infos, key=lambda d: (round(d["bbox"][1], 1), round(d["bbox"][0], 1)))
    print(f"--- page {i+1} ---")
    for d in infos:
        x0, y0, x1, y1 = d["bbox"]
        print(f"  xref={d.get('xref')} y={y0:.0f}-{y1:.0f} x={x0:.0f}-{x1:.0f} {x1-x0:.0f}x{y1-y0:.0f}")
