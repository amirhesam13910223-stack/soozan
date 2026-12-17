#!/usr/bin/env python3
import os, io, time, random, re, subprocess, requests
os.environ["SOOZAN_DEV_MODE"] = "1"
from scanner import scan_file, should_block_upload, deep_scan
P = F = 0
def ok(m):
    global P; P += 1; print(f"  ✓ {m}")
def bad(m):
    global F; F += 1; print(f"  ✗ {m}")

eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
ok("EICAR رد شد") if should_block_upload(scan_file(eicar, "virus.txt", "text")) else bad("EICAR پذیرفته شد!")
ok("php در لباس jpg رد شد") if should_block_upload(scan_file(b"<?php system($_GET['c']); ?>", "photo.jpg", "image")) else bad("جعل پسوند پذیرفته شد")
ok("PDF با JavaScript رد شد") if should_block_upload(scan_file(b"%PDF-1.4 /JavaScript (alert(1))", "doc.pdf", "pdf")) else bad("PDF فعال پذیرفته شد")
ok("SVG با script رد شد") if should_block_upload(scan_file(b'<svg xmlns="x"><script>alert(1)</script></svg>', "img.svg", "image")) else bad("SVG فعال پذیرفته شد")
ok("txt سالم پذیرفته شد") if not should_block_upload(scan_file(b"hello world plain text", "note.txt", "text")) else bad("txt سالم رد شد")
ok("png سالم پذیرفته شد") if not should_block_upload(scan_file(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64, "img.png", "image")) else bad("png سالم رد شد")

subprocess.run(["pkill", "-9", "-f", "python.*app.py"],
             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1)
proc = subprocess.Popen(["bash", "run.sh"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(30):
    try:
        if requests.get("http://127.0.0.1:8000/health", timeout=2).status_code == 200:
            break
    except Exception:
        pass
    time.sleep(1)
try:
    s = requests.Session(); s.get("http://127.0.0.1:8000/test/clear-ban")
    u = f"sc_{int(time.time())}_{random.randint(100,999)}"
    r = s.post("http://127.0.0.1:8000/register", data={"username": u, "password": "ScanPass123",
        "password2": "ScanPass123", "full_name": "Scan", "phone": "09" + str(random.randint(100000000, 999999999))})
    m = re.search(r'data-demo-code="(\d{6})"', r.text)
    if m:
        s.post("http://127.0.0.1:8000/register", data={"step": "2", "code": m.group(1)})
        r = s.post("http://127.0.0.1:8000/api/upload",
                   files={"file": ("virus.txt", io.BytesIO(eicar), "text/plain")})
        ok("آپلود EICAR از API رد شد (422)") if r.status_code == 422 else bad(f"آپلود EICAR: {r.status_code}")
        r = s.post("http://127.0.0.1:8000/api/upload",
                   files={"file": ("note.txt", io.BytesIO(b"clean content"), "text/plain")})
        ok("آپلود سالم پذیرفته شد") if r.status_code == 200 else bad(f"آپلود سالم: {r.status_code}")
    else:
        bad(f"ثبت‌نام تست اسکن ناموفق status={r.status_code} body={r.text[:150]!r}")
finally:
    proc.terminate()
    print(f"\n📊 اسکنر: موفق={P} شکست={F}")
    raise SystemExit(1 if F else 0)
