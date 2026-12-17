#!/usr/bin/env python3
"""تست‌های طلایی فاز ۱ — جداسازی، گیت‌ها، رمزنگاری، حذف امن، یکپارچگی داده"""
import os, sys, time, random, re, sqlite3, subprocess, signal
os.environ["SOOZAN_DEV_MODE"] = "1"
import requests
BASE = "http://127.0.0.1:8000"
P = F = 0
def ok(m):
    global P; P += 1; print(f"  ✓ {m}")
def bad(m):
    global F; F += 1; print(f"  ✗ {m}")

proc = subprocess.Popen(["bash", "run.sh"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(5)

def new_user(tag):
    s = requests.Session()
    s.get(f"{BASE}/test/clear-ban")
    u = f"g_{tag}_{int(time.time())}_{random.randint(100,999)}"
    pw = "GoldenPass123"
    ph = "09" + str(random.randint(100000000, 999999999))
    r = s.post(f"{BASE}/register", data={"username": u, "password": pw, "password2": pw,
                                         "full_name": "Golden", "phone": ph})
    m = re.search(r'data-demo-code="(\d{6})"', r.text)
    if not m: return None, None
    s.post(f"{BASE}/register", data={"step": "2", "code": m.group(1)})
    return s, u

try:
    print("── G1: جداسازی داده A/B ──")
    sa, ua = new_user("a"); sb, ub = new_user("b")
    if sa and sb:
        ok("دو کاربر ساخته شد")
        ra = sa.get(f"{BASE}/dashboard"); rb = sb.get(f"{BASE}/dashboard")
        ok("داشبورد A فقط مال A") if ua in ra.text and ub not in ra.text else bad("نشت نام B در داشبورد A")
        ok("داشبورد B فقط مال B") if ub in rb.text and ua not in rb.text else bad("نشت نام A در داشبورد B")
        r = sb.get(f"{BASE}/manage/panel/INVALID_TOKEN")
        safe = r.status_code in (302, 404) or (r.status_code == 200 and ("نامعتبر" in r.text or "admin_code" in r.text))
        ok("توکن مدیریت نامعتبر بی‌خطر رد شد") if safe else bad(f"توکن نامعتبر: {r.status_code}")
    else:
        bad("ساخت کاربر طلایی ناموفق")

    print("── G2: گیت ادمین پلتفرم ──")
    r = requests.get(f"{BASE}/admin", headers={"Host": "evil.example.com"})
    ok("/admin با Host خارجی = 404") if r.status_code == 404 else bad(f"Host خارجی: {r.status_code}")
    r = requests.get(f"{BASE}/admin")
    ok("/admin محلی هنوز ساخته نشده = 404") if r.status_code == 404 else bad(f"محلی: {r.status_code}")
    r = requests.get(f"{BASE}/manage", headers={"Host": "evil.example.com"})
    ok("/manage برای مالک از هر جا باز است") if r.status_code == 200 else bad(f"/manage خارجی: {r.status_code}")

    print("── G3: گیت‌های rate جدید ──")
    s = requests.Session(); s.get(f"{BASE}/test/clear-ban")
    codes = [s.post(f"{BASE}/login/phone", data={"code": "000000"}).status_code for _ in range(30)]
    ok("otp_verify زیر رگبار 429 داد") if 429 in codes else bad(f"otp_verify: {set(codes)}")

    print("── G4: رمزنگاری + دستکاری ──")
    import core
    enc = getattr(core, "Crypto", None) or getattr(core, "FileCrypto", None)
    if enc is None:
        for nm in dir(core):
            ob = getattr(core, nm)
            if isinstance(ob, type) and hasattr(ob, "encrypt_file"): enc = ob; break
    if enc:
        ct, wk = enc.encrypt_file(b"golden secret")
        ok("رمزگشایی دقیق") if enc.decrypt_file(ct, wk) == b"golden secret" else bad("رمزگشایی غلط")
        try:
            enc.decrypt_file(ct[:-1] + bytes([ct[-1] ^ 1]), wk); bad("دستکاری پذیرفته شد!")
        except Exception: ok("دستکاری ciphertext رد شد")
    else:
        bad("کلاس رمزنگاری یافت نشد")

    print("── G5: آنتروپی شناسه‌ها ──")
    gen = getattr(core, "gen_uid", None) or getattr(core, "new_uid", None)
    if gen is None:
        for nm in dir(core):
            if "uid" in nm.lower() and callable(getattr(core, nm)): gen = getattr(core, nm); break
    if gen:
        ids = [gen() for _ in range(200)]
        ok("۲۰۰ uid یکتا و ۶۴ کاراکتر") if len(set(ids)) == 200 and all(len(i) == 64 for i in ids) else bad("uid مشکل دارد")
    else:
        bad("تابع uid یافت نشد")

    print("── G6: یکپارچگی داده + کلید ──")
    con = sqlite3.connect("data/burn.db")
    ic = con.execute("PRAGMA integrity_check").fetchone()[0]
    ok("integrity_check = ok") if ic == "ok" else bad(f"integrity: {ic}")
    con.close()
    st = os.stat("data/.master.key")
    ok("مجوز کلید ۶۰۰") if oct(st.st_mode)[-3:] == "600" else bad("مجوز کلید")
finally:
    proc.terminate()
    try: proc.wait(timeout=5)
    except Exception: proc.kill()
    print(f"\n📊 طلایی: موفق={P} شکست={F}")
    sys.exit(1 if F else 0)
