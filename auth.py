
from ui import toast
import hmac as _hmac

def _otp_eq(a: str, b: str) -> bool:
    """مقایسه constant-time کد OTP"""
    if not a or not b:
        return False
    return _hmac.compare_digest(a.encode(), b.encode())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
🔐 مسیرهای احراز هویت سوزان
"""

from flask import Blueprint, request, session, redirect, url_for
from core import Auth, Security, audit, client_ip, get_db
import totp
from ui import render
from pathlib import Path

TEMPLATES = Path(__file__).parent / "templates"

bp = Blueprint("auth", __name__)


def _read(name: str) -> str:
    return (TEMPLATES / name).read_text(encoding="utf-8")


# ── migration: اطلاعات واقعی کاربران ──
def _migrate_users():
    from core import get_db
    with get_db() as c:
        cols = [r["name"] for r in c.execute("PRAGMA table_info(users)")]
        for name, ddl in [
            ("full_name", "ALTER TABLE users ADD COLUMN full_name TEXT DEFAULT ''"),
            ("phone", "ALTER TABLE users ADD COLUMN phone TEXT DEFAULT ''"),
            ("phone_verified", "ALTER TABLE users ADD COLUMN phone_verified INTEGER DEFAULT 0"),
        ]:
            if name not in cols:
                c.execute(ddl)

_migrate_users()


def _mask(phone):
    return (phone[:4] + "***" + phone[-2:]) if phone and len(phone) >= 7 else (phone or "")


@bp.route("/login", methods=["GET", "POST"])
def login():
    # اگر کاربر قبلاً login است، به داشبورد برود
    if "user_id" in session:
        return redirect("/dashboard")
    
    if request.method == "POST":
        ip = client_ip()
        if not Security.rate_check(ip, "login"):
            toast("error", "تلاش بیش از حد. چند دقیقه صبر کنید.", "ورود ناموفق")
            return redirect("/login")
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ok, user_id, msg = Auth.login(username, password)
        if not ok:
            Security.violation(ip, "login_fail")
            toast("error", msg, "ورود ناموفق")
            return redirect("/login")
        # اگر 2FA فعال است، به مرحله دوم برو
        if Auth.is_totp_enabled(user_id):
            session["pending_2fa_user_id"] = user_id
            audit("LOGIN_2FA_PENDING", ip, f"user={username}")
            return redirect("/login/totp")
        
        # OTP پیامکی (دمو): اگر شماره ثبت‌شده دارد
        import secrets as _sec
        import time as _t2
        from core import get_db
        with get_db() as c:
            urow = c.execute("SELECT id, phone FROM users WHERE id=?", (user_id,)).fetchone()
        if urow and urow["phone"]:
            code = f"{_sec.randbelow(1000000):06d}"
            session.clear()
            session["login_pending"] = {"user_id": user_id, "code": code,
                                        "exp": _t2.time() + 120, "tries": 0,
                                        "phone": urow["phone"]}
            audit("LOGIN_OTP_SENT", ip, f"user={username} (دمو)")
            return redirect("/login/phone")
        # Session regeneration برای جلوگیری از Session Fixation
        session.clear()
        session.permanent = True
        session.modified = True
        session["user_id"] = user_id
        audit("LOGIN_OK", ip, f"user={username}")
        return redirect("/dashboard")
    return render(_read("auth.html"), mode="login")



@bp.post("/register/resend")
def register_resend():
    """ارسال مجدد کد ثبت‌نام"""
    import secrets, time
    pend = session.get("reg_pending")
    if pend and pend.get("locked"): pend["tries"] = 4
    if not pend:
        return redirect("/register")
    pend = dict(pend)
    pend["code"] = f"{secrets.randbelow(1000000):06d}"
    pend["exp"] = time.time() + 120
    pend["tries"] = 0
    pend["locked"] = False
    session["reg_pending"] = pend
    session.modified = True
    return redirect("/register")


@bp.post("/login/phone/resend")
def login_phone_resend():
    """ارسال مجدد کد ورود"""
    import secrets, time
    pend = session.get("login_pending")
    if pend and pend.get("locked"): pend["tries"] = 4
    if not pend:
        return redirect("/login")
    pend = dict(pend)  # کپی تا session تغییر را detect کند
    pend["code"] = f"{secrets.randbelow(1000000):06d}"
    pend["exp"] = time.time() + 120
    pend["tries"] = 0
    pend["locked"] = False
    session["login_pending"] = pend
    session.modified = True
    return redirect("/login/phone")


@bp.route("/register", methods=["GET", "POST"])
def register():
    """ثبت‌نام دومرحله‌ای: اطلاعات → کد تأیید (دمو) → ساخت حساب"""
    import re as _re
    import time as _time
    import secrets as _sec
    from core import get_db
    if "user_id" in session:
        return redirect("/dashboard")

    if request.method == "POST":
        ip = client_ip()
        if not Security.rate_check(ip, "register"):
            toast("error", "تلاش بیش از حد. چند دقیقه صبر کنید.", "ثبت‌نام ناموفق")
            return redirect("/register")
        # مرحله ۲: تأیید کد
        if session.get("reg_pending") and request.form.get("code") is not None:
            pend = session.get("reg_pending")
            code = request.form.get("code", "").strip()
            if not pend or _time.time() > pend.get("exp", 0):
                session.pop("reg_pending", None)
                toast("error", "جلسه منقضی شد؛ دوباره شروع کنید.", "ثبت‌نام ناموفق")
                return redirect("/register")
            if pend.get("tries", 0) >= 4:
                pend["locked"] = True; session["reg_pending"] = pend; session.modified = True
                return render(_read("auth_verify.html"), demo_code=pend["code"], phone=pend["phone"], error="کد باطل شد؛ ارسال مجدد را بزن.",
                                            otp_action="/register", otp_submit="ثبت‌نام ←", otp_desc="کد تأیید ثبت‌نام",
                                            otp_resend_url="/register/resend", otp_cancel_url="/")
            if not _otp_eq(code, pend.get("code", "")):
                pend["tries"] = pend.get("tries", 0) + 1
                session["reg_pending"] = pend
                return render(_read("auth_verify.html"), demo_code=pend["code"],
                              phone=pend["phone"], error="کد نادرست است.", seconds_left=max(0, int(pend.get('exp', 0) - _time.time())), otp_action='/register', otp_submit='ثبت‌نام ←', otp_desc='کد تأیید ثبت‌نام', otp_resend_url='/register/resend', otp_cancel_url='/')
            ok, msg = Auth.register(pend["username"], pend["password"])
            if not ok:
                session.pop("reg_pending", None)
                toast("error", msg, "ثبت‌نام ناموفق")
                return redirect("/register")
            with get_db() as c:
                c.execute("UPDATE users SET full_name=?, phone=?, phone_verified=1 WHERE username=?",
                          (pend["full_name"], pend["phone"], pend["username"]))
                urow = c.execute("SELECT id FROM users WHERE username=?", (pend["username"],)).fetchone()
            session.pop("reg_pending", None)
            audit("REGISTER_OK", ip, f"user={pend['username']} phone={_mask(pend['phone'])}")
            # ورود خودکار: ثبت‌نام که کامل شد، مستقیم به پلتفرم
            session.clear()
            session.permanent = True
            session.modified = True
            session["user_id"] = urow["id"]
            return redirect("/dashboard")
        # مرحله ۱: دریافت اطلاعات
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")
        full_name = request.form.get("full_name", "").strip()
        phone = request.form.get("phone", "").strip()
        if password != password2:
            toast("error", "رمز عبور و تکرار آن یکسان نیست.", "ثبت‌نام ناموفق")
            return redirect("/register")
        if len(full_name) < 3:
            toast("error", "نام و نام خانوادگی را کامل وارد کنید.", "ثبت‌نام ناموفق")
            return redirect("/register")
        if not _re.match(r"^09\d{9}$", phone):
            toast("error", "شماره موبایل معتبر نیست (مثال: 09123456789).", "ثبت‌نام ناموفق")
            return redirect("/register")
        # چک uniqueness: شماره نباید قبلاً ثبت شده باشد
        with get_db() as c:
            phone_exists = c.execute("SELECT id, username FROM users WHERE phone=?", (phone,)).fetchone()
        if phone_exists:
            audit("REGISTER_DENIED", ip, f"phone={phone} already owned by user_id={phone_exists['id']}")
            toast("error", "این شماره موبایل قبلاً برای حساب دیگری ثبت شده است.", "ثبت‌نام ناموفق")
            return redirect("/register")
        code = f"{_sec.randbelow(1000000):06d}"
        session["reg_pending"] = {"username": username, "password": password,
                                  "full_name": full_name, "phone": phone,
                                  "code": code, "exp": _time.time() + 120, "tries": 0}
        audit("REGISTER_CODE", ip, f"user={username} (دمو)")
        return render(_read("auth_verify.html"), demo_code=code, phone=phone, otp_action="/register", otp_submit="ثبت‌نام ←", otp_desc="کد تأیید ثبت‌نام", otp_resend_url="/register/resend", otp_cancel_url="/")
    if session.get("reg_pending"):
        pend = session["reg_pending"]
        rem = max(0, int(pend.get("exp", 0) - _time.time()))
        return render(_read("auth_verify.html"), demo_code=pend.get("code") or None, phone=pend["phone"], seconds_left=rem, error=None if rem else "کد منقضی شد؛ ارسال مجدد را بزن.", otp_action="/register", otp_submit="ثبت‌نام ←", otp_desc="کد تأیید ثبت‌نام", otp_resend_url="/register/resend", otp_cancel_url="/")
    return render(_read("auth_register.html"))




@bp.route("/login/phone", methods=["GET", "POST"])
def login_phone():
    """مرحله دوم ورود: کد یک‌بار مصرف (فعلاً دمو)"""
    if request.method == "POST" and not Security.rate_check(client_ip(), "otp_verify"):
        return "429", 429
    import time as _time
    pend = session.get("login_pending")
    if not pend:
        return redirect("/login")
    if _time.time() > pend.get("exp", 0):
        return render(_read("auth_otp.html"), phone_mask=_mask(pend["phone"]), error="کد منقضی شد؛ ارسال مجدد را بزن.", otp_action="/login/phone", otp_submit="ورود ←", otp_desc="کد یک‌بار مصرف ورود", otp_resend_url="/login/phone/resend", otp_cancel_url="/login", otp_dead=True)
    if request.method == "POST":
        ip = client_ip()
        code = request.form.get("code", "").strip()
        if pend.get("tries", 0) >= 4:
            pend["locked"] = True; session["login_pending"] = pend; session.modified = True
            return render(_read("auth_otp.html"), demo_code=pend["code"], phone_mask=_mask(pend["phone"]), error="کد باطل شد؛ ارسال مجدد را بزن.",
                                            otp_action="/login/phone", otp_submit="ورود ←", otp_desc="کد یک‌بار مصرف ورود",
                                            otp_resend_url="/login/phone/resend", otp_cancel_url="/login")
        if not _otp_eq(code, pend.get("code", "")):
            pend["tries"] = pend.get("tries", 0) + 1
            session["login_pending"] = pend
            return render(_read("auth_otp.html"), demo_code=pend["code"],
                          phone_mask=_mask(pend["phone"]), error="کد نادرست است.", seconds_left=max(0, int(pend.get('exp', 0) - _time.time())), otp_action='/login/phone', otp_submit='ورود ←', otp_desc='کد یک‌بار مصرف ورود', otp_resend_url='/login/phone/resend', otp_cancel_url='/login')
        user_id = pend["user_id"]
        session.pop("login_pending", None)
        if Auth.is_totp_enabled(user_id):
            session["pending_2fa_user_id"] = user_id
            return redirect("/login/totp")
        session.clear()
        session.permanent = True
        session.modified = True
        session["user_id"] = user_id
        audit("LOGIN_OK", ip, f"user_id={user_id} (otp)")
        return redirect("/dashboard")
    return render(_read("auth_otp.html"), demo_code=pend["code"], phone_mask=_mask(pend["phone"]),
                    seconds_left=max(0, int(pend.get("exp", 0) - _time.time())),
                    otp_action="/login/phone", otp_submit="ورود ←", otp_desc="کد یک‌بار مصرف ورود",
                    otp_resend_url="/login/phone/resend", otp_cancel_url="/login")

@bp.route("/logout", methods=["GET", "POST"])
def logout():
    """خروج امن: صفحه هشدار + تأیید صریح (بدون کد)"""
    if request.method == "POST":
        if request.form.get("confirm") == "1" and request.form.get("ack") == "on":
            session.clear()
            return redirect("/login")
        return redirect("/dashboard")
    if "user_id" not in session:
        return redirect("/login")
    return render(_read("logout_confirm.html"))


def require_auth(fn):
    """دکوراتور: کاربر باید وارد شده باشد"""
    from functools import wraps
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper

# ═══════════════════════════════════════════════════════════
# 2FA (TOTP) — ورود دومرحله‌ای و مدیریت
# ═══════════════════════════════════════════════════════════
@bp.route("/login/totp", methods=["GET", "POST"])
def login_totp():
    """مرحله دوم ورود: دریافت کد TOTP یا کد پشتیبان"""
    pending_id = session.get("pending_2fa_user_id")
    if pending_id is None:
        return redirect("/login")
    
    if request.method == "POST":
        ip = client_ip()
        if not Security.rate_check(ip, "totp"):
            return render(_read("totp_login.html"),
                         error="تلاش بیش از حد. چند دقیقه صبر کنید.", otp_action="/login/totp", otp_submit="تأیید ←", otp_desc="کد برنامه authenticator یا کد پشتیبان", otp_no_timer=True, otp_no_resend=True, otp_cancel_url="/login")
        
        code = request.form.get("code", "").strip()
        
        # اول TOTP، بعد backup code
        ok, msg = Auth.verify_totp(pending_id, code)
        if not ok:
            ok, msg = Auth.use_backup_code(pending_id, code)
        
        if not ok:
            Security.violation(ip, "totp_login_fail")
            return render(_read("totp_login.html"), error=msg, otp_action="/login/totp", otp_submit="تأیید ←", otp_desc="کد برنامه authenticator یا کد پشتیبان", otp_no_timer=True, otp_no_resend=True, otp_cancel_url="/login")
        
        # ورود کامل
        session.pop("pending_2fa_user_id", None)
        session["user_id"] = pending_id
        audit("LOGIN_2FA_OK", ip, f"user_id={pending_id}")
        return redirect("/dashboard")
    
    return render(_read("totp_login.html"), otp_action="/login/totp", otp_submit="تأیید ←", otp_desc="کد برنامه authenticator یا کد پشتیبان", otp_no_timer=True, otp_no_resend=True, otp_cancel_url="/login")


@bp.route("/account/2fa", methods=["GET"])
@require_auth
def account_2fa():
    """صفحه مدیریت 2FA"""
    user_id = session["user_id"]
    enabled = Auth.is_totp_enabled(user_id)
    return render(_read("totp.html"), mode="manage", enabled=enabled)


@bp.route("/account/2fa/setup", methods=["POST"])
@require_auth
def account_2fa_setup():
    """شروع راه‌اندازی 2FA — نمایش QR و کدهای پشتیبان"""
    if request.method == "POST" and not Security.rate_check(client_ip(), "2fa"):
        return "429", 429
    user_id = session["user_id"]
    
    if Auth.is_totp_enabled(user_id):
        return redirect("/account/2fa")
    
    secret_b32, backup_codes = Auth.setup_totp(user_id)
    
    # ذخیره موقت در session برای مرحله activate
    session["totp_setup_secret"] = secret_b32
    session["totp_setup_backups"] = backup_codes
    
    # ساخت URI و QR
    with get_db() as conn:
        row = conn.execute("SELECT username FROM users WHERE id=?", (user_id,)).fetchone()
    username = row["username"] if row else "user"
    
    uri = totp.build_provisioning_uri("Soozan", username, secret_b32)
    qr_svg = totp.generate_qr_svg(uri)
    
    return render(_read("totp.html"), mode="setup",
                 secret=secret_b32, backup_codes=backup_codes,
                 qr_svg=qr_svg, uri=uri)


@bp.route("/account/2fa/activate", methods=["POST"])
@require_auth
def account_2fa_activate():
    """فعال‌سازی 2FA بعد از تأیید کد"""
    if request.method == "POST" and not Security.rate_check(client_ip(), "2fa"):
        return "429", 429
    user_id = session["user_id"]
    code = request.form.get("code", "").strip()
    
    ok, msg = Auth.activate_totp(user_id, code)
    if not ok:
        return render(_read("totp.html"), mode="setup_error", error=msg)
    
    # پاک کردن session موقت
    session.pop("totp_setup_secret", None)
    session.pop("totp_setup_backups", None)
    
    return redirect("/account/2fa")


@bp.route("/account/2fa/disable", methods=["POST"])
@require_auth
def account_2fa_disable():
    """غیرفعال‌سازی 2FA"""
    if request.method == "POST" and not Security.rate_check(client_ip(), "2fa"):
        return "429", 429
    user_id = session["user_id"]
    ok, msg = Auth.disable_totp(user_id)
    return redirect("/account/2fa")
