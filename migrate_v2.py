#!/usr/bin/env python3
"""migration ایمن به اسکیما v2 — idempotent"""
import sqlite3, sys
DB = "data/burn.db"
con = sqlite3.connect(DB)
cur = con.cursor()
ver = cur.execute("PRAGMA user_version").fetchone()[0]
print(f"نسخه فعلی: {ver}")
if ver >= 2:
    print("قبلاً v2 است؛ کاری نیست"); sys.exit(0)

# 1) users.eitaa_user_id (ورود یکپارچه ایتا - فاز 5)
cols = [r[1] for r in cur.execute("PRAGMA table_info(users)")]
if "eitaa_user_id" not in cols:
    cur.execute("ALTER TABLE users ADD COLUMN eitaa_user_id TEXT")
    cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_eitaa "
                "ON users(eitaa_user_id) WHERE eitaa_user_id IS NOT NULL")
    print("+ users.eitaa_user_id")

# 2) sessions (پایان همه نشست‌ها)
cur.execute("""
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_info TEXT DEFAULT '',
    is_trusted INTEGER DEFAULT 0,
    created_at REAL NOT NULL,
    last_active_at REAL NOT NULL,
    expires_at REAL NOT NULL
)""")
cur.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)")
print("+ sessions")

# 3) feedbacks (بازخورد کاربران - فاز 3)
cur.execute("""
CREATE TABLE IF NOT EXISTS feedbacks (
    id TEXT PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    priority TEXT NOT NULL DEFAULT 'normal',
    created_at REAL NOT NULL,
    resolved_at REAL
)""")
cur.execute("CREATE INDEX IF NOT EXISTS idx_feedbacks_status ON feedbacks(status)")
print("+ feedbacks")

# 4) admins (لیست اجازه ادمین - فاز 3/5)
cur.execute("""
CREATE TABLE IF NOT EXISTS admins (
    eitaa_user_id TEXT PRIMARY KEY,
    role TEXT NOT NULL DEFAULT 'owner',
    created_at REAL NOT NULL
)""")
print("+ admins")

cur.execute("PRAGMA user_version = 2")
con.commit(); con.close()
print("✅ migration به v2 کامل شد")
