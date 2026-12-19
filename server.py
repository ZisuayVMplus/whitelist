import asyncio
import html
import os
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

import bot as discord_bot_mod
import db
import obfuscator
import security

DASHBOARD_USER = os.environ.get("DASHBOARD_USER", "admin")
DASHBOARD_PASSWORD = os.environ["DASHBOARD_PASSWORD"]
MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB
NONCE_TTL_SECONDS = 45

basic_auth = HTTPBasic()


def require_admin(credentials: HTTPBasicCredentials = Depends(basic_auth)) -> str:
    ok_user = security.constant_eq(credentials.username, DASHBOARD_USER)
    ok_pass = security.constant_eq(credentials.password, DASHBOARD_PASSWORD)
    if not (ok_user and ok_pass):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username


@asynccontextmanager
async def lifespan(app: FastAPI):
    await db.init_db()
    bot_token = os.environ.get("DISCORD_BOT_TOKEN")
    bot_task = None
    if bot_token:
        bot_task = asyncio.create_task(discord_bot_mod.bot.start(bot_token))
    try:
        yield
    finally:
        if bot_task:
            await discord_bot_mod.bot.close()
            bot_task.cancel()
        await db.close_db()


app = FastAPI(title="Whitelist Service", lifespan=lifespan)


class VerifyPayload(BaseModel):
    key: str
    nonce: str
    timestamp: int
    hwid_digest: str


class TamperPayload(BaseModel):
    key_preview: str = "unknown"
    reason: str = "tamper_detected"


@app.get("/health")
async def health():
    return {"ok": True}


@app.post("/api/v1/challenge")
async def create_challenge():
    nonce = security.generate_nonce()
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=NONCE_TTL_SECONDS)
    pool = db.get_pool()
    # เก็บกวาด nonce เก่าแบบเบาๆ
    await pool.execute("DELETE FROM auth_nonces WHERE expires_at < NOW()")
    await pool.execute(
        "INSERT INTO auth_nonces (nonce, expires_at) VALUES ($1, $2)",
        nonce,
        expires_at,
    )
    return {"nonce": nonce, "server_time": int(time.time())}


@app.post("/api/v1/verify")
async def verify_client(body: VerifyPayload, request: Request):
    pool = db.get_pool()
    ip_addr = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown")

    def fail_resp(code: str, log_reason: str, preview: str = ""):
        ts_now = int(time.time())
        sig = security.sign_verify_response(code, body.nonce, ts_now, body.hwid_digest, "")
        return {"ok": False, "code": code, "ts": ts_now, "nonce": body.nonce, "sig": sig}

    if not security.is_timestamp_fresh(body.timestamp):
        return fail_resp("stale_request", "timestamp_skew")

    # ตรวจและ consume nonce แบบ atomic กัน replay attack
    nonce_row = await pool.fetchrow(
        """
        UPDATE auth_nonces
        SET used = TRUE
        WHERE nonce = $1 AND used = FALSE AND expires_at > NOW()
        RETURNING nonce
        """,
        body.nonce,
    )
    if not nonce_row:
        await pool.execute(
            "INSERT INTO security_logs (event_type, ip_addr, reason) VALUES ($1, $2, $3)",
            "replay_or_bad_nonce", ip_addr, body.nonce[:12],
        )
        return fail_resp("invalid_nonce", "replay_or_bad_nonce")

    if len(body.hwid_digest) != 64:
        return fail_resp("invalid_hwid", "bad_hwid_digest_len")

    lookup_hash = security.hash_key(body.key.strip())
    key_row = await pool.fetchrow(
        "SELECT * FROM keys WHERE key_hash = $1 OR token_hash = $1",
        lookup_hash,
    )
    if not key_row or key_row["is_revoked"]:
        await pool.execute(
            "INSERT INTO security_logs (event_type, ip_addr, reason) VALUES ($1, $2, $3)",
            "key_invalid", ip_addr, "missing_or_revoked",
        )
        return fail_resp("key_invalid", "key_invalid")

    if key_row["expires_at"] and key_row["expires_at"] < datetime.now(timezone.utc):
        await pool.execute(
            "INSERT INTO security_logs (event_type, key_preview, ip_addr, reason) VALUES ($1, $2, $3, $4)",
            "key_expired", key_row["key_preview"], ip_addr, "expired",
        )
        return fail_resp("key_expired", "expired")

    server_hwid_hash = security.hash_hwid(body.hwid_digest)
    if not key_row["hwid_hash"]:
        await pool.execute(
            "UPDATE keys SET hwid_hash = $1 WHERE id = $2",
            server_hwid_hash,
            key_row["id"],
        )
    elif not security.constant_eq(key_row["hwid_hash"], server_hwid_hash):
        await pool.execute(
            "INSERT INTO security_logs (event_type, key_preview, ip_addr, reason) VALUES ($1, $2, $3, $4)",
            "hwid_mismatch", key_row["key_preview"], ip_addr, "mismatch",
        )
        return fail_resp("hwid_mismatch", "mismatch")

    script_row = await pool.fetchrow(
        "SELECT obfuscated_source, sha256 FROM scripts WHERE name = 'main'"
    )
    if not script_row:
        return fail_resp("script_missing", "main_script_not_uploaded")

    ts_now = int(time.time())
    sig = security.sign_verify_response(
        "ok", body.nonce, ts_now, body.hwid_digest, script_row["sha256"]
    )
    return {
        "ok": True,
        "code": "ok",
        "nonce": body.nonce,
        "ts": ts_now,
        "script_sha256": script_row["sha256"],
        "script": script_row["obfuscated_source"],
        "sig": sig,
    }


@app.post("/api/v1/report-tamper")
async def report_tamper(body: TamperPayload, request: Request):
    pool = db.get_pool()
    ip_addr = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown")
    await pool.execute(
        "INSERT INTO security_logs (event_type, key_preview, ip_addr, reason) VALUES ($1, $2, $3, $4)",
        "tamper_alert", body.key_preview[:32], ip_addr, body.reason[:120],
    )
    return {"received": True}


@app.get("/loader.lua", response_class=PlainTextResponse)
async def serve_loader():
    # สามารถอัปโหลด loader ที่ obfuscate แล้วเก็บไว้ใน scripts ชื่อ 'loader' ได้
    pool = db.get_pool()
    row = await pool.fetchrow("SELECT obfuscated_source FROM scripts WHERE name = 'loader'")
    if row:
        return row["obfuscated_source"]
    with open("loader.lua", "r", encoding="utf-8") as f:
        return f.read()


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(admin: str = Depends(require_admin)):
    pool = db.get_pool()
    keys_rows = await pool.fetch(
        "SELECT id, key_preview, discord_user_id, hwid_hash IS NOT NULL AS bound, expires_at, is_revoked FROM keys ORDER BY id DESC LIMIT 50"
    )
    logs_rows = await pool.fetch(
        "SELECT event_type, key_preview, ip_addr, reason, created_at FROM security_logs ORDER BY id DESC LIMIT 20"
    )
    key_trs = "".join(
        f"<tr><td>{r['id']}</td><td>{html.escape(r['key_preview'])}</td>"
        f"<td>{r['discord_user_id'] or '-'}</td><td>{'Yes' if r['bound'] else 'No'}</td>"
        f"<td>{r['expires_at'].strftime('%Y-%m-%d %H:%M') if r['expires_at'] else 'Permanent'}</td>"
        f"<td>{'Revoked' if r['is_revoked'] else 'Active'}</td></tr>"
        for r in keys_rows
    )
    log_trs = "".join(
        f"<tr><td>{html.escape(r['event_type'])}</td><td>{html.escape(r['key_preview'] or '-')}</td>"
        f"<td>{html.escape(r['ip_addr'] or '-')}</td><td>{html.escape(r['reason'] or '-')}</td>"
        f"<td>{r['created_at'].strftime('%Y-%m-%d %H:%M')}</td></tr>"
        for r in logs_rows
    )
    return f"""<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="utf-8">
<title>Whitelist Dashboard</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 960px; margin: 24px auto; padding: 0 16px; background: #0f172a; color: #e2e8f0; }}
  .card {{ background: #1e293b; padding: 16px; border-radius: 10px; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ border-bottom: 1px solid #334155; padding: 8px; text-align: left; }}
  input, select, button {{ padding: 8px 12px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #fff; }}
  button {{ background: #2563eb; border: none; cursor: pointer; }}
</style>
</head>
<body>
  <h1>Whitelist Service Dashboard</h1>
  <div class="card">
    <h2>อัปโหลด & Obfuscate สคริปต์ (ผ่าน LuauShield)</h2>
    <form action="/dashboard/upload" method="post" enctype="multipart/form-data">
      <select name="target">
        <option value="main">main (Main Script ที่ถูกซ่อนบน Server)</option>
        <option value="loader">loader (Loader ที่เสิร์ฟผ่าน /loader.lua)</option>
      </select>
      <input type="file" name="file" accept=".lua,.luau,.txt" required>
      <button type="submit">Upload & Obfuscate</button>
    </form>
  </div>
  <div class="card">
    <h2>Keys ล่าสุด</h2>
    <table><tr><th>ID</th><th>Key</th><th>Discord ID</th><th>HWID Bound</th><th>Expire</th><th>Status</th></tr>{key_trs}</table>
  </div>
  <div class="card">
    <h2>Security Logs ล่าสุด</h2>
    <table><tr><th>Event</th><th>Key</th><th>IP</th><th>Reason</th><th>Time</th></tr>{log_trs}</table>
  </div>
</body>
</html>"""


@app.post("/dashboard/upload")
async def upload_and_obfuscate(
    target: str = "main",
    file: UploadFile = File(...),
    admin: str = Depends(require_admin),
):
    if target not in ("main", "loader"):
        raise HTTPException(status_code=400, detail="Invalid target")
    if not file.filename or not file.filename.lower().endswith((".lua", ".luau", ".txt")):
        raise HTTPException(status_code=400, detail="รองรับเฉพาะไฟล์ .lua, .luau, .txt")

    raw_bytes = await file.read()
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="ไฟล์ใหญ่เกิน 2 MB")
    source_code = raw_bytes.decode("utf-8")

    obf_code = await obfuscator.obfuscate_luau(source_code)
    digest = security.sha256_hex(obf_code)

    pool = db.get_pool()
    await pool.execute(
        """
        INSERT INTO scripts (name, obfuscated_source, sha256, updated_at)
        VALUES ($1, $2, $3, NOW())
        ON CONFLICT (name)
        DO UPDATE SET obfuscated_source = EXCLUDED.obfuscated_source,
                      sha256 = EXCLUDED.sha256,
                      updated_at = NOW()
        """,
        target,
        obf_code,
        digest,
    )
    return {"ok": True, "target": target, "sha256": digest, "bytes": len(obf_code)}
