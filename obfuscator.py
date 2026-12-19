import os
import httpx

BASE_URL = os.environ.get(
    "LUAUSHIELD_BASE_URL", "https://luaushield-obfuscator.onrender.com"
).rstrip("/")
API_KEY = os.environ["LUAUSHIELD_API_KEY"]
REQUEST_TIMEOUT = float(os.environ.get("LUAUSHIELD_TIMEOUT", "120"))


async def obfuscate_luau(source_code: str) -> str:
    url = f"{BASE_URL}/v1/obfuscate"
    headers = {
        "X-API-Key": API_KEY,
        "Content-Type": "text/plain",
    }
    timeout = httpx.Timeout(REQUEST_TIMEOUT, connect=30.0)

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(
                url,
                params={"raw": "1"},
                headers=headers,
                content=source_code.encode("utf-8"),
            )
    except httpx.TimeoutException as exc:
        raise RuntimeError(
            "LuauShield ใช้เวลานานเกินกำหนด (อาจกำลังตื่นจาก cold start บน Render) กรุณาลองอัปโหลดอีกครั้ง"
        ) from exc
    except httpx.RequestError as exc:
        raise RuntimeError(f"เชื่อมต่อ LuauShield ไม่สำเร็จ: {type(exc).__name__}") from exc

    if not resp.is_success:
        detail = resp.text.strip()[:200]
        raise RuntimeError(f"LuauShield ส่งกลับ HTTP {resp.status_code}: {detail}")

    obf_code = resp.text
    if not obf_code.strip():
        raise ValueError("LuauShield ส่งไฟล์ว่างกลับมา")

    return obf_code
