local HttpService = game:GetService("HttpService")
local RbxAnalytics = game:GetService("RbxAnalyticsService")

local SERVER_URL = "https://YOUR-SERVICE.onrender.com"
local CLIENT_SALT = "REPLACE_WITH_UNIQUE_CLIENT_SALT"
local RESPONSE_SECRET = "REPLACE_WITH_SAME_RESPONSE_SECRET"

local USER_KEY = (getgenv and getgenv().SCRIPT_KEY) or _G.SCRIPT_KEY or ""

local httpReq = request or http_request or (syn and syn.request) or (fluxus and fluxus.request)

local function postJson(url, bodyTbl)
    local payload = HttpService:JSONEncode(bodyTbl)
    if httpReq then
        local res = httpReq({
            Url = url,
            Method = "POST",
            Headers = { ["Content-Type"] = "application/json" },
            Body = payload,
        })
        if res and res.Body then
            return true, res.StatusCode or 200, res.Body
        end
        return false, 0, nil
    end
    return false, 0, nil
end

local function triggerAntiCrack(reason)
    -- แจ้ง server แบบเงียบๆ (ไม่ให้ error ขัดจังหวะ)
    pcall(function()
        postJson(SERVER_URL .. "/api/v1/report-tamper", {
            key_preview = string.sub(USER_KEY, 1, 8),
            reason = tostring(reason or "tamper_detected"),
        })
    end)
    -- Loop 30 รอบ ตามรูปแบบที่ต้องการ
    for i = 1, 30 do
        warn("5 5 5 5 5")
    end
    warn("failed")
end

local function sha256(str)
    if crypt and crypt.hash then
        return string.lower(crypt.hash(str, "sha256"))
    end
    error("MISSING_SHA256_BACKEND")
end

local function hmacSha256(secret, message)
    if crypt and crypt.hmac then
        return string.lower(crypt.hmac(secret, message, "sha256"))
    end
    error("MISSING_HMAC_BACKEND")
end

local function getHashedHwid()
    local raw = ""
    if gethwid then
        raw = tostring(gethwid())
    else
        pcall(function()
            raw = RbxAnalytics:GetClientId()
        end)
    end
    -- ไม่ส่ง raw HWID ออกไปตรงๆ ส่งเฉพาะค่า hash ผสม salt
    return sha256(CLIENT_SALT .. "|" .. raw)
end

-- เริ่มขั้นตอนตรวจสอบ
warn("loading")

if USER_KEY == "" then
    warn("failed")
    return
end

-- กัน hook ฟังก์ชันพื้นฐานแบบเบื้องต้น (ลดโอกาส bypass ง่ายๆ)
if isfunctionhooked then
    if isfunctionhooked(warn) or (httpReq and isfunctionhooked(httpReq)) then
        triggerAntiCrack("function_hooked")
        return
    end
end

warn("calling server")

-- 1) ขอ Nonce แบบใช้ครั้งเดียว
local okChal, statusChal, rawChal = postJson(SERVER_URL .. "/api/v1/challenge", {})
if not okChal or statusChal ~= 200 then
    warn("failed")
    return
end

local decodedChal, chal = pcall(function()
    return HttpService:JSONDecode(rawChal)
end)
if not decodedChal or type(chal) ~= "table" or type(chal.nonce) ~= "string" then
    triggerAntiCrack("bad_challenge_payload")
    return
end

local hwidDigest = getHashedHwid()
local clientTs = chal.server_time or os.time()

-- 2) ส่งคำขอตรวจสอบ
local okVer, statusVer, rawVer = postJson(SERVER_URL .. "/api/v1/verify", {
    key = USER_KEY,
    nonce = chal.nonce,
    timestamp = clientTs,
    hwid_digest = hwidDigest,
})
if not okVer or statusVer ~= 200 then
    warn("failed")
    return
end

local decodedVer, res = pcall(function()
    return HttpService:JSONDecode(rawVer)
end)
if not decodedVer or type(res) ~= "table" then
    triggerAntiCrack("bad_verify_json")
    return
end

-- 3) ตรวจลายเซ็นจาก server (กัน fake server / แก้ response)
local expectedCode = res.ok and "ok" or tostring(res.code or "")
local expectedSha = res.ok and tostring(res.script_sha256 or "") or ""
local signPayload = expectedCode .. "|" .. tostring(res.nonce) .. "|" .. tostring(res.ts) .. "|" .. hwidDigest .. "|" .. expectedSha
local expectedSig = hmacSha256(RESPONSE_SECRET, signPayload)

if tostring(res.nonce) ~= chal.nonce or tostring(res.sig) ~= expectedSig then
    triggerAntiCrack("invalid_server_signature")
    return
end

if not res.ok then
    warn("failed")
    return
end

-- 4) ตรวจความถูกต้องของ main script ก่อนโหลดรัน
if type(res.script) ~= "string" or sha256(res.script) ~= expectedSha then
    triggerAntiCrack("script_integrity_mismatch")
    return
end

local fn, compileErr = loadstring(res.script)
if type(fn) ~= "function" then
    warn("failed")
    return
end

warn("successfully")
fn()
