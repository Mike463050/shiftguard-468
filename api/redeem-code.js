// Vercel Serverless Function: /api/redeem-code
// Hardened server-side Pro activation code verifier:
// - Fail-closed if PRO_ACTIVATION_CODES is unset (no hardcoded public fallback codes)
// - Permanently revokes previously exposed legacy demo codes
// - SHA-256 + crypto.timingSafeEqual verification
// - Vercel edge IP rate limiting with bounded Map & Cache-Control: no-store

import crypto from "node:crypto";

const BURNED_LEGACY_CODES = new Set([
  "SG468-PRO-2026",
  "SHIFTGUARD-PRO",
  "HK468-VIP"
]);

const rateBucket = new Map();
const MAX_BUCKET_SIZE = 5000;

function getClientIp(req) {
  const vercelFwd = req.headers["x-vercel-forwarded-for"];
  const realIp = req.headers["x-real-ip"];
  const fwd = req.headers["x-forwarded-for"];
  const raw = vercelFwd || realIp || fwd || req.socket?.remoteAddress || "unknown";
  return String(raw).split(",")[0].trim() || "unknown";
}

function checkRateLimit(ip, limit = 10, windowMs = 10 * 60 * 1000) {
  const now = Date.now();
  if (rateBucket.size > MAX_BUCKET_SIZE) {
    for (const [key, timestamps] of rateBucket.entries()) {
      const alive = timestamps.filter(ts => now - ts < windowMs);
      if (alive.length === 0) rateBucket.delete(key);
      else rateBucket.set(key, alive);
    }
  }
  const entry = rateBucket.get(ip) || [];
  const recent = entry.filter(ts => now - ts < windowMs);
  if (recent.length >= limit) return false;
  recent.push(now);
  rateBucket.set(ip, recent);
  return true;
}

function sha256Buf(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest();
}

function constantTimeMatchAny(candidate, validCodes) {
  const candidateHash = sha256Buf(candidate);
  let matched = false;
  for (const code of validCodes) {
    const targetHash = sha256Buf(code);
    if (crypto.timingSafeEqual(candidateHash, targetHash)) {
      matched = true;
    }
  }
  return matched;
}

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store, max-age=0");

  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const ip = getClientIp(req);
  if (!checkRateLimit(ip)) {
    return res.status(429).json({
      valid: false,
      message: "驗證次數過多，請稍後 10 分鐘再試。"
    });
  }

  let body = req.body;
  if (typeof body === "string") {
    try { body = JSON.parse(body); } catch { return res.status(400).json({ valid: false, message: "請求格式無效。" }); }
  }
  const rawCode = typeof body?.code === "string" ? body.code.trim().toUpperCase() : "";
  if (rawCode.length > 64) {
    return res.status(400).json({ valid: false, message: "啟用碼格式無效。" });
  }
  if (!rawCode) {
    return res.status(400).json({ valid: false, message: "請輸入 Pro 啟用碼。" });
  }

  if (BURNED_LEGACY_CODES.has(rawCode)) {
    return res.status(403).json({
      valid: false,
      message: "此舊版示範碼已停用，請完成轉帳後聯絡 +852 9792 9656 獲取專屬啟用碼。"
    });
  }

  const envRaw = String(process.env.PRO_ACTIVATION_CODES || "");
  const validCodes = envRaw
    .split(",")
    .map(c => c.trim().toUpperCase())
    .filter(c => c.length >= 6 && !BURNED_LEGACY_CODES.has(c));

  if (validCodes.length === 0) {
    return res.status(503).json({
      valid: false,
      error: "ACTIVATION_UNAVAILABLE",
      message: "啟用碼服務尚未設定完成，請聯絡 +852 9792 9656 協助開通。"
    });
  }

  if (!constantTimeMatchAny(rawCode, validCodes)) {
    return res.status(403).json({
      valid: false,
      message: "啟用碼無效，請完成轉帳後聯絡 +852 9792 9656 獲取啟用碼。"
    });
  }

  const isPartner = rawCode.startsWith("PARTNER-");
  const isAnnual = rawCode.startsWith("ANNUAL-") || rawCode.startsWith("FOUNDER-");
  const tier = isPartner ? "partner_monthly" : isAnnual ? "founder_annual" : "pro_monthly";
  return res.status(200).json({
    valid: true,
    plan: "pro",
    tier,
    multiBranch: isPartner,
    message: isPartner
      ? "驗證成功！已開通合作夥伴多店 Pro 專屬版。"
      : isAnnual
        ? "驗證成功！已開通 Founder 年費 Pro 分店版（全年無限合規排更與出糧存證）。"
        : "驗證成功！已開通 Pro 分店版。"
  });
}
