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

function normalizeLang(raw) {
  const s = String(raw || "").split(",")[0].split(";")[0].trim().toLowerCase();
  if (s.startsWith("en")) return "en";
  if (s.includes("zh-cn") || s.includes("zh-sg") || s.includes("hans")) return "zh-CN";
  if (s.startsWith("zh")) return "zh-HK";
  return s ? "en" : "zh-HK";
}

const REDEEM_MSG = {
  "zh-HK": {
    rateLimit: "驗證次數過多，請稍後 10 分鐘再試。",
    invalidJson: "請求格式無效。",
    invalidFormat: "啟用碼格式無效。",
    missingCode: "請輸入 Pro 啟用碼。",
    burnedCode: "此舊版示範碼已停用，請完成轉帳後聯絡 +852 9792 9656 獲取專屬啟用碼。",
    unavailable: "啟用碼服務尚未設定完成，請聯絡 +852 9792 9656 協助開通。",
    invalidCode: "啟用碼無效，請完成轉帳後聯絡 +852 9792 9656 獲取啟用碼。",
    okPartner: "驗證成功！已開通合作夥伴多店 Pro 專屬版。",
    okAnnual: "驗證成功！已開通 Founder 年費 Pro 分店版（全年無限合規排更與出糧存證）。",
    okMonthly: "驗證成功！已開通 Pro 分店版。"
  },
  "zh-CN": {
    rateLimit: "验证次数过多，请稍后 10 分钟再试。",
    invalidJson: "请求格式无效。",
    invalidFormat: "激活码格式无效。",
    missingCode: "请输入 Pro 激活码。",
    burnedCode: "此旧版演示码已停用，请完成转账后联系 +852 9792 9656 获取专属激活码。",
    unavailable: "激活码服务尚未配置完成，请联系 +852 9792 9656 协助开通。",
    invalidCode: "激活码无效，请完成转账后联系 +852 9792 9656 获取激活码。",
    okPartner: "验证成功！已开通合作伙伴多店 Pro 专属版。",
    okAnnual: "验证成功！已开通 Founder 年费 Pro 门店版（全年无限合规排班与发薪存证）。",
    okMonthly: "验证成功！已开通 Pro 门店版。"
  },
  en: {
    rateLimit: "Too many verification attempts. Please wait 10 minutes and try again.",
    invalidJson: "Invalid request format.",
    invalidFormat: "Invalid activation code format.",
    missingCode: "Please enter your Pro activation code.",
    burnedCode: "This legacy demo code has been retired. After payment, contact +852 9792 9656 for your activation code.",
    unavailable: "Activation service is not configured yet. Please contact +852 9792 9656 for assistance.",
    invalidCode: "Invalid activation code. After payment, contact +852 9792 9656 to receive your code.",
    okPartner: "Verified! Partner Multi-Branch Pro is now unlocked.",
    okAnnual: "Verified! Founder Annual Pro is now unlocked (unlimited compliance & payroll packs).",
    okMonthly: "Verified! Pro Branch Plan is now unlocked."
  }
};

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store, max-age=0");

  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const hdrLang = normalizeLang(req.headers["accept-language"]);
  const hm = REDEEM_MSG[hdrLang] || REDEEM_MSG["zh-HK"];

  const ip = getClientIp(req);
  if (!checkRateLimit(ip)) {
    return res.status(429).json({
      valid: false,
      message: hm.rateLimit
    });
  }

  let body = req.body;
  if (typeof body === "string") {
    try { body = JSON.parse(body); } catch {
      return res.status(400).json({ valid: false, message: hm.invalidJson });
    }
  }
  const lang = normalizeLang(body?.lang || req.headers["accept-language"]);
  const m = REDEEM_MSG[lang] || REDEEM_MSG["zh-HK"];

  const rawCode = typeof body?.code === "string" ? body.code.trim().toUpperCase() : "";
  if (rawCode.length > 64) {
    return res.status(400).json({ valid: false, message: m.invalidFormat });
  }
  if (!rawCode) {
    return res.status(400).json({ valid: false, message: m.missingCode });
  }

  if (BURNED_LEGACY_CODES.has(rawCode)) {
    return res.status(403).json({
      valid: false,
      message: m.burnedCode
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
      message: m.unavailable
    });
  }

  if (!constantTimeMatchAny(rawCode, validCodes)) {
    return res.status(403).json({
      valid: false,
      message: m.invalidCode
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
    message: isPartner ? m.okPartner : isAnnual ? m.okAnnual : m.okMonthly
  });
}
