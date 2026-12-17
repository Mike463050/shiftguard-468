// Vercel Serverless Function: /api/redeem-code
// Hardened server-side Pro & Audit Pack activation code verifier:
// - Fail-closed if PRO_ACTIVATION_CODES & PRO_ACTIVATION_SECRET are unset
// - Permanently revokes legacy public demo codes
// - Supports static env codes (PRO_ACTIVATION_CODES / AUDIT_ACTIVATION_CODES)
// - Supports stateless expiring HMAC codes: SGA1-(PRO|ANNUAL|AUDIT|PARTNER)-YYYYMMDD-HMAC10
// - Issues signed licenseReceipt (tier.expiresAt.sig12) for offline/backup tamper resistance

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

function hmacHex(secret, payload, len = 10) {
  return crypto.createHmac("sha256", secret).update(payload, "utf8").digest("hex").slice(0, len).toUpperCase();
}

function constantTimeHexEq(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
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
    missingCode: "請輸入 Pro 或審計包啟用碼。",
    burnedCode: "此舊版示範碼已停用，請完成轉帳後聯絡 +852 9792 9656 獲取專屬啟用碼。",
    expiredCode: "此啟用碼已過期，請聯絡 +852 9792 9656 續期或升級 Founder 年費版。",
    unavailable: "啟用碼服務尚未設定完成，請聯絡 +852 9792 9656 協助開通。",
    invalidCode: "啟用碼無效，請完成轉帳後聯絡 +852 9792 9656 獲取啟用碼。",
    okAudit: "驗證成功！已開通 30 日「468/713 勞工處審計懶人包」（14 天內升級年費版可全額抵扣 HK$388）。",
    okPartner: "驗證成功！已開通合作夥伴多店 Pro 專屬版。",
    okAnnual: "驗證成功！已開通 Founder 年費 Pro 分店版（全年無限合規排更與出糧存證）。",
    okMonthly: "驗證成功！已開通 Pro 分店版。"
  },
  "zh-CN": {
    rateLimit: "验证次数过多，请稍后 10 分钟再试。",
    invalidJson: "请求格式无效。",
    invalidFormat: "激活码格式无效。",
    missingCode: "请输入 Pro 或审计包激活码。",
    burnedCode: "此旧版演示码已停用，请完成转账后联系 +852 9792 9656 获取专属激活码。",
    expiredCode: "此激活码已过期，请联系 +852 9792 9656 续期或升级年费版。",
    unavailable: "激活码服务尚未配置完成，请联系 +852 9792 9656 协助开通。",
    invalidCode: "激活码无效，请完成转账后联系 +852 9792 9656 获取激活码。",
    okAudit: "验证成功！已开通 30 日 468/713 审计包（14 天内升级年费版可全额抵扣 HK$388）。",
    okPartner: "验证成功！已开通合作伙伴多店 Pro 专属版。",
    okAnnual: "验证成功！已开通 Founder 年费 Pro 门店版（全年无限合规排班与发薪存证）。",
    okMonthly: "验证成功！已开通 Pro 门店版。"
  },
  en: {
    rateLimit: "Too many verification attempts. Please wait 10 minutes and try again.",
    invalidJson: "Invalid request format.",
    invalidFormat: "Invalid activation code format.",
    missingCode: "Please enter your activation code.",
    burnedCode: "This legacy demo code has been retired. After payment, contact +852 9792 9656 for your activation code.",
    expiredCode: "This activation code has expired. Contact +852 9792 9656 to renew or upgrade to Founder Annual.",
    unavailable: "Activation service is not configured yet. Please contact +852 9792 9656 for assistance.",
    invalidCode: "Invalid activation code. After payment, contact +852 9792 9656 to receive your code.",
    okAudit: "Verified! 30-Day 468/713 Audit Pack unlocked (100% HK$388 credit toward Founder Annual within 14 days).",
    okPartner: "Verified! Partner Multi-Branch Pro is now unlocked.",
    okAnnual: "Verified! Founder Annual Pro is now unlocked (unlimited compliance & payroll packs).",
    okMonthly: "Verified! Pro Branch Plan is now unlocked."
  }
};

function buildActivationResponse(tier, expiresAt, signingSecret, m) {
  const isPartner = tier === "partner_monthly";
  const isAnnual = tier === "founder_annual";
  const isAudit = tier === "auditpack";
  const now = Date.now();
  const upgradeOfferEndsAt = isAudit ? Math.min(expiresAt, now + 14 * 86400 * 1000) : null;
  const sig = hmacHex(signingSecret, `RCPT:${tier}:${expiresAt}`, 12);
  const licenseReceipt = `${tier}.${expiresAt}.${sig}`;
  const message = isPartner ? m.okPartner : isAnnual ? m.okAnnual : isAudit ? m.okAudit : m.okMonthly;
  return {
    valid: true,
    plan: "pro",
    tier,
    multiBranch: isPartner,
    expiresAt,
    upgradeOfferEndsAt,
    licenseReceipt,
    message
  };
}

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store, max-age=0");

  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const hdrLang = normalizeLang(req.headers["accept-language"]);
  const hm = REDEEM_MSG[hdrLang] || REDEEM_MSG["zh-HK"];

  const ip = getClientIp(req);
  if (!checkRateLimit(ip)) {
    return res.status(429).json({ valid: false, message: hm.rateLimit });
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
    return res.status(403).json({ valid: false, message: m.burnedCode });
  }

  const envProRaw = String(process.env.PRO_ACTIVATION_CODES || "");
  const envAuditRaw = String(process.env.AUDIT_ACTIVATION_CODES || "");
  const signingSecret = String(process.env.PRO_ACTIVATION_SECRET || envProRaw || "").trim();

  const validProCodes = envProRaw
    .split(",")
    .map(c => c.trim().toUpperCase())
    .filter(c => c.length >= 6 && !BURNED_LEGACY_CODES.has(c));

  const validAuditCodes = envAuditRaw
    .split(",")
    .map(c => c.trim().toUpperCase())
    .filter(c => c.length >= 6 && !BURNED_LEGACY_CODES.has(c));

  if (!signingSecret && validProCodes.length === 0 && validAuditCodes.length === 0) {
    return res.status(503).json({
      valid: false,
      error: "ACTIVATION_UNAVAILABLE",
      message: m.unavailable
    });
  }

  // Path A: Stateless HMAC Code: SGA1-(PRO|ANNUAL|AUDIT|PARTNER)-YYYYMMDD-HMAC10
  const hmacMatch = rawCode.match(/^SGA1-(PRO|ANNUAL|AUDIT|PARTNER)-(\d{8})-([A-F0-9]{10})$/);
  if (hmacMatch && signingSecret) {
    const [, rawTier, ymd, providedMac] = hmacMatch;
    const expectedMac = hmacHex(signingSecret, `SGA1:${rawTier}:${ymd}`, 10);
    if (!constantTimeHexEq(providedMac, expectedMac)) {
      return res.status(403).json({ valid: false, message: m.invalidCode });
    }
    const y = Number(ymd.slice(0, 4));
    const mo = Number(ymd.slice(4, 6));
    const d = Number(ymd.slice(6, 8));
    // End of day HKT (UTC+8 => 15:59:59 UTC of that date, plus 8h = 23:59:59 HKT)
    const expMs = Date.UTC(y, mo - 1, d, 15, 59, 59, 999) + 8 * 3600 * 1000;
    if (!Number.isFinite(expMs) || Date.now() > expMs) {
      return res.status(403).json({ valid: false, message: m.expiredCode });
    }
    const tierMap = {
      AUDIT: "auditpack",
      ANNUAL: "founder_annual",
      PARTNER: "partner_monthly",
      PRO: "pro_monthly"
    };
    return res.status(200).json(buildActivationResponse(tierMap[rawTier], expMs, signingSecret, m));
  }

  // Path B: Static Audit Pack env codes
  if (validAuditCodes.length > 0 && constantTimeMatchAny(rawCode, validAuditCodes)) {
    const expMs = Date.now() + 30 * 86400 * 1000;
    return res.status(200).json(buildActivationResponse("auditpack", expMs, signingSecret || "AUDIT_FALLBACK", m));
  }

  // Path C: Static Pro/Annual/Partner/Audit-prefixed env codes
  if (validProCodes.length > 0 && constantTimeMatchAny(rawCode, validProCodes)) {
    const isPartner = rawCode.startsWith("PARTNER-");
    const isAnnual = rawCode.startsWith("ANNUAL-") || rawCode.startsWith("FOUNDER-");
    const isAudit = rawCode.startsWith("AUDIT-");
    const tier = isPartner ? "partner_monthly" : isAnnual ? "founder_annual" : isAudit ? "auditpack" : "pro_monthly";
    const days = isAnnual ? 366 : isPartner ? 95 : 31;
    const expMs = Date.now() + days * 86400 * 1000;
    return res.status(200).json(buildActivationResponse(tier, expMs, signingSecret, m));
  }

  return res.status(403).json({
    valid: false,
    message: m.invalidCode
  });
}
