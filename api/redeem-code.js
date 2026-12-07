// Vercel Serverless Function: /api/redeem-code
// Server-side Pro activation code verifier (keeps codes out of client-side JS).

const rateBucket = new Map();

function checkRateLimit(ip, limit = 10, windowMs = 10 * 60 * 1000) {
  const now = Date.now();
  const entry = rateBucket.get(ip) || [];
  const recent = entry.filter(ts => now - ts < windowMs);
  if (recent.length >= limit) return false;
  recent.push(now);
  rateBucket.set(ip, recent);
  return true;
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const ip = (req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown").split(",")[0].trim();
  if (!checkRateLimit(ip)) {
    return res.status(429).json({
      valid: false,
      message: "驗證次數過多，請稍後 10 分鐘再試。"
    });
  }

  const rawCode = String(req.body?.code || "").trim().toUpperCase();
  if (!rawCode) {
    return res.status(400).json({ valid: false, message: "請輸入 Pro 啟用碼。" });
  }

  const envCodes = (process.env.PRO_ACTIVATION_CODES || "SG468-PRO-2026,SHIFTGUARD-PRO,HK468-VIP")
    .split(",")
    .map(c => c.trim().toUpperCase())
    .filter(Boolean);

  if (!envCodes.includes(rawCode)) {
    return res.status(403).json({
      valid: false,
      message: "啟用碼無效，請完成轉帳後聯絡 +852 9792 9656 獲取啟用碼。"
    });
  }

  return res.status(200).json({
    valid: true,
    plan: "pro",
    message: "驗證成功！已開通 Pro 分店版。"
  });
}
