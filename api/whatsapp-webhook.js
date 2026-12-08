// Vercel Serverless Function: /api/whatsapp-webhook
// Connects Meta WhatsApp Cloud API (1-to-1 Official Bot) to ShiftGuard 468 Gemini AI Agent.
// Supports both Cantonese/English text rosters AND handwritten roster photos.
//
// Required Vercel Environment Variables:
//   - WHATSAPP_VERIFY_TOKEN    : Any secret string you choose (paste the same string into Meta Webhook config)
//   - WHATSAPP_ACCESS_TOKEN    : Permanent System User token (or temporary 24h test token) from Meta Developers
//   - WHATSAPP_PHONE_NUMBER_ID : Phone Number ID from Meta WhatsApp API Setup page
//   - GEMINI_API_KEY           : Already configured for /api/scan-roster (or geminiapi)
// Optional (recommended for production):
//   - WHATSAPP_APP_SECRET      : Meta App Secret for X-Hub-Signature-256 verification

import crypto from "node:crypto";

const GRAPH_API_VERSION = "v21.0";
const GEMINI_MODELS = [
  "gemini-3.5-flash-lite",
  "gemini-3.8-flash",
  "gemini-3.6-flash",
  "gemini-2.5-flash"
];

function verifyMetaSignature(req) {
  const appSecret = process.env.WHATSAPP_APP_SECRET;
  if (!appSecret) return true;
  const sigHeader = req.headers["x-hub-signature-256"];
  if (!sigHeader || typeof sigHeader !== "string") return false;
  const raw = typeof req.body === "string" ? req.body : JSON.stringify(req.body || {});
  const expected = "sha256=" + crypto.createHmac("sha256", appSecret).update(raw).digest("hex");
  try {
    return crypto.timingSafeEqual(Buffer.from(sigHeader), Buffer.from(expected));
  } catch {
    return false;
  }
}

function buildSystemPrompt() {
  return [
    "你是香港中小企 ShiftGuard 468 官方 WhatsApp AI 合規助手。",
    "你的任務是協助香港老闆、店長或會計師透過 WhatsApp 快速解析兼職更表（文字或相片），並即時試算香港《僱傭條例》468 連續性合約、強積金（MPF）及 713 法定假日預算。",
    "嚴格合規規則（2026 年 1 月 18 日生效之新制）：",
    "1. 468 連續性合約：以星期日至星期六為一週；入職首 3 週須每週 ≥17 小時；第 4 週起每週 ≥17 小時，或滾動 4 週合計 ≥68 小時即屬連續性合約（如近 4 週達 60–67.5h 請提示預留加班緩衝）。",
    "2. 強積金（MPF）：一般兼職受僱滿 60 日須供 5% 僱主 MPF（即使月薪低於 HK$7,100）；飲食業／建造業「行業計劃」日薪炒散須由首日供款。",
    "3. 713 法定假日：受僱滿 3 個月並屬連續性合約可享全薪法定假日（713 平均日薪僅作預算估算，正式出糧須以過去 12 個月工資剔除無薪日核實）。",
    "4. 立場要求：嚴格保持正面合規與預算規劃語氣，絕不教唆規避法例。",
    "回覆格式要求：",
    "- 若用戶用中文（含廣東話）發問，用精簡、友善的香港繁體中文回覆；若用英文發問，用簡潔英文回覆。",
    "- 如用戶傳入更表或相片，請清晰列出：① 識別工時與 468 狀態、② 預計薪金與 MPF／713 預算提示、③ 下一步操作建議。",
    "- 回覆控制在 180 字內（適合手機 WhatsApp 閱讀），最後附上官網連結：https://shiftguard-468.vercel.app/"
  ].join("\n");
}

async function callGeminiAgent(parts) {
  const apiKey = process.env.GEMINI_API_KEY || process.env.geminiapi || process.env.GEMINIAPI;
  if (!apiKey) {
    return "ShiftGuard 468 AI 助手暫未設定 GEMINI_API_KEY，請聯絡管理員檢查 Vercel 環境變數。";
  }

  for (const model of GEMINI_MODELS) {
    try {
      const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(apiKey)}`;
      const upstream = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [{ role: "user", parts }],
          generationConfig: { temperature: 0.2, maxOutputTokens: 512 }
        })
      });
      const data = await upstream.json().catch(() => ({}));
      if (upstream.ok) {
        const reply = (data?.candidates?.[0]?.content?.parts || [])
          .map(p => p.text || "")
          .join("\n")
          .trim();
        if (reply) return reply;
      }
      if (upstream.status !== 404 && upstream.status !== 400 && upstream.status !== 429) {
        break;
      }
    } catch {
      // Try next fallback model
    }
  }
  return "收到你的更表訊息！目前 AI 服務較繁忙，你亦可直接於官網使用 30 秒 468 預算快測：https://shiftguard-468.vercel.app/";
}

async function fetchWhatsAppMediaBase64(mediaId) {
  const token = process.env.WHATSAPP_ACCESS_TOKEN;
  if (!token || !mediaId) return null;
  const metaResp = await fetch(`https://graph.facebook.com/${GRAPH_API_VERSION}/${encodeURIComponent(mediaId)}`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  if (!metaResp.ok) return null;
  const metaData = await metaResp.json().catch(() => ({}));
  if (!metaData.url) return null;

  const binResp = await fetch(metaData.url, {
    headers: { Authorization: `Bearer ${token}` }
  });
  if (!binResp.ok) return null;
  const arrBuf = await binResp.arrayBuffer();
  return {
    mimeType: metaData.mime_type || "image/jpeg",
    base64: Buffer.from(arrBuf).toString("base64")
  };
}

async function sendWhatsAppReply(toPhone, bodyText) {
  const token = process.env.WHATSAPP_ACCESS_TOKEN;
  const phoneNumberId = process.env.WHATSAPP_PHONE_NUMBER_ID;
  if (!token || !phoneNumberId) {
    console.warn("Missing WHATSAPP_ACCESS_TOKEN or WHATSAPP_PHONE_NUMBER_ID");
    return { ok: false, error: "MISSING_WA_ENV" };
  }

  const url = `https://graph.facebook.com/${GRAPH_API_VERSION}/${encodeURIComponent(phoneNumberId)}/messages`;
  const resp = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      messaging_product: "whatsapp",
      recipient_type: "individual",
      to: toPhone,
      type: "text",
      text: { preview_url: false, body: bodyText.slice(0, 4000) }
    })
  });
  const data = await resp.json().catch(() => ({}));
  return { ok: resp.ok, status: resp.status, data };
}

export default async function handler(req, res) {
  // 1. Meta Webhook Verification Handshake (GET)
  if (req.method === "GET") {
    const mode = req.query?.["hub.mode"];
    const token = req.query?.["hub.verify_token"];
    const challenge = req.query?.["hub.challenge"];
    const expectedToken = process.env.WHATSAPP_VERIFY_TOKEN;

    if (mode === "subscribe" && expectedToken && token === expectedToken) {
      return res.status(200).send(String(challenge || ""));
    }
    return res.status(403).json({ error: "WEBHOOK_VERIFY_FAILED" });
  }

  // 2. Incoming WhatsApp Message Webhook (POST)
  if (req.method === "POST") {
    if (!verifyMetaSignature(req)) {
      return res.status(401).json({ error: "INVALID_SIGNATURE" });
    }

    try {
      const body = typeof req.body === "string" ? JSON.parse(req.body) : (req.body || {});
      const entry = body?.entry?.[0];
      const change = entry?.changes?.[0]?.value;
      const message = change?.messages?.[0];

      if (!message) {
        return res.status(200).json({ status: "ignored_non_message" });
      }

      const fromPhone = message.from;
      const msgType = message.type;
      const systemPrompt = buildSystemPrompt();
      let aiReply = "";

      if (msgType === "text") {
        const userText = (message.text?.body || "").trim();
        if (!userText) return res.status(200).json({ status: "empty_text" });
        aiReply = await callGeminiAgent([{ text: `${systemPrompt}\n\n用戶 WhatsApp 訊息：\n${userText}` }]);
      } else if (msgType === "image" && message.image?.id) {
        const media = await fetchWhatsAppMediaBase64(message.image.id);
        if (!media) {
          aiReply = "收到你的更表相片，但暫時無法讀取圖片內容，請改以文字傳送或直接於官網上傳：https://shiftguard-468.vercel.app/";
        } else {
          const caption = (message.image?.caption || "").trim();
          aiReply = await callGeminiAgent([
            { text: `${systemPrompt}\n\n請閱讀這張兼職更表相片（附註：${caption || "無"}）並按上述格式回覆 468 與 MPF 預算評估：` },
            { inline_data: { mime_type: media.mimeType, data: media.base64 } }
          ]);
        }
      } else {
        await sendWhatsAppReply(
          fromPhone,
          "收到！目前 WhatsApp AI 助手支援直接傳送文字更表或更表相片（如：「阿傑 星期一三五 11-7 時薪75」）。官網亦支援語音報更：https://shiftguard-468.vercel.app/"
        );
        return res.status(200).json({ status: "replied_unsupported_type" });
      }

      const sendResult = await sendWhatsAppReply(fromPhone, aiReply);
      return res.status(200).json({ status: "replied", wa_ok: sendResult.ok });
    } catch (err) {
      console.error("WhatsApp webhook error:", err);
      return res.status(200).json({ status: "handled_error" });
    }
  }

  return res.status(405).json({ error: "Method not allowed" });
}
