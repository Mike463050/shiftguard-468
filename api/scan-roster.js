// Vercel Serverless Function: /api/scan-roster
// Safely proxies compressed handwritten roster photos to active 2026 Gemini multimodal models with automatic fallback.

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const apiKey = process.env.GEMINI_API_KEY || process.env.geminiapi || process.env.GEMINIAPI;
  if (!apiKey) {
    return res.status(503).json({
      error: "MISSING_API_KEY",
      message: "請先喺 Vercel 專案 Settings → Environment Variables 加入 GEMINI_API_KEY（或 geminiapi）並 Redeploy。"
    });
  }

  try {
    const { imageBase64, mimeType = "image/jpeg" } = req.body || {};
    if (!imageBase64 || typeof imageBase64 !== "string") {
      return res.status(400).json({ error: "Missing imageBase64" });
    }
    // Hard payload guard (~1.2MB base64 max) to protect token & bandwidth costs
    if (imageBase64.length > 1600000) {
      return res.status(413).json({ error: "圖片過大，請重新壓縮後上傳" });
    }

    const prompt = [
      "你是香港中小企 ShiftGuard 468 排更識別助手。",
      "請閱讀這張手寫或列印的兼職更表相片，將每位員工的本週更期整理成以下嚴格格式（每行一位員工，不要任何多餘解釋或 Markdown 符號）：",
      "員工姓名: 星期一、三、五 15:30-20:30 扣0.5鐘 時薪100",
      "規則：",
      "1. 如相片沒寫時薪，預設填 時薪80；沒寫飯鐘，預設填 扣0鐘。",
      "2. 時間統一轉為 24 小時制（如 15:30-20:30）。",
      "3. 只輸出純文字行，不要加 ``` 或任何前言結語。"
    ].join("\n");

    // 2026 active Gemini models (automatic fallback so retired models never break OCR)
    const MODELS = [
      "gemini-3.5-flash-lite",
      "gemini-3.8-flash",
      "gemini-3.6-flash",
      "gemini-4-hydrogen"
    ];

    let lastErr = "Gemini 視覺識別服務暫時繁忙";
    let lastStatus = 502;

    for (const model of MODELS) {
      const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(apiKey)}`;
      const upstream = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [
            {
              parts: [
                { text: prompt },
                { inline_data: { mime_type: mimeType, data: imageBase64 } }
              ]
            }
          ],
          generationConfig: {
            temperature: 0.1,
            maxOutputTokens: 512
          }
        })
      });

      const data = await upstream.json().catch(() => ({}));
      if (upstream.ok) {
        const rosterText = (data?.candidates?.[0]?.content?.parts || [])
          .map(p => p.text || "")
          .join("\n")
          .trim();
        return res.status(200).json({ rosterText, model });
      }
      lastStatus = upstream.status;
      lastErr = data?.error?.message || lastErr;
      if (upstream.status !== 404 && upstream.status !== 400 && upstream.status !== 429) {
        break;
      }
    }

    return res.status(lastStatus).json({
      error: "GEMINI_API_ERROR",
      message: lastErr
    });
  } catch (err) {
    return res.status(500).json({ error: "SERVER_ERROR", message: String(err?.message || err) });
  }
}
