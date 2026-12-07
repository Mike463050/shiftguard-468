// Vercel Serverless Function: /api/scan-roster
// Safely proxies compressed handwritten roster photos OR messy free-form text rosters to active 2026 Gemini models with automatic fallback + IP rate limiting.

const scanRateBucket = new Map();
function allowScanRequest(ip, limit = 15, windowMs = 10 * 60 * 1000) {
  const now = Date.now();
  const recent = (scanRateBucket.get(ip) || []).filter(ts => now - ts < windowMs);
  if (recent.length >= limit) return false;
  recent.push(now);
  scanRateBucket.set(ip, recent);
  return true;
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const ip = (req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown").split(",")[0].trim();
  if (!allowScanRequest(ip)) {
    return res.status(429).json({
      error: "RATE_LIMITED",
      message: "短時間內解析請求過多，請稍候幾分鐘再試。"
    });
  }

  const apiKey = process.env.GEMINI_API_KEY || process.env.geminiapi || process.env.GEMINIAPI;
  if (!apiKey) {
    return res.status(503).json({
      error: "MISSING_API_KEY",
      message: "請先喺 Vercel 專案 Settings → Environment Variables 加入 GEMINI_API_KEY（或 geminiapi）並 Redeploy。"
    });
  }

  try {
    const { imageBase64, mimeType = "image/jpeg", rawText, existingStaffNames = [] } = req.body || {};
    const isTextMode = typeof rawText === "string" && rawText.trim().length > 0;
    const isImageMode = typeof imageBase64 === "string" && imageBase64.length > 0;

    if (!isTextMode && !isImageMode) {
      return res.status(400).json({ error: "Missing imageBase64 or rawText" });
    }
    if (isImageMode && imageBase64.length > 1600000) {
      return res.status(413).json({ error: "圖片過大，請重新壓縮後上傳" });
    }
    if (isTextMode && rawText.length > 8000) {
      return res.status(413).json({ error: "文字內容過長（上限 8000 字），請分段匯入" });
    }

    let parts = [];
    if (isTextMode) {
      const staffHint = Array.isArray(existingStaffNames) && existingStaffNames.length
        ? `現有分店員工名單（如名字相近請優先對應此名單）：${existingStaffNames.join("、")}`
        : "";
      const textPrompt = [
        "你是香港中小企 ShiftGuard 468 排更語意解析助手。",
        "老闆或店長可能會用任何自由格式、口語廣東話、英文、無冒號、按星期分組、或只寫總鐘數的方式輸入更表。",
        staffHint,
        "請將以下原始更表內容理解並整理成標準格式，**每位員工只輸出獨立一行**：",
        "格式 A（有具體時段）：員工姓名: 星期一、三 15:30-20:30 扣0.5鐘 時薪100",
        "格式 B（只寫總時數、或每日時數不同難以合併成單一時段）：員工姓名: 總工時 18.5h 扣0鐘 時薪100",
        "嚴格規則：",
        "1. 若原文按星期分組（例如「星期一：阿傑 11-7、Mandy 2-8」），必須按員工拆開並加總該員工本週總工時（可用格式 B 輸出 總工時 XXh，或保留其各日星期與時間）。",
        "2. 廣東話口語自動換算：「18個半鐘」= 18.5h、「下晝3點半到8點半」= 15:30-20:30、「11-7」= 11:00-19:00、「返兩日各4個鐘」= 總工時 8h。",
        "3. 若原文有寫時薪（如「120蚊個鐘」、「$95/h」），加上 `時薪數字`；若原文**沒有**提及時薪，請勿編造時薪（省略時薪欄位即可）。",
        "4. 若原文有寫扣飯鐘（如「扣半個鐘」、「唔扣飯鐘」），加上 `扣數字鐘`；若原文**沒有**提及扣飯鐘，請勿編造（省略扣鐘欄位即可）。",
        "5. 只輸出純文字行，不要加 ```、編號、解釋或任何前言結語。",
        "",
        "原始輸入內容：",
        rawText.trim()
      ].filter(Boolean).join("\n");
      parts = [{ text: textPrompt }];
    } else {
      const imgPrompt = [
        "你是香港中小企 ShiftGuard 468 排更識別助手。",
        "請閱讀這張手寫或列印的兼職更表相片，將每位員工的本週更期整理成以下嚴格格式（每行一位員工，不要任何多餘解釋或 Markdown 符號）：",
        "員工姓名: 星期一、三、五 15:30-20:30 扣0.5鐘 時薪100",
        "規則：",
        "1. 如相片沒寫時薪，預設填 時薪80；沒寫飯鐘，預設填 扣0鐘。",
        "2. 時間統一轉為 24 小時制（如 15:30-20:30）。",
        "3. 只輸出純文字行，不要加 ``` 或任何前言結語。"
      ].join("\n");
      parts = [
        { text: imgPrompt },
        { inline_data: { mime_type: mimeType, data: imageBase64 } }
      ];
    }

    // 2026 active Gemini models (automatic fallback so retired models never break OCR / NLP)
    const MODELS = [
      "gemini-3.5-flash-lite",
      "gemini-3.8-flash",
      "gemini-3.6-flash",
      "gemini-4-hydrogen"
    ];

    let lastErr = "Gemini AI 識別服務暫時繁忙";
    let lastStatus = 502;

    for (const model of MODELS) {
      const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(apiKey)}`;
      const upstream = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [{ parts }],
          generationConfig: {
            temperature: 0.1,
            maxOutputTokens: 1024
          }
        })
      });

      const data = await upstream.json().catch(() => ({}));
      if (upstream.ok) {
        const rosterText = (data?.candidates?.[0]?.content?.parts || [])
          .map(p => p.text || "")
          .join("\n")
          .replace(/^```[\w]*\n?/gm, "")
          .replace(/```$/gm, "")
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
