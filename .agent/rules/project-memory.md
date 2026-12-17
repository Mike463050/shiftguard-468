---
trigger: always_on
description: Complete persistent project memory, founder preferences, technical architecture, and commercialization strategy for ShiftGuard 468 (exported from Gemini on 2026-12-07).
---

# ShiftGuard 468 — Persistent Project Memory (Antigravity Context)

## 1. Founder & Team Profile
- **Founder**: Mike (Cheung Cho Yi), Year 2 undergraduate in Social Work at City University of Hong Kong (CityU), based in Hong Kong.
- **Team**: 3 Hong Kong university undergraduates (CityU + PolyU LSGS teammates), near-zero initial capital.
- **Contact / Payment Recipient**: `+852 9792 9656` (PayMe / AlipayHK / FPS / WhatsApp).
- **Mandatory Language Rule**: ALWAYS reply to the user in **Traditional Chinese (Hong Kong)** (`香港繁體中文`, natural HK business/Cantonese-inflected tone), even when the user writes in English.

## 2. Live Product & Cloud Infrastructure (As of 2026-12-07)
- **Primary Free Cloud URL (Vercel)**: `https://shiftguard-468.vercel.app/` (auto-deploys from GitHub `Mike463050/shiftguard-468` `main` branch via `vercel.json`).
- **Secondary Mirror (GitHub Pages)**: `https://mike463050.github.io/shiftguard-468/`
- **Local Project Repo**: `/Users/mike/Downloads/ShiftGuard_468_V3/deploy/` (synced copy: `/Users/mike/Downloads/ShiftGuard_468_V3/ShiftGuard_468_V3_SaaS.html`).
- **Cloud Auth & Database (Supabase Free Tier)**:
  - Project URL: `https://vfsfdzowdnsgnmflpgzb.supabase.co`
  - Publishable Key (frontend-safe): `sb_publishable_fl0cX4_N308wlkYmChNIBw_Do7ZAgD6`
  - Table: `public.user_workspaces` (`user_id uuid primary key`, `email text`, `state_json jsonb`, `updated_at timestamptz`) with Row-Level Security (RLS) enabled (`auth.uid() = user_id`) and Email Confirmation toggled OFF for instant sign-up.
- **Handwritten Roster Photo OCR Backend**: `/api/scan-roster.js` (Vercel Serverless Function calling Gemini 2.5 Flash; reads `process.env.GEMINI_API_KEY` from Vercel Environment Variables; never hardcode API keys in frontend HTML).

## 3. Strict Brand & UI Design System
- **Visual Identity**: Luxury Swiss Fintech palette — Porcelain `#f6f5f1` background, Pure White `#ffffff` cards, Deep Emerald `#0f4c3a`, Warm Amber/Gold `#9a5b13` / `#c5923e`, Crimson `#9f2626`.
- **Typography**: English = `Times New Roman`, Chinese = `Songti TC` / `STSong` (宋體).
- **Custom Logo**: Bespoke geometric Emerald Shield + Golden Clock Arc inline SVG in `<header>` and `<link rel="icon">` favicon.
- **Forbidden Copy**: Never mention "TimeTree" branding; never expose dev jargon (`IndexedDB`, `SHA-256`, `模擬付款`) in end-user UI copy; **NEVER frame the product as an "anti-worker 468 evasion tool"** (strictly frame as **"香港勞資雙向合規與基層權益保障平台"** to protect CityU Social Work ethics and HK grant eligibility).

## 4. Core Features Already Built & Verified
1. **Cantonese/English WhatsApp Roster Parser & Voice Input**: Single-week import (never overwrites W1–W5 history), strips WhatsApp timestamps, parses spoken Cantonese (`下晝3點半`, `扣半個鐘`, `120蚊個鐘`) and English weekdays.
2. **Handwritten Roster Photo OCR (`📷 影手寫更表入機`)**: Client-side Canvas resize (`1024px` JPEG) + 3-Layer Token Shield (3 free scans/mo, 50 Pro scans/mo) + `/api/scan-roster.js`.
3. **Live Interactive Monthly Calendar**: Real-today synced, 2026–2027 HK statutory holidays built in (incl. Easter Monday 2026), click any day to add/remove color-coded shifts, 1-click **"📲 複製本週 WhatsApp 更表"** export.
4. **6-Week Rolling 468 & 713 Engine**: Strict Employment (Amendment) Ordinance 2025 logic (eff. 18 Jan 2026: ≥17h/wk OR ≥68h/4 rolling weeks; first-3-weeks exception), What-If W7 slider, Cross-Branch merged 468 alert, 713 ADW/holiday/sick/annual leave/severance calculator + 4-card HK law guide.
5. **End-of-Month Payroll Adjustment & Audit Pack (`💵 月底實返出糧包`)**: Actual hours adjustment (`±h`) + allowance + 1-click UTF-8 BOM Excel CSV & timestamped PDF payroll/compliance pack.
6. **Portable Shift Passport & Dual-Signed Magic Link (`🪪 兼職工時護照`)**: Cross-branch/cross-employer verified hours summary, HK Working Family Allowance (WFA) threshold tracker (Single 36/72h; Non-Single 144/168/192h), no-app worker Magic Link dual-signing, tamper-evident QR PDF certificate, and free Worker 468 & WFA (在職家庭津貼) Entitlement Ledger.
7. **QA-Verified Prescriptive Shift-Swap Cost Optimizer (`🧮 射波替更求解器`)**: Deterministic constraint solver testing single-person and unequal 2-person splits (`1h` to `needHrs-1h`), 48h weekly burnout cap, incremental 713 cost for existing CC staff, plus **Zero-Custody Employer Bank FPS & eMPF Batch CSV Export** (100% Cap. 57 Part XII & Cap. 615 MSO compliant).
8. **Lead Magnet + Monetization**: Core 468/713 engine free up to **10 part-timers**; Pro plans (HK$168/mo or HK$1,680/yr via PayMe/AlipayHK/FPS to `+852 9792 9656`, activation codes `SG468-PRO-2026`, `SHIFTGUARD-PRO`, `HK468-VIP`).

## 5. Multi-Agent Debate Conclusions & Strategic Priorities
- **Why pure HK$168/mo SME SaaS is capped**: 500 shops = only HK$84k MRR; independent cafés/tea shops/single beauty salons resist monthly SaaS and pay cash.
- **Winning Target Verticals**: (1) Medium/multi-branch tutoring centres (15–40 university tutors); (2) Elderly care homes & social-welfare NGOs (founder's CityU Social Work moat); (3) 2–5 branch chains & private clinics; (4) B2B2B wholesale via SME accounting/bookkeeping firms (HK$80/shop/mo).
- **Legal High-Margin Profit Engines (Cap. 57 Part XII / Cap. 615 / Cap. 41 Audited)**: (1) **HK$388 30-Day 468/713/s.49A Audit Pack** with 14-day 100% credit-back into **HK$980/yr Founder Annual SaaS** (98%+ gross margin, zero monthly PayMe chasing); (2) **B2B2B CPA / CoSec 20-Shop Wholesale (`HK$1,800/mo` or `HK$5,400/qtr`, `HK$90/shop/mo`)** via self-serve `?partner=` co-branded links; (3) **Free Worker 468 & WFA Entitlement Passport** driving HK Tech 300 / CCMF / SIE Fund non-dilutive grants (strictly zero unlicensed job-placement commissions or financial/insurance referrals).
- **HK Funding Roadmap**:
  - **CityU HK Tech 300 Seed Fund (HK$100k)**: Cohort 22 opens **20 Jan 2027**, closes **3 Feb 2027** (highest immediate priority).
  - **HKSTP Ideation (HK$100k)**: Jan 2027 intake (pitch RegTech Constraint Solver + Colab Lab).
  - **Cyberport CCMF (HK$100k)**: Target Apr 2027 intake with paying shop traction.
  - **SIE Fund**: Pitch Portable Shift Passport (WFA) & grassroots worker protection leveraging CityU Social Work background.

## 6. Companion Tooling Files in This Repo
- `.agent/rules/multi-agent-studio.md` — Always-on 3-squad orchestration rule.
- `.agent/workflows/debug-squad.md` & `double-check-squad.md` — Mandatory JS syntax + runtime QA verification before every push.
- `.agent/workflows/design-squad.md` & `business-debate.md` — UI/UX & blue-ocean funding debate workflows.
- `ShiftGuard_468_Colab_Lab.ipynb` — Runnable Python 468 Constraint Solver for Google Colab.
- `ai_studio_shiftguard_prompt.json` — Google AI Studio structured prompt kit.
- `google_flow_pitch_storyboard.md` — Google Flow (Veo) 30-second pitch video prompts.
