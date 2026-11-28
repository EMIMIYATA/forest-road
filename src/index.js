const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=UTF-8" },
  });

const s = (v, n = 300) => String(v || "").trim().slice(0, n);

const FEE_RATE_BPS = {
  attended: 2000,
  unattended_card: 2500,
};

function makeId(prefix) {
  return `${prefix}_${crypto.randomUUID()}`;
}

function makeBookingCode() {
  const ymd = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const rand = Math.floor(1000 + Math.random() * 9000);
  return `FR-${ymd}-${rand}`;
}

function makeReceiptNo() {
  const ymd = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const rand = Math.floor(1000 + Math.random() * 9000);
  return `RCP-${ymd}-${rand}`;
}

function calcFeeJpy(amountJpy, rateBps) {
  return Math.floor((amountJpy * rateBps) / 10000);
}

function resolveReceiptPeriod(billingCycle, anchorDateStr) {
  const m = String(anchorDateStr || "").match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const check = new Date(Date.UTC(year, month - 1, day));
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    return null;
  }
  const mm = String(month).padStart(2, "0");
  const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  const ddLast = String(lastDay).padStart(2, "0");

  if (billingCycle === "per_booking") {
    const dd = String(day).padStart(2, "0");
    const d = `${year}-${mm}-${dd}`;
    return { periodStartDate: d, periodEndDate: d };
  }
  if (billingCycle === "half_month") {
    if (day <= 15) {
      return { periodStartDate: `${year}-${mm}-01`, periodEndDate: `${year}-${mm}-15` };
    }
    return { periodStartDate: `${year}-${mm}-16`, periodEndDate: `${year}-${mm}-${ddLast}` };
  }
  if (billingCycle === "monthly") {
    return { periodStartDate: `${year}-${mm}-01`, periodEndDate: `${year}-${mm}-${ddLast}` };
  }
  return null;
}

function formatReceiptItemRow(row) {
  const baseAmount = Number(row.amount_jpy || 0);
  const code = row.booking_code || row.booking_id || "";
  if (row.tx_type === "prepay_fee") {
    return { signedAmountJpy: Math.abs(baseAmount), description: `予約先払い手数料（${code}）` };
  }
  if (row.tx_type === "penalty_capture") {
    return { signedAmountJpy: Math.abs(baseAmount), description: `キャンセル料・ペナルティ（${code}）` };
  }
  if (row.tx_type === "refund") {
    return { signedAmountJpy: -Math.abs(baseAmount), description: `返金調整（${code}）` };
  }
  return {
    signedAmountJpy: baseAmount,
    description: `利用明細（${row.tx_type || "payment"} / ${code}）`,
  };
}

let reviewsTableReady = false;
async function ensureReviewsTable(env) {
  if (reviewsTableReady) return;
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS salon_reviews (id INTEGER PRIMARY KEY AUTOINCREMENT, salon_id INTEGER NOT NULL, booking_code TEXT NOT NULL UNIQUE, owner_email TEXT, nickname TEXT, q1 INTEGER, q2 INTEGER, q3 INTEGER, q4 INTEGER, q5 INTEGER, comment TEXT, status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL)"
  ).run();
  reviewsTableReady = true;
}

function safeJsonArray(str, fallback = []) {
  try {
    const parsed = JSON.parse(str || "[]");
    return Array.isArray(parsed) ? parsed : fallback;
  } catch {
    return fallback;
  }
}

// ---- 管理者認証（パスワードと秘密鍵はCloudflareの変数のみ） ----
function getAdminSecret(env) {
  return String(env.ADMIN_TOKEN_SECRET || "");
}

function verifyAdminPassword(password, env) {
  const input = String(password || "");
  const expected = String(env.ADMIN_PASSWORD || "");
  if (!expected || !input) return false;
  if (input.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < input.length; i++) {
    diff |= input.charCodeAt(i) ^ expected.charCodeAt(i);
  }
  return diff === 0;
}

async function hmacKey(secret, usage) {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    [usage]
  );
}

async function createAdminToken(env, role = "admin", extra = {}) {
  const secret = getAdminSecret(env);
  if (!secret) throw new Error("ADMIN_TOKEN_SECRET が未設定です");
  const now = Date.now();
  const payload = btoa(
    JSON.stringify({
      ...extra,
      role,
      exp: now + (role === "owner" ? 30 : 1) * 24 * 60 * 60 * 1000,
    })
  );

  const key = await hmacKey(secret, "sign");
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const sigHex = Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `${payload}.${sigHex}`;
}

async function verifyAdminToken(request, env) {
  try {
    const secret = getAdminSecret(env);
    if (!secret) return false;
    const auth = request.headers.get("Authorization") || "";
    const match = auth.match(/^Bearer\s+(.+)$/i);
    if (!match) return false;
    const parts = match[1].trim().split(".");
    if (parts.length !== 2) return false;
    const [payload, sigHex] = parts;

    const key = await hmacKey(secret, "verify");
    const sigBytes = new Uint8Array(
      (sigHex.match(/.{1,2}/g) || []).map((h) => parseInt(h, 16))
    );
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      sigBytes,
      new TextEncoder().encode(payload)
    );
    if (!valid) return false;

    const data = JSON.parse(atob(payload));
    const isValidRole = data?.role === "admin" || data?.role === "owner";
    return isValidRole && Number(data.exp) > Date.now();
  } catch {
    return false;
  }
}

async function sendMail(env, to, subject, text) {
  const fromAddr = env.RESEND_FROM_EMAIL || env.FROM_EMAIL || "onboarding@resend.dev";
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.RESEND_API_KEY}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({
      from: `Forest Road <${fromAddr}>`,
      to: [to],
      subject,
      text,
    }),
  });
  if (!r.ok) console.log("resend error", r.status, await r.text());
  return r.ok;
}

// パスワードをソルト付きSHA-256でハッシュ化するヘルパー
async function hashPassword(password, saltHex = null) {
  const saltBytes = saltHex
    ? Uint8Array.from(saltHex.match(/.{1,2}/g).map((b) => parseInt(b, 16)))
    : crypto.getRandomValues(new Uint8Array(16));

  const resolvedSaltHex = Array.from(saltBytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join
