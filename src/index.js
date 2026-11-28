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

async function hashPassword(password, saltHex = null) {
  const saltBytes = saltHex
    ? Uint8Array.from(saltHex.match(/.{1,2}/g).map((b) => parseInt(b, 16)))
    : crypto.getRandomValues(new Uint8Array(16));

  const resolvedSaltHex = Array.from(saltBytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  const enc = new TextEncoder();
  const data = enc.encode(`${resolvedSaltHex}:${password}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const hashHex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  return { saltHex: resolvedSaltHex, hashHex };
}

function generateOwnerCode() {
  const year = new Date().getFullYear();
  const rand = Math.floor(1000 + Math.random() * 9000);
  return `FR-${year}-${rand}`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (path === "/api/auth/login" && method === "POST") {
      try {
        const body = await request.json().catch(() => ({}));
        if (!verifyAdminPassword(body.password, env)) {
          return json({ ok: false, error: "パスワードが正しくありません" }, 401);
        }
        const token = await createAdminToken(env);
        return json({ ok: true, token });
      } catch (err) {
        return json({ ok: false, error: "ログイン処理に失敗しました" }, 500);
      }
    }

    if (path === "/api/upload" && method === "POST") {
      try {
        const form = await request.formData();
        const file = form.get("file");
        const salon = String(form.get("salon_id") || "");
        if (!file || typeof file === "string")
          return json({ ok: false, error: "ファイルがありません" }, 400);
        if (!file.type.startsWith("image/"))
          return json({ ok: false, error: "画像を選んでください" }, 400);
        if (file.size > 10 * 1024 * 1024)
          return json({ ok: false, error: "10MB以下の画像にしてください" }, 400);
        const ext = (file.type.split("/")[1] || "jpg").replace(/[^a-z0-9]/gi, "");
        const key = `owners/${Date.now()}-${crypto.randomUUID()}.${ext}`;
        await env.IMAGES_BUCKET.put(key, file.stream(), {
          httpMetadata: { contentType: file.type },
          customMetadata: { salon: encodeURIComponent(salon).slice(0, 200) },
        });
        return json({ ok: true, key });
      } catch (e) {
        return json({ ok: false, error: "保存に失敗しました" }, 500);
      }
    }

    if (path === "/api/ai/generate-copy" && method === "POST") {
      try {
        if (!env.AI) {
          return json({ ok: false, error: "Workers AI (env.AI) が設定されていません" }, 500);
        }
        const body = await request.json().catch(() => ({}));
        const target = body.target === "rules" ? "rules" : "description";
        const salon = body.salon || {};

        const prompt =
          target === "rules"
            ? `スパ・サウナ・レンタルサロンの「入室方法・ご利用ルール」を、箇条書き5〜7項目の日本語で作成してください。
施設名: ${salon.name || ""}
エリア: ${salon.area || ""}
設備: ${salon.amenities || ""}
オーナーのメモ: ${salon.rules || ""}`
            : `スパ・サウナ・レンタルサロンの「お部屋・空間の紹介文」を、上品で信頼感のある日本語で150〜250文字で作成してください。
施設名: ${salon.name || ""}
エリア・最寄駅: ${salon.area || ""} ${salon.station || ""}
1枠・1時間料金: ${salon.price || ""}円
ジャンル: ${salon.genre || ""}
設備: ${salon.amenities || ""}
オーナーのメモ: ${salon.description || ""}`;

        const systemPrompt = `あなたはスパ・サウナ・レンタルサロンの掲載文を書く日本語のライターです。
- オーナーのメモがある場合は、その意味と事実を変えずに、読みやすく上品な文章に整えてください。
- 入力にない設備・条件・事実を勝手に付け足さないでください。誇張もしないでください。
- 前置きや解説は書かず、本文のみを出力してください。`;

        const result = await env.AI.run("@cf/meta/llama-3.3-70b-instruct-fp8-fast", {
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: prompt },
          ],
          max_tokens: 500,
        });

        const text = String(
          result?.response ??
            result?.output_text ??
            result?.result?.response ??
            result?.choices?.[0]?.message?.content ??
            ""
        ).trim();

        if (!text) {
          return json({ ok: false, error: "文章を生成できませんでした。" }, 500);
        }
        return json({ ok: true, text });
      } catch (err) {
        return json(
          { ok: false, error: `AI生成エラー: ${err?.message || String(err)}` },
          500
        );
      }
    }

    if (path.startsWith("/api/images/") && method === "GET") {
      try {
        const key = decodeURIComponent(path.replace(/^\/api\/images\//, ""));
        if (!key || key.includes("..")) {
          return json({ ok: false, error: "不正なキーです" }, 400);
        }
        const obj = await env.IMAGES_BUCKET.get(key);
        if (!obj) return json({ ok: false, error: "画像が見つかりません" }, 404);
        const headers = new Headers();
        if (obj.httpMetadata?.contentType) {
          headers.set("Content-Type", obj.httpMetadata.contentType);
        }
        headers.set("Cache-Control", "public, max-age=3600");
        return new Response(obj.body, { status: 200, headers });
      } catch {
        return json({ ok: false, error: "画像取得に失敗しました" }, 500);
      }
    }

    if (path === "/api/salons" && method === "GET") {
      try {
        const rows = await env.DB.prepare(
          `SELECT * FROM published_salons ORDER BY id DESC`
        ).all();
        const photoRows = await env.DB.prepare(
          `SELECT salon_id, image_key FROM salon_photos ORDER BY salon_id, sort_order ASC`
        ).all();
        const photoMap = {};
        for (const p of photoRows.results || []) {
          (photoMap[p.salon_id] ||= []).push(`/api/images/${encodeURIComponent(p.image_key)}`);
        }

        const ratingMap = {};
        try {
          await ensureReviewsTable(env);
          const rv = await env.DB.prepare(
            "SELECT salon_id, COUNT(*) AS n, AVG((q1+q2+q3+q4+q5)/5.0) AS avg4 FROM salon_reviews WHERE status = 'published' GROUP BY salon_id"
          ).all();
          for (const x of rv.results || []) {
            ratingMap[x.salon_id] = {
              n: Number(x.n),
              rating: Math.round((Number(x.avg4) / 4) * 50) / 10,
            };
          }
        } catch (e) {}

        const salons = (rows.results || []).map((r) => ({
          id: `db_${r.id}`,
          name: r.name,
          area: r.area,
          station: r.station,
          pricePerHour: Number(r.price_per_hour || 1500),
          rating: ratingMap[r.id] ? ratingMap[r.id].rating : 0,
          reviewCount: ratingMap[r.id] ? ratingMap[r.id].n : 0,
          availabilityBadge: r.availability_badge || "本日空きあり",
          genres: safeJsonArray(r.genres_json, ["サウナ・スパ"]),
          equipment: safeJsonArray(r.equipment_json, ["完全個室"]),
          image:
            r.image_url ||
            (r.image_key ? `/api/images/${encodeURIComponent(r.image_key)}` : ""),
          image_key: r.image_key || "",
          images:
            photoMap[r.id] ||
            (r.image_key ? [`/api/images/${encodeURIComponent(r.image_key)}`] : []),
          description: r.description || "",
          freeAmenities: safeJsonArray(r.free_amenities_json, []),
          entryRules: r.entry_rules || "",
          bookedHours: safeJsonArray(r.booked_hours_json, []),
        }));
        return json({ ok: true, salons });
      } catch (e) {
        return json({ ok: false, error: "サロン一覧の取得に失敗しました" }, 500);
      }
    }

    if (path === "/api/salons" && method === "POST") {
      try {
        if (!(await verifyAdminToken(request, env))) {
          return json({ ok: false, error: "認証が必要です。再ログインしてください。" }, 401);
        }
        const b = await request.json();
        const name = s(b.name, 120);
        const area = s(b.area, 80);
        const station = s(b.station, 120) || area;
        const pricePerHour = Number(b.pricePerHour);
        if (!name || !area || !Number.isFinite(pricePerHour) || pricePerHour <= 0) {
          return json({ ok: false, error: "施設名・エリア・料金は必須です" }, 400);
        }
        const genres =
          Array.isArray(b.genres) && b.genres.length
            ? b.genres.map((x) => s(x, 50))
            : ["サウナ・スパ"];
        const equipment = Array.isArray(b.equipment) ? b.equipment.map((x) => s(x, 50)) : [];
        const freeAmenities =
          Array.isArray(b.freeAmenities) && b.freeAmenities.length
            ? b.freeAmenities.map((x) => s(x, 120))
            : ["施設設備完備"];
        const bookedHours = Array.isArray(b.bookedHours)
          ? b.bookedHours.map((x) => s(x, 20))
          : [];
        const imageKeys = Array.isArray(b.image_keys)
          ? b.image_keys.map((x) => s(x, 250)).filter(Boolean).slice(0, 20)
          : [];
        const imageKey = s(b.image_key, 250) || imageKeys[0] || "";
        const rawImage = s(b.image, 500);
        const imageUrl =
          rawImage || (imageKey ? `/api/images/${encodeURIComponent(imageKey)}` : "");
        const nowIso = new Date().toISOString();

        const ins = await env.DB.prepare(
          `INSERT INTO published_salons (
            name, area, station, price_per_hour, rating, review_count,
            availability_badge, genres_json, equipment_json, image_url, image_key,
            description, free_amenities_json, entry_rules, booked_hours_json,
            created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
          .bind(
            name,
            area,
            station,
            Math.round(pricePerHour),
            Number(b.rating) || 4.9,
            Number(b.reviewCount) || 1,
            s(b.availabilityBadge, 40) || "本日空きあり",
            JSON.stringify(genres),
            JSON.stringify(equipment),
            imageUrl,
            imageKey,
            s(b.description, 1000) || "プライベート空間です。",
            JSON.stringify(freeAmenities),
            s(b.entryRules, 1000) || "ご予約時間に合わせてご入室・ご退室ください。",
            JSON.stringify(bookedHours),
            nowIso,
            nowIso
          )
          .run();
        const newId = ins.meta?.last_row_id;
        try {
          const rawTok = (request.headers.get("Authorization") || "")
            .replace(/^Bearer\s+/i, "")
            .split(".")[0];
          const tokData = JSON.parse(atob(rawTok));
          if (tokData.owner_id) {
            const ow = await env.DB.prepare("SELECT email FROM owner_entries WHERE id = ?")
              .bind(tokData.owner_id)
              .first();
            if (ow?.email) {
              await env.DB.prepare("UPDATE published_salons SET owner_email = ? WHERE id = ?")
                .bind(ow.email, newId)
                .run();
            }
          }
        } catch (e) {}
        for (let i = 0; i < imageKeys.length; i++) {
          await env.DB.prepare(
            `INSERT INTO salon_photos (salon_id, image_key, sort_order, created_at) VALUES (?, ?, ?, ?)`
          )
            .bind(newId, imageKeys[i], i, nowIso)
            .run();
        }

        return json({ ok: true, id: ins.meta?.last_row_id, imageUrl }, 201);
      } catch (e) {
        return json({ ok: false, error: "施設情報の保存に失敗しました" }, 500);
      }
    }

    if (path === "/api/entry" && method === "POST") {
      try {
        const b = await request.json();
        const salon = s(b.salon_name, 100);
        const person = s(b.person_name, 100);
        const email = s(b.email, 200);
        const phone = s(b.phone, 50);
        const rawPassword = String(b.password || "");

        if (!salon || !person || !email || !phone) {
          return json({ ok: false, error: "必須項目が未入力です" }, 400);
        }
        if (rawPassword.length < 6) {
          return json({ ok: false, error: "ログインパスワードは6文字以上で設定してください" }, 400);
        }

        const ownerCode = generateOwnerCode();
        const { saltHex, hashHex } = await hashPassword(rawPassword);
        const createdAt = new Date().toISOString();

        await env.DB.prepare(
          `INSERT INTO owner_entries
            (created_at, salon_name, area, space_type, person_name, email, phone, image_key, owner_code, password_hash, password_salt)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
          .bind(
            createdAt,
            salon,
            s(b.area, 200),
            s(b.space_type, 50),
            person,
            email,
            phone,
            s(b.image_key, 200),
            ownerCode,
            hashHex,
            saltHex
          )
          .run();

        const adminUrl = `${url.origin}/admin.html`;
        if (env.RESEND_API_KEY && env.NOTIFY_EMAIL) {
          const adminText = [
            "新しい掲載エントリーが届きました。",
            "",
            `会員番号: ${ownerCode}`,
            `施設・サロン名: ${salon}`,
            `担当者: ${person}`,
            `エリア: ${s(b.area, 200)}`,
            `メール: ${email}`,
            `電話: ${phone}`,
            "",
            adminUrl,
          ].join("\n");
          await sendMail(
            env,
            env.NOTIFY_EMAIL,
            `【Forest Road】新規エントリー（${ownerCode}）：${salon}`,
            adminText
          );
        }

        return json({ ok: true, owner_code: ownerCode, admin_url: adminUrl });
      } catch (err) {
        return json({ ok: false, error: String(err?.message || err) }, 500);
      }
    }

    if (path === "/api/owner/login" && method === "POST") {
      try {
        const b = await request.json();
        const ownerCode = String(b.owner_code || "").trim().toUpperCase();
        const rawPassword = String(b.password || "");
        if (!ownerCode || !rawPassword) {
          return json({ ok: false, error: "番号とパスワードを入力してください" }, 400);
        }
        const row = await env.DB.prepare(
          "SELECT id, owner_code, salon_name, person_name, password_hash, password_salt FROM owner_entries WHERE owner_code = ? LIMIT 1"
        )
          .bind(ownerCode)
          .first();
        if (!row || !row.password_hash || !row.password_salt) {
          return json({ ok: false, error: "番号またはパスワードが正しくありません" }, 401);
        }
        const { hashHex } = await hashPassword(rawPassword, row.password_salt);
        if (hashHex !== row.password_hash) {
          return json({ ok: false, error: "番号またはパスワードが正しくありません" }, 401);
        }
        const token = await createAdminToken(env, "owner", { owner_id: row.id });
        return json({
          ok: true,
          token,
          owner: {
            id: row.id,
            owner_code: row.owner_code,
            salon_name: row.salon_name,
            person_name: row.person_name,
          },
        });
      } catch (err) {
        return json({ ok: false, error: String(err?.message || err) }, 500);
      }
    }

    if (path === "/api/availability" && method === "GET") {
      const u = new URL(request.url);
      const sid = parseInt(String(u.searchParams.get("salon_id") || "").replace(/^db_/, ""), 10);
      const date = String(u.searchParams.get("date") || "");
      if (!sid || !/^\d{4}-\d{2}-\d{2}$/.test(date))
        return json({ ok: false, error: "salon_id と date が必要です" }, 400);
      try {
        const closed = new Set();
        const cl = await env.DB.prepare(
          "SELECT hours FROM salon_closures WHERE salon_id = ? AND date = ?"
        )
          .bind(sid, date)
          .first();
        for (const h of safeJsonArray(cl?.hours, [])) closed.add(h);
        const holdSince = new Date(Date.now() - 35 * 60 * 1000).toISOString();
        const bk = await env.DB.prepare(
          "SELECT hours FROM salon_bookings WHERE salon_id = ? AND date = ? AND (status = 'paid' OR (status = 'pending' AND created_at > ?))"
        )
          .bind(sid, date, holdSince)
          .all();
        for (const r of bk.results || [])
          for (const h of safeJsonArray(r.hours, [])) closed.add(h);
        return json({ ok: true, closed: Array.from(closed).sort() });
      } catch (e) {
        return json({ ok: false, error: "取得に失敗しました" }, 500);
      }
    }

    if ((path === "/admin" || path === "/admin/") && (method === "GET" || method === "HEAD")) {
      return env.ASSETS.fetch(new Request(new URL("/admin.html", url.origin).toString(), request));
    }

    if (path.startsWith("/api/")) {
      return json({ ok: false, error: "Not Found" }, 404);
    }
    return env.ASSETS.fetch(request);
  },
};
