const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Owner-Passcode",
};

const FEE_RATE = 0.20;
const MONTHLY_FEE = 3300;
const FREE_TRIAL_MONTHS = 1;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

function isOwnerAuthorized(request, env) {
  if (!env.OWNER_PASSCODE) return true;
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const passcodeHeader = (request.headers.get("X-Owner-Passcode") || "").trim();
  return token === env.OWNER_PASSCODE || passcodeHeader === env.OWNER_PASSCODE;
}

function calcSubscriptionStatus(startedAtStr, trialMonths = FREE_TRIAL_MONTHS, monthlyFee = MONTHLY_FEE) {
  const start = new Date(startedAtStr);
  const now = new Date();
  if (Number.isNaN(start.getTime())) {
    return { isFreeTrial: true, currentMonthlyFee: 0, billedFromMonth: 2 };
  }
  const monthsElapsed =
    (now.getUTCFullYear() - start.getUTCFullYear()) * 12 +
    (now.getUTCMonth() - start.getUTCMonth()) +
    (now.getUTCDate() < start.getUTCDate() ? -1 : 0);

  const isFreeTrial = monthsElapsed < trialMonths;
  return {
    monthsElapsed: Math.max(0, monthsElapsed),
    isFreeTrial,
    currentMonthlyFee: isFreeTrial ? 0 : monthlyFee,
    billedFromMonth: trialMonths + 1,
  };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    try {
      // 疎通確認
      if (path === "/api/health" && request.method === "GET") {
        return json({
          ok: true,
          service: "forest-rode",
          bindings: {
            db: Boolean(env.DB),
            r2: Boolean(env.R2),
            ai: Boolean(env.AI),
          },
        });
      }

      // 1. スペース・サロン一覧取得
      if (path === "/api/facilities" && request.method === "GET") {
        const area = url.searchParams.get("area") || "";
        const genre = url.searchParams.get("genre") || "";

        let sql = "SELECT * FROM facilities WHERE is_active = 1";
        const params = [];

        if (area) {
          sql += " AND area = ?";
          params.push(area);
        }
        if (genre) {
          sql += " AND genre = ?";
          params.push(genre);
        }
        sql += " ORDER BY created_at DESC";

        const { results } = await env.DB.prepare(sql).bind(...params).all();
        const facilities = (results || []).map((row) => ({
          ...row,
          equipments: safeParseJsonArray(row.equipments_json),
        }));
        return json({ facilities });
      }

      // スペース・サロン登録（オーナー向け）
      if (path === "/api/facilities" && request.method === "POST") {
        if (!isOwnerAuthorized(request, env)) {
          return json({ error: "Unauthorized" }, 401);
        }
        const body = await request.json();
        const id = body.id || `fac_${crypto.randomUUID()}`;
        const name = String(body.name || "").trim();
        const area = String(body.area || "").trim();
        const genre = String(body.genre || "").trim();
        const unit = String(body.unit || "1時間料金").trim();
        const price = Number(body.price || 0);
        const equipmentsJson = JSON.stringify(Array.isArray(body.equipments) ? body.equipments : []);
        const description = String(body.description || "").trim();
        const imageKey = String(body.image_key || "").trim();

        if (!name || !area || !genre || price <= 0) {
          return json({ error: "name, area, genre, and positive price are required" }, 400);
        }

        await env.DB.prepare(
          `INSERT INTO facilities
            (id, name, area, genre, unit, price, equipments_json, description, image_key, is_active)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`
        )
          .bind(id, name, area, genre, unit, price, equipmentsJson, description, imageKey)
          .run();

        return json({ ok: true, id }, 201);
      }

      // 2. 予約作成（手数料20%・サロン受取額を計算して保存）
      if (path === "/api/bookings" && request.method === "POST") {
        const body = await request.json();
        const facilityId = String(body.facility_id || "").trim();
        const bookingDate = String(body.booking_date || "").trim();
        const qty = Math.max(1, Number(body.qty || 1));
        const guestName = String(body.guest_name || "").trim();
        const guestEmail = String(body.guest_email || "").trim();

        if (!facilityId || !bookingDate || !guestName) {
          return json({ error: "facility_id, booking_date, and guest_name are required" }, 400);
        }

        const facility = await env.DB.prepare("SELECT * FROM facilities WHERE id = ? AND is_active = 1")
          .bind(facilityId)
          .first();

        if (!facility) {
          return json({ error: "Facility not found" }, 404);
        }

        const unit = String(body.unit || facility.unit || "1時間料金");
        const totalAmount = Math.round(Number(facility.price) * qty);
        const feeAmount = Math.round(totalAmount * FEE_RATE);
        const netAmount = totalAmount - feeAmount;
        const id = `bk_${crypto.randomUUID()}`;

        await env.DB.prepare(
          `INSERT INTO bookings
            (id, facility_id, facility_name, booking_date, unit, qty, guest_name, guest_email, total_amount, fee_rate, fee_amount, net_amount, status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'confirmed')`
        )
          .bind(
            id,
            facility.id,
            facility.name,
            bookingDate,
            unit,
            qty,
            guestName,
            guestEmail,
            totalAmount,
            FEE_RATE,
            feeAmount,
            netAmount
          )
          .run();

        return json(
          {
            ok: true,
            booking: {
              id,
              facility_id: facility.id,
              facility_name: facility.name,
              booking_date: bookingDate,
              unit,
              qty,
              guest_name: guestName,
              total_amount: totalAmount,
              fee_rate: FEE_RATE,
              fee_amount: feeAmount,
              net_amount: netAmount,
              status: "confirmed",
            },
          },
          201
        );
      }

      // 予約一覧取得（オーナー向け）
      if (path === "/api/bookings" && request.method === "GET") {
        if (!isOwnerAuthorized(request, env)) {
          return json({ error: "Unauthorized" }, 401);
        }
        const { results } = await env.DB.prepare(
          "SELECT * FROM bookings ORDER BY created_at DESC"
        ).all();
        return json({ bookings: results || [] });
      }

      // 3. 掲載料サブスクリプション登録・照会（初月無料・2ヶ月目から月額3,300円）
      if (path === "/api/subscriptions" && request.method === "POST") {
        if (!isOwnerAuthorized(request, env)) {
          return json({ error: "Unauthorized" }, 401);
        }
        const body = await request.json();
        const ownerId = String(body.owner_id || `own_${crypto.randomUUID()}`).trim();
        const salonName = String(body.salon_name || "").trim();
        const startedAt = String(body.started_at || new Date().toISOString()).trim();

        if (!salonName) {
          return json({ error: "salon_name is required" }, 400);
        }

        await env.DB.prepare(
          `INSERT INTO owner_subscriptions
            (owner_id, salon_name, started_at, free_trial_months, monthly_fee, status)
           VALUES (?, ?, ?, ?, ?, 'active')
           ON CONFLICT(owner_id) DO UPDATE SET
            salon_name = excluded.salon_name,
            started_at = excluded.started_at,
            status = 'active'`
        )
          .bind(ownerId, salonName, startedAt, FREE_TRIAL_MONTHS, MONTHLY_FEE)
          .run();

        const billing = calcSubscriptionStatus(startedAt, FREE_TRIAL_MONTHS, MONTHLY_FEE);
        return json({ ok: true, owner_id: ownerId, salon_name: salonName, billing }, 201);
      }

      if (path === "/api/subscriptions" && request.method === "GET") {
        if (!isOwnerAuthorized(request, env)) {
          return json({ error: "Unauthorized" }, 401);
        }
        const { results } = await env.DB.prepare(
          "SELECT * FROM owner_subscriptions ORDER BY started_at DESC"
        ).all();
        const subscriptions = (results || []).map((sub) => ({
          ...sub,
          billing: calcSubscriptionStatus(sub.started_at, sub.free_trial_months, sub.monthly_fee),
        }));
        return json({ subscriptions });
      }

      // 4. R2 画像アップロード
      if (path === "/api/media/upload" && request.method === "POST") {
        if (!isOwnerAuthorized(request, env)) {
          return json({ error: "Unauthorized" }, 401);
        }
        if (!env.R2) {
          return json({ error: "R2 binding is not configured" }, 500);
        }
        const formData = await request.formData();
        const file = formData.get("file");
        if (!file || typeof file.arrayBuffer !== "function") {
          return json({ error: "file field is required" }, 400);
        }
        const ext = (file.name || "jpg").split(".").pop() || "jpg";
        const key = `facilities/${crypto.randomUUID()}.${ext}`;
        await env.R2.put(key, await file.arrayBuffer(), {
          httpMetadata: { contentType: file.type || "image/jpeg" },
        });
        return json({ ok: true, key, url: `/api/media/${key}` }, 201);
      }

      // R2 画像取得
      if (path.startsWith("/api/media/") && request.method === "GET") {
        if (!env.R2) {
          return json({ error: "R2 binding is not configured" }, 500);
        }
        const key = decodeURIComponent(path.replace("/api/media/", ""));
        const object = await env.R2.get(key);
        if (!object) {
          return json({ error: "Not found" }, 404);
        }
        const headers = new Headers();
        object.writeHttpMetadata(headers);
        headers.set("etag", object.httpEtag);
        headers.set("Cache-Control", "public, max-age=86400");
        return new Response(object.body, { headers });
      }

      // 5. Workers AI でサロン紹介文を作成
      if (path === "/api/ai/description" && request.method === "POST") {
        if (!isOwnerAuthorized(request, env)) {
          return json({ error: "Unauthorized" }, 401);
        }
        if (!env.AI) {
          return json({ error: "AI binding is not configured" }, 500);
        }
        const body = await request.json();
        const prompt = [
          "落ち着いたダークブラウン基調のレンタルサロン・スペース予約サイト「Forest rode」向けの紹介文を日本語で作成してください。",
          `サロン名: ${body.name || ""}`,
          `エリア: ${body.area || ""}`,
          `ジャンル: ${body.genre || ""}`,
          `料金単位: ${body.unit || "1時間料金"}（${body.price || ""}円）`,
          `設備: ${Array.isArray(body.equipments) ? body.equipments.join("、") : body.equipments || ""}`,
          "魅力が伝わる自然な紹介文を150〜220文字程度で出力してください。",
        ].join("\n");

        const aiResult = await env.AI.run("@cf/meta/llama-3.1-8b-instruct", {
          messages: [{ role: "user", content: prompt }],
          max_tokens: 400,
        });

        return json({ ok: true, description: aiResult?.response || "" });
      }

      return json({ error: "Not Found" }, 404);
    } catch (err) {
      return json({ error: "Internal Server Error", detail: err.message }, 500);
    }
  },
};

function safeParseJsonArray(str) {
  try {
    const parsed = JSON.parse(str || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}
