const ALLOWED_ORIGIN = "https://sm-webcraft.pages.dev";

const STATUSES = [
  "New",
  "In Progress",
  "On Hold",
  "Completed",
  "Cancelled"
];

function response(data, status = 200) {
  return Response.json(data, { status });
}

function withCors(res, origin) {
  const headers = new Headers(res.headers);

  if (origin === ALLOWED_ORIGIN) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    headers.set("Vary", "Origin");
  }

  return new Response(res.body, {
    status: res.status,
    headers
  });
}

function clean(value, max = 200) {
  return typeof value === "string"
    ? value.trim().slice(0, max)
    : "";
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function createToken(secret) {
  const payload = base64url(
    new TextEncoder().encode(JSON.stringify({
      role: "admin",
      exp: Date.now() + 8 * 60 * 60 * 1000
    }))
  );

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(payload)
  );

  return payload + "." + base64url(new Uint8Array(signature));
}

async function verifyToken(token, secret) {
  try {
    const [payload, signature] = token.split(".");

    if (!payload || !signature) return false;

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const sig = Uint8Array.from(
      atob(signature.replace(/-/g, "+").replace(/_/g, "/")),
      c => c.charCodeAt(0)
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      sig,
      new TextEncoder().encode(payload)
    );

    if (!valid) return false;

    const decoded = atob(
      payload.replace(/-/g, "+").replace(/_/g, "/")
    );

    const data = JSON.parse(decoded);

    return data.role === "admin" && data.exp > Date.now();

  } catch {
    return false;
  }
}

async function isAdmin(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.replace(/^Bearer\s+/i, "");

  if (!env.ADMIN_TOKEN_SECRET || !token) return false;

  return await verifyToken(token, env.ADMIN_TOKEN_SECRET);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "";

    if (request.method === "OPTIONS") {
      return withCors(new Response(null, { status: 204 }), origin);
    }

    let result;

    try {

      // CREATE ORDER
      if (
        url.pathname === "/api/order" &&
        request.method === "POST"
      ) {
        if (origin && origin !== ALLOWED_ORIGIN) {
          result = response({
            success: false,
            message: "Origin not allowed."
          }, 403);

        } else {
          const data = await request.json();

          const name = clean(data.name, 100);
          const email = clean(data.email, 150);
          const business = clean(data.business, 100);
          const type = clean(data.type, 100);
          const budget = clean(data.budget, 100);
          const deadline = clean(data.deadline, 100);
          const requirements = clean(data.requirements, 2000);

          if (
            !name ||
            !requirements ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
          ) {
            result = response({
              success: false,
              message: "कृपया सही जानकारी भरें।"
            }, 400);

          } else {
            const id = crypto.randomUUID();

            await env.DB.prepare(`
              INSERT INTO orders (
                id,
                name,
                business,
                email,
                type,
                budget,
                deadline,
                requirements,
                status
              )
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            `).bind(
              id,
              name,
              business,
              email,
              type,
              budget,
              deadline,
              requirements,
              "New"
            ).run();

            result = response({
              success: true,
              orderId: id,
              message: "आपका ऑर्डर सफलतापूर्वक प्राप्त हो गया।"
            });
          }
        }

      // PUBLIC ORDER TRACKING
      } else if (
        url.pathname.startsWith("/api/track/") &&
        request.method === "GET"
      ) {
        const id = clean(
          decodeURIComponent(url.pathname.slice(12)),
          80
        );

        const order = await env.DB.prepare(`
          SELECT id, status, created_at
          FROM orders
          WHERE id = ?
        `).bind(id).first();

        result = order
          ? response({ success: true, order })
          : response({
              success: false,
              message: "Order नहीं मिला।"
            }, 404);

      // ADMIN LOGIN
      } else if (
        url.pathname === "/api/admin/login" &&
        request.method === "POST"
      ) {
        const data = await request.json();

        if (!env.ADMIN_PASSWORD || !env.ADMIN_TOKEN_SECRET) {
          result = response({
            success: false,
            message: "Admin secrets configure नहीं हैं।"
          }, 503);

        } else if (
          typeof data.password !== "string" ||
          data.password !== env.ADMIN_PASSWORD
        ) {
          result = response({
            success: false,
            message: "गलत पासवर्ड।"
          }, 401);

        } else {
          const token = await createToken(env.ADMIN_TOKEN_SECRET);

          result = response({
            success: true,
            token
          });
        }

      // ADMIN ORDER LIST
      } else if (
        url.pathname === "/api/admin/orders" &&
        request.method === "GET"
      ) {
        if (!await isAdmin(request, env)) {
          result = response({
            success: false,
            message: "Unauthorized"
          }, 401);

        } else {
          const { results } = await env.DB.prepare(`
            SELECT *
            FROM orders
            ORDER BY created_at DESC
            LIMIT 500
          `).all();

          result = response({
            success: true,
            orders: results || []
          });
        }

      // UPDATE ORDER STATUS
      } else if (
        url.pathname.startsWith("/api/admin/orders/") &&
        request.method === "PATCH"
      ) {
        if (!await isAdmin(request, env)) {
          result = response({
            success: false,
            message: "Unauthorized"
          }, 401);

        } else {
          const id = clean(
            decodeURIComponent(
              url.pathname.slice("/api/admin/orders/".length)
            ),
            80
          );

          const data = await request.json();
          const status = clean(data.status, 30);

          if (!STATUSES.includes(status)) {
            result = response({
              success: false,
              message: "Invalid status."
            }, 400);

          } else {
            const updated = await env.DB.prepare(`
              UPDATE orders
              SET status = ?
              WHERE id = ?
            `).bind(status, id).run();

            result = updated.meta.changes > 0
              ? response({ success: true })
              : response({
                  success: false,
                  message: "Order नहीं मिला।"
                }, 404);
          }
        }

      } else {
        result = response({
          success: false,
          message: "API route not found."
        }, 404);
      }

    } catch (error) {
      console.error("SM WebCraft API error:", error);

      result = response({
        success: false,
        message: "Server error. कृपया बाद में प्रयास करें।"
      }, 500);
    }

    return withCors(result, origin);
  }
};
