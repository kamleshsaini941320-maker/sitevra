const ALLOWED_ORIGIN = "https://site-vra.pages.dev";

const STATUSES = [
  "New",
  "In Progress",
  "On Hold",
  "Completed",
  "Cancelled"
];

const LOGIN_WINDOW = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 5;

function response(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store"
    }
  });
}

function withCors(res, origin) {
  const headers = new Headers(res.headers);

  if (origin === ALLOWED_ORIGIN) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set(
      "Access-Control-Allow-Methods",
      "GET, POST, PATCH, PUT, OPTIONS"
    );
    headers.set(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization"
    );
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

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function decodeBase64url(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  return atob(
    normalized.padEnd(
      Math.ceil(normalized.length / 4) * 4,
      "="
    )
  );
}

// CREATE ADMIN TOKEN
async function createToken(secret) {
  const payload = base64url(
    new TextEncoder().encode(
      JSON.stringify({
        role: "admin",
        exp: Date.now() + 8 * 60 * 60 * 1000
      })
    )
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

  return (
    payload +
    "." +
    base64url(new Uint8Array(signature))
  );
}

// VERIFY ADMIN TOKEN
async function verifyToken(token, secret) {
  try {
    const parts = token.split(".");

    if (parts.length !== 2) return false;

    const [payload, signature] = parts;

    if (!payload || !signature) return false;

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const sig = Uint8Array.from(
      decodeBase64url(signature),
      c => c.charCodeAt(0)
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      sig,
      new TextEncoder().encode(payload)
    );

    if (!valid) return false;

    const data = JSON.parse(
      decodeBase64url(payload)
    );

    return (
      data.role === "admin" &&
      data.exp > Date.now()
    );

  } catch {
    return false;
  }
}

// ADMIN LOGIN RATE LIMIT
async function checkLoginLimit(request, env) {
  const ip =
    request.headers.get("CF-Connecting-IP") ||
    "shared-fallback";

  // वास्तविक IP database में save नहीं होगी।
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(
      ip + env.ADMIN_TOKEN_SECRET
    )
  );

  const clientKey = Array.from(
    new Uint8Array(hash)
  )
    .map(byte =>
      byte.toString(16).padStart(2, "0")
    )
    .join("");

  const now = Date.now();

  const result = await env.DB.prepare(`
    INSERT INTO admin_login_limits (
      client_key,
      attempts,
      window_start
    )
    VALUES (?, 1, ?)

    ON CONFLICT(client_key)
    DO UPDATE SET

      attempts = CASE
        WHEN window_start <= ? THEN 1
        ELSE MIN(attempts + 1, 6)
      END,

      window_start = CASE
        WHEN window_start <= ? THEN ?
        ELSE window_start
      END

    RETURNING attempts
  `).bind(
    clientKey,
    now,
    now - LOGIN_WINDOW,
    now - LOGIN_WINDOW,
    now
  ).first();

  return result.attempts <= MAX_LOGIN_ATTEMPTS;
}

// CHECK ADMIN AUTHORIZATION
async function isAdmin(request, env) {
  const auth =
    request.headers.get("Authorization") || "";

  if (!/^Bearer\s+/i.test(auth)) {
    return false;
  }

  const token = auth.replace(
    /^Bearer\s+/i,
    ""
  );

  if (!env.ADMIN_TOKEN_SECRET || !token) {
    return false;
  }

  return await verifyToken(
    token,
    env.ADMIN_TOKEN_SECRET
  );
}

// VALIDATE ORDER UUID
function validOrderId(id) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
    .test(id);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    const origin =
      request.headers.get("Origin") || "";

    if (request.method === "OPTIONS") {
      return withCors(
        new Response(null, { status: 204 }),
        origin
      );
    }

    let result;

    try {

      // ================================
      // CREATE ORDER
      // ================================

      if (
        url.pathname === "/api/order" &&
        request.method === "POST"
      ) {
        if (
          origin &&
          origin !== ALLOWED_ORIGIN
        ) {
          result = response({
            success: false,
            message: "Origin not allowed."
          }, 403);

        } else {
          const data = await request.json();

          const name = clean(data.name, 100);
          const email = clean(data.email, 150);
          const business = clean(
            data.business, 100
          );
          const type = clean(data.type, 100);
          const budget = clean(
            data.budget, 100
          );
          const deadline = clean(
            data.deadline, 100
          );
          const requirements = clean(
            data.requirements, 2000
          );

          if (
            !name ||
            !requirements ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/
              .test(email)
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
              message:
                "आपका ऑर्डर सफलतापूर्वक प्राप्त हो गया।"
            });
          }
        }

      // ================================
      // PUBLIC ORDER TRACKING
      // ================================

      } else if (
        url.pathname.startsWith("/api/track/") &&
        request.method === "GET"
      ) {
        const id = clean(
          decodeURIComponent(
            url.pathname.slice(
              "/api/track/".length
            )
          ),
          80
        );

        if (!validOrderId(id)) {
          result = response({
            success: false,
            message: "सही Order ID दर्ज करें।"
          }, 400);

        } else {
          const order = await env.DB.prepare(`
            SELECT id, status, created_at
            FROM orders
            WHERE id = ?
          `).bind(id).first();

          result = order
            ? response({
                success: true,
                order
              })
            : response({
                success: false,
                message: "Order नहीं मिला।"
              }, 404);
        }

      // ================================
      // ADMIN LOGIN
      // ================================

      } else if (
        url.pathname === "/api/admin/login" &&
        request.method === "POST"
      ) {
        if (
          !env.ADMIN_PASSWORD ||
          !env.ADMIN_TOKEN_SECRET
        ) {
          result = response({
            success: false,
            message:
              "Admin secrets configure नहीं हैं।"
          }, 503);

        } else if (
          !await checkLoginLimit(request, env)
        ) {
          result = response({
            success: false,
            message:
              "बहुत अधिक login attempts। 15 मिनट बाद प्रयास करें।"
          }, 429);

        } else {
          const data = await request.json();

          if (
            typeof data.password !== "string" ||
            data.password !== env.ADMIN_PASSWORD
          ) {
            result = response({
              success: false,
              message: "गलत पासवर्ड।"
            }, 401);

          } else {
            const token = await createToken(
              env.ADMIN_TOKEN_SECRET
            );

            result = response({
              success: true,
              token
            });
          }
        }

      // ================================
      // ADMIN: UPLOAD PROJECT IMAGE TO GITHUB
      // Images are committed under public/uploads/projects and served by Pages.
      // Required Worker secret: GITHUB_TOKEN. Optional vars: GITHUB_OWNER,
      // GITHUB_REPO, GITHUB_BRANCH (defaults are Sitevra repo + main).
      // ================================
      } else if (
        url.pathname === "/api/admin/project-images" &&
        request.method === "POST"
      ) {
        if (!await isAdmin(request, env)) {
          result = response({ success: false, message: "Unauthorized. कृपया दोबारा login करें।" }, 401);
        } else if (!env.GITHUB_TOKEN) {
          result = response({ success: false, message: "Worker में GITHUB_TOKEN secret सेट नहीं है।" }, 503);
        } else {
          const length = Number(request.headers.get("Content-Length") || 0);
          if (length > 4 * 1024 * 1024 + 100000) {
            result = response({ success: false, message: "Image अधिकतम 4 MB की हो सकती है।" }, 413);
          } else {
            const form = await request.formData();
            const file = form.get("image");
            const allowed = new Map([
              ["image/jpeg", "jpg"], ["image/png", "png"],
              ["image/webp", "webp"], ["image/gif", "gif"]
            ]);
            if (!(file instanceof File) || !allowed.has(file.type)) {
              result = response({ success: false, message: "केवल JPG, PNG, WEBP या GIF image upload करें।" }, 400);
            } else if (file.size < 1 || file.size > 4 * 1024 * 1024) {
              result = response({ success: false, message: "Image 1 byte से 4 MB के बीच होनी चाहिए।" }, 413);
            } else {
              const owner = clean(env.GITHUB_OWNER || "kamleshsaini941320-maker", 80);
              const repo = clean(env.GITHUB_REPO || "sitevra", 100);
              const branch = clean(env.GITHUB_BRANCH || "main", 100);
              const ext = allowed.get(file.type);
              const key = crypto.randomUUID() + "." + ext;
              const path = "public/uploads/projects/" + key;
              const bytes = new Uint8Array(await file.arrayBuffer());
              let binary = "";
              for (let i = 0; i < bytes.length; i += 0x8000) {
                binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
              }
              const encoded = btoa(binary);
              const gh = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${path}`, {
                method: "PUT",
                headers: {
                  "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
                  "Accept": "application/vnd.github+json",
                  "X-GitHub-Api-Version": "2022-11-28",
                  "Content-Type": "application/json",
                  "User-Agent": "Sitevra-Admin-Image-Uploader"
                },
                body: JSON.stringify({
                  message: "Add Sitevra project image " + key,
                  content: encoded,
                  branch
                })
              });
              if (!gh.ok) {
                const detail = await gh.text();
                console.error("GitHub image upload failed", gh.status, detail.slice(0, 500));
                result = response({ success: false, message: gh.status === 401 || gh.status === 403
                  ? "GitHub token या repository permission सही नहीं है।"
                  : gh.status === 404 ? "Repository या branch नहीं मिला। GITHUB_OWNER, GITHUB_REPO और GITHUB_BRANCH जाँचें।"
                  : "GitHub पर image upload नहीं हो पाई। Token permission और repository settings जाँचें।" }, 502);
              } else {
                result = response({
                  success: true,
                  url: `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${path}`,
                  message: "Image GitHub repository में upload हो गई। अब Save Project दबाएँ।"
                });
              }
            }
          }
        }

      // ================================
      // PUBLIC WEBSITE CONTENT (published read only)
      // ================================
      } else if (
        url.pathname === "/api/site-content" &&
        request.method === "GET"
      ) {
        const row = await env.DB.prepare(
          "SELECT content_json FROM site_content WHERE id = 1"
        ).first();
        let content = null;
        if (row && row.content_json) {
          try { content = JSON.parse(row.content_json); }
          catch { content = null; }
        }
        result = response({ success: true, content });

      // ================================
      // ADMIN: READ WEBSITE CONTENT
      // ================================
      } else if (
        url.pathname === "/api/admin/site-content" &&
        request.method === "GET"
      ) {
        if (!await isAdmin(request, env)) {
          result = response({ success: false, message: "Unauthorized" }, 401);
        } else {
          const row = await env.DB.prepare(
            "SELECT content_json, updated_at FROM site_content WHERE id = 1"
          ).first();
          let content = null;
          if (row && row.content_json) {
            try { content = JSON.parse(row.content_json); } catch { content = null; }
          }
          result = response({ success: true, content, updatedAt: row?.updated_at || null });
        }

      // ================================
      // ADMIN: SAVE WEBSITE CONTENT
      // ================================
      } else if (
        url.pathname === "/api/admin/site-content" &&
        request.method === "PUT"
      ) {
        if (!await isAdmin(request, env)) {
          result = response({ success: false, message: "Unauthorized" }, 401);
        } else {
          const raw = await request.text();
          if (raw.length > 60000) {
            result = response({ success: false, message: "Content too large. Maximum 60 KB." }, 413);
          } else {
            let body;
            try { body = JSON.parse(raw); }
            catch { body = null; }
            const content = body && body.content;
            if (!content || typeof content !== "object" || Array.isArray(content)) {
              result = response({ success: false, message: "Valid content object required." }, 400);
            } else {
              const serialized = JSON.stringify(content);
              if (serialized.length > 50000) {
                result = response({ success: false, message: "Website content exceeds 50 KB." }, 413);
              } else {
                const now = new Date().toISOString();
                await env.DB.prepare(`
                  INSERT INTO site_content (id, content_json, updated_at)
                  VALUES (1, ?, ?)
                  ON CONFLICT(id) DO UPDATE SET
                    content_json = excluded.content_json,
                    updated_at = excluded.updated_at
                `).bind(serialized, now).run();
                result = response({ success: true, message: "Website content saved. Refresh the homepage to see changes." });
              }
            }
          }
        }

      // ================================
      // ADMIN ORDER LIST
      // ================================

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
          const { results } =
            await env.DB.prepare(`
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

      // ================================
      // UPDATE ORDER STATUS
      // ================================

      } else if (
        url.pathname.startsWith(
          "/api/admin/orders/"
        ) &&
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
              url.pathname.slice(
                "/api/admin/orders/".length
              )
            ),
            80
          );

          const data = await request.json();

          const status = clean(
            data.status, 30
          );

          if (!validOrderId(id)) {
            result = response({
              success: false,
              message: "Invalid Order ID."
            }, 400);

          } else if (!STATUSES.includes(status)) {
            result = response({
              success: false,
              message: "Invalid status."
            }, 400);

          } else {
            const updated =
              await env.DB.prepare(`
                UPDATE orders
                SET status = ?
                WHERE id = ?
              `).bind(status, id).run();

            result = updated.meta.changes > 0
              ? response({
                  success: true,
                  message: "Order status updated."
                })
              : response({
                  success: false,
                  message: "Order नहीं मिला।"
                }, 404);
          }
        }

      // ================================
      // UNKNOWN ROUTE
      // ================================

      } else {
        result = response({
          success: false,
          message: "API route not found."
        }, 404);
      }

    } catch (error) {
      console.error(
        "SM WebCraft API error:",
        error
      );

      result = response({
        success: false,
        message:
          "Server error. कृपया बाद में प्रयास करें।"
      }, 500);
    }

    return withCors(result, origin);
  }
};
