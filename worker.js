/**
 * FIZ-ONYX Template 1: Pure Cash on Delivery (COD Only) Edge Backend
 * Runtime: Cloudflare Workers + D1 SQLite
 */

function getCorsHeaders(request) {
  const origin = request.headers.get("Origin") || "*";
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Type": "application/json"
  };
}

function jsonResponse(data, status = 200, corsHeaders = {}) {
  return new Response(JSON.stringify(data), { status, headers: corsHeaders });
}

function sanitize(str) {
  if (str === null || str === undefined) return "";
  return String(str).replace(/[<>]/g, "").trim();
}

async function createToken(payloadObj, secret) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const payloadB64 = btoa(JSON.stringify(payloadObj));
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(payloadB64));
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(signature)));
  return `${payloadB64}.${sigB64}`;
}

async function verifyToken(token, secret) {
  try {
    if (!token || !token.includes(".")) return null;
    const [payloadB64, sigB64] = token.split(".");
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const sigBytes = Uint8Array.from(atob(sigB64), c => c.charCodeAt(0));
    const valid = await crypto.subtle.verify("HMAC", key, sigBytes, encoder.encode(payloadB64));
    if (!valid) return null;
    const payload = JSON.parse(atob(payloadB64));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch (e) {
    return null;
  }
}

async function hashString(str, secret) {
  const data = new TextEncoder().encode(str + secret);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function sendBrevoOtp(email, otp, env, shopName) {
  if (!env.BREVO_API_KEY) {
    return { success: false, code: "CONFIG_ERROR", msg: "BREVO_API_KEY missing in Worker Secrets" };
  }

  const senderEmail = (env.BREVO_SENDER_EMAIL || "bandiganaram@gmail.com").trim();
  const htmlContent = `
    <div style="font-family:'Segoe UI',sans-serif;padding:24px;border:1px solid #eee;border-radius:14px;max-width:420px;">
      <h2 style="color:#FF6600;margin:0 0 10px;">${sanitize(shopName)}</h2>
      <p style="color:#333;font-size:14px;">Your One-Time Verification Code is:</p>
      <div style="font-size:28px;font-weight:bold;letter-spacing:6px;background:#f4f6f8;padding:12px 20px;border-radius:10px;display:inline-block;color:#111;margin:8px 0;">${otp}</div>
      <p style="color:#888;font-size:12px;margin-top:12px;">This code expires in 10 minutes.</p>
    </div>
  `;

  try {
    const res = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: {
        "accept": "application/json",
        "api-key": env.BREVO_API_KEY.trim(),
        "content-type": "application/json"
      },
      body: JSON.stringify({
        sender: { name: shopName, email: senderEmail },
        to: [{ email }],
        subject: `${otp} is your ${shopName} Verification Code`,
        htmlContent
      })
    });

    if (res.ok) return { success: true };

    const errData = await res.json().catch(() => ({}));
    if (res.status === 402 || res.status === 429) {
      return { success: false, code: "OTP_LIMIT_REACHED", msg: "Daily email OTP limit reached. Use Google Sign-In." };
    }
    return {
      success: false,
      code: "BREVO_REJECTED",
      msg: `Brevo Error (${res.status}): ${errData.message || "Check API Key"}`
    };
  } catch (e) {
    return { success: false, code: "NETWORK_ERROR", msg: "Failed to connect to Brevo API" };
  }
}

async function bumpStoreVersion(db) {
  const newVer = "v1." + Date.now().toString().slice(-6);
  await db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('Version', ?)").bind(newVer).run();
  return newVer;
}

export default {
  async fetch(request, env) {
    const cors = getCorsHeaders(request);
    if (request.method === "OPTIONS") return new Response(null, { headers: cors });

    if (!env.DB) {
      return jsonResponse({ status: "error", msg: "D1 Database binding 'DB' is missing in Worker Settings" }, 500, cors);
    }

    const jwtSecret = env.JWT_SECRET || "FIZONYX_COD_FALLBACK_SECRET_2026";
    const googleClientId = (env.GOOGLE_CLIENT_ID || "236487202459-6ffium16rdlcl86o93ki3oft28ub8mqn.apps.googleusercontent.com").trim();

    if (request.method === "GET") {
      return jsonResponse({
        status: "success",
        template: "Template 1 - Pure COD Store",
        brevoConfigured: Boolean(env.BREVO_API_KEY),
        adminConfigured: Boolean(env.ADMIN_SECRET),
        dbConfigured: Boolean(env.DB)
      }, 200, cors);
    }

    if (request.method !== "POST") {
      return jsonResponse({ status: "error", msg: "Method not allowed" }, 405, cors);
    }

    try {
      const contentType = request.headers.get("content-type") || "";
      let data = {};
      if (contentType.includes("application/json")) {
        data = await request.json();
      } else {
        const formData = await request.formData();
        for (const [k, v] of formData.entries()) data[k] = v;
      }

      const action = sanitize(data.action);

      // --- PUBLIC STOREFRONT ENDPOINTS ---

      if (action === "checkVersion") {
        const row = await env.DB.prepare("SELECT value FROM settings WHERE key = 'Version'").first();
        return jsonResponse({ status: "success", version: row ? row.value : "v1.0.1" }, 200, cors);
      }

      if (action === "getSettings") {
        const { results } = await env.DB.prepare("SELECT key, value FROM settings").all();
        const settingsObj = {};
        results.forEach(r => { settingsObj[r.key] = r.value; });
        return jsonResponse({ status: "success", data: settingsObj }, 200, cors);
      }

      if (action === "getProducts") {
        const [prodRes, verRes] = await Promise.all([
          env.DB.prepare("SELECT * FROM products ORDER BY rowid DESC").all(),
          env.DB.prepare("SELECT value FROM settings WHERE key = 'Version'").first()
        ]);
        const formatted = prodRes.results.map(p => ({ ...p, promoted: p.promoted === 1 }));
        return jsonResponse({
          status: "success",
          data: formatted,
          version: verRes ? verRes.value : "v1.0.1"
        }, 200, cors);
      }

      // --- CUSTOMER AUTHENTICATION (BREVO OTP + GOOGLE OAUTH) ---

      if (action === "sendOTP") {
        const email = sanitize(data.email).toLowerCase();
        if (!email || !email.includes("@")) {
          return jsonResponse({ status: "error", msg: "Valid email address required" }, 400, cors);
        }

        const shopRow = await env.DB.prepare("SELECT value FROM settings WHERE key = 'ShopName'").first();
        const shopName = shopRow ? shopRow.value : "FIZ-ONYX Store";

        const array = new Uint32Array(1);
        crypto.getRandomValues(array);
        const otp = String(100000 + (array[0] % 900000));
        const otpHash = await hashString(otp, jwtSecret);
        const expiresAt = Date.now() + 10 * 60 * 1000;

        const mailResult = await sendBrevoOtp(email, otp, env, shopName);

        if (!mailResult.success) {
          if (mailResult.code === "OTP_LIMIT_REACHED") {
            return jsonResponse({ status: "fallback", code: "OTP_LIMIT_REACHED", msg: mailResult.msg }, 200, cors);
          }
          return jsonResponse({ status: "error", msg: mailResult.msg }, 400, cors);
        }

        await env.DB.prepare(
          "INSERT OR REPLACE INTO otps (email, otp_hash, attempts, expires_at) VALUES (?, ?, 0, ?)"
        ).bind(email, otpHash, expiresAt).run();

        return jsonResponse({ status: "success", msg: "OTP Sent to your Email" }, 200, cors);
      }

      if (action === "verifyOTP") {
        const email = sanitize(data.email).toLowerCase();
        const otp = sanitize(data.otp);
        const isRegister = data.isRegister === "true";

        const record = await env.DB.prepare("SELECT * FROM otps WHERE email = ?").bind(email).first();
        if (!record || Date.now() > record.expires_at) {
          return jsonResponse({ status: "error", msg: "OTP expired or invalid" }, 400, cors);
        }
        if (record.attempts >= 5) {
          return jsonResponse({ status: "error", msg: "Too many wrong attempts. Request new OTP." }, 429, cors);
        }

        const inputHash = await hashString(otp, jwtSecret);
        if (inputHash !== record.otp_hash) {
          await env.DB.prepare("UPDATE otps SET attempts = attempts + 1 WHERE email = ?").bind(email).run();
          return jsonResponse({ status: "error", msg: "Incorrect OTP" }, 400, cors);
        }

        await env.DB.prepare("DELETE FROM otps WHERE email = ?").bind(email).run();

        let user = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
        if (isRegister) {
          const name = sanitize(data.name);
          const phone = sanitize(data.phone);
          const addr = sanitize(data.addr);
          if (!user) {
            await env.DB.prepare(
              "INSERT INTO users (name, email, phone, address, auth_provider) VALUES (?, ?, ?, ?, 'otp')"
            ).bind(name, email, phone, addr).run();
            user = { name, email, phone, address: addr, alt_phone: "", landmark: "", pincode: "" };
          }
        } else if (!user) {
          return jsonResponse({ status: "error", msg: "Account not found. Please Register first." }, 404, cors);
        }

        const token = await createToken({ email: user.email, role: "customer", exp: Date.now() + 7 * 24 * 60 * 60 * 1000 }, jwtSecret);
        return jsonResponse({ status: "success", token, user }, 200, cors);
      }

      if (action === "googleLogin") {
        const idToken = sanitize(data.idToken);
        if (!idToken) return jsonResponse({ status: "error", msg: "Missing Google ID Token" }, 400, cors);

        const gRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`);
        if (!gRes.ok) return jsonResponse({ status: "error", msg: "Invalid Google Token" }, 401, cors);

        const gUser = await gRes.json();
        if (gUser.aud !== googleClientId) {
          return jsonResponse({ status: "error", msg: "Unauthorized Google Client ID" }, 401, cors);
        }

        const email = sanitize(gUser.email).toLowerCase();
        const name = sanitize(gUser.name || email.split("@")[0]);

        let user = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
        if (!user) {
          await env.DB.prepare(
            "INSERT INTO users (name, email, phone, address, auth_provider) VALUES (?, ?, '', '', 'google')"
          ).bind(name, email).run();
          user = { name, email, phone: "", address: "", alt_phone: "", landmark: "", pincode: "" };
        }

        const token = await createToken({ email: user.email, role: "customer", exp: Date.now() + 7 * 24 * 60 * 60 * 1000 }, jwtSecret);
        return jsonResponse({ status: "success", token, user }, 200, cors);
      }

      // --- ADMIN AUTHENTICATION & PROTECTED ADMIN ROUTES ---

      if (action === "adminLogin") {
        if (!env.ADMIN_SECRET) {
          return jsonResponse({ status: "error", msg: "ADMIN_SECRET not set in Cloudflare Worker" }, 500, cors);
        }
        const pass = String(data.password || "").trim();
        if (pass !== env.ADMIN_SECRET.trim()) {
          return jsonResponse({ status: "error", msg: "Invalid Admin Password" }, 401, cors);
        }
        const adminToken = await createToken({ role: "admin", exp: Date.now() + 24 * 60 * 60 * 1000 }, jwtSecret);
        return jsonResponse({ status: "success", token: adminToken }, 200, cors);
      }

      if (action.startsWith("admin_")) {
        const authHeader = request.headers.get("Authorization") || "";
        const tokenStr = authHeader.replace("Bearer ", "").trim() || sanitize(data.token);
        const adminSession = await verifyToken(tokenStr, jwtSecret);

        if (!adminSession || adminSession.role !== "admin") {
          return jsonResponse({ status: "unauthorized", msg: "Admin Session Expired. Login again." }, 401, cors);
        }

        if (action === "admin_addProduct") {
          const name = sanitize(data.name);
          const cat = sanitize(data.cat || "General");
          const price = parseFloat(data.price);
          const mrp = parseFloat(data.mrp) || price;
          const stock = parseInt(data.stock, 10) || 0;
          const img = String(data.img || "").trim();
          const desc = sanitize(data.desc || "");
          const promoted = data.promoted ? 1 : 0;

          if (!name || isNaN(price) || !img) {
            return jsonResponse({ status: "error", msg: "Product Name, Price & Image are required" }, 400, cors);
          }

          const prodId = "PROD_" + Date.now().toString().slice(-6);
          await env.DB.prepare(
            "INSERT INTO products (id, name, cat, price, mrp, stock, img, desc, promoted) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
          ).bind(prodId, name, cat, price, mrp, stock, img, desc, promoted).run();

          await bumpStoreVersion(env.DB);
          return jsonResponse({ status: "success", msg: "Product Added!", id: prodId }, 200, cors);
        }

        if (action === "admin_updateProduct") {
          const id = sanitize(data.id);
          const price = parseFloat(data.price);
          const stock = parseInt(data.stock, 10);
          const promoted = data.promoted ? 1 : 0;

          if (!id || isNaN(price) || isNaN(stock)) {
            return jsonResponse({ status: "error", msg: "Invalid product update data" }, 400, cors);
          }

          await env.DB.prepare(
            "UPDATE products SET price = ?, stock = ?, promoted = ? WHERE id = ?"
          ).bind(price, stock, promoted, id).run();

          await bumpStoreVersion(env.DB);
          return jsonResponse({ status: "success", msg: "Product Updated!" }, 200, cors);
        }

        if (action === "admin_deleteProduct") {
          const id = sanitize(data.id);
          if (!id) return jsonResponse({ status: "error", msg: "Product ID required" }, 400, cors);

          await env.DB.prepare("DELETE FROM products WHERE id = ?").bind(id).run();
          await bumpStoreVersion(env.DB);
          return jsonResponse({ status: "success", msg: "Product Deleted!" }, 200, cors);
        }

        if (action === "admin_getOrders") {
          const { results } = await env.DB.prepare(
            "SELECT * FROM orders ORDER BY created_at ASC LIMIT 150"
          ).all();
          return jsonResponse({ status: "success", data: results }, 200, cors);
        }

        if (action === "admin_updateOrder") {
          const orderId = sanitize(data.orderId);
          const status = sanitize(data.status);

          const existing = await env.DB.prepare("SELECT status, product_name, qty FROM orders WHERE id = ?").bind(orderId).first();
          if (!existing) return jsonResponse({ status: "error", msg: "Order not found" }, 404, cors);

          // Auto-restock inventory if order is cancelled for the first time
          if (status === "Cancelled" && existing.status !== "Cancelled") {
            await env.DB.prepare("UPDATE products SET stock = stock + ? WHERE name = ?")
              .bind(existing.qty, existing.product_name).run();
            await bumpStoreVersion(env.DB);
          }

          await env.DB.prepare("UPDATE orders SET status = ? WHERE id = ?").bind(status, orderId).run();
          return jsonResponse({ status: "success", msg: "Order Status Updated!" }, 200, cors);
        }

        if (action === "admin_updateSettings") {
          const updates = [
            ["ShopName", sanitize(data.ShopName || "FIZ-ONYX COD Store")],
            ["Color", sanitize(data.Color || "#FF6600")],
            ["Logo", String(data.Logo || "").trim()]
          ];

          for (const [k, v] of updates) {
            await env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)").bind(k, v).run();
          }

          await bumpStoreVersion(env.DB);
          return jsonResponse({ status: "success", msg: "Store Settings Saved!" }, 200, cors);
        }
      }

      // --- PROTECTED CUSTOMER ROUTES (PURE COD) ---

      const authHeader = request.headers.get("Authorization") || "";
      const sessionToken = authHeader.replace("Bearer ", "").trim() || sanitize(data.token);
      const session = await verifyToken(sessionToken, jwtSecret);

      if (!session) {
        return jsonResponse({ status: "unauthorized", msg: "Session expired. Please login again." }, 401, cors);
      }

      if (action === "placeOrder") {
        const productId = sanitize(data.productId);
        const qty = parseInt(data.qty, 10);
        const name = sanitize(data.name);
        const phone = sanitize(data.phone);
        const altPhone = sanitize(data.altPhone || "");
        const addr = sanitize(data.addr);
        const landmark = sanitize(data.landmark || "");
        const pincode = sanitize(data.pincode);
        const deliveryNote = sanitize(data.deliveryNote || "");

        if (!productId || isNaN(qty) || qty < 1 || !name || !phone || !addr || !pincode) {
          return jsonResponse({ status: "error", msg: "Please fill all required delivery fields" }, 400, cors);
        }

        if (!/^\d{10}$/.test(phone.replace(/\D/g, "").slice(-10))) {
          return jsonResponse({ status: "error", msg: "Enter a valid 10-digit primary phone number" }, 400, cors);
        }

        if (!/^\d{6}$/.test(pincode)) {
          return jsonResponse({ status: "error", msg: "Enter a valid 6-digit Pincode" }, 400, cors);
        }

        const stockUpdate = await env.DB.prepare(
          "UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?"
        ).bind(qty, productId, qty).run();

        if (!stockUpdate.meta || stockUpdate.meta.changes === 0) {
          return jsonResponse({ status: "error", msg: "Sorry, product is Out of Stock!" }, 400, cors);
        }

        const prod = await env.DB.prepare("SELECT name, price, img FROM products WHERE id = ?").bind(productId).first();
        const total = prod.price * qty;
        const orderId = "COD" + Date.now().toString().slice(-7);

        await Promise.all([
          env.DB.prepare(
            "INSERT INTO orders (id, user_email, customer_name, phone, alt_phone, address, landmark, pincode, delivery_note, product_name, price, qty, total, img, payment_method, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'COD', 'Pending Confirmation')"
          ).bind(
            orderId, session.email, name, phone, altPhone, addr, landmark, pincode, deliveryNote, prod.name, prod.price, qty, total, prod.img
          ).run(),
          env.DB.prepare(
            "UPDATE users SET name = ?, phone = ?, alt_phone = ?, address = ?, landmark = ?, pincode = ? WHERE email = ?"
          ).bind(name, phone, altPhone, addr, landmark, pincode, session.email).run()
        ]);

        return jsonResponse({ status: "success", orderId, total }, 200, cors);
      }

      if (action === "getMyOrders") {
        const { results } = await env.DB.prepare(
          "SELECT id, product_name as prod, qty, total, payment_method, status, created_at as date FROM orders WHERE user_email = ? ORDER BY created_at DESC"
        ).bind(session.email).all();
        return jsonResponse({ status: "success", data: results }, 200, cors);
      }

      return jsonResponse({ status: "error", msg: "Invalid action" }, 400, cors);
    } catch (err) {
      return jsonResponse({ status: "error", msg: "Server Error: " + err.message }, 500, cors);
    }
  }
};
