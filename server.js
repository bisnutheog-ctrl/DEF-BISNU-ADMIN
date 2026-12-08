// DEF BISNU Key Server - Node.js built-in modules only
// Run behind HTTPS in production. Set ADMIN_PASSWORD before starting.
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = Number(process.env.PORT || 8080);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const DB_FILE = path.join(__dirname, "data", "keys.json");
const PUBLIC_DIR = path.join(__dirname, "public");
const sessions = new Map();
const failedLogins = new Map();

function readDb() {
  try { return JSON.parse(fs.readFileSync(DB_FILE, "utf8")); }
  catch (_) { return { keys: [] }; }
}
function writeDb(db) {
  const tmp = DB_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DB_FILE);
}
function send(res, code, data, extraHeaders = {}) {
  res.writeHead(code, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders
  });
  res.end(JSON.stringify(data));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", chunk => {
      raw += chunk;
      if (raw.length > 20000) {
        reject(new Error("Request too large"));
        req.destroy();
      }
    });
    req.on("end", () => {
      try { resolve(raw ? JSON.parse(raw) : {}); }
      catch (_) { reject(new Error("Invalid JSON")); }
    });
    req.on("error", reject);
  });
}
function makeKey() {
  return "BISNU-" + crypto.randomBytes(4).toString("hex").toUpperCase()
    + "-" + crypto.randomBytes(4).toString("hex").toUpperCase();
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function adminOk(req) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  return !!token && sessions.has(token);
}
function serveAdmin(res) {
  const html = fs.readFileSync(path.join(PUBLIC_DIR, "index.html"));
  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:"
  });
  res.end(html);
}
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/admin")) {
      return serveAdmin(res);
    }
    if (req.method === "POST" && url.pathname === "/api/admin/login") {
      if (!ADMIN_PASSWORD) return send(res, 503, { ok:false, message:"Set ADMIN_PASSWORD on the server first." });
      const ip = req.socket.remoteAddress || "unknown";
      const entry = failedLogins.get(ip) || { count:0, until:0 };
      if (entry.until > Date.now()) return send(res, 429, { ok:false, message:"Too many attempts. Try again later." });
      const body = await readBody(req);
      if (!safeEqual(body.password || "", ADMIN_PASSWORD)) {
        entry.count++;
        if (entry.count >= 6) { entry.count = 0; entry.until = Date.now() + 10 * 60 * 1000; }
        failedLogins.set(ip, entry);
        return send(res, 401, { ok:false, message:"Incorrect admin password." });
      }
      failedLogins.delete(ip);
      const token = crypto.randomBytes(32).toString("hex");
      sessions.set(token, Date.now() + 12 * 60 * 60 * 1000);
      return send(res, 200, { ok:true, token });
    }
    if (req.method === "POST" && url.pathname === "/api/admin/logout") {
      const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
      sessions.delete(token);
      return send(res, 200, { ok:true });
    }
    if (url.pathname.startsWith("/api/admin/")) {
      if (!adminOk(req)) return send(res, 401, { ok:false, message:"Admin login required." });
      const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
      if (sessions.get(token) < Date.now()) { sessions.delete(token); return send(res, 401, {ok:false,message:"Admin session expired."}); }

      if (req.method === "GET" && url.pathname === "/api/admin/keys") {
        const db = readDb();
        return send(res, 200, { ok:true, keys: db.keys.slice().sort((a,b) => b.createdAt-a.createdAt) });
      }
      if (req.method === "POST" && url.pathname === "/api/admin/keys") {
        const body = await readBody(req);
        const days = Number(body.days);
        const deviceLimit = Number(body.deviceLimit);
        if (!Number.isInteger(days) || days < 1 || days > 15)
          return send(res, 400, {ok:false,message:"Duration must be 1 to 15 days."});
        if (!Number.isInteger(deviceLimit) || deviceLimit < 1 || deviceLimit > 10)
          return send(res, 400, {ok:false,message:"Device limit must be 1 to 10."});
        const db = readDb();
        let key = makeKey();
        while (db.keys.some(k => k.key === key)) key = makeKey();
        const now = Date.now();
        const record = {
          id: crypto.randomUUID(),
          key, days, deviceLimit,
          createdAt: now,
          expiresAt: now + days * 24 * 60 * 60 * 1000,
          status: "active",
          devices: []
        };
        db.keys.push(record);
        writeDb(db);
        return send(res, 201, {ok:true,key:record});
      }
      const expireMatch = url.pathname.match(/^\/api\/admin\/keys\/([a-f0-9-]+)\/expire$/i);
      if (req.method === "POST" && expireMatch) {
        const db = readDb();
        const item = db.keys.find(k => k.id === expireMatch[1]);
        if (!item) return send(res, 404, {ok:false,message:"Key not found."});
        item.status = "expired";
        item.expiredAt = Date.now();
        writeDb(db);
        return send(res, 200, {ok:true,message:"Key expired.",key:item});
      }
      return send(res, 404, {ok:false,message:"Admin endpoint not found."});
    }

    if (req.method === "POST" && url.pathname === "/api/activate") {
      const body = await readBody(req);
      const keyText = String(body.key || "").trim().toUpperCase();
      const deviceId = String(body.deviceId || "").trim();
      if (!keyText || !deviceId) return send(res, 400, {ok:false,status:"invalid",message:"Key and device ID are required."});
      const db = readDb();
      const item = db.keys.find(k => k.key === keyText);
      if (!item) return send(res, 404, {ok:false,status:"invalid",message:"INVALID KEY"});
      if (item.status !== "active" || Date.now() >= item.expiresAt) {
        if (item.status === "active") { item.status = "expired"; writeDb(db); }
        return send(res, 403, {ok:false,status:"expired",message:"KEY IS EXPIRED"});
      }
      if (!Array.isArray(item.devices)) item.devices = [];
      if (!item.devices.includes(deviceId)) {
        if (item.devices.length >= item.deviceLimit)
          return send(res, 403, {ok:false,status:"device_limit",message:"DEVICE LIMIT REACHED"});
        item.devices.push(deviceId);
        writeDb(db);
      }
      return send(res, 200, {
        ok:true,status:"active",message:"LOGIN SUCCESS",
        expiresAt:item.expiresAt,deviceCount:item.devices.length,deviceLimit:item.deviceLimit
      });
    }
    send(res, 404, {ok:false,message:"Not found."});
  } catch (err) {
    send(res, 400, {ok:false,message:err.message || "Request failed."});
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`DEF BISNU Key Server listening on port ${PORT}`);
  if (!ADMIN_PASSWORD) console.warn("WARNING: Set ADMIN_PASSWORD before using the admin panel.");
});
