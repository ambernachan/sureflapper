// Cat-flap Worker: receives the C6's pushes and serves the viewer API.
//
// Routing (static page is served by Cloudflare Assets for every other path):
//   POST /ingest       <- the C6 pushes events here. Auth: Bearer INGEST_SECRET.
//                         NOT behind Cloudflare Access (a device can't log in);
//                         the Access app must BYPASS this path.
//   GET  /api/status   -> current in/out per pet.        (behind Access)
//   GET  /api/events   -> recent history (?limit=N<=1000). (behind Access)
//
// Reads are protected at the edge by Cloudflare Access (your login). The device
// write is protected by the shared INGEST_SECRET.

const DIR_INOUT = { In: "in", Out: "out" };
const PAGE_B64 = "__PAGE_B64__"; // replaced at deploy with base64 of ../page/index.html
// Pet photos {name: base64 jpeg}, injected at deploy from cloud/private/cats/ (kept out of git).
const CATS = "__CATS_JSON__";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      if (path === "/ingest" && request.method === "POST") return ingest(request, env);
      if (path === "/api/status" && request.method === "GET") return apiStatus(env);
      if (path === "/api/events" && request.method === "GET") return apiEvents(url, env);
      if (request.method === "GET" && (path === "/" || path === "/index.html")) return page();
      if (request.method === "GET" && path.startsWith("/cats/")) return cat(decodeURIComponent(path.slice(6)));
    } catch (e) {
      return json({ error: String(e && e.message || e) }, 500);
    }
    return json({ error: "not found" }, 404);
  },
};

function cat(file) {
  const name = file.replace(/\.jpe?g$/i, "");
  const b64 = typeof CATS === "object" ? CATS[name] : null;
  if (!b64) return new Response("no photo", { status: 404 });
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  return new Response(bytes, { headers: { "content-type": "image/jpeg", "cache-control": "private, max-age=86400" } });
}

function page() {
  if (PAGE_B64.startsWith("__")) return new Response("page not bundled", { status: 500 });
  const bytes = Uint8Array.from(atob(PAGE_B64), (c) => c.charCodeAt(0));
  return new Response(bytes, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

async function ingest(request, env) {
  const auth = request.headers.get("authorization") || "";
  const token = auth.replace(/^Bearer\s+/i, "").trim();
  if (!env.INGEST_SECRET || token !== env.INGEST_SECRET) return json({ error: "unauthorized" }, 401);

  const body = await request.json();
  if (Array.isArray(body.raw)) {
    const t = Math.floor(Date.now() / 1000);
    const stmts = body.raw.slice(0, 64).map((r) => {
      const hex = String(r.hex || "").toLowerCase().replace(/[^0-9a-f]/g, "").slice(0, 512);
      return env.DB.prepare("INSERT INTO raw_frames (received_at, age_ms, rssi, len, hex) VALUES (?,?,?,?,?)")
        .bind(t, Number.isFinite(r.age_ms) ? r.age_ms : null, Number.isFinite(r.rssi) ? r.rssi : null, hex.length / 2, hex);
    });
    stmts.push(env.DB.prepare("DELETE FROM raw_frames WHERE received_at < ?").bind(t - 8 * 86400));
    await env.DB.batch(stmts);
    return json({ ok: true, raw: stmts.length - 1 });
  }
  if (body.status) {
    const s = body.status;
    const t = Math.floor(Date.now() / 1000);
    await env.DB.prepare(
      "INSERT INTO device (id, last_flap_s, rssi, fw, ssid, wifi_rssi, diag, updated_at) VALUES (1,?,?,?,?,?,?,?) " +
        "ON CONFLICT(id) DO UPDATE SET last_flap_s=excluded.last_flap_s, rssi=excluded.rssi, fw=excluded.fw, ssid=excluded.ssid, wifi_rssi=excluded.wifi_rssi, diag=excluded.diag, updated_at=excluded.updated_at"
    ).bind(s.last_flap_s ?? null, s.rssi ?? null, s.fw ?? null, s.ssid ?? null, s.wifi_rssi ?? null, s.diag ?? null, t).run();
    return json({ ok: true, status: "stored" });
  }
  const events = Array.isArray(body.events) ? body.events : [body];
  const now = Math.floor(Date.now() / 1000);
  const stmts = [];
  for (const e of events) {
    const pet = String(e.pet || "unknown");
    const direction = String(e.direction || "");
    const inout = e.inout || DIR_INOUT[direction] || null;
    const ts = Number.isFinite(e.ts) ? e.ts : now;
    const flap_ts = e.flap_ts ? String(e.flap_ts) : null;
    stmts.push(
      env.DB.prepare(
        "INSERT INTO events (ts, flap_ts, pet, direction, inout, received_at) VALUES (?,?,?,?,?,?)"
      ).bind(ts, flap_ts, pet, direction, inout, now)
    );
    if (inout) {
      stmts.push(
        env.DB.prepare(
          "INSERT INTO status (pet, inout, since, last_direction, updated_at) VALUES (?,?,?,?,?) " +
            "ON CONFLICT(pet) DO UPDATE SET inout=excluded.inout, since=excluded.since, " +
            "last_direction=excluded.last_direction, updated_at=excluded.updated_at"
        ).bind(pet, inout, ts, direction, now)
      );
    }
  }
  if (stmts.length) await env.DB.batch(stmts);
  return json({ ok: true, stored: events.length });
}

async function apiStatus(env) {
  const pets = await env.DB.prepare(
    "SELECT pet, inout, since, last_direction, updated_at FROM status ORDER BY pet"
  ).all();
  const device = await env.DB.prepare(
    "SELECT last_flap_s, rssi, fw, ssid, wifi_rssi, diag, updated_at FROM device WHERE id = 1"
  ).first();
  // Every cat we have a photo for is listed; those with no event yet have status null ("Unknown").
  const rows = pets.results || [];
  const known = typeof CATS === "object" ? Object.keys(CATS) : [];
  for (const name of known) if (!rows.some((r) => r.pet === name)) rows.push({ pet: name, inout: null, since: null });
  rows.sort((a, b) => a.pet.localeCompare(b.pet));
  return json({ pets: rows, device: device || null });
}

async function apiEvents(url, env) {
  let limit = parseInt(url.searchParams.get("limit") || "100", 10);
  if (!Number.isFinite(limit) || limit < 1) limit = 100;
  if (limit > 1000) limit = 1000;
  const { results } = await env.DB.prepare(
    "SELECT ts, flap_ts, pet, direction, inout, received_at FROM events ORDER BY id DESC LIMIT ?"
  ).bind(limit).all();
  return json({ events: results || [] });
}
