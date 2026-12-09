// Chantio — fonction Supabase « notify-push » : envoie les notifications sur les téléphones.
// Aucune librairie externe : chiffrement Web Push (RFC 8291) et signature VAPID faits avec WebCrypto.
// Secrets requis (Supabase › Edge Functions › Secrets) : VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY, VAPID_SUBJECT
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (b: unknown, status = 200) =>
  new Response(JSON.stringify(b), { status, headers: { ...cors, "Content-Type": "application/json" } });

const PUB = (Deno.env.get("VAPID_PUBLIC_KEY") ?? "").trim();
const PRIV = (Deno.env.get("VAPID_PRIVATE_KEY") ?? "").trim();
const SUBJ = (Deno.env.get("VAPID_SUBJECT") ?? "mailto:info@chantio.ca").trim();
const clip = (s: unknown, n: number) => String(s ?? "").slice(0, n);

// ---------- Outils base64url / octets ----------
const enc = new TextEncoder();
const b64u = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s: string) => {
  const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(p), (c) => c.charCodeAt(0));
};
const cat = (...a: Uint8Array[]) => {
  const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of a) { out.set(x, o); o += x.length; }
  return out;
};
const hmac = async (key: Uint8Array, data: Uint8Array) => {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
};

// ---------- Signature VAPID (JWT ES256) ----------
let signKey: CryptoKey | null = null;
async function vapidHeader(endpoint: string) {
  if (!signKey) {
    const pub = unb64u(PUB); // 65 octets : 0x04 || x || y
    signKey = await crypto.subtle.importKey("jwk",
      { kty: "EC", crv: "P-256", d: PRIV, x: b64u(pub.slice(1, 33)), y: b64u(pub.slice(33, 65)), ext: true },
      { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  }
  const head = b64u(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const body = b64u(enc.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: SUBJ })));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signKey, enc.encode(head + "." + body)));
  return `vapid t=${head}.${body}.${b64u(sig)}, k=${PUB}`;
}

// ---------- Chiffrement du message (aes128gcm, RFC 8291) ----------
async function encrypt(p256dh: string, authSecret: string, text: string) {
  const uaPub = unb64u(p256dh), auth = unb64u(authSecret);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]) as CryptoKeyPair;
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, eph.privateKey, 256));
  const prkKey = await hmac(auth, shared);
  const ikm = await hmac(prkKey, cat(enc.encode("WebPush: info\0"), uaPub, asPub, new Uint8Array([1])));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, cat(enc.encode("Content-Encoding: aes128gcm\0"), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await hmac(prk, cat(enc.encode("Content-Encoding: nonce\0"), new Uint8Array([1])))).slice(0, 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, cat(enc.encode(text), new Uint8Array([2]))));
  const rs = new Uint8Array([0, 0, 16, 0]); // 4096
  return cat(salt, rs, new Uint8Array([asPub.length]), asPub, ct);
}

async function pushOne(s: { endpoint: string; p256dh: string; auth: string }, payload: object) {
  const body = await encrypt(s.p256dh, s.auth, JSON.stringify(payload));
  return fetch(s.endpoint, {
    method: "POST",
    headers: {
      Authorization: await vapidHeader(s.endpoint),
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      TTL: String(3 * 24 * 3600),
      Urgency: "high",
    },
    body,
  });
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Méthode non permise" }, 405);
  if (!PUB || !PRIV) return json({ error: "les clés de notification (VAPID) ne sont pas configurées sur le serveur" }, 500);

  // Qui appelle ? (jeton de la personne connectée)
  const url = Deno.env.get("SUPABASE_URL")!;
  const userClient = createClient(url, Deno.env.get("SUPABASE_ANON_KEY")!, {
    global: { headers: { Authorization: req.headers.get("Authorization") ?? "" } },
  });
  const { data: u } = await userClient.auth.getUser();
  if (!u?.user) return json({ error: "non connecté" }, 401);
  const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const { data: me } = await admin.from("members").select("org_id, role, sections").eq("user_id", u.user.id).maybeSingle();
  if (!me) return json({ error: "compte introuvable" }, 403);

  let body: any = {};
  try { body = await req.json(); } catch (_) { /* vide */ }
  const action = body?.action;

  if (action === "key") return json({ key: PUB });

  let why = "";
  const sendTo = async (subs: any[], payload: object) => {
    let sent = 0;
    if (!subs.length) why = "aucun appareil enregistré pour ce compte";
    await Promise.all(subs.map(async (s) => {
      try {
        const r = await pushOne(s, payload);
        if (r.ok) { sent++; return; }
        const txt = clip(await r.text().catch(() => ""), 160);
        if (r.status === 404 || r.status === 410) {
          why = "abonnement expiré, réactivez les notifications";
          await admin.from("push_subs").delete().eq("endpoint", s.endpoint);
        } else why = r.status + " " + txt;
        console.error("push", r.status, txt);
      } catch (e: any) {
        why = clip(e?.message ?? e, 160);
        console.error("push", why);
      }
    }));
    return sent;
  };

  if (action === "test") {
    // Lu avec le compte de la personne (ses propres appareils) ET avec la clé serveur, pour le diagnostic
    const { data: mine, error: e1 } = await userClient.from("push_subs").select("*").eq("user_id", u.user.id);
    const { data: seen, error: e2 } = await admin.from("push_subs").select("endpoint").eq("user_id", u.user.id);
    const subs = mine ?? [];
    const sent = await sendTo(subs, { title: "Chantio", body: "Les notifications fonctionnent sur cet appareil.", url: "./#accueil", tag: "chantio-test" });
    if (!sent && !subs.length) {
      why = e1 ? "lecture refusée : " + e1.message
        : "aucun appareil à ce compte (compte " + clip(u.user.id, 8) + "…, vus par le serveur : " + (e2 ? "erreur " + e2.message : (seen?.length ?? 0)) + ")";
    } else if (!(seen?.length) && subs.length) console.error("clé serveur : ne voit pas push_subs", e2?.message);
    return json({ sent, why: sent ? "" : why, devices: subs.length, server: e2 ? -1 : (seen?.length ?? 0) });
  }

  if (action === "send") {
    // Seuls l'administrateur et le directeur opérations (sans rôle personnalisé) publient l'horaire
    const canSchedule = me.role === "admin" || (me.role === "contremaitre" && me.sections == null);
    if (!canSchedule) return json({ error: "accès refusé" }, 403);
    const msgs = Array.isArray(body.messages) ? body.messages.slice(0, 300) : [];
    let sent = 0;
    const noDevice: string[] = [];
    for (const m of msgs) {
      const eid = clip(m?.employeeId, 80);
      if (!eid) continue;
      const { data: subs } = await admin.from("push_subs").select("*").eq("org_id", me.org_id).eq("employee_id", eid);
      if (!subs?.length) { noDevice.push(eid); continue; }
      const n = await sendTo(subs, {
        title: clip(m.title || "Votre horaire a été mis à jour", 80),
        body: clip(m.body, 240),
        url: "./#horaire",
        tag: "horaire",
      });
      if (n) sent++; else noDevice.push(eid);
    }
    return json({ sent, noDevice, why: sent ? "" : why });
  }

  return json({ error: "action inconnue" }, 400);
});
