// حياتي - سيرفر الإشعارات (Cloudflare Worker)
// المطلوب: ربط KV باسم SUBS، ومتغير سري باسم APP_TOKEN، وCron Trigger كل دقيقة: * * * * *

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET,POST,OPTIONS',
  'access-control-allow-headers': 'content-type',
};
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...CORS, 'content-type': 'application/json' } });
const enc = new TextEncoder();
const b64u = (buf) => {
  const b = new Uint8Array(buf); let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const ub64 = (s) => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); };
const cat = (...a) => { const o = new Uint8Array(a.reduce((x, y) => x + y.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };

async function vapid(env) {
  let v = await env.SUBS.get('vapid', { type: 'json' });
  if (v) return v;
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  v = { jwk, pub: b64u(pub) };
  await env.SUBS.put('vapid', JSON.stringify(v));
  return v;
}

async function jwt(aud, v, subject) {
  const h = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const p = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 43200, sub: subject })));
  const key = await crypto.subtle.importKey('jwk', v.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(h + '.' + p));
  return h + '.' + p + '.' + b64u(sig);
}

async function hkdf(ikm, salt, info, bits) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, bits));
}

// RFC 8291 (aes128gcm)
export async function encrypt(payload, p256dh, auth) {
  const ua = ub64(p256dh), au = ub64(auth);
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', ua, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, kp.privateKey, 256));
  const ikm = await hkdf(shared, au, cat(enc.encode('WebPush: info\u0000'), ua, asPub), 256);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(ikm, salt, enc.encode('Content-Encoding: aes128gcm\u0000'), 128);
  const nonce = await hkdf(ikm, salt, enc.encode('Content-Encoding: nonce\u0000'), 96);
  const k = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, k, cat(enc.encode(payload), new Uint8Array([2]))));
  const hdr = new Uint8Array(21);
  hdr.set(salt, 0); new DataView(hdr.buffer).setUint32(16, 4096); hdr[20] = 65;
  return cat(hdr, asPub, ct);
}

async function push(env, sub, msg) {
  const v = await vapid(env);
  const body = await encrypt(JSON.stringify(msg), sub.keys.p256dh, sub.keys.auth);
  const t = await jwt(new URL(sub.endpoint).origin, v, env.VAPID_SUBJECT || 'mailto:hayati@example.com');
  return fetch(sub.endpoint, {
    method: 'POST',
    headers: { authorization: `vapid t=${t}, k=${v.pub}`, ttl: '3600', urgency: 'high', 'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream' },
    body,
  });
}

const clean = (s) => (Array.isArray(s) ? s : []).slice(0, 200).map((x) => ({
  at: +x.at, title: String(x.title || '').slice(0, 80), body: String(x.body || '').slice(0, 200),
  tag: String(x.tag || '').slice(0, 40), url: String(x.url || './').slice(0, 100),
})).filter((x) => x.at > 0);

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    if (!env.SUBS) return J({ error: 'KV binding SUBS is missing' }, 500);
    const url = new URL(req.url);
    if (url.pathname === '/' || url.pathname === '/health') return J({ ok: true, app: 'hayati-push', token_set: !!env.APP_TOKEN });
    if (url.pathname === '/vapid') return J({ key: (await vapid(env)).pub });
    if (req.method !== 'POST') return J({ error: 'not found' }, 404);
    let b; try { b = await req.json(); } catch (e) { return J({ error: 'bad json' }, 400); }
    if (!env.APP_TOKEN || b.token !== env.APP_TOKEN) return J({ error: 'bad token' }, 401);
    const id = String(b.id || '');
    if (!/^[a-z0-9-]{8,64}$/i.test(id)) return J({ error: 'bad id' }, 400);

    if (url.pathname === '/subscribe') {
      if (!b.sub || !b.sub.endpoint || !b.sub.keys) return J({ error: 'bad subscription' }, 400);
      const schedule = clean(b.schedule);
      await env.SUBS.put('sub:' + id, JSON.stringify({ sub: b.sub, schedule, updated: Date.now() }));
      const idx = (await env.SUBS.get('subs', { type: 'json' })) || [];
      if (!idx.includes(id)) { idx.push(id); await env.SUBS.put('subs', JSON.stringify(idx.slice(-20))); }
      return J({ ok: true, count: schedule.length });
    }
    if (url.pathname === '/test') {
      const r = await env.SUBS.get('sub:' + id, { type: 'json' });
      if (!r) return J({ error: 'not subscribed' }, 404);
      const res = await push(env, r.sub, { title: String(b.title || 'حياتي'), body: String(b.body || 'الإشعارات شغالة'), tag: 'test', url: './' });
      return J({ ok: res.ok, status: res.status });
    }
    if (url.pathname === '/unsubscribe') {
      await env.SUBS.delete('sub:' + id);
      const idx = ((await env.SUBS.get('subs', { type: 'json' })) || []).filter((x) => x !== id);
      await env.SUBS.put('subs', JSON.stringify(idx));
      return J({ ok: true });
    }
    return J({ error: 'not found' }, 404);
  },

  async scheduled(event, env) {
    const now = event.scheduledTime, from = now - 60000;
    const idx = (await env.SUBS.get('subs', { type: 'json' })) || [];
    for (const id of idx) {
      const r = await env.SUBS.get('sub:' + id, { type: 'json' });
      if (!r) continue;
      for (const m of r.schedule.filter((x) => x.at > from && x.at <= now)) {
        try {
          const res = await push(env, r.sub, m);
          if (res.status === 404 || res.status === 410) { await env.SUBS.delete('sub:' + id); break; }
        } catch (e) { /* try next */ }
      }
    }
  },
};
