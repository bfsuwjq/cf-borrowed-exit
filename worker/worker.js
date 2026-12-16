// CF Borrowed-Exit Pack - minimal Worker
//
// Accept a VLESS-style WebSocket connection, check the UUID, and relay
// the TCP stream to the requested target. When a PROXYIP landing host
// is configured it is tried FIRST (that landing exit is the whole point
// of this pack, e.g. for Cloudflare-fronted targets the Worker cannot
// reach directly); a direct connection is only the fallback if the
// landing host cannot be connected to.
//
// Bindings / environment variables (set ONCE before the single deploy):
//   UUID     - reader-generated UUID v4
//   PROXYIP  - landing-pool hostname or one pinned landing IP,
//              optionally with an explicit port, e.g. "203.0.113.10:443"
//              (placeholder only; no real value appears in this file)
//
// Fixes over the original skeleton:
//   1. WebSocket early data: clients using ?ed=2048 send the first
//      bytes (VLESS header + start of payload) base64url-encoded in the
//      Sec-WebSocket-Protocol header instead of a first message. That
//      header is now decoded and processed as the first chunk.
//   2. Frame race: message handling is serialised through a promise
//      chain, so frames arriving while the outbound connection is
//      still opening are queued in order instead of being dropped.
//      A header split across chunks is accumulated until complete.
//   3. Landing priority: a Cloudflare-fronted target is forced through
//      PROXYIP first (detected via DNS-over-HTTPS: its A/AAAA records
//      fall in Cloudflare ranges), instead of trying direct first and
//      only falling back on failure - a direct socket to a Cloudflare
//      address often "opens" and then silently returns nothing, so the
//      old fallback never triggered. Non-Cloudflare targets go direct
//      first (the landing host only forwards Cloudflare SNI), with the
//      landing host as connect-failure fallback. When detection is
//      inconclusive, the landing host is tried first.

import { connect } from 'cloudflare:sockets';

const PLACEHOLDER_UUID = '00000000-0000-4000-8000-000000000000';

function uuidToBytes(uuid) {
  const hex = uuid.replace(/-/g, '');
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) return null;
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function concatBytes(a, b) {
  if (!a.length) return b;
  if (!b.length) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

// Decode the base64url early-data value from Sec-WebSocket-Protocol.
// Returns a Uint8Array, or null when there is no usable early data.
function decodeEarlyData(headerValue) {
  if (!headerValue) return null;
  // Some clients send additional subprotocol tokens; the early-data
  // token is by far the longest one. A lone token is used as-is.
  const tokens = headerValue.split(',').map((t) => t.trim()).filter(Boolean);
  if (!tokens.length) return null;
  const token = tokens.reduce((a, b) => (b.length > a.length ? b : a));
  try {
    const b64 = token.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.length ? bytes : null;
  } catch {
    return null;
  }
}

// Parse the VLESS-style header at the start of buf:
// version(1) uuid(16) addonLen(1) command(1) port(2) addrType(1) addr(...)
// Returns { version, port, host, payload }, the string 'incomplete'
// when more bytes could still complete the header, or null when the
// header is definitively invalid.
function parseHeader(buf, expectedUuidBytes) {
  if (buf.length < 18) return 'incomplete';
  const version = buf[0];
  if (!bytesEqual(buf.slice(1, 17), expectedUuidBytes)) return null;
  let offset = 17;
  const addonLen = buf[offset++];
  offset += addonLen;
  if (buf.length < offset + 4) return 'incomplete'; // command+port+addrType
  const command = buf[offset++];
  if (command !== 1) return null; // only TCP (0x01) is supported
  const port = (buf[offset] << 8) | buf[offset + 1];
  offset += 2;
  const addrType = buf[offset++];
  let host = '';
  if (addrType === 1) {
    if (buf.length < offset + 4) return 'incomplete';
    host = Array.from(buf.slice(offset, offset + 4)).join('.');
    offset += 4;
  } else if (addrType === 2) {
    if (buf.length < offset + 1) return 'incomplete';
    const len = buf[offset++];
    if (buf.length < offset + len) return 'incomplete';
    host = new TextDecoder().decode(buf.slice(offset, offset + len));
    offset += len;
  } else if (addrType === 3) {
    if (buf.length < offset + 16) return 'incomplete';
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(((buf[offset] << 8) | buf[offset + 1]).toString(16));
      offset += 2;
    }
    host = parts.join(':');
  } else {
    return null;
  }
  if (!host || !port) return null;
  return { version, port, host, payload: buf.slice(offset) };
}

// Parse PROXYIP into { hostname, port|null }. Accepts "host",
// "host:port" and "[ipv6]:port". The explicit port is preserved:
// the landing host is contacted on that port, not blindly on 443.
function parseProxyIp(raw) {
  const value = (raw || '').trim();
  if (!value) return null;
  const bracketed = value.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (bracketed) {
    return { hostname: bracketed[1], port: bracketed[2] ? Number(bracketed[2]) : null };
  }
  const singleColon = value.match(/^([^:]+):(\d+)$/);
  if (singleColon) {
    return { hostname: singleColon[1], port: Number(singleColon[2]) };
  }
  return { hostname: value, port: null };
}

// Cloudflare's published IP ranges (cloudflare.com/ips).
const CF_IPV4_RANGES = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22',
  '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
  '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22',
  '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
  '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
];
const CF_IPV6_PREFIXES = [
  '2400:cb00:', '2606:4700:', '2803:f800:', '2405:b500:',
  '2405:8100:', '2a06:98c0:', '2c0f:f248:',
];

function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    value = value * 256 + n;
  }
  return value;
}

function isCloudflareIp(ip) {
  const value = ipv4ToInt(ip);
  if (value !== null) {
    return CF_IPV4_RANGES.some((cidr) => {
      const [base, bits] = cidr.split('/');
      const shift = 32 - Number(bits);
      return Math.floor(value / 2 ** shift) === Math.floor(ipv4ToInt(base) / 2 ** shift);
    });
  }
  const lower = ip.toLowerCase();
  return CF_IPV6_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

// host -> { result: true|false|null, expires } ; per-isolate cache.
const cfTargetCache = new Map();

// True when the target is Cloudflare-fronted, false when it clearly is
// not, null when detection is inconclusive (caller then prefers the
// landing host). Workers cannot resolve DNS directly, so use DoH.
async function isCloudflareTarget(host) {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) {
    return isCloudflareIp(host);
  }
  const cached = cfTargetCache.get(host);
  if (cached && cached.expires > Date.now()) return cached.result;
  let result = null;
  try {
    const query = async (type) => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3000);
      try {
        const response = await fetch(
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`,
          { headers: { accept: 'application/dns-json' }, signal: controller.signal },
        );
        if (!response.ok) return [];
        const data = await response.json();
        return (data.Answer || [])
          .filter((answer) => answer.type === (type === 'A' ? 1 : 28))
          .map((answer) => answer.data);
      } finally {
        clearTimeout(timer);
      }
    };
    const aRecords = await query('A');
    if (aRecords.length) {
      result = aRecords.some(isCloudflareIp);
    } else {
      const aaaaRecords = await query('AAAA');
      if (aaaaRecords.length) result = aaaaRecords.some(isCloudflareIp);
    }
  } catch {
    result = null;
  }
  cfTargetCache.set(host, { result, expires: Date.now() + 5 * 60 * 1000 });
  return result;
}

async function openStream(host, port, env) {
  const landing = parseProxyIp(env.PROXYIP);
  // A landing host pinned to one port (e.g. 443) can only serve targets
  // on that same port; with no pinned port it is contacted on the
  // target port.
  const landingAttempt = landing && (landing.port === null || landing.port === port)
    ? { hostname: landing.hostname, port: landing.port ?? port }
    : null;
  const directAttempt = { hostname: host, port };
  const cloudflareTarget = landingAttempt ? await isCloudflareTarget(host) : false;
  // Cloudflare-fronted (or undetermined): landing first, direct only as
  // connect-failure fallback. Clearly not Cloudflare: direct first,
  // landing only as connect-failure fallback.
  const ordered = cloudflareTarget === false
    ? [directAttempt, landingAttempt]
    : [landingAttempt, directAttempt];
  const attempts = ordered.filter(
    (attempt, index) => attempt
      && ordered.findIndex((a) => a && a.hostname === attempt.hostname && a.port === attempt.port) === index,
  );
  let lastError = null;
  for (const attempt of attempts) {
    try {
      const socket = connect(attempt);
      await socket.opened;
      return socket;
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError || new Error('no outbound attempt available');
}

function toBytes(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (typeof data === 'string') return new TextEncoder().encode(data);
  return new Uint8Array(data);
}

export default {
  async fetch(request, env) {
    const uuid = (env.UUID || '').trim();
    const uuidBytes = uuidToBytes(uuid);
    if (!uuid || uuid === PLACEHOLDER_UUID || !uuidBytes) {
      return new Response('UUID is not configured. Set it once, before deploying.', { status: 500 });
    }
    if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
      return new Response('Borrowed-exit worker is running. Connect with a WebSocket client.', { status: 200 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();

    let remote = null;
    let writer = null;
    let established = false;
    let headerBuffer = new Uint8Array(0);
    let closed = false;

    const closeAll = (code, reason) => {
      if (closed) return;
      closed = true;
      try { server.close(code, reason); } catch {}
      (async () => {
        try { await writer?.close(); } catch {}
        try { await remote?.close(); } catch {}
      })();
    };

    const handleChunk = async (chunk) => {
      if (closed || !chunk.length) return;
      if (!established) {
        headerBuffer = concatBytes(headerBuffer, chunk);
        const parsed = parseHeader(headerBuffer, uuidBytes);
        if (parsed === 'incomplete') return; // wait for the rest
        if (!parsed) {
          closeAll(1008, 'bad header or uuid');
          return;
        }
        headerBuffer = new Uint8Array(0);
        remote = await openStream(parsed.host, parsed.port, env);
        writer = remote.writable.getWriter();
        established = true;
        // VLESS-style response header: version + 0x00 addon length.
        server.send(new Uint8Array([parsed.version, 0]));
        // Pipe target -> client without blocking the write queue.
        remote.readable
          .pipeTo(new WritableStream({
            write(responseChunk) {
              if (!closed) server.send(toBytes(responseChunk));
            },
          }))
          .then(() => closeAll(1000, 'remote closed'))
          .catch(() => closeAll(1011, 'relay error'));
        if (parsed.payload.length) await writer.write(parsed.payload);
      } else {
        await writer.write(chunk);
      }
    };

    // Serialise every inbound chunk through one chain. Early data is
    // enqueued first, then each WebSocket message in arrival order, so
    // nothing is dropped while the outbound connection is opening.
    let chain = Promise.resolve();
    const enqueue = (chunk) => {
      chain = chain
        .then(() => handleChunk(chunk))
        .catch(() => closeAll(1011, 'relay error'));
    };

    const earlyData = decodeEarlyData(request.headers.get('sec-websocket-protocol'));
    if (earlyData) enqueue(earlyData);

    server.addEventListener('message', (event) => {
      enqueue(toBytes(event.data));
    });
    server.addEventListener('close', () => closeAll(1000, 'client closed'));
    server.addEventListener('error', () => closeAll(1011, 'websocket error'));

    return new Response(null, { status: 101, webSocket: client });
  },
};
