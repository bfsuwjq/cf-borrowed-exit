// CF Borrowed-Exit Pack - minimal Worker (v2, local only, NOT deployed)
//
// Accept a VLESS-style WebSocket connection, check the UUID, and relay
// the TCP stream to the requested target. When a PROXYIP landing host
// is configured it is tried FIRST for Cloudflare-fronted targets (that
// landing exit is the whole point of this pack); non-Cloudflare
// targets go direct first, with the landing host as connect-failure
// fallback. See v1 header notes in ../fixed/worker/worker.js for the
// early-data / split-header / landing-priority design, all preserved.
//
// Bindings / environment variables (set ONCE before a single deploy):
//   UUID     - reader-generated UUID v4
//   PROXYIP  - landing-pool hostname or one pinned landing IP,
//              optionally with an explicit port, e.g. "203.0.113.10:443"
//              (placeholder only; no real value appears in this file)
//
// v2 fixes over v1 (diagnosis: ../DIAGNOSIS-v2.md):
//   1. ROOT CAUSE - WebSocket binaryType. For Workers compatibility
//      dates on/after 2026-03-17, binary WebSocket frames are
//      delivered to the message event as Blob by default, not
//      ArrayBuffer (Cloudflare changelog 2026-04-21). v1 converted
//      event.data with `new Uint8Array(data)`, which for a Blob is a
//      zero-length array, and then silently dropped the empty chunk.
//      So only the early-data bytes (VLESS header + first payload,
//      e.g. TLS ClientHello or a whole plain-HTTP request) ever
//      reached the remote; every later frame (TLS Finished, GET, ...)
//      was dropped, and removing early data dropped the header too.
//      Fix, defence in depth: set server.binaryType = 'arraybuffer'
//      BEFORE accept(), AND decode Blob frames asynchronously if any
//      still arrive, AND fail loudly (1011) on unknown frame types
//      instead of silently dropping them.
//   2. Relay writes are no longer awaited. v1 serialised inbound
//      chunks through a promise chain and awaited writer.write() for
//      the first payload and every later chunk, so one slow/pending
//      socket write blocked every later frame behind it at the
//      Worker level. v2 hands each chunk to writer.write() in arrival
//      order without awaiting it; the WritableStream's own internal
//      queue preserves order. Write rejections close the connection
//      cleanly (1011). Pending bytes are capped so a stuck remote
//      cannot grow memory without bound (see MAX_PENDING_BYTES).
//   3. closeAll() no longer awaits writer.close() before
//      remote.close(): a writer.close() queued behind a pending write
//      could hang and the socket would never be closed. Both are now
//      fired independently.
//   4. Outbound sockets use { allowHalfOpen: true } (Cloudflare's own
//      TCP-proxy example does this): a remote EOF no longer makes the
//      runtime auto-close the writable side under pending writes; the
//      remote->client pipe ending still triggers closeAll(), so
//      nothing hangs open.
//   Deliberately NOT adopted: edgetunnel-style retry-via-proxyIP when
//   the first connection closes with no incoming data. The observed
//   failure had incoming data (ServerHello), so that retry would not
//   have triggered; and with landing-first routing a retry would go
//   direct to a Cloudflare address (blocked from Workers) or repeat
//   the same landing. Replaying would also require buffering frames
//   already handed to the first socket. See DIAGNOSIS-v2.md.

import { connect } from 'cloudflare:sockets';

const PLACEHOLDER_UUID = '00000000-0000-4000-8000-000000000000';
// Bound on bytes handed to the socket writer but not yet settled, and
// on inbound bytes queued while the outbound connection opens. Above
// this the connection is closed rather than buffering without limit:
// the WebSocket API offers no inbound pause/backpressure signal, so
// an unbounded fire-and-forget queue is the only alternative.
const MAX_PENDING_BYTES = 8 * 1024 * 1024;
// A VLESS header is tiny; cap split-header accumulation.
const MAX_HEADER_BYTES = 64 * 1024;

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
  const directAttempt = { hostname: host, port };
  const cloudflareTarget = landing ? await isCloudflareTarget(host) : false;
  // v3: a landing pinned to a Cloudflare alternate HTTPS port (e.g.
  // 2083) can serve a 443 target: the edge routes by SNI, so the
  // landing port need not equal the target port for Cloudflare-fronted
  // (or undetermined) targets. For clearly non-Cloudflare targets the
  // landing is only a same-port fallback, since relaying e.g. plain
  // HTTP/80 into a TLS alternate port cannot work.
  const landingUsable = landing && (cloudflareTarget !== false
    || landing.port === null || landing.port === port);
  const landingAttempt = landingUsable
    ? { hostname: landing.hostname, port: landing.port ?? port }
    : null;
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
      // allowHalfOpen: keep the writable side under our control on
      // remote EOF; closeAll() on pipe end still tears everything down.
      const socket = connect(attempt, { allowHalfOpen: true });
      await socket.opened;
      return socket;
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError || new Error('no outbound attempt available');
}

// Synchronous conversion for the types that carry bytes directly.
// Returns null for anything else (Blob is handled async below).
// NOTE: never fall through to `new Uint8Array(data)` for unknown
// objects - for a Blob that silently yields a zero-length array,
// which is exactly how v1 dropped every post-early-data frame.
function toBytesSync(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (typeof data === 'string') return new TextEncoder().encode(data);
  return null;
}

function isBlobLike(data) {
  return data !== null
    && typeof data === 'object'
    && typeof data.arrayBuffer === 'function'
    && typeof data.size === 'number';
}

// Convert one inbound WebSocket message to bytes. Throws on unknown
// types so the caller closes loudly instead of dropping silently.
async function messageToBytes(data) {
  const sync = toBytesSync(data);
  if (sync) return sync;
  if (isBlobLike(data)) return new Uint8Array(await data.arrayBuffer());
  throw new Error('unsupported websocket message type');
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
    // ROOT-CAUSE FIX: binary frames must arrive as ArrayBuffer, not
    // Blob. Must be assigned before accept() to take effect for the
    // first frames; Blob decoding below covers any that still arrive.
    try { server.binaryType = 'arraybuffer'; } catch {}
    server.accept();

    let remote = null;
    let writer = null;
    let established = false;
    let headerBuffer = new Uint8Array(0);
    let closed = false;
    let pendingWriteBytes = 0;
    let queuedInboundBytes = 0;

    const closeAll = (code, reason) => {
      if (closed) return;
      closed = true;
      try { server.close(code, reason); } catch {}
      // Fire independently: writer.close() queues behind pending
      // writes and may never settle; remote.close() must not wait
      // behind it (v1 awaited them in sequence).
      try { writer?.close().catch(() => {}); } catch {}
      try { remote?.close().catch(() => {}); } catch {}
    };

    // Hand a chunk to the socket WITHOUT awaiting the write. Calls
    // happen in arrival order (see enqueue chain) and the
    // WritableStream queues internally in that order, so a pending
    // first write can no longer block later frames at this layer.
    const sendToRemote = (chunk) => {
      if (closed || !chunk.length) return;
      pendingWriteBytes += chunk.length;
      if (pendingWriteBytes > MAX_PENDING_BYTES) {
        closeAll(1011, 'relay backpressure limit');
        return;
      }
      let writePromise;
      try {
        writePromise = writer.write(chunk);
      } catch {
        closeAll(1011, 'relay write error');
        return;
      }
      Promise.resolve(writePromise).then(
        () => { pendingWriteBytes -= chunk.length; },
        () => closeAll(1011, 'relay write error'),
      );
    };

    const handleChunk = async (chunk) => {
      if (closed || !chunk.length) return;
      if (!established) {
        headerBuffer = concatBytes(headerBuffer, chunk);
        if (headerBuffer.length > MAX_HEADER_BYTES) {
          closeAll(1008, 'header too large');
          return;
        }
        const parsed = parseHeader(headerBuffer, uuidBytes);
        if (parsed === 'incomplete') return; // wait for the rest
        if (!parsed) {
          closeAll(1008, 'bad header or uuid');
          return;
        }
        headerBuffer = new Uint8Array(0);
        remote = await openStream(parsed.host, parsed.port, env);
        if (closed) {
          try { remote.close().catch(() => {}); } catch {}
          return;
        }
        writer = remote.writable.getWriter();
        established = true;
        // VLESS-style response header: version + 0x00 addon length.
        // Sent immediately (as in v1, which demonstrably completed
        // TLS handshakes and plain-HTTP exchanges); edgetunnel instead
        // prepends it to the first remote chunk - equivalent on the
        // wire for a stream client, kept unchanged to minimise delta.
        server.send(new Uint8Array([parsed.version, 0]));
        // Pipe target -> client without blocking the write path.
        // The async write gives pipeTo backpressure when the client
        // socket's bufferedAmount is large; readyState/closed checks
        // stop the pipe instead of sending into a dead socket.
        remote.readable
          .pipeTo(new WritableStream({
            async write(responseChunk) {
              if (closed || (server.readyState !== undefined && server.readyState !== 1)) {
                throw new Error('client socket not open');
              }
              server.send(toBytesSync(responseChunk) ?? new Uint8Array(0));
              while (!closed
                && typeof server.bufferedAmount === 'number'
                && server.bufferedAmount > MAX_PENDING_BYTES) {
                await new Promise((resolve) => setTimeout(resolve, 10));
              }
            },
          }))
          .then(() => closeAll(1000, 'remote closed'))
          .catch(() => closeAll(1011, 'relay error'));
        if (parsed.payload.length) sendToRemote(parsed.payload);
      } else {
        sendToRemote(chunk);
      }
    };

    // Serialise inbound messages through one chain ONLY for ordering
    // of conversion + header parsing + connection establishment.
    // Once established, handleChunk returns as soon as the chunk is
    // handed to writer.write() (not awaited), so established-stream
    // frames are never blocked behind a pending socket write.
    // Early data is enqueued first, then each message in order.
    let chain = Promise.resolve();
    const enqueueBytes = (chunk) => {
      queuedInboundBytes += chunk.length;
      if (queuedInboundBytes > MAX_PENDING_BYTES) {
        closeAll(1011, 'inbound queue limit');
        return;
      }
      chain = chain
        .then(() => handleChunk(chunk))
        .catch(() => closeAll(1011, 'relay error'))
        .finally(() => { queuedInboundBytes -= chunk.length; });
    };
    const enqueueMessage = (data) => {
      // Convert inside the chain so Blob decoding cannot reorder
      // frames relative to neighbours.
      chain = chain
        .then(async () => {
          const chunk = await messageToBytes(data);
          queuedInboundBytes += chunk.length;
          if (queuedInboundBytes > MAX_PENDING_BYTES) {
            closeAll(1011, 'inbound queue limit');
            return;
          }
          try {
            await handleChunk(chunk);
          } finally {
            queuedInboundBytes -= chunk.length;
          }
        })
        .catch(() => closeAll(1011, 'relay error'));
    };

    const earlyData = decodeEarlyData(request.headers.get('sec-websocket-protocol'));
    if (earlyData) enqueueBytes(earlyData);

    server.addEventListener('message', (event) => {
      enqueueMessage(event.data);
    });
    server.addEventListener('close', () => closeAll(1000, 'client closed'));
    server.addEventListener('error', () => closeAll(1011, 'websocket error'));

    return new Response(null, { status: 101, webSocket: client });
  },
};
