/**
 * Shared E2EE multiplexed tunnel over OpenChamber native relay v1.
 * Zero dependencies — runs identically in modern browsers (HTTPS) and Node.js 22+.
 *
 * Layer 1: OpenChamber private-relay v1 (`host-control`, `host-data`, `client`, `relay-retire`).
 * Layer 2: End-to-end authenticated encryption (ECDH P-256 + ECDSA P-256 host/device auth + HKDF-SHA256 + directional AES-256-GCM with monotonic counters).
 * Layer 3: Multiplexed HTTP streaming + chunked WebSocket framing over a single relay connection.
 */

export const PROTOCOL = 'orca-relay/1'
export const RELAY_PROTOCOL_VERSION = '1'
export const MAX_CHUNK = 64 * 1024
export const MAX_WS_MESSAGE = 16 * 1024 * 1024

export const CLOSE_CONTROL_REPLACED = 4001
export const CLOSE_DUPLICATE_CLIENT = 4002
export const CLOSE_STUCK_CONTROL = 4003
export const CLOSE_HOST_UNAVAILABLE = 4008
export const CLOSE_LIMIT_EXCEEDED = 4029
export const CLOSE_SERVICE_RESTART = 1012

export const ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/
export const FATAL_CODES = new Set(['unknown-device', 'host-key', 'pairing-invalid', 'protocol'])

// Layer 3 frame types (carried inside AES-256-GCM ciphertext).
const FT_PING = 0x01
const FT_PONG = 0x02
const FT_HTTP_REQ = 0x10
const FT_HTTP_REQ_BODY = 0x11
const FT_HTTP_RES_HEAD = 0x12
const FT_HTTP_RES_BODY = 0x13
const FT_HTTP_CANCEL = 0x14
const FT_WS_OPEN = 0x20
const FT_WS_OPENED = 0x21
const FT_WS_DATA = 0x22
const FT_WS_CLOSE = 0x23

const FLAG_FIN = 0x01
const FLAG_BINARY = 0x02

const HANDSHAKE_TIMEOUT_MS = 20_000
const KEEPALIVE_INTERVAL_MS = 22_000
const KEEPALIVE_TIMEOUT_MS = 12_000

const encoder = new TextEncoder()
const decoder = new TextDecoder()

function getSubtle() {
  const subtle = globalThis.crypto?.subtle
  if (!subtle) {
    throw new Error('WebCrypto subtle API unavailable (HTTPS or Node 22+ required)')
  }
  return subtle
}

export class TunnelError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'TunnelError'
    this.code = code
  }
}

// ---------------------------------------------------------------------------
// Base64url & binary helpers
// ---------------------------------------------------------------------------

export function toBase64Url(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input)
  let binary = ''
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function fromBase64Url(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/')
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4))
  const binary = atob(normalized + pad)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i)
  }
  return out
}

export function textToBase64Url(text) {
  return toBase64Url(encoder.encode(text))
}

export function base64UrlToText(value) {
  return decoder.decode(fromBase64Url(value))
}

export function randomToken(byteLength = 24) {
  const bytes = new Uint8Array(byteLength)
  globalThis.crypto.getRandomValues(bytes)
  return toBase64Url(bytes)
}

function concatBytes(...arrays) {
  let total = 0
  for (const arr of arrays) total += arr.byteLength
  const out = new Uint8Array(total)
  let offset = 0
  for (const arr of arrays) {
    out.set(arr, offset)
    offset += arr.byteLength
  }
  return out
}

function toArrayBufferSlice(bytes) {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength)
}

// ---------------------------------------------------------------------------
// OpenChamber Layer 1 identity & URL helpers
// ---------------------------------------------------------------------------

export function canonicalJwk(jwk) {
  return JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })
}

export async function deriveServerId(publicJwk) {
  const digest = await getSubtle().digest('SHA-256', encoder.encode(canonicalJwk(publicJwk)))
  return toBase64Url(digest)
}

export const deriveDeviceId = deriveServerId

export async function generateIdentity() {
  const subtle = getSubtle()
  const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify'
  ])
  const rawPub = await subtle.exportKey('jwk', pair.publicKey)
  const privateJwk = await subtle.exportKey('jwk', pair.privateKey)
  const publicJwk = { kty: 'EC', crv: 'P-256', x: rawPub.x, y: rawPub.y }
  const id = await deriveServerId(publicJwk)
  return { id, serverId: id, publicJwk, privateKey: pair.privateKey, privateJwk }
}

export function serializeIdentity(identity) {
  return {
    v: 1,
    id: identity.id ?? identity.serverId,
    serverId: identity.serverId ?? identity.id,
    publicJwk: identity.publicJwk,
    privateJwk: identity.privateJwk
  }
}

export async function importIdentity(stored) {
  if (
    !stored ||
    stored.v !== 1 ||
    !stored.publicJwk ||
    stored.publicJwk.kty !== 'EC' ||
    stored.publicJwk.crv !== 'P-256' ||
    typeof stored.publicJwk.x !== 'string' ||
    typeof stored.publicJwk.y !== 'string'
  ) {
    throw new Error('Invalid stored ECDSA identity')
  }
  const privateKey = await getSubtle().importKey(
    'jwk',
    stored.privateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign']
  )
  const publicJwk = { kty: 'EC', crv: 'P-256', x: stored.publicJwk.x, y: stored.publicJwk.y }
  const id = await deriveServerId(publicJwk)
  return { id, serverId: id, publicJwk, privateKey, privateJwk: stored.privateJwk }
}

async function signBytes(privateKey, bytes) {
  const sig = await getSubtle().sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, bytes)
  return toBase64Url(sig)
}

async function verifyBytes(publicJwk, bytes, sigB64) {
  try {
    const key = await getSubtle().importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: publicJwk.x, y: publicJwk.y },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    )
    const sig = fromBase64Url(sigB64)
    return await getSubtle().verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      toArrayBufferSlice(sig),
      bytes
    )
  } catch {
    return false
  }
}

export function normalizeRelayWsUrl(raw) {
  const trimmed = String(raw ?? '').trim()
  if (!trimmed) throw new Error('Relay URL is required')
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `wss://${trimmed}`
  let url
  try {
    url = new URL(withScheme)
  } catch {
    throw new Error(`Invalid relay URL: ${raw}`)
  }
  if (url.protocol === 'https:') url.protocol = 'wss:'
  else if (url.protocol === 'http:') url.protocol = 'ws:'
  else if (url.protocol !== 'wss:' && url.protocol !== 'ws:') {
    throw new Error(`Unsupported relay scheme: ${url.protocol}`)
  }
  if (!url.hostname) throw new Error('Relay URL must include a hostname')
  const cleanPath = url.pathname.replace(/\/+$/, '')
  if (cleanPath === '' || cleanPath === '/') url.pathname = '/ws'
  else if (cleanPath.endsWith('/ws')) url.pathname = cleanPath
  else url.pathname = `${cleanPath}/ws`
  url.search = ''
  url.hash = ''
  return url.toString()
}

export function relayHealthUrl(relayWsUrl) {
  const url = new URL(normalizeRelayWsUrl(relayWsUrl))
  url.protocol = url.protocol === 'wss:' ? 'https:' : 'http:'
  url.pathname = url.pathname.replace(/\/ws$/, '/health')
  return url.toString()
}

export async function buildHostWsUrl(relayUrl, identity, role, connectionId, nowMs = Date.now()) {
  if (role === 'host-data' && (!connectionId || !ID_PATTERN.test(connectionId))) {
    throw new Error('host-data requires a valid connectionId')
  }
  const serverId = identity.serverId ?? identity.id
  const base = normalizeRelayWsUrl(relayUrl)
  const payload = `${nowMs}.${serverId}.${role}.${connectionId ?? ''}`
  const sig = await signBytes(identity.privateKey, encoder.encode(payload))
  const pk = textToBase64Url(JSON.stringify(identity.publicJwk))
  const params = new URLSearchParams({
    v: RELAY_PROTOCOL_VERSION,
    role,
    serverId,
    ts: String(nowMs),
    sig,
    pk
  })
  if (connectionId) params.set('connectionId', connectionId)
  return `${base}?${params.toString()}`
}

export function buildClientWsUrl(relayUrl, serverId, connectionId) {
  if (!ID_PATTERN.test(serverId)) throw new Error('Invalid serverId')
  if (!ID_PATTERN.test(connectionId)) throw new Error('Invalid connectionId')
  const base = normalizeRelayWsUrl(relayUrl)
  const params = new URLSearchParams({
    v: RELAY_PROTOCOL_VERSION,
    role: 'client',
    serverId,
    connectionId
  })
  return `${base}?${params.toString()}`
}

export function parseRelayRetire(text) {
  if (typeof text !== 'string' || !text.startsWith('{') || !text.includes('relay-retire')) {
    return null
  }
  try {
    const parsed = JSON.parse(text)
    if (parsed?.type !== 'relay-retire' || typeof parsed.code !== 'number') return null
    return {
      type: 'relay-retire',
      code: parsed.code,
      reason: typeof parsed.reason === 'string' ? parsed.reason : ''
    }
  } catch {
    return null
  }
}

// ---------------------------------------------------------------------------
// Layer 2: ECDH P-256 + HKDF-SHA256 + directional AES-256-GCM
// ---------------------------------------------------------------------------

async function deriveSessionKeys(ecdhPrivateKey, peerEcdhPublicJwk, transcriptHash, pairingSecret) {
  const subtle = getSubtle()
  const peerKey = await subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: peerEcdhPublicJwk.x, y: peerEcdhPublicJwk.y },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  )
  const sharedBits = new Uint8Array(
    await subtle.deriveBits({ name: 'ECDH', public: peerKey }, ecdhPrivateKey, 256)
  )
  const ikmBytes = pairingSecret
    ? concatBytes(sharedBits, encoder.encode(`:${pairingSecret}`))
    : sharedBits
  const ikm = await subtle.importKey('raw', ikmBytes, 'HKDF', false, ['deriveKey'])

  const deriveDirKey = (label) =>
    subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: transcriptHash,
        info: encoder.encode(`${PROTOCOL}:${label}`)
      },
      ikm,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    )

  const [c2hKey, h2cKey] = await Promise.all([deriveDirKey('c2h'), deriveDirKey('h2c')])
  return { c2hKey, h2cKey }
}

function makeNonce(seq) {
  const iv = new Uint8Array(12)
  const view = new DataView(iv.buffer)
  const hi = Math.floor(seq / 0x1_0000_0000)
  const lo = seq >>> 0
  view.setUint32(4, hi, false)
  view.setUint32(8, lo, false)
  return iv
}

class DirectionalCipher {
  constructor(sendKey, recvKey) {
    this.sendKey = sendKey
    this.recvKey = recvKey
    this.sendSeq = 0
    this.recvSeq = 0
    // Serialize encrypt/decrypt so monotonic sequence numbers always match wire order.
    this.sendChain = Promise.resolve()
    this.recvChain = Promise.resolve()
  }

  encrypt(plaintext) {
    const seq = this.sendSeq++
    const iv = makeNonce(seq)
    const run = this.sendChain.then(async () => {
      const ct = await getSubtle().encrypt(
        { name: 'AES-GCM', iv },
        this.sendKey,
        toArrayBufferSlice(plaintext)
      )
      return new Uint8Array(ct)
    })
    this.sendChain = run.then(
      () => undefined,
      () => undefined
    )
    return run
  }

  decrypt(ciphertext) {
    const seq = this.recvSeq++
    const iv = makeNonce(seq)
    const run = this.recvChain.then(async () => {
      const pt = await getSubtle().decrypt(
        { name: 'AES-GCM', iv },
        this.recvKey,
        toArrayBufferSlice(ciphertext)
      )
      return new Uint8Array(pt)
    })
    this.recvChain = run.then(
      () => undefined,
      () => undefined
    )
    return run
  }
}

async function computeTranscriptHash(clientHello, hostWelcomeCore) {
  const bytes = encoder.encode(
    JSON.stringify({
      protocol: PROTOCOL,
      clientEcdh: canonicalJwk(clientHello.ecdhPub),
      clientNonce: clientHello.nonce,
      devicePub: canonicalJwk(clientHello.devicePub),
      pairing: Boolean(clientHello.pairing),
      hostEcdh: canonicalJwk(hostWelcomeCore.ecdhPub),
      hostNonce: hostWelcomeCore.nonce,
      hostPub: canonicalJwk(hostWelcomeCore.hostPub)
    })
  )
  return new Uint8Array(await getSubtle().digest('SHA-256', bytes))
}

function safeCloseWs(ws, code = 1000, reason = '') {
  if (!ws || ws.readyState === WebSocket.CLOSED || ws.readyState === WebSocket.CLOSING) return
  const safeCode = code === 1000 || (code >= 3000 && code <= 4999) ? code : 1000
  try {
    ws.close(safeCode, String(reason ?? '').slice(0, 120))
  } catch {
    try {
      ws.close()
    } catch {
      // ignore
    }
  }
}

function encodeMuxFrame(type, streamId, flags, payload = new Uint8Array(0)) {
  const out = new Uint8Array(6 + payload.byteLength)
  out[0] = type
  const view = new DataView(out.buffer)
  view.setUint32(1, streamId >>> 0, false)
  out[5] = flags & 0xff
  if (payload.byteLength > 0) out.set(payload, 6)
  return out
}

function decodeMuxFrame(bytes) {
  if (bytes.byteLength < 6) throw new TunnelError('protocol', 'Truncated mux frame')
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  return {
    type: bytes[0],
    streamId: view.getUint32(1, false),
    flags: bytes[5],
    payload: bytes.subarray(6)
  }
}

// ---------------------------------------------------------------------------
// Layer 3: Multiplexed WebSocket channel + HTTP streams
// ---------------------------------------------------------------------------

export class MuxWebSocket {
  constructor(conn, streamId) {
    this._conn = conn
    this.streamId = streamId
    this.readyState = 0 // 0=CONNECTING, 1=OPEN, 2=CLOSING, 3=CLOSED
    this.onopen = null
    this.onmessage = null
    this.onclose = null
    this.onerror = null
    this._msgChunks = []
    this._msgBytes = 0
    this._msgBinary = false
  }

  send(data) {
    if (this.readyState !== 1) return false
    const isBinary = typeof data !== 'string'
    const bytes = isBinary
      ? data instanceof Uint8Array
        ? data
        : data instanceof ArrayBuffer
          ? new Uint8Array(data)
          : new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      : encoder.encode(data)

    if (bytes.byteLength > MAX_WS_MESSAGE) {
      this.close(1009, 'Message exceeds limit')
      return false
    }

    if (bytes.byteLength === 0) {
      this._conn._sendFrame(FT_WS_DATA, this.streamId, FLAG_FIN | (isBinary ? FLAG_BINARY : 0))
      return true
    }

    for (let offset = 0; offset < bytes.byteLength; offset += MAX_CHUNK) {
      const end = Math.min(bytes.byteLength, offset + MAX_CHUNK)
      const isLast = end >= bytes.byteLength
      const flags = (isLast ? FLAG_FIN : 0) | (isBinary ? FLAG_BINARY : 0)
      this._conn._sendFrame(FT_WS_DATA, this.streamId, flags, bytes.subarray(offset, end))
    }
    return true
  }

  close(code = 1000, reason = '') {
    if (this.readyState >= 2) return
    this.readyState = 2
    const payload = encoder.encode(JSON.stringify({ code, reason: String(reason ?? '').slice(0, 120) }))
    this._conn._sendFrame(FT_WS_CLOSE, this.streamId, FLAG_FIN, payload)
    this._finishClose(code, reason)
  }

  _markOpen() {
    if (this.readyState !== 0) return
    this.readyState = 1
    try {
      this.onopen?.()
    } catch {
      // ignore
    }
  }

  _receiveData(flags, payload) {
    if (this.readyState >= 2) return
    const isBinary = (flags & FLAG_BINARY) !== 0
    const isFin = (flags & FLAG_FIN) !== 0

    if (this._msgChunks.length === 0 && isFin) {
      const out = isBinary ? new Uint8Array(payload) : decoder.decode(payload)
      try {
        this.onmessage?.(out, isBinary)
      } catch {
        // ignore
      }
      return
    }

    if (this._msgChunks.length === 0) {
      this._msgBinary = isBinary
    }
    this._msgBytes += payload.byteLength
    if (this._msgBytes > MAX_WS_MESSAGE) {
      this.close(1009, 'Message exceeds limit')
      return
    }
    this._msgChunks.push(new Uint8Array(payload))
    if (isFin) {
      const full = concatBytes(...this._msgChunks)
      const bin = this._msgBinary
      this._msgChunks = []
      this._msgBytes = 0
      const out = bin ? full : decoder.decode(full)
      try {
        this.onmessage?.(out, bin)
      } catch {
        // ignore
      }
    }
  }

  _finishClose(code, reason) {
    if (this.readyState === 3) return
    this.readyState = 3
    this._msgChunks = []
    this._msgBytes = 0
    this._conn._wsStreams.delete(this.streamId)
    try {
      this.onclose?.(code, reason)
    } catch {
      // ignore
    }
  }
}

export class MuxConnection {
  constructor(ws, cipher, options = {}) {
    this.ws = ws
    this.cipher = cipher
    this.role = options.role ?? 'client'
    this.peerId = options.peerId ?? ''
    this.meta = options.meta ?? {}
    this.onHttpRequest = options.onHttpRequest ?? null
    this.onWebSocketOpen = options.onWebSocketOpen ?? null
    this.onClose = options.onClose ?? null
    this.onTraffic = options.onTraffic ?? null

    this._nextStreamId = this.role === 'client' ? 1 : 2
    this._closed = false
    this._httpClientStreams = new Map()
    this._httpHostStreams = new Map()
    this._wsStreams = new Map()
    this._pendingPings = new Map()
    this._keepaliveTimer = null
    this.lastRttMs = null

    ws.addEventListener('message', (event) => {
      void this._onRawMessage(event.data)
    })
    ws.addEventListener('close', (event) => {
      this._teardown(event.code, event.reason || '')
    })
    ws.addEventListener('error', () => {
      this._teardown(1006, 'WebSocket error')
    })

    if (options.keepalive !== false) {
      this._startKeepalive()
    }
  }

  get isOpen() {
    return !this._closed && this.ws.readyState === WebSocket.OPEN
  }

  _allocStreamId() {
    const id = this._nextStreamId
    this._nextStreamId += 2
    if (this._nextStreamId >= 0xffff_fffe) {
      this._nextStreamId = this.role === 'client' ? 1 : 2
    }
    return id
  }

  _sendFrame(type, streamId, flags, payload = new Uint8Array(0)) {
    if (this._closed || this.ws.readyState !== WebSocket.OPEN) return
    const plain = encodeMuxFrame(type, streamId, flags, payload)
    void this.cipher
      .encrypt(plain)
      .then((ct) => {
        if (this._closed || this.ws.readyState !== WebSocket.OPEN) return
        this.ws.send(ct)
        this.onTraffic?.({ up: ct.byteLength, down: 0 })
      })
      .catch(() => {
        this.close(1011, 'Encryption failed')
      })
  }

  async _onRawMessage(raw) {
    if (this._closed) return
    if (typeof raw === 'string') {
      const retire = parseRelayRetire(raw)
      if (retire) {
        this._teardown(retire.code, retire.reason)
        return
      }
      // Unexpected unencrypted text frame after handshake.
      this.close(1002, 'Unexpected plaintext frame')
      return
    }

    let bytes
    if (raw instanceof ArrayBuffer) {
      bytes = new Uint8Array(raw)
    } else if (ArrayBuffer.isView(raw)) {
      bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength)
    } else if (typeof Blob !== 'undefined' && raw instanceof Blob) {
      bytes = new Uint8Array(await raw.arrayBuffer())
    } else {
      return
    }

    this.onTraffic?.({ up: 0, down: bytes.byteLength })

    let plain
    try {
      plain = await this.cipher.decrypt(bytes)
    } catch {
      this.close(1002, 'Frame decryption failed')
      return
    }
    if (this._closed) return

    let frame
    try {
      frame = decodeMuxFrame(plain)
    } catch {
      this.close(1002, 'Malformed mux frame')
      return
    }

    this._dispatch(frame)
  }

  _dispatch(frame) {
    const { type, streamId, flags, payload } = frame

    if (type === FT_PING) {
      this._sendFrame(FT_PONG, streamId, FLAG_FIN, payload)
      return
    }
    if (type === FT_PONG) {
      const waiter = this._pendingPings.get(streamId)
      if (waiter) {
        this._pendingPings.delete(streamId)
        waiter.resolve()
      }
      return
    }

    if (type === FT_HTTP_REQ) {
      this._handleHostHttpReq(streamId, flags, payload)
      return
    }
    if (type === FT_HTTP_REQ_BODY) {
      this._handleHostHttpReqBody(streamId, flags, payload)
      return
    }
    if (type === FT_HTTP_RES_HEAD) {
      this._handleClientHttpHead(streamId, flags, payload)
      return
    }
    if (type === FT_HTTP_RES_BODY) {
      this._handleClientHttpBody(streamId, flags, payload)
      return
    }
    if (type === FT_HTTP_CANCEL) {
      const msg = payload.byteLength > 0 ? decoder.decode(payload) : 'Request cancelled'
      const clientStream = this._httpClientStreams.get(streamId)
      if (clientStream) {
        this._httpClientStreams.delete(streamId)
        clientStream.fail(new Error(msg))
      }
      const hostStream = this._httpHostStreams.get(streamId)
      if (hostStream) {
        this._httpHostStreams.delete(streamId)
        hostStream.abort.abort(new Error(msg))
      }
      return
    }

    if (type === FT_WS_OPEN) {
      this._handleHostWsOpen(streamId, payload)
      return
    }
    if (type === FT_WS_OPENED) {
      const ws = this._wsStreams.get(streamId)
      if (!ws) return
      let msg = { ok: false, error: 'Malformed WS_OPENED' }
      try {
        msg = JSON.parse(decoder.decode(payload))
      } catch {
        // ignore
      }
      if (msg.ok) {
        ws._markOpen()
      } else {
        ws.onerror?.(new Error(msg.error || 'Failed to open remote WebSocket'))
        ws._finishClose(1011, msg.error || 'Failed to open remote WebSocket')
      }
      return
    }
    if (type === FT_WS_DATA) {
      const ws = this._wsStreams.get(streamId)
      ws?._receiveData(flags, payload)
      return
    }
    if (type === FT_WS_CLOSE) {
      const ws = this._wsStreams.get(streamId)
      if (!ws) return
      let code = 1000
      let reason = ''
      try {
        const parsed = JSON.parse(decoder.decode(payload))
        if (typeof parsed.code === 'number') code = parsed.code
        if (typeof parsed.reason === 'string') reason = parsed.reason
      } catch {
        // ignore
      }
      ws._finishClose(code, reason)
    }
  }

  // ---- Client-side HTTP request ----

  request({ method = 'GET', path = '/', headers = [], body = null }, signal) {
    if (!this.isOpen) {
      return Promise.reject(new TunnelError('closed', 'Tunnel is not connected'))
    }
    const streamId = this._allocStreamId()
    const hasBody = body !== null && body !== undefined

    return new Promise((resolve, reject) => {
      let bodyController = null
      let settled = false

      const entry = {
        resolveHead: (head, endedWithHead) => {
          if (settled) return
          settled = true
          if (endedWithHead || method === 'HEAD') {
            this._httpClientStreams.delete(streamId)
            resolve({ ...head, body: null })
            return
          }
          const stream = new ReadableStream({
            start: (ctrl) => {
              bodyController = ctrl
            },
            cancel: () => {
              this._httpClientStreams.delete(streamId)
              this._sendFrame(FT_HTTP_CANCEL, streamId, FLAG_FIN)
            }
          })
          resolve({ ...head, body: stream })
        },
        pushBody: (chunk, isFin) => {
          if (chunk.byteLength > 0 && bodyController) {
            bodyController.enqueue(new Uint8Array(chunk))
          }
          if (isFin) {
            this._httpClientStreams.delete(streamId)
            if (bodyController) {
              try {
                bodyController.close()
              } catch {
                // ignore
              }
            }
          }
        },
        fail: (err) => {
          if (!settled) {
            settled = true
            reject(err)
          } else if (bodyController) {
            try {
              bodyController.error(err)
            } catch {
              // ignore
            }
          }
        }
      }

      this._httpClientStreams.set(streamId, entry)

      if (signal) {
        const onAbort = () => {
          this._httpClientStreams.delete(streamId)
          this._sendFrame(FT_HTTP_CANCEL, streamId, FLAG_FIN, encoder.encode('Aborted'))
          entry.fail(new Error('Request aborted'))
        }
        if (signal.aborted) {
          onAbort()
          return
        }
        signal.addEventListener('abort', onAbort, { once: true })
      }

      const headBytes = encoder.encode(JSON.stringify({ method, path, headers }))
      this._sendFrame(FT_HTTP_REQ, streamId, hasBody ? 0 : FLAG_FIN, headBytes)

      if (hasBody) {
        const bodyBytes =
          body instanceof Uint8Array
            ? body
            : body instanceof ArrayBuffer
              ? new Uint8Array(body)
              : encoder.encode(String(body))
        if (bodyBytes.byteLength === 0) {
          this._sendFrame(FT_HTTP_REQ_BODY, streamId, FLAG_FIN)
        } else {
          for (let offset = 0; offset < bodyBytes.byteLength; offset += MAX_CHUNK) {
            const end = Math.min(bodyBytes.byteLength, offset + MAX_CHUNK)
            this._sendFrame(
              FT_HTTP_REQ_BODY,
              streamId,
              end >= bodyBytes.byteLength ? FLAG_FIN : 0,
              bodyBytes.subarray(offset, end)
            )
          }
        }
      }
    })
  }

  _handleClientHttpHead(streamId, flags, payload) {
    const entry = this._httpClientStreams.get(streamId)
    if (!entry) return
    try {
      const head = JSON.parse(decoder.decode(payload))
      entry.resolveHead(
        {
          status: typeof head.status === 'number' ? head.status : 500,
          statusText: typeof head.statusText === 'string' ? head.statusText : '',
          headers: Array.isArray(head.headers) ? head.headers : []
        },
        (flags & FLAG_FIN) !== 0
      )
    } catch {
      this._httpClientStreams.delete(streamId)
      entry.fail(new Error('Invalid HTTP response head'))
    }
  }

  _handleClientHttpBody(streamId, flags, payload) {
    const entry = this._httpClientStreams.get(streamId)
    if (!entry) return
    entry.pushBody(payload, (flags & FLAG_FIN) !== 0)
  }

  // ---- Host-side HTTP handling ----

  _handleHostHttpReq(streamId, flags, payload) {
    if (!this.onHttpRequest) {
      this._sendFrame(FT_HTTP_CANCEL, streamId, FLAG_FIN, encoder.encode('HTTP forwarding disabled'))
      return
    }
    let meta
    try {
      meta = JSON.parse(decoder.decode(payload))
    } catch {
      this._sendFrame(FT_HTTP_CANCEL, streamId, FLAG_FIN, encoder.encode('Invalid HTTP request'))
      return
    }

    const abort = new AbortController()
    const chunks = []
    const isFin = (flags & FLAG_FIN) !== 0

    const dispatchReq = (bodyBytes) => {
      const responder = {
        sendResponse: async ({ status, statusText = '', headers = [], body = null }) => {
          if (abort.signal.aborted || !this.isOpen) return
          const hasBody = body !== null && body !== undefined && meta.method !== 'HEAD'
          const headPayload = encoder.encode(JSON.stringify({ status, statusText, headers }))
          this._sendFrame(FT_HTTP_RES_HEAD, streamId, hasBody ? 0 : FLAG_FIN, headPayload)
          if (!hasBody) {
            this._httpHostStreams.delete(streamId)
            return
          }

          const sendBuffer = (buf) => {
            if (buf.byteLength === 0) {
              this._sendFrame(FT_HTTP_RES_BODY, streamId, FLAG_FIN)
              return
            }
            for (let offset = 0; offset < buf.byteLength; offset += MAX_CHUNK) {
              if (abort.signal.aborted || !this.isOpen) return
              const end = Math.min(buf.byteLength, offset + MAX_CHUNK)
              this._sendFrame(
                FT_HTTP_RES_BODY,
                streamId,
                end >= buf.byteLength ? FLAG_FIN : 0,
                buf.subarray(offset, end)
              )
            }
          }

          if (body instanceof Uint8Array) {
            sendBuffer(body)
          } else if (typeof body === 'string') {
            sendBuffer(encoder.encode(body))
          } else if (body && typeof body[Symbol.asyncIterator] === 'function') {
            for await (const piece of body) {
              if (abort.signal.aborted || !this.isOpen) return
              const buf = piece instanceof Uint8Array ? piece : new Uint8Array(piece)
              for (let offset = 0; offset < buf.byteLength; offset += MAX_CHUNK) {
                const end = Math.min(buf.byteLength, offset + MAX_CHUNK)
                this._sendFrame(FT_HTTP_RES_BODY, streamId, 0, buf.subarray(offset, end))
              }
            }
            if (!abort.signal.aborted && this.isOpen) {
              this._sendFrame(FT_HTTP_RES_BODY, streamId, FLAG_FIN)
            }
          } else {
            this._sendFrame(FT_HTTP_RES_BODY, streamId, FLAG_FIN)
          }
          this._httpHostStreams.delete(streamId)
        },
        sendError: (status, message) => {
          if (abort.signal.aborted || !this.isOpen) return
          const text = String(message || 'Bad Gateway')
          const body = encoder.encode(text)
          const headPayload = encoder.encode(
            JSON.stringify({
              status,
              statusText: '',
              headers: [['content-type', 'text/plain; charset=utf-8']]
            })
          )
          this._sendFrame(FT_HTTP_RES_HEAD, streamId, 0, headPayload)
          this._sendFrame(FT_HTTP_RES_BODY, streamId, FLAG_FIN, body)
          this._httpHostStreams.delete(streamId)
        }
      }

      void Promise.resolve(
        this.onHttpRequest(
          {
            method: meta.method || 'GET',
            path: meta.path || '/',
            headers: Array.isArray(meta.headers) ? meta.headers : [],
            body: bodyBytes,
            signal: abort.signal
          },
          responder
        )
      ).catch((err) => {
        responder.sendError(502, err instanceof Error ? err.message : String(err))
      })
    }

    const record = { abort, chunks, dispatchReq }
    this._httpHostStreams.set(streamId, record)
    if (isFin) {
      dispatchReq(null)
    }
  }

  _handleHostHttpReqBody(streamId, flags, payload) {
    const record = this._httpHostStreams.get(streamId)
    if (!record) return
    if (payload.byteLength > 0) record.chunks.push(new Uint8Array(payload))
    if ((flags & FLAG_FIN) !== 0) {
      record.dispatchReq(record.chunks.length > 0 ? concatBytes(...record.chunks) : new Uint8Array(0))
      record.chunks.length = 0
    }
  }

  // ---- Multiplexed WebSocket ----

  openWebSocket(path = '/') {
    const streamId = this._allocStreamId()
    const muxWs = new MuxWebSocket(this, streamId)
    this._wsStreams.set(streamId, muxWs)
    if (!this.isOpen) {
      queueMicrotask(() => muxWs._finishClose(1006, 'Tunnel is closed'))
      return muxWs
    }
    this._sendFrame(FT_WS_OPEN, streamId, FLAG_FIN, encoder.encode(JSON.stringify({ path })))
    return muxWs
  }

  _handleHostWsOpen(streamId, payload) {
    if (!this.onWebSocketOpen) {
      this._sendFrame(
        FT_WS_OPENED,
        streamId,
        FLAG_FIN,
        encoder.encode(JSON.stringify({ ok: false, error: 'WebSocket forwarding disabled' }))
      )
      return
    }
    let path = '/'
    try {
      const parsed = JSON.parse(decoder.decode(payload))
      if (typeof parsed.path === 'string') path = parsed.path
    } catch {
      // ignore
    }

    const muxWs = new MuxWebSocket(this, streamId)
    this._wsStreams.set(streamId, muxWs)

    void Promise.resolve(this.onWebSocketOpen(path, muxWs))
      .then(() => {
        if (muxWs.readyState >= 2) return
        muxWs._markOpen()
        this._sendFrame(FT_WS_OPENED, streamId, FLAG_FIN, encoder.encode(JSON.stringify({ ok: true })))
      })
      .catch((err) => {
        const message = err instanceof Error ? err.message : String(err)
        this._sendFrame(
          FT_WS_OPENED,
          streamId,
          FLAG_FIN,
          encoder.encode(JSON.stringify({ ok: false, error: message }))
        )
        muxWs._finishClose(1011, message)
      })
  }

  // ---- Keepalive & RTT ----

  ping(timeoutMs = KEEPALIVE_TIMEOUT_MS) {
    if (!this.isOpen) return Promise.reject(new Error('Tunnel closed'))
    const id = this._allocStreamId()
    const started = Date.now()
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pendingPings.delete(id)
        reject(new Error('Ping timeout'))
      }, timeoutMs)
      this._pendingPings.set(id, {
        resolve: () => {
          clearTimeout(timer)
          const rtt = Date.now() - started
          this.lastRttMs = rtt
          resolve(rtt)
        },
        reject: (err) => {
          clearTimeout(timer)
          reject(err)
        }
      })
      this._sendFrame(FT_PING, id, FLAG_FIN)
    })
  }

  _startKeepalive() {
    this._keepaliveTimer = setInterval(() => {
      if (!this.isOpen) return
      void this.ping().catch(() => {
        this.close(1006, 'Keepalive timeout')
      })
    }, KEEPALIVE_INTERVAL_MS)
    if (typeof this._keepaliveTimer.unref === 'function') {
      this._keepaliveTimer.unref()
    }
  }

  close(code = 1000, reason = '') {
    safeCloseWs(this.ws, code, reason)
    this._teardown(code, reason)
  }

  _teardown(code, reason) {
    if (this._closed) return
    this._closed = true
    if (this._keepaliveTimer !== null) {
      clearInterval(this._keepaliveTimer)
      this._keepaliveTimer = null
    }
    const err = new TunnelError('closed', reason || `Tunnel closed (${code})`)
    for (const waiter of this._pendingPings.values()) waiter.reject(err)
    this._pendingPings.clear()

    for (const stream of this._httpClientStreams.values()) stream.fail(err)
    this._httpClientStreams.clear()

    for (const stream of this._httpHostStreams.values()) stream.abort.abort(err)
    this._httpHostStreams.clear()

    for (const ws of [...this._wsStreams.values()]) ws._finishClose(code, reason)
    this._wsStreams.clear()

    this.onClose?.(code, reason)
  }
}

// ---------------------------------------------------------------------------
// Layer 2 Handshake helpers (Client & Host)
// ---------------------------------------------------------------------------

function createSocketFrameReader(ws, timeoutMs) {
  const queue = []
  let waiter = null
  let closed = null

  const onMessage = (ev) => {
    if (typeof ev.data === 'string') {
      const retire = parseRelayRetire(ev.data)
      if (retire) {
        onClose({ code: retire.code, reason: retire.reason })
        safeCloseWs(ws, 1000, 'Retiring')
        return
      }
    }
    if (waiter) {
      const w = waiter
      waiter = null
      w.resolve(ev.data)
    } else {
      queue.push(ev.data)
    }
  }

  const onClose = (ev) => {
    if (closed) return
    closed = new TunnelError(
      ev.code === CLOSE_HOST_UNAVAILABLE ? 'host-unavailable' : 'closed',
      ev.reason || `Socket closed during handshake (code ${ev.code})`
    )
    if (waiter) {
      const w = waiter
      waiter = null
      w.reject(closed)
    }
  }

  const onError = () => {
    onClose({ code: 1006, reason: 'WebSocket connection error' })
  }

  ws.addEventListener('message', onMessage)
  ws.addEventListener('close', onClose)
  ws.addEventListener('error', onError)

  return {
    next() {
      if (queue.length > 0) return Promise.resolve(queue.shift())
      if (closed) return Promise.reject(closed)
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          if (waiter) {
            waiter = null
            reject(new TunnelError('timeout', 'Handshake timed out'))
          }
        }, timeoutMs)
        waiter = {
          resolve: (val) => {
            clearTimeout(timer)
            resolve(val)
          },
          reject: (err) => {
            clearTimeout(timer)
            reject(err)
          }
        }
      })
    },
    detach() {
      ws.removeEventListener('message', onMessage)
      ws.removeEventListener('close', onClose)
      ws.removeEventListener('error', onError)
    }
  }
}

async function rawToBytes(raw) {
  if (raw instanceof ArrayBuffer) return new Uint8Array(raw)
  if (ArrayBuffer.isView(raw)) return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength)
  if (typeof Blob !== 'undefined' && raw instanceof Blob) return new Uint8Array(await raw.arrayBuffer())
  throw new TunnelError('protocol', 'Expected binary encrypted handshake frame')
}

/**
 * Client-side Layer 1 + Layer 2 handshake over OpenChamber relay.
 * Returns a ready, E2EE-authenticated {@link MuxConnection}.
 */
export async function connectClientTunnel({
  relayUrl,
  serverId,
  deviceIdentity,
  deviceName = 'orca-client',
  pairingSecret = null,
  requestOrcaOffer = false,
  timeoutMs = HANDSHAKE_TIMEOUT_MS,
  keepalive = true,
  onClose = null,
  onTraffic = null
}) {
  const connectionId = `conn_${randomToken(8).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 16)}`
  const wsUrl = buildClientWsUrl(relayUrl, serverId, connectionId)
  const ws = new WebSocket(wsUrl)
  ws.binaryType = 'arraybuffer'

  const reader = createSocketFrameReader(ws, timeoutMs)

  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new TunnelError('timeout', 'Relay open timeout')), timeoutMs)
      const onOpen = () => {
        clearTimeout(timer)
        resolve()
      }
      const onErr = () => {
        clearTimeout(timer)
        reject(new TunnelError('relay-error', 'Failed to connect to relay'))
      }
      const onClosed = (ev) => {
        clearTimeout(timer)
        reject(new TunnelError('closed', ev.reason || `Relay closed before open (${ev.code})`))
      }
      ws.addEventListener('open', onOpen, { once: true })
      ws.addEventListener('error', onErr, { once: true })
      ws.addEventListener('close', onClosed, { once: true })
    })

    const subtle = getSubtle()
    const ecdhPair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, [
      'deriveBits'
    ])
    const rawEcdhPub = await subtle.exportKey('jwk', ecdhPair.publicKey)
    const clientHello = {
      type: 'client_hello',
      protocol: PROTOCOL,
      ecdhPub: { kty: 'EC', crv: 'P-256', x: rawEcdhPub.x, y: rawEcdhPub.y },
      nonce: randomToken(16),
      devicePub: deviceIdentity.publicJwk,
      pairing: Boolean(pairingSecret)
    }
    ws.send(JSON.stringify(clientHello))

    const welcomeRaw = await reader.next()
    if (typeof welcomeRaw !== 'string') {
      throw new TunnelError('protocol', 'Expected text host_welcome frame')
    }
    const welcome = JSON.parse(welcomeRaw)
    if (welcome?.type === 'handshake_error') {
      throw new TunnelError(welcome.code || 'protocol', welcome.message || 'Host rejected handshake')
    }
    if (welcome?.type !== 'host_welcome' || !welcome.hostPub || !welcome.ecdhPub || !welcome.sig) {
      throw new TunnelError('protocol', 'Invalid host_welcome frame')
    }

    // Verify self-certifying serverId matches host's identity public key!
    const derivedHostId = await deriveServerId(welcome.hostPub)
    if (derivedHostId !== serverId) {
      throw new TunnelError('host-key', 'Host identity key does not match serverId')
    }

    const transcriptHash = await computeTranscriptHash(clientHello, welcome)
    const hostSigValid = await verifyBytes(welcome.hostPub, transcriptHash, welcome.sig)
    if (!hostSigValid) {
      throw new TunnelError('host-key', 'Invalid host handshake signature')
    }

    const { c2hKey, h2cKey } = await deriveSessionKeys(
      ecdhPair.privateKey,
      welcome.ecdhPub,
      transcriptHash,
      pairingSecret
    )
    const cipher = new DirectionalCipher(c2hKey, h2cKey)

    // First encrypted frame: device proves possession of devicePrivateKey + sends pairing secret if pairing.
    const deviceSig = await signBytes(deviceIdentity.privateKey, transcriptHash)
    const clientAuth = {
      type: 'client_auth',
      sig: deviceSig,
      deviceName: String(deviceName).slice(0, 64),
      ...(requestOrcaOffer ? { wantOrcaOffer: true } : {}),
      ...(pairingSecret ? { pairingSecret } : {})
    }
    const authCt = await cipher.encrypt(encoder.encode(JSON.stringify(clientAuth)))
    ws.send(authCt)

    const readyRaw = await reader.next()
    if (typeof readyRaw === 'string') {
      const maybeErr = JSON.parse(readyRaw)
      throw new TunnelError(maybeErr?.code || 'protocol', maybeErr?.message || 'Auth rejected')
    }
    const readyPlain = await cipher.decrypt(await rawToBytes(readyRaw))
    const ready = JSON.parse(decoder.decode(readyPlain))
    if (ready?.type === 'auth_error') {
      throw new TunnelError(ready.code || 'unknown-device', ready.message || 'Unauthorized device')
    }
    if (ready?.type !== 'host_ready') {
      throw new TunnelError('protocol', 'Expected host_ready frame')
    }

    reader.detach()
    return new MuxConnection(ws, cipher, {
      role: 'client',
      peerId: serverId,
      meta: {
        hostName: ready.hostName ?? '',
        orcaPairingCode: ready.orcaPairingCode ?? null
      },
      keepalive,
      onClose,
      onTraffic
    })
  } catch (err) {
    reader.detach()
    safeCloseWs(ws, 1008, err instanceof Error ? err.message : 'Handshake failed')
    throw err
  }
}

/**
 * Host-side Layer 2 E2EE handshake on a newly opened `host-data` WebSocket.
 * Returns a ready {@link MuxConnection}.
 */
export async function acceptHostTunnel(
  ws,
  {
    hostIdentity,
    hostName = 'orca-host',
    authorizeDevice,
    onHttpRequest = null,
    onWebSocketOpen = null,
    onClose = null,
    onTraffic = null,
    timeoutMs = HANDSHAKE_TIMEOUT_MS,
    keepalive = false
  }
) {
  ws.binaryType = 'arraybuffer'
  const reader = createSocketFrameReader(ws, timeoutMs)

  const sendError = (code, message) => {
    try {
      ws.send(JSON.stringify({ type: 'handshake_error', code, message }))
    } catch {
      // ignore
    }
  }

  try {
    if (ws.readyState === WebSocket.CONNECTING) {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new TunnelError('timeout', 'host-data open timeout')), timeoutMs)
        ws.addEventListener('open', () => {
          clearTimeout(timer)
          resolve()
        }, { once: true })
        ws.addEventListener('error', () => {
          clearTimeout(timer)
          reject(new TunnelError('relay-error', 'host-data socket error'))
        }, { once: true })
      })
    }

    const helloRaw = await reader.next()
    if (typeof helloRaw !== 'string') {
      sendError('protocol', 'Expected text client_hello frame')
      throw new TunnelError('protocol', 'Expected text client_hello frame')
    }
    const clientHello = JSON.parse(helloRaw)
    if (
      clientHello?.type !== 'client_hello' ||
      clientHello.protocol !== PROTOCOL ||
      !clientHello.ecdhPub ||
      !clientHello.devicePub ||
      typeof clientHello.nonce !== 'string'
    ) {
      sendError('protocol', 'Unsupported or malformed client_hello')
      throw new TunnelError('protocol', 'Unsupported or malformed client_hello')
    }

    const deviceId = await deriveDeviceId(clientHello.devicePub)
    const subtle = getSubtle()
    const ecdhPair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, [
      'deriveBits'
    ])
    const rawEcdhPub = await subtle.exportKey('jwk', ecdhPair.publicKey)

    const welcomeCore = {
      type: 'host_welcome',
      protocol: PROTOCOL,
      ecdhPub: { kty: 'EC', crv: 'P-256', x: rawEcdhPub.x, y: rawEcdhPub.y },
      nonce: randomToken(16),
      hostPub: hostIdentity.publicJwk
    }
    const transcriptHash = await computeTranscriptHash(clientHello, welcomeCore)
    const hostSig = await signBytes(hostIdentity.privateKey, transcriptHash)
    ws.send(JSON.stringify({ ...welcomeCore, sig: hostSig }))

    // If client says pairing=true, host needs the active pairingSecret to derive the mixed key.
    const authPre = await authorizeDevice({
      phase: 'pre',
      deviceId,
      devicePublicJwk: clientHello.devicePub,
      pairing: Boolean(clientHello.pairing)
    })
    if (!authPre.ok) {
      sendError(authPre.code || 'unknown-device', authPre.message || 'Device not authorized')
      throw new TunnelError(authPre.code || 'unknown-device', authPre.message || 'Device not authorized')
    }

    const { c2hKey, h2cKey } = await deriveSessionKeys(
      ecdhPair.privateKey,
      clientHello.ecdhPub,
      transcriptHash,
      clientHello.pairing ? authPre.pairingSecret : null
    )
    const cipher = new DirectionalCipher(h2cKey, c2hKey)

    const authRaw = await reader.next()
    let authPlain
    try {
      authPlain = await cipher.decrypt(await rawToBytes(authRaw))
    } catch {
      sendError('pairing-invalid', 'Failed to decrypt client_auth (pairing link expired or invalid)')
      throw new TunnelError('pairing-invalid', 'Failed to decrypt client_auth')
    }
    const clientAuth = JSON.parse(decoder.decode(authPlain))
    if (clientAuth?.type !== 'client_auth' || typeof clientAuth.sig !== 'string') {
      throw new TunnelError('protocol', 'Malformed client_auth')
    }

    const deviceSigValid = await verifyBytes(clientHello.devicePub, transcriptHash, clientAuth.sig)
    if (!deviceSigValid) {
      const ct = await cipher.encrypt(
        encoder.encode(
          JSON.stringify({ type: 'auth_error', code: 'unknown-device', message: 'Invalid device signature' })
        )
      )
      ws.send(ct)
      throw new TunnelError('unknown-device', 'Invalid device signature')
    }

    const authFinal = await authorizeDevice({
      phase: 'final',
      deviceId,
      devicePublicJwk: clientHello.devicePub,
      deviceName: typeof clientAuth.deviceName === 'string' ? clientAuth.deviceName : 'orca-client',
      pairing: Boolean(clientHello.pairing),
      pairingSecret: typeof clientAuth.pairingSecret === 'string' ? clientAuth.pairingSecret : null,
      wantOrcaOffer: clientAuth.wantOrcaOffer === true
    })
    if (!authFinal.ok) {
      const ct = await cipher.encrypt(
        encoder.encode(
          JSON.stringify({
            type: 'auth_error',
            code: authFinal.code || 'unknown-device',
            message: authFinal.message || 'Authorization denied'
          })
        )
      )
      ws.send(ct)
      throw new TunnelError(authFinal.code || 'unknown-device', authFinal.message || 'Authorization denied')
    }

    const readyPayload = {
      type: 'host_ready',
      hostName,
      ...(authFinal.orcaPairingCode ? { orcaPairingCode: authFinal.orcaPairingCode } : {})
    }
    const readyCt = await cipher.encrypt(encoder.encode(JSON.stringify(readyPayload)))
    ws.send(readyCt)

    reader.detach()
    return new MuxConnection(ws, cipher, {
      role: 'host',
      peerId: deviceId,
      meta: {
        deviceName: typeof clientAuth.deviceName === 'string' ? clientAuth.deviceName : 'orca-client'
      },
      onHttpRequest,
      onWebSocketOpen,
      onClose,
      onTraffic,
      keepalive
    })
  } catch (err) {
    reader.detach()
    safeCloseWs(ws, 1008, err instanceof Error ? err.message : 'Handshake failed')
    throw err
  }
}
