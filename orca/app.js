import {
  FATAL_CODES,
  base64UrlToText,
  connectClientTunnel,
  generateIdentity,
  importIdentity,
  normalizeRelayWsUrl,
  serializeIdentity,
  textToBase64Url
} from './tunnel.js'

const STORAGE_IDENTITY_KEY = 'orca-relay:device-identity:v1'
const STORAGE_HOSTS_KEY = 'orca-relay:hosts:v1'
const STORAGE_LAST_HOST_KEY = 'orca-relay:last-host:v1'

const $ = (id) => document.getElementById(id)

let swClientId = null
let deviceIdentity = null
let savedHosts = []
let activeHost = null
let activeTunnel = null
let reconnectTimer = null
let reconnectAttempt = 0
let pendingPairOffer = null
let activeBridgeSockets = new Set()

// ---------------------------------------------------------------------------
// Storage & share-code parsing
// ---------------------------------------------------------------------------

async function loadOrCreateDeviceIdentity() {
  try {
    const raw = localStorage.getItem(STORAGE_IDENTITY_KEY)
    if (raw) {
      return await importIdentity(JSON.parse(raw))
    }
  } catch {
    // regenerate below
  }
  const fresh = await generateIdentity()
  localStorage.setItem(STORAGE_IDENTITY_KEY, JSON.stringify(serializeIdentity(fresh)))
  return fresh
}

function loadSavedHosts() {
  try {
    const raw = localStorage.getItem(STORAGE_HOSTS_KEY)
    const parsed = raw ? JSON.parse(raw) : []
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

function persistSavedHosts() {
  localStorage.setItem(STORAGE_HOSTS_KEY, JSON.stringify(savedHosts))
}

function decodeShareCode(input) {
  const trimmed = String(input ?? '').trim()
  if (!trimmed) throw new Error('Paste a pairing link or share code first.')

  let jsonText
  if (trimmed.startsWith('{')) {
    jsonText = trimmed
  } else if (/^(?:orca-relay|https?):\/\//i.test(trimmed)) {
    const url = new URL(trimmed)
    const hashRaw = url.hash.replace(/^#/, '')
    const hashParams = new URLSearchParams(hashRaw)
    const code =
      hashParams.get('pair') ||
      hashParams.get('code') ||
      url.searchParams.get('code') ||
      url.searchParams.get('pair') ||
      (hashRaw && !hashRaw.includes('=') ? hashRaw : null)
    if (!code) throw new Error('Link is missing pairing code.')
    jsonText = base64UrlToText(code)
  } else {
    jsonText = base64UrlToText(trimmed)
  }

  const parsed = JSON.parse(jsonText)
  const relayUrlRaw = parsed?.r ?? parsed?.relayUrl
  const serverId = parsed?.s ?? parsed?.serverId
  const pairingSecret = parsed?.p ?? parsed?.pairingSecret
  const expiresAt = parsed?.e ?? parsed?.expiresAt
  const hostName = parsed?.n ?? parsed?.hostName
  const orcaPairingCode = parsed?.orcaPairingCode ?? null

  if (
    !parsed ||
    parsed.v !== 1 ||
    typeof relayUrlRaw !== 'string' ||
    typeof serverId !== 'string' ||
    typeof pairingSecret !== 'string' ||
    typeof expiresAt !== 'number'
  ) {
    throw new Error('Invalid or incomplete Orca Remote Relay share code.')
  }
  if (Date.now() > expiresAt) {
    throw new Error('This share code has expired. Generate a new one on your computer.')
  }
  return {
    v: 1,
    relayUrl: normalizeRelayWsUrl(relayUrlRaw),
    serverId,
    pairingSecret,
    expiresAt,
    orcaPairingCode,
    hostName: hostName || `Orca (${serverId.slice(0, 8)})`
  }
}

function rewriteOrcaOfferForTunnel(orcaPairingCode) {
  let raw = orcaPairingCode.trim()
  if (raw.toLowerCase().startsWith('orca://')) {
    const url = new URL(raw)
    raw = url.searchParams.get('code') || url.hash.slice(1)
  }
  const offer = JSON.parse(base64UrlToText(raw))
  // The injected ws-shim intercepts every WebSocket opened by Orca Web regardless of endpoint.
  offer.endpoint = 'wss://orca-relay.local'
  delete offer.relay
  return `orca://pair?code=${textToBase64Url(JSON.stringify(offer))}`
}

function formatExpiry(expiresAt) {
  const diffSec = Math.max(0, Math.round((expiresAt - Date.now()) / 1000))
  const min = Math.floor(diffSec / 60)
  const sec = diffSec % 60
  return min > 0 ? `${min}m ${sec}s` : `${sec}s`
}

// ---------------------------------------------------------------------------
// Service Worker & Bridge
// ---------------------------------------------------------------------------

async function registerServiceWorker() {
  if (!('serviceWorker' in navigator)) {
    throw new Error('Service Worker is unavailable. Open this launcher over HTTPS (not private mode).')
  }
  await navigator.serviceWorker.register('./sw.js', { scope: './' })
  const readyReg = await navigator.serviceWorker.ready

  const worker = readyReg.active || navigator.serviceWorker.controller
  if (!worker) {
    throw new Error('Service Worker failed to activate. Reload the page.')
  }

  const nonce = Math.random().toString(36).slice(2)
  swClientId = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Service Worker handshake timed out')), 8000)
    const onMessage = (event) => {
      if (event.data?.type === 'orca-relay:whoami' && event.data.nonce === nonce) {
        clearTimeout(timer)
        navigator.serviceWorker.removeEventListener('message', onMessage)
        resolve(event.data.id)
      }
    }
    navigator.serviceWorker.addEventListener('message', onMessage)
    worker.postMessage({ type: 'orca-relay:whoami', nonce })
  })

  navigator.serviceWorker.addEventListener('message', (event) => {
    if (event.data?.type === 'orca-relay:fetch') {
      void handleSwFetch(event.data, event.ports[0])
    }
  })
}

function injectWsShimIntoHtml(html) {
  const tag = '<script src="./__orca_relay_ws_shim.js"></script>'
  if (/<head[^>]*>/i.test(html)) {
    return html.replace(/<head[^>]*>/i, (match) => `${match}\n${tag}`)
  }
  return `${tag}\n${html}`
}

async function handleSwFetch(req, port) {
  if (!activeTunnel?.isOpen) {
    port.postMessage({ type: 'error', status: 503, message: 'Tunnel disconnected' })
    port.close()
    return
  }

  const abort = new AbortController()
  port.onmessage = (ev) => {
    if (ev.data?.type === 'cancel') abort.abort()
  }

  try {
    const response = await activeTunnel.request(
      {
        method: req.method,
        path: req.path,
        headers: req.headers,
        body: req.body
      },
      abort.signal
    )

    const contentType =
      response.headers.find(([k]) => k.toLowerCase() === 'content-type')?.[1] || ''
    const isHtml = contentType.toLowerCase().includes('text/html')

    if (isHtml && response.body) {
      const reader = response.body.getReader()
      const chunks = []
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        chunks.push(value)
      }
      const total = chunks.reduce((n, c) => n + c.byteLength, 0)
      const merged = new Uint8Array(total)
      let offset = 0
      for (const c of chunks) {
        merged.set(c, offset)
        offset += c.byteLength
      }
      const html = injectWsShimIntoHtml(new TextDecoder().decode(merged))
      const outBytes = new TextEncoder().encode(html)
      const headers = response.headers.filter(
        ([k]) => k.toLowerCase() !== 'content-length' && k.toLowerCase() !== 'content-encoding'
      )
      port.postMessage({
        type: 'head',
        status: response.status,
        statusText: response.statusText,
        headers
      })
      port.postMessage({ type: 'chunk', data: outBytes.buffer }, [outBytes.buffer])
      port.postMessage({ type: 'end' })
      port.close()
      return
    }

    port.postMessage({
      type: 'head',
      status: response.status,
      statusText: response.statusText,
      headers: response.headers
    })

    if (response.body) {
      const reader = response.body.getReader()
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        const buf = value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength)
        port.postMessage({ type: 'chunk', data: buf }, [buf])
      }
    }
    port.postMessage({ type: 'end' })
    port.close()
  } catch (err) {
    if (!abort.signal.aborted) {
      port.postMessage({
        type: 'error',
        status: 502,
        message: err instanceof Error ? err.message : String(err)
      })
    }
    port.close()
  }
}

window.addEventListener('message', (event) => {
  if (event.origin !== window.location.origin) return
  if (event.data?.type !== 'orca-relay:ws-open') return
  const port = event.ports[0]
  if (!port) return

  if (!activeTunnel?.isOpen) {
    port.postMessage({ type: 'error', message: 'Relay tunnel not connected' })
    port.postMessage({ type: 'close', code: 1006, reason: 'Tunnel disconnected' })
    port.close()
    return
  }

  const muxWs = activeTunnel.openWebSocket(event.data.path || '/')
  activeBridgeSockets.add(muxWs)

  muxWs.onopen = () => {
    port.postMessage({ type: 'open' })
  }

  muxWs.onmessage = (data, isBinary) => {
    if (isBinary) {
      const buf = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)
      port.postMessage({ type: 'message', isBinary: true, data: buf }, [buf])
    } else {
      port.postMessage({ type: 'message', isBinary: false, data })
    }
  }

  muxWs.onerror = (err) => {
    port.postMessage({ type: 'error', message: err instanceof Error ? err.message : String(err) })
  }

  muxWs.onclose = (code, reason) => {
    activeBridgeSockets.delete(muxWs)
    try {
      port.postMessage({ type: 'close', code, reason })
      port.close()
    } catch {
      // ignore
    }
  }

  port.onmessage = (ev) => {
    const msg = ev.data
    if (!msg) return
    if (msg.type === 'send') {
      muxWs.send(msg.isBinary ? new Uint8Array(msg.data) : msg.data)
    } else if (msg.type === 'close') {
      muxWs.close(msg.code ?? 1000, msg.reason ?? '')
    }
  }
})

// ---------------------------------------------------------------------------
// Connection lifecycle & UI
// ---------------------------------------------------------------------------

function showView(name) {
  $('home-view').hidden = name !== 'home'
  $('app-view').hidden = name !== 'app'
}

function setBanner(text, tone = 'info', visible = true) {
  const bar = $('status-bar')
  bar.hidden = !visible
  bar.dataset.tone = tone
  $('status-text').textContent = text
}

function setHomeError(message) {
  const box = $('home-error')
  box.hidden = !message
  box.textContent = message || ''
}

function renderHostList() {
  const list = $('host-list')
  const empty = $('host-empty')
  list.innerHTML = ''
  empty.hidden = savedHosts.length > 0

  for (const host of savedHosts) {
    const li = document.createElement('li')
    li.className = 'host-item'

    const info = document.createElement('div')
    info.className = 'host-info'
    const title = document.createElement('div')
    title.className = 'host-name'
    title.textContent = host.name
    const sub = document.createElement('div')
    sub.className = 'host-sub'
    sub.textContent = `${new URL(host.relayUrl).host} · ${host.serverId.slice(0, 12)}…`
    info.append(title, sub)

    const actions = document.createElement('div')
    actions.className = 'host-actions'

    const openBtn = document.createElement('button')
    openBtn.className = 'btn btn-primary'
    openBtn.textContent = 'Connect'
    openBtn.onclick = () => void openHost(host, null)

    const delBtn = document.createElement('button')
    delBtn.className = 'btn btn-ghost danger'
    delBtn.textContent = 'Remove'
    delBtn.onclick = () => {
      savedHosts = savedHosts.filter((h) => h.serverId !== host.serverId)
      persistSavedHosts()
      renderHostList()
    }

    actions.append(openBtn, delBtn)
    li.append(info, actions)
    list.append(li)
  }
}

function showPendingPair(offer) {
  pendingPairOffer = offer
  $('pair-card').hidden = false
  $('pair-host-name').textContent = offer.hostName
  $('pair-relay-host').textContent = new URL(offer.relayUrl).host
  $('pair-expiry').textContent = `Expires in ${formatExpiry(offer.expiresAt)}`
}

function clearPendingPair() {
  pendingPairOffer = null
  $('pair-card').hidden = true
  if (window.location.hash) {
    history.replaceState(null, document.title, window.location.pathname + window.location.search)
  }
}

function disconnectActive() {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer)
    reconnectTimer = null
  }
  for (const ws of [...activeBridgeSockets]) {
    ws.close(1001, 'Leaving')
  }
  activeBridgeSockets.clear()
  if (activeTunnel) {
    const t = activeTunnel
    activeTunnel = null
    t.close(1000, 'User left')
  }
  activeHost = null
  $('app-frame').src = 'about:blank'
}

async function openHost(host, pairingSecret) {
  disconnectActive()
  setHomeError('')
  activeHost = host
  reconnectAttempt = 0
  showView('app')
  setBanner(`Connecting to ${host.name}…`, 'info', true)

  const connect = async (secret) => {
    try {
      const tunnel = await connectClientTunnel({
        relayUrl: host.relayUrl,
        serverId: host.serverId,
        deviceIdentity,
        deviceName: navigator.userAgent.includes('Mobile') ? 'Orca Mobile Web' : 'Orca Web',
        pairingSecret: secret,
        onClose: (code, reason) => {
          if (activeTunnel !== tunnel) return
          activeTunnel = null
          if (!activeHost) return
          setBanner(
            `Disconnected (${reason || code}) — reconnecting…`,
            'warn',
            true
          )
          const delay = Math.min(15_000, 1000 * Math.pow(2, reconnectAttempt++))
          reconnectTimer = setTimeout(() => {
            if (activeHost) void connect(null)
          }, delay)
        }
      })

      if (activeHost !== host) {
        tunnel.close(1000, 'Superseded')
        return
      }

      activeTunnel = tunnel
      reconnectAttempt = 0
      localStorage.setItem(STORAGE_LAST_HOST_KEY, host.serverId)

      // Persist or update host record once pairing succeeds.
      const existingIdx = savedHosts.findIndex((h) => h.serverId === host.serverId)
      const updated = {
        ...host,
        name: tunnel.meta.hostName || host.name,
        orcaPairingCode: tunnel.meta.orcaPairingCode || host.orcaPairingCode || null
      }
      if (existingIdx >= 0) savedHosts[existingIdx] = updated
      else savedHosts.unshift(updated)
      persistSavedHosts()
      renderHostList()

      const frame = $('app-frame')
      const baseSrc = `./app/${encodeURIComponent(swClientId)}/web-index.html`
      const pairingHash = updated.orcaPairingCode
        ? `#pairing=${encodeURIComponent(rewriteOrcaOfferForTunnel(updated.orcaPairingCode))}`
        : ''

      if (!frame.src || frame.src === 'about:blank') {
        setBanner(`Loading Orca Web from ${updated.name}…`, 'info', true)
        frame.onload = () => {
          setBanner(`Connected to ${updated.name}`, 'ok', true)
          setTimeout(() => {
            if (activeTunnel?.isOpen) setBanner('', 'ok', false)
          }, 1800)
        }
        frame.src = `${baseSrc}${pairingHash}`
      } else {
        setBanner(`Reconnected to ${updated.name}`, 'ok', true)
        setTimeout(() => {
          if (activeTunnel?.isOpen) setBanner('', 'ok', false)
        }, 1800)
      }
    } catch (err) {
      const code = err?.code || ''
      const message = err instanceof Error ? err.message : String(err)
      if (FATAL_CODES.has(code)) {
        disconnectActive()
        showView('home')
        setHomeError(`Pairing failed (${code}): ${message}`)
        return
      }
      setBanner(`Connection failed: ${message} — retrying…`, 'warn', true)
      const delay = Math.min(15_000, 1000 * Math.pow(2, reconnectAttempt++))
      reconnectTimer = setTimeout(() => {
        if (activeHost) void connect(secret)
      }, delay)
    }
  }

  await connect(pairingSecret)
}

async function boot() {
  try {
    deviceIdentity = await loadOrCreateDeviceIdentity()
    savedHosts = loadSavedHosts()
    await registerServiceWorker()
  } catch (err) {
    setHomeError(err instanceof Error ? err.message : String(err))
  }

  renderHostList()

  $('pair-confirm-btn').onclick = async () => {
    if (!pendingPairOffer) return
    const offer = pendingPairOffer
    clearPendingPair()
    await openHost(
      {
        serverId: offer.serverId,
        relayUrl: offer.relayUrl,
        name: offer.hostName,
        orcaPairingCode: offer.orcaPairingCode
      },
      offer.pairingSecret
    )
  }

  $('pair-cancel-btn').onclick = () => clearPendingPair()

  $('paste-connect-btn').onclick = () => {
    setHomeError('')
    try {
      const offer = decodeShareCode($('paste-input').value)
      $('paste-input').value = ''
      showPendingPair(offer)
    } catch (err) {
      setHomeError(err instanceof Error ? err.message : String(err))
    }
  }

  $('leave-btn').onclick = () => {
    disconnectActive()
    showView('home')
  }

  // Check if opened with a #pair=... URL fragment.
  if (window.location.hash && window.location.hash.length > 2) {
    try {
      const offer = decodeShareCode(window.location.href)
      showPendingPair(offer)
    } catch (err) {
      setHomeError(err instanceof Error ? err.message : String(err))
    }
  }
}

void boot()
