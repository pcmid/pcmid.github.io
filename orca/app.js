// Orca Remote launcher: pairs this browser with one or more Orca desktops, supports QR scanning
// (BarcodeDetector + vendor/jsQR.js fallback), and switches between paired Orca hosts over an
// end-to-end encrypted OpenChamber relay tunnel.

const RELEASE = new URL(import.meta.url).search
const {
  FATAL_CODES,
  base64UrlToText,
  connectClientTunnel,
  generateIdentity,
  importIdentity,
  normalizeRelayWsUrl,
  serializeIdentity,
  textToBase64Url
} = await import(`./tunnel.js${RELEASE}`)

const TEXT = {
  en: {
    pairTitle: 'Pair this device',
    pairIntro: 'Pair with “{host}” via {relay}. Valid until {time}.',
    deviceName: 'Device name shown in Orca',
    pairRisk: 'A paired device can control that Orca desktop, including terminals and agents. Only pair devices you own.',
    pairAction: 'Pair & Open',
    pairing: 'Pairing…',
    cancel: 'Cancel',
    hostsTitle: 'Paired Orca',
    emptyIntro: 'No Orca is paired with this browser yet.',
    step1: 'In Orca, open the Remote Relay panel → Share this Orca.',
    step2: 'Set your Relay URL & Web launcher URL, then click “Generate Share Code”.',
    step3: 'Scan the QR code with this device, or paste the share link below.',
    addTitle: 'Add an Orca',
    addIntro: 'Paste a share link from Orca Remote Relay, or scan its QR code.',
    pastePlaceholder: 'Share link or code',
    next: 'Next',
    scan: 'Scan QR code',
    invalidCode: 'This is not a valid Orca Remote Relay share link.',
    notPairingQr: 'This QR code is not an Orca Remote Relay share link.',
    noCamera: 'This browser cannot open the camera. Paste the share link instead.',
    cameraDenied: 'Camera access was denied. Allow it in browser settings, or paste the link.',
    open: 'Open',
    forget: 'Remove',
    forgetConfirm: 'Remove “{host}” from this browser?',
    pairedAt: 'Paired {date}',
    footer: 'Traffic is end-to-end encrypted between this browser and your Orca; the relay only forwards ciphertext.',
    connecting: 'Connecting to {host}…',
    retrying: 'Cannot reach {host}: {error}',
    connected: 'Connected · {host}',
    connectedRtt: '{host} · {ms} ms',
    rejected: 'This device is no longer paired with {host}.',
    loadingHost: 'Loading Orca Web from {host}…',
    retry: 'Retry',
    leave: 'Leave',
    switchHost: 'Switch',
    addOrScan: 'Add / Scan QR…',
    currentTag: 'Current',
    noWorker: 'Service workers are unavailable. Open this page over HTTPS (not private browsing).',
    expired: 'This share code has expired. Generate a new one in Orca.',
    linkUsed: 'This pairing link has already been used, expired, or was revoked. Each link pairs one device — create a new one in Orca.'
  },
  zh: {
    pairTitle: '配对此设备',
    pairIntro: '通过 {relay} 与“{host}”配对，有效至 {time}。',
    deviceName: '在 Orca 中显示的设备名称',
    pairRisk: '配对后，此设备可以完全控制该 Orca（含终端与 Agent）。只配对你自己的设备。',
    pairAction: '配对并打开',
    pairing: '正在配对…',
    cancel: '取消',
    hostsTitle: '已配对的 Orca',
    emptyIntro: '这个浏览器还没有配对任何 Orca。',
    step1: '在电脑 Orca 打开右侧栏 Remote Relay → Share this Orca。',
    step2: '填好 Relay 地址与本启动页地址后，点击“Generate Share Code”。',
    step3: '用手机扫描二维码，或在下方粘贴分享链接。',
    addTitle: '添加 Orca',
    addIntro: '粘贴 Orca Remote Relay 生成的分享链接，或直接扫描二维码。',
    pastePlaceholder: '分享链接或配对码',
    next: '下一步',
    scan: '扫描二维码',
    invalidCode: '这不是有效的 Orca Remote Relay 分享链接。',
    notPairingQr: '这个二维码不是 Orca Remote Relay 分享链接。',
    noCamera: '此浏览器无法打开摄像头，请改为粘贴分享链接。',
    cameraDenied: '没有摄像头权限。请在浏览器设置中允许，或改为粘贴链接。',
    open: '打开',
    forget: '移除',
    forgetConfirm: '要从此浏览器移除“{host}”吗？',
    pairedAt: '配对于 {date}',
    footer: '浏览器与 Orca 之间端到端加密，OpenChamber Relay 只转发密文。',
    connecting: '正在连接 {host}…',
    retrying: '无法连接 {host}：{error}',
    connected: '已连接 · {host}',
    connectedRtt: '{host} · {ms} ms',
    rejected: '此设备已不再与 {host} 配对。',
    loadingHost: '正在从 {host} 加载 Orca Web…',
    retry: '重试',
    leave: '离开',
    switchHost: '切换',
    addOrScan: '添加 / 扫描二维码…',
    currentTag: '当前',
    noWorker: 'Service Worker 不可用，请通过 HTTPS 打开（避免无痕模式）。',
    expired: '分享码已过期，请在 Orca 中重新生成。',
    linkUsed: '这个配对链接已被使用、已过期或已作废。每个链接只能配对一台设备，请在 Orca 中重新生成。'
  }
}

const LANG = /^zh\b/i.test(navigator.language ?? '') ? 'zh' : 'en'
const STORAGE_IDENTITY_KEY = 'orca-relay:device-identity:v1'
const STORAGE_HOSTS_KEY = 'orca-relay:hosts:v1'
const STORAGE_LAST_HOST_KEY = 'orca-relay:last-host:v1'
/** Where Orca Web keeps the credential it gets from a pairing link (one per origin). */
const ORCA_WEB_ENV_KEY = 'orca.web.runtimeEnvironment.v1'
const APP_SCOPE = new URL('./app/', location.href)
const HOST_COLORS = ['#2f6fe4', '#1f9d55', '#d97706', '#9333ea', '#e11d48', '#0891b2']

const $ = (id) => document.getElementById(id)

function t(key, vars = {}) {
  const tpl = TEXT[LANG][key] ?? TEXT.en[key] ?? key
  return tpl.replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? ''))
}

function applyStaticText() {
  document.documentElement.lang = LANG === 'zh' ? 'zh-CN' : 'en'
  for (const el of document.querySelectorAll('[data-text]')) {
    el.textContent = t(el.dataset.text)
  }
  for (const el of document.querySelectorAll('[data-placeholder]')) {
    el.placeholder = t(el.dataset.placeholder)
  }
}

function showError(el, msg) {
  el.hidden = !msg
  el.textContent = msg || ''
}

function hostColor(serverId) {
  let hash = 0
  for (let i = 0; i < serverId.length; i += 1) {
    hash = (hash * 31 + serverId.charCodeAt(i)) >>> 0
  }
  return HOST_COLORS[hash % HOST_COLORS.length]
}

function relayHostName(url) {
  try {
    return new URL(url).host
  } catch {
    return String(url ?? '')
  }
}

function defaultDeviceName() {
  const ua = navigator.userAgent || ''
  if (/iPhone/i.test(ua)) return 'iPhone'
  if (/iPad/i.test(ua)) return 'iPad'
  if (/Android/i.test(ua)) return 'Android'
  if (/Macintosh/i.test(ua)) return 'Mac Browser'
  return 'Orca Web'
}

// ---------------------------------------------------------------------------
// State & Persistence
// ---------------------------------------------------------------------------

let swClientId = null
let deviceIdentity = null
let savedHosts = []
let activeHost = null
let activeTunnel = null
let reconnectTimer = null
let reconnectAttempt = 0
let chipCollapseTimer = null
let chipHovered = false
let pendingPairOffer = null
let scanning = null
let jsQRLoading = null
const activeBridgeSockets = new Set()

async function loadOrCreateDeviceIdentity() {
  try {
    const raw = localStorage.getItem(STORAGE_IDENTITY_KEY)
    if (raw) return await importIdentity(JSON.parse(raw))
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

/**
 * After Orca Web pairs with a one-time link it stores its own credential under ORCA_WEB_ENV_KEY.
 * Copy it into this host's record so it can be restored when switching between hosts, and drop
 * the used link.
 */
async function captureOrcaWebEnv(serverId) {
  const deadline = Date.now() + 90_000
  while (Date.now() < deadline && activeHost?.serverId === serverId) {
    const env = localStorage.getItem(ORCA_WEB_ENV_KEY)
    if (env) {
      const host = savedHosts.find((h) => h.serverId === serverId)
      if (host) {
        host.orcaWebEnv = env
        host.orcaPairingCode = null
        persistSavedHosts()
      }
      return
    }
    await new Promise((r) => setTimeout(r, 500))
  }
}

function decodeShareCode(input) {
  const trimmed = String(input ?? '').trim()
  if (!trimmed) throw new Error(t('invalidCode'))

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
    if (!code) throw new Error(t('invalidCode'))
    jsonText = base64UrlToText(code)
  } else if (trimmed.startsWith('pair=') || trimmed.startsWith('code=')) {
    const params = new URLSearchParams(trimmed)
    const code = params.get('pair') || params.get('code')
    if (!code) throw new Error(t('invalidCode'))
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
    throw new Error(t('invalidCode'))
  }
  if (Date.now() > expiresAt) {
    throw new Error(t('expired'))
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

function isShareCode(text) {
  try {
    decodeShareCode(text)
    return true
  } catch {
    return false
  }
}

function rewriteOrcaOfferForTunnel(orcaPairingCode) {
  let raw = orcaPairingCode.trim()
  if (raw.toLowerCase().startsWith('orca://')) {
    const url = new URL(raw)
    raw = url.searchParams.get('code') || url.hash.slice(1)
  }
  const offer = JSON.parse(base64UrlToText(raw))
  offer.endpoint = 'wss://orca-relay.local'
  delete offer.relay
  return `orca://pair?code=${textToBase64Url(JSON.stringify(offer))}`
}

// ---------------------------------------------------------------------------
// Service Worker & WebSocket Bridge
// ---------------------------------------------------------------------------

async function ensureWorker() {
  if (!('serviceWorker' in navigator)) throw new Error(t('noWorker'))
  // Drop registrations left by older builds (e.g. scope `<launcher>/`), which would shadow ours.
  for (const reg of await navigator.serviceWorker.getRegistrations()) {
    if (reg.scope !== APP_SCOPE.href && APP_SCOPE.href.startsWith(reg.scope)) await reg.unregister()
  }
  const registration = await navigator.serviceWorker.register('./sw.js', {
    scope: APP_SCOPE.pathname
  })
  const worker =
    registration.active ??
    (await new Promise((resolve, reject) => {
      const candidate = registration.installing ?? registration.waiting
      if (!candidate) {
        reject(new Error(t('noWorker')))
        return
      }
      candidate.addEventListener('statechange', () => {
        if (candidate.state === 'activated') resolve(candidate)
      })
    }))

  if (!swClientId) {
    const nonce = crypto.randomUUID()
    swClientId = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(t('noWorker'))), 6000)
      const onMsg = (ev) => {
        if (ev.data?.type !== 'orca-relay:whoami' || ev.data.nonce !== nonce) return
        clearTimeout(timer)
        navigator.serviceWorker.removeEventListener('message', onMsg)
        resolve(ev.data.id)
      }
      navigator.serviceWorker.addEventListener('message', onMsg)
      worker.postMessage({ type: 'orca-relay:whoami', nonce })
    })
  }
  return swClientId
}

function injectWsShimIntoHtml(html) {
  const tag = `<script src="./__orca_relay_ws_shim.js${RELEASE}"></script>`
  if (/<head(\s[^>]*)?>/i.test(html)) {
    return html.replace(/<head(\s[^>]*)?>/i, (m) => `${m}\n${tag}`)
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
      { method: req.method, path: req.path, headers: req.headers, body: req.body },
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

  muxWs.onopen = () => port.postMessage({ type: 'open' })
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
// QR Scanner (native BarcodeDetector with jsQR fallback for Safari/iOS)
// ---------------------------------------------------------------------------

function loadJsQR() {
  jsQRLoading ??= new Promise((resolve, reject) => {
    const script = document.createElement('script')
    script.src = new URL(`./vendor/jsQR.js${RELEASE}`, import.meta.url).href
    script.onload = () =>
      typeof window.jsQR === 'function' ? resolve(window.jsQR) : reject(new Error(t('noCamera')))
    script.onerror = () => {
      jsQRLoading = null
      reject(new Error(t('noCamera')))
    }
    document.head.append(script)
  })
  return jsQRLoading
}

async function createQrReader() {
  try {
    if ((await window.BarcodeDetector?.getSupportedFormats())?.includes('qr_code')) {
      const detector = new window.BarcodeDetector({ formats: ['qr_code'] })
      return async (video) => (await detector.detect(video))[0]?.rawValue
    }
  } catch {
    // fall back to jsQR
  }
  const decode = await loadJsQR()
  const canvas = document.createElement('canvas')
  const ctx = canvas.getContext('2d', { willReadFrequently: true })
  return async (video) => {
    const scale = Math.min(1, 640 / Math.max(video.videoWidth, video.videoHeight))
    canvas.width = Math.round(video.videoWidth * scale)
    canvas.height = Math.round(video.videoHeight * scale)
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height)
    const image = ctx.getImageData(0, 0, canvas.width, canvas.height)
    return decode(image.data, image.width, image.height, { inversionAttempts: 'attemptBoth' })?.data
  }
}

function stopScan() {
  const s = scanning
  scanning = null
  if (!s) return
  for (const track of s.stream.getTracks()) track.stop()
  $('scan-video').srcObject = null
  $('scanner').hidden = true
  $('scan').hidden = !navigator.mediaDevices?.getUserMedia
}

async function startScan() {
  const errEl = $('add-error')
  showError(errEl, '')
  stopScan()
  let stream
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: 'environment' },
      audio: false
    })
  } catch (failure) {
    showError(
      errEl,
      failure?.name === 'NotAllowedError' || failure?.name === 'SecurityError'
        ? t('cameraDenied')
        : t('noCamera')
    )
    return
  }

  const session = { stream }
  scanning = session
  const video = $('scan-video')
  video.srcObject = stream
  $('scan').hidden = true
  $('scanner').hidden = false

  try {
    await video.play()
    const read = await createQrReader()
    while (scanning === session) {
      const text = video.readyState >= 2 && video.videoWidth > 0 ? await read(video) : undefined
      if (scanning !== session) return
      if (text && isShareCode(text)) {
        stopScan()
        presentPairingOffer(text, errEl)
        return
      }
      if (text) showError(errEl, t('notPairingQr'))
      await new Promise((r) => setTimeout(r, 200))
    }
  } catch (failure) {
    if (scanning !== session) return
    stopScan()
    showError(errEl, failure?.message ?? String(failure))
  }
}

// ---------------------------------------------------------------------------
// Home & Session UI + Host Switcher
// ---------------------------------------------------------------------------

function showHome() {
  $('session').hidden = true
  $('home').hidden = false
  closeSwitcher()
  renderHostList()
}

function showSession() {
  stopScan()
  $('home').hidden = true
  $('session').hidden = false
}

function cancelChipCollapse() {
  if (chipCollapseTimer) {
    clearTimeout(chipCollapseTimer)
    chipCollapseTimer = null
  }
}

function scheduleChipCollapse(delayMs) {
  cancelChipCollapse()
  if (delayMs <= 0) return
  chipCollapseTimer = setTimeout(() => {
    chipCollapseTimer = null
    const chip = $('chip')
    if (
      activeTunnel?.isOpen &&
      $('switcher-backdrop').hidden &&
      !chipHovered &&
      !chip.matches(':focus-within')
    ) {
      chip.setAttribute('data-collapsed', '')
    }
  }, delayMs)
}

function setChip({ state, text, retry = false, collapseAfterMs = 0 }) {
  const chip = $('chip')
  cancelChipCollapse()
  chip.dataset.state = state
  chip.removeAttribute('data-collapsed')
  chip.querySelector('.text').textContent = text
  $('chip-retry').hidden = !retry
  scheduleChipCollapse(collapseAfterMs)
}

function renderHostList() {
  const container = $('hosts')
  const empty = $('empty')
  container.innerHTML = ''
  empty.hidden = savedHosts.length > 0

  for (const host of savedHosts) {
    const row = document.createElement('div')
    row.className = 'host-row'

    const openBtn = document.createElement('button')
    openBtn.type = 'button'
    openBtn.className = 'host-open'
    openBtn.setAttribute('aria-label', `${t('open')} ${host.name}`)
    openBtn.onclick = () => void openHost(host, null)

    const dot = document.createElement('span')
    dot.className = 'host-dot'
    dot.style.background = hostColor(host.serverId)

    const meta = document.createElement('div')
    meta.className = 'grow'
    const name = document.createElement('div')
    name.className = 'name'
    name.textContent = host.name
    const sub = document.createElement('div')
    sub.className = 'sub'
    const dateStr = host.pairedAt ? new Date(host.pairedAt).toLocaleDateString() : ''
    sub.textContent = `${relayHostName(host.relayUrl)}${dateStr ? ` · ${t('pairedAt', { date: dateStr })}` : ''}`
    meta.append(name, sub)

    const chev = document.createElement('span')
    chev.className = 'chev'
    chev.textContent = '›'
    openBtn.append(dot, meta, chev)

    const delBtn = document.createElement('button')
    delBtn.type = 'button'
    delBtn.className = 'text-btn danger'
    delBtn.textContent = t('forget')
    delBtn.onclick = () => {
      if (!confirm(t('forgetConfirm', { host: host.name }))) return
      savedHosts = savedHosts.filter((h) => h.serverId !== host.serverId)
      persistSavedHosts()
      renderHostList()
    }

    row.append(openBtn, delBtn)
    container.append(row)
  }
}

function openSwitcher() {
  const list = $('switcher-list')
  list.innerHTML = ''
  for (const host of savedHosts) {
    const btn = document.createElement('button')
    btn.type = 'button'
    const isCurrent = activeHost?.serverId === host.serverId
    btn.className = `sheet-item${isCurrent ? ' current' : ''}`

    const dot = document.createElement('span')
    dot.className = 'host-dot'
    dot.style.background = hostColor(host.serverId)

    const label = document.createElement('div')
    label.className = 'grow'
    const n = document.createElement('div')
    n.className = 'name'
    n.textContent = host.name
    const s = document.createElement('div')
    s.className = 'sub'
    s.textContent = relayHostName(host.relayUrl)
    label.append(n, s)

    btn.append(dot, label)
    if (isCurrent) {
      const tag = document.createElement('span')
      tag.className = 'sheet-meta'
      tag.textContent =
        activeTunnel?.lastRttMs != null
          ? `${activeTunnel.lastRttMs} ms`
          : t('currentTag')
      btn.append(tag)
    }

    btn.onclick = () => {
      closeSwitcher()
      if (!isCurrent) {
        void openHost(host, null)
      }
    }
    list.append(btn)
  }
  $('switcher-backdrop').hidden = false
  cancelChipCollapse()
  $('chip').removeAttribute('data-collapsed')
}

function closeSwitcher() {
  $('switcher-backdrop').hidden = true
  if ($('chip').dataset.state === 'connected') {
    scheduleChipCollapse(800)
  }
}

function presentPairingOffer(input, errorEl) {
  showError(errorEl, '')
  try {
    const offer = decodeShareCode(input)
    pendingPairOffer = offer
    const timeStr = new Date(offer.expiresAt).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit'
    })
    $('pair-intro').textContent = t('pairIntro', {
      host: offer.hostName,
      relay: relayHostName(offer.relayUrl),
      time: timeStr
    })
    if (!$('device-name').value) {
      $('device-name').value = defaultDeviceName()
    }
    showError($('pair-error'), '')
    $('pair-card').hidden = false
    $('pair-card').scrollIntoView({ behavior: 'smooth', block: 'nearest' })
  } catch (err) {
    showError(errorEl, err instanceof Error ? err.message : t('invalidCode'))
  }
}

function clearPendingPair() {
  pendingPairOffer = null
  $('pair-card').hidden = true
  showError($('pair-error'), '')
  if (location.hash) {
    history.replaceState(null, document.title, location.pathname + location.search)
  }
}

function closeSession() {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer)
    reconnectTimer = null
  }
  cancelChipCollapse()
  chipHovered = false
  for (const ws of [...activeBridgeSockets]) {
    ws.close(1001, 'Leaving')
  }
  activeBridgeSockets.clear()
  if (activeTunnel) {
    const t = activeTunnel
    activeTunnel = null
    t.close(1000, 'Left session')
  }
  activeHost = null
  const frame = $('app-frame')
  frame.onload = null
  frame.setAttribute('data-pending', '')
  frame.src = 'about:blank'
  $('veil').hidden = false
  $('veil').textContent = ''
}

async function openHost(host, pairingSecret, customDeviceName = null) {
  closeSession()
  showError($('home-error'), '')
  activeHost = host
  reconnectAttempt = 0
  showSession()

  try {
    await ensureWorker()
  } catch (err) {
    closeSession()
    showHome()
    showError($('home-error'), err instanceof Error ? err.message : String(err))
    return
  }

  const deviceName = customDeviceName || defaultDeviceName()

  const connect = async (secret) => {
    if (activeHost?.serverId !== host.serverId) return
    setChip({ state: 'connecting', text: t('connecting', { host: host.name }) })
    $('veil').textContent = t('connecting', { host: host.name })

    try {
      const tunnel = await connectClientTunnel({
        relayUrl: host.relayUrl,
        serverId: host.serverId,
        deviceIdentity,
        deviceName,
        pairingSecret: secret,
        // Orca Web needs a one-time Orca pairing offer only until it has saved its own credential.
        requestOrcaOffer: Boolean(secret) || !savedHosts.find((h) => h.serverId === host.serverId)?.orcaWebEnv,
        onClose: (code, reason) => {
          if (activeTunnel !== tunnel) return
          activeTunnel = null
          if (activeHost?.serverId !== host.serverId) return
          setChip({
            state: 'failed',
            text: t('retrying', { host: host.name, error: reason || String(code) }),
            retry: true
          })
          const delay = Math.min(15_000, 1000 * Math.pow(2, reconnectAttempt++))
          reconnectTimer = setTimeout(() => {
            if (activeHost?.serverId === host.serverId) void connect(null)
          }, delay)
        }
      })

      if (activeHost?.serverId !== host.serverId) {
        tunnel.close(1000, 'Superseded')
        return
      }

      activeTunnel = tunnel
      reconnectAttempt = 0
      localStorage.setItem(STORAGE_LAST_HOST_KEY, host.serverId)

      const existingIdx = savedHosts.findIndex((h) => h.serverId === host.serverId)
      const previous = existingIdx >= 0 ? savedHosts[existingIdx] : null
      const freshPairing = Boolean(secret)
      const updated = {
        serverId: host.serverId,
        relayUrl: host.relayUrl,
        name: tunnel.meta.hostName || host.name,
        orcaPairingCode: tunnel.meta.orcaPairingCode || host.orcaPairingCode || null,
        // Orca Web's own saved credential for this host; a new pairing replaces it.
        orcaWebEnv: freshPairing ? null : previous?.orcaWebEnv ?? null,
        pairedAt: previous?.pairedAt ?? Date.now()
      }
      if (existingIdx >= 0) savedHosts[existingIdx] = updated
      else savedHosts.unshift(updated)
      persistSavedHosts()
      activeHost = updated

      const rtt = await tunnel.ping().catch(() => null)
      const frame = $('app-frame')
      const baseSrc = `./app/${encodeURIComponent(swClientId)}/web-index.html`
      // Hand Orca Web the one-time pairing link only until it has saved its own credential;
      // replaying a used link makes Orca refuse this browser.
      let pairingHash = ''
      if (updated.orcaWebEnv) {
        localStorage.setItem(ORCA_WEB_ENV_KEY, updated.orcaWebEnv)
      } else {
        localStorage.removeItem(ORCA_WEB_ENV_KEY)
        if (updated.orcaPairingCode) {
          pairingHash = `#pairing=${encodeURIComponent(rewriteOrcaOfferForTunnel(updated.orcaPairingCode))}`
          void captureOrcaWebEnv(updated.serverId)
        }
      }

      if (!frame.src || frame.src === 'about:blank') {
        $('veil').textContent = t('loadingHost', { host: updated.name })
        setChip({ state: 'connecting', text: t('loadingHost', { host: updated.name }) })
        frame.onload = () => {
          frame.removeAttribute('data-pending')
          $('veil').hidden = true
          setChip({
            state: 'connected',
            text:
              rtt != null
                ? t('connectedRtt', { host: updated.name, ms: rtt })
                : t('connected', { host: updated.name }),
            collapseAfterMs: 2200
          })
        }
        frame.src = `${baseSrc}${pairingHash}`
      } else {
        setChip({
          state: 'connected',
          text:
            rtt != null
              ? t('connectedRtt', { host: updated.name, ms: rtt })
              : t('connected', { host: updated.name }),
          collapseAfterMs: 2000
        })
      }
    } catch (err) {
      if (activeHost?.serverId !== host.serverId) return
      const code = err?.code || ''
      const message = err instanceof Error ? err.message : String(err)
      if (FATAL_CODES.has(code)) {
        closeSession()
        showHome()
        showError(
          $('home-error'),
          code === 'unknown-device'
            ? t('rejected', { host: host.name })
            : code === 'pairing-invalid'
              ? t('linkUsed')
              : message
        )
        return
      }
      setChip({
        state: 'failed',
        text: t('retrying', { host: host.name, error: message }),
        retry: true
      })
      const delay = Math.min(15_000, 1000 * Math.pow(2, reconnectAttempt++))
      reconnectTimer = setTimeout(() => {
        if (activeHost?.serverId === host.serverId) void connect(secret)
      }, delay)
    }
  }

  await connect(pairingSecret)
}

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------

async function main() {
  applyStaticText()

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.addEventListener('message', (event) => {
      if (event.data?.type === 'orca-relay:fetch') {
        void handleSwFetch(event.data, event.ports[0])
      }
    })
  }

  try {
    deviceIdentity = await loadOrCreateDeviceIdentity()
    savedHosts = loadSavedHosts()
  } catch (err) {
    showHome()
    showError($('home-error'), err instanceof Error ? err.message : String(err))
    return
  }

  // Show camera scan button when getUserMedia is available.
  $('scan').hidden = !navigator.mediaDevices?.getUserMedia
  $('scan').addEventListener('click', () => void startScan())
  $('scan-cancel').addEventListener('click', stopScan)

  $('add-form').addEventListener('submit', (e) => {
    e.preventDefault()
    const value = $('pair-input').value.trim()
    if (!value) return
    presentPairingOffer(value, $('add-error'))
    if (pendingPairOffer) $('pair-input').value = ''
  })

  $('pair-cancel').addEventListener('click', clearPendingPair)
  $('pair-confirm').addEventListener('click', async () => {
    if (!pendingPairOffer) return
    const offer = pendingPairOffer
    const name = $('device-name').value.trim() || defaultDeviceName()
    clearPendingPair()
    await openHost(
      {
        serverId: offer.serverId,
        relayUrl: offer.relayUrl,
        name: offer.hostName,
        orcaPairingCode: offer.orcaPairingCode
      },
      offer.pairingSecret,
      name
    )
  })

  $('chip-switch').addEventListener('click', (e) => {
    e.stopPropagation()
    openSwitcher()
  })
  $('chip-retry').addEventListener('click', (e) => {
    e.stopPropagation()
    if (activeHost) void openHost(activeHost, null)
  })
  $('chip-leave').addEventListener('click', (e) => {
    e.stopPropagation()
    localStorage.removeItem(STORAGE_LAST_HOST_KEY)
    closeSession()
    showHome()
  })
  const chip = $('chip')
  chip.addEventListener('pointerenter', (e) => {
    if (e.pointerType === 'touch') return
    chipHovered = true
    cancelChipCollapse()
    chip.removeAttribute('data-collapsed')
  })
  chip.addEventListener('pointerleave', (e) => {
    if (e.pointerType === 'touch') return
    chipHovered = false
    if (chip.dataset.state === 'connected') {
      scheduleChipCollapse(400)
    }
  })
  chip.addEventListener('focusin', () => {
    cancelChipCollapse()
    chip.removeAttribute('data-collapsed')
  })
  chip.addEventListener('focusout', (e) => {
    if (!chip.contains(e.relatedTarget) && chip.dataset.state === 'connected') {
      scheduleChipCollapse(400)
    }
  })
  chip.addEventListener('click', (e) => {
    if (e.target.closest('button')) return
    if (chip.hasAttribute('data-collapsed')) {
      chip.removeAttribute('data-collapsed')
      scheduleChipCollapse(4000)
    } else {
      openSwitcher()
    }
  })

  $('switcher-backdrop').addEventListener('click', (e) => {
    if (e.target === $('switcher-backdrop')) closeSwitcher()
  })
  $('switcher-scan').addEventListener('click', () => {
    closeSwitcher()
    closeSession()
    showHome()
    if (navigator.mediaDevices?.getUserMedia) void startScan()
  })
  $('switcher-leave').addEventListener('click', () => {
    localStorage.removeItem(STORAGE_LAST_HOST_KEY)
    closeSwitcher()
    closeSession()
    showHome()
  })

  window.addEventListener('hashchange', () => {
    const raw = location.hash.slice(1)
    if (!raw || !isShareCode(location.href)) return
    stopScan()
    closeSession()
    showHome()
    presentPairingOffer(location.href, $('home-error'))
  })

  // Handle incoming #pair=... link, else auto-open last paired host if available.
  if (location.hash && location.hash.length > 2) {
    showHome()
    presentPairingOffer(location.href, $('home-error'))
    return
  }

  const lastId = localStorage.getItem(STORAGE_LAST_HOST_KEY)
  const lastHost = lastId ? savedHosts.find((h) => h.serverId === lastId) : null
  if (lastHost) {
    await openHost(lastHost, null)
  } else {
    showHome()
  }
}

void main()
