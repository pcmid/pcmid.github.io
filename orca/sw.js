/*
 * Orca Remote Relay launcher Service Worker.
 *
 * The launcher embeds remote Orca Web inside an iframe at `app/<launcher-client-id>/web-index.html`.
 * This Service Worker intercepts all same-origin HTTP requests from that iframe and hands them to
 * the launcher window over a MessageChannel, which forwards them through the E2EE OpenChamber
 * relay tunnel to the remote host's local Orca HTTP server.
 */
'use strict'

const NULL_BODY = new Set([101, 103, 204, 205, 304])
const OFFLINE_HTML =
  '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Orca Remote</title><body style="font:15px system-ui;padding:24px;background:#0f1115;color:#e5e7eb">The Remote Relay launcher window is closed. Reopen the launcher to reconnect.</body>'

self.addEventListener('install', (event) => {
  event.waitUntil(self.skipWaiting())
})

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim())
})

self.addEventListener('message', (event) => {
  const data = event.data
  if (data && data.type === 'orca-relay:whoami' && event.source) {
    event.source.postMessage({
      type: 'orca-relay:whoami',
      nonce: data.nonce,
      id: event.source.id
    })
  }
})

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url)
  if (url.origin !== self.location.origin) return

  const scopePath = new URL(self.registration.scope).pathname
  const appPrefix = scopePath.endsWith('/') ? `${scopePath}app/` : `${scopePath}/app/`

  if (url.pathname.startsWith(appPrefix)) {
    event.respondWith(routeScoped(event, url, appPrefix))
    return
  }

  // Also intercept root-relative asset requests initiated by an embedded iframe (e.g. /assets/...).
  if (event.clientId) {
    event.respondWith(routeFromClient(event, url, appPrefix))
  }
})

function splitToken(pathname, appPrefix) {
  const rest = pathname.slice(appPrefix.length)
  const slash = rest.indexOf('/')
  if (slash <= 0) return null
  return {
    token: rest.slice(0, slash),
    remotePath: rest.slice(slash) || '/'
  }
}

async function routeScoped(event, url, appPrefix) {
  const parts = splitToken(url.pathname, appPrefix)
  if (!parts) return new Response('Not found', { status: 404 })
  // Serve the injected WebSocket shim directly from the launcher origin.
  if (parts.remotePath === '/__orca_relay_ws_shim.js') {
    const scopeUrl = new URL('ws-shim.js', self.registration.scope)
    return fetch(scopeUrl)
  }
  const launcher = await findLauncher(parts.token)
  if (!launcher) {
    return new Response(OFFLINE_HTML, {
      status: 503,
      headers: { 'content-type': 'text/html; charset=utf-8' }
    })
  }
  return forward(event.request, launcher, parts.token, parts.remotePath + url.search)
}

async function routeFromClient(event, url, appPrefix) {
  const client = await self.clients.get(event.clientId)
  if (!client) return fetch(event.request)
  const clientUrl = new URL(client.url)
  if (!clientUrl.pathname.startsWith(appPrefix)) {
    return fetch(event.request)
  }
  const parts = splitToken(clientUrl.pathname, appPrefix)
  if (!parts) return fetch(event.request)
  const launcher = await findLauncher(parts.token)
  if (!launcher) {
    return new Response(OFFLINE_HTML, {
      status: 503,
      headers: { 'content-type': 'text/html; charset=utf-8' }
    })
  }
  return forward(event.request, launcher, parts.token, url.pathname + url.search)
}

async function findLauncher(token) {
  const direct = await self.clients.get(token)
  if (direct) return direct
  const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true })
  return windows.find((c) => c.id === token)
}

async function forward(request, launcher, token, path) {
  const body =
    request.method === 'GET' || request.method === 'HEAD' ? null : await request.arrayBuffer()
  const channel = new MessageChannel()

  return new Promise((resolve) => {
    let controller = null
    let answered = false

    channel.port1.onmessage = (event) => {
      const msg = event.data
      if (!msg || typeof msg !== 'object') return

      if (msg.type === 'head') {
        answered = true
        const stream =
          request.method === 'HEAD' || NULL_BODY.has(msg.status)
            ? null
            : new ReadableStream({
                start(ctrl) {
                  controller = ctrl
                },
                cancel() {
                  channel.port1.postMessage({ type: 'cancel' })
                }
              })
        try {
          resolve(
            new Response(stream, {
              status: msg.status,
              statusText: msg.statusText || '',
              headers: msg.headers || []
            })
          )
        } catch (err) {
          resolve(new Response(`Orca Remote: ${err.message}`, { status: 502 }))
          channel.port1.postMessage({ type: 'cancel' })
        }
        return
      }

      if (msg.type === 'chunk') {
        if (controller) controller.enqueue(new Uint8Array(msg.data))
        return
      }

      if (msg.type === 'end') {
        if (controller) {
          try {
            controller.close()
          } catch {
            // ignore
          }
        }
        channel.port1.close()
        return
      }

      if (msg.type === 'error') {
        if (!answered) {
          answered = true
          resolve(
            new Response(`Orca Remote: ${msg.message || 'Gateway error'}`, {
              status: msg.status || 502,
              headers: { 'content-type': 'text/plain; charset=utf-8' }
            })
          )
        } else if (controller) {
          try {
            controller.error(new Error(msg.message || 'Stream error'))
          } catch {
            // ignore
          }
        }
        channel.port1.close()
      }
    }

    const headers = []
    request.headers.forEach((value, key) => headers.push([key, value]))

    launcher.postMessage(
      {
        type: 'orca-relay:fetch',
        token,
        method: request.method,
        path,
        headers,
        body
      },
      body ? [channel.port2, body] : [channel.port2]
    )
  })
}
