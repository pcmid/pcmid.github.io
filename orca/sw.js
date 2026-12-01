/*
 * Orca Remote Relay launcher Service Worker.
 *
 * Registered with scope `./app/` (e.g. `/orca/app/`). The launcher embeds remote Orca Web in an
 * iframe at `app/<launcher-client-id>/web-index.html`. Every same-origin request inside that
 * iframe is handed to the launcher window over a MessageChannel and carried over the E2EE
 * OpenChamber relay tunnel.
 */
'use strict'

const NULL_BODY = new Set([101, 103, 204, 205, 304])
const OFFLINE_HTML =
  '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Orca Remote</title><body style="font:15px system-ui;padding:24px">The Orca Remote launcher that opened this page is closed. Reopen the launcher to reconnect.</body>'

self.addEventListener('install', (event) => {
  event.waitUntil(self.skipWaiting())
})

// Only the `<launcher>/app/` registration is valid. Older builds registered at `<launcher>/`;
// such a registration must never answer the launcher's own files, and removes itself.
const IS_APP_SCOPE = new URL(self.registration.scope).pathname.endsWith('/app/')

self.addEventListener('activate', (event) => {
  event.waitUntil(IS_APP_SCOPE ? self.clients.claim() : self.registration.unregister())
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
  if (url.origin !== self.location.origin || !IS_APP_SCOPE) return
  event.respondWith(route(event, url))
})

function splitToken(pathname, scopePath) {
  const rest = pathname.slice(scopePath.length)
  const slash = rest.indexOf('/')
  if (slash <= 0) return null
  return {
    token: rest.slice(0, slash),
    remotePath: rest.slice(slash) || '/'
  }
}

async function route(event, url) {
  const scopePath = new URL(self.registration.scope).pathname
  let token
  let remotePath

  if (url.pathname.startsWith(scopePath)) {
    const parts = splitToken(url.pathname, scopePath)
    if (!parts) return new Response('Not found', { status: 404 })
    if (parts.remotePath === '/__orca_relay_ws_shim.js') {
      return fetch(new URL('../ws-shim.js', self.registration.scope))
    }
    token = parts.token
    remotePath = parts.remotePath + url.search
  } else {
    const client = event.clientId ? await self.clients.get(event.clientId) : undefined
    const parts = client ? splitToken(new URL(client.url).pathname, scopePath) : null
    if (!parts) return fetch(event.request)
    token = parts.token
    remotePath = url.pathname + url.search
  }

  const launcher = await findLauncher(token)
  if (!launcher) {
    return new Response(OFFLINE_HTML, {
      status: 503,
      headers: { 'content-type': 'text/html; charset=utf-8' }
    })
  }
  return forward(event.request, launcher, token, remotePath)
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
