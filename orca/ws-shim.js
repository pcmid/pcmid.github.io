/*
 * WebSocket shim injected into remote Orca Web HTML by the launcher before Orca's module scripts run.
 * Intercepts `new WebSocket(...)` and routes it through the parent launcher's E2EE multiplexed
 * OpenChamber relay tunnel via a dedicated MessageChannel per socket.
 */
;(() => {
  if (window.__ORCA_RELAY_WS_SHIM__) return
  window.__ORCA_RELAY_WS_SHIM__ = true

  const NativeWebSocket = window.WebSocket

  class TunnelWebSocket extends EventTarget {
    static CONNECTING = 0
    static OPEN = 1
    static CLOSING = 2
    static CLOSED = 3

    constructor(url, protocols) {
      super()
      this.CONNECTING = 0
      this.OPEN = 1
      this.CLOSING = 2
      this.CLOSED = 3

      const parsedUrl = new URL(String(url), window.location.href)
      this.url = parsedUrl.toString()
      this.protocol = Array.isArray(protocols) ? String(protocols[0] ?? '') : String(protocols ?? '')
      this.extensions = ''
      this.bufferedAmount = 0
      this.binaryType = 'blob'
      this.readyState = TunnelWebSocket.CONNECTING

      this.onopen = null
      this.onmessage = null
      this.onclose = null
      this.onerror = null

      const channel = new MessageChannel()
      this._port = channel.port1
      this._port.onmessage = (event) => this._handlePortMessage(event.data)

      const path = `${parsedUrl.pathname || '/'}${parsedUrl.search || ''}`
      try {
        window.parent.postMessage(
          { type: 'orca-relay:ws-open', url: this.url, path },
          window.location.origin,
          [channel.port2]
        )
      } catch (err) {
        queueMicrotask(() => {
          this._emitError(err)
          this._finishClose(1006, 'Launcher bridge unavailable')
        })
      }
    }

    send(data) {
      if (this.readyState === TunnelWebSocket.CONNECTING) {
        throw new DOMException('Failed to execute "send" on "WebSocket": Still in CONNECTING state.', 'InvalidStateError')
      }
      if (this.readyState !== TunnelWebSocket.OPEN) return

      if (typeof data === 'string') {
        this._port.postMessage({ type: 'send', isBinary: false, data })
        return
      }
      if (data instanceof ArrayBuffer) {
        const copy = data.slice(0)
        this._port.postMessage({ type: 'send', isBinary: true, data: copy }, [copy])
        return
      }
      if (ArrayBuffer.isView(data)) {
        const copy = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)
        this._port.postMessage({ type: 'send', isBinary: true, data: copy }, [copy])
        return
      }
      if (typeof Blob !== 'undefined' && data instanceof Blob) {
        void data.arrayBuffer().then((buf) => {
          if (this.readyState !== TunnelWebSocket.OPEN) return
          this._port.postMessage({ type: 'send', isBinary: true, data: buf }, [buf])
        })
      }
    }

    close(code = 1000, reason = '') {
      if (this.readyState >= TunnelWebSocket.CLOSING) return
      this.readyState = TunnelWebSocket.CLOSING
      try {
        this._port.postMessage({ type: 'close', code, reason: String(reason ?? '') })
      } catch {
        // ignore
      }
      this._finishClose(code, String(reason ?? ''))
    }

    _handlePortMessage(msg) {
      if (!msg || typeof msg !== 'object') return

      if (msg.type === 'open') {
        if (this.readyState !== TunnelWebSocket.CONNECTING) return
        this.readyState = TunnelWebSocket.OPEN
        const ev = new Event('open')
        this.onopen?.(ev)
        this.dispatchEvent(ev)
        return
      }

      if (msg.type === 'message') {
        if (this.readyState !== TunnelWebSocket.OPEN) return
        let payload = msg.data
        if (msg.isBinary) {
          const buf =
            payload instanceof ArrayBuffer
              ? payload
              : ArrayBuffer.isView(payload)
                ? payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength)
                : new ArrayBuffer(0)
          payload = this.binaryType === 'arraybuffer' ? buf : new Blob([buf])
        }
        const ev = new MessageEvent('message', { data: payload, origin: this.url })
        this.onmessage?.(ev)
        this.dispatchEvent(ev)
        return
      }

      if (msg.type === 'error') {
        this._emitError(new Error(msg.message || 'Tunnel WebSocket error'))
        return
      }

      if (msg.type === 'close') {
        this._finishClose(typeof msg.code === 'number' ? msg.code : 1006, String(msg.reason ?? ''))
      }
    }

    _emitError(_err) {
      const ev = new Event('error')
      this.onerror?.(ev)
      this.dispatchEvent(ev)
    }

    _finishClose(code, reason) {
      if (this.readyState === TunnelWebSocket.CLOSED) return
      this.readyState = TunnelWebSocket.CLOSED
      try {
        this._port.close()
      } catch {
        // ignore
      }
      const ev = new CloseEvent('close', {
        code,
        reason,
        wasClean: code === 1000 || code === 1001
      })
      this.onclose?.(ev)
      this.dispatchEvent(ev)
    }
  }

  // Expose native WebSocket for debugging if ever needed, override global WebSocket for Orca Web.
  window.__ORCA_NATIVE_WEBSOCKET__ = NativeWebSocket
  window.WebSocket = TunnelWebSocket
})()
