import { Readable } from 'node:stream';

/**
 * In-process HTTP fetch adapter that executes requests directly against a Node HTTP
 * request handler without opening TCP sockets. Preserves full HTTP method, URL,
 * headers, request body streams, status codes, and response headers.
 */
export function createInProcessFetch(handler, defaultOrigin = 'http://127.0.0.1:4310') {
  return async function inProcessFetch(urlInput, init = {}) {
    const parsed = new URL(urlInput, defaultOrigin);
    const method = (init.method || 'GET').toUpperCase();
    const rawHeaders = {};
    if (init.headers) {
      const entries =
        init.headers instanceof Headers
          ? init.headers.entries()
          : Object.entries(init.headers);
      for (const [k, v] of entries) {
        if (v !== undefined && v !== null) {
          rawHeaders[k.toLowerCase()] = String(v);
        }
      }
    }
    if (!rawHeaders.host) {
      rawHeaders.host = parsed.host;
    }

    const bodyBuf =
      init.body !== undefined && init.body !== null
        ? Buffer.isBuffer(init.body)
          ? init.body
          : Buffer.from(String(init.body), 'utf8')
        : null;

    const req = Readable.from(bodyBuf && bodyBuf.length > 0 ? [bodyBuf] : []);
    req.url = parsed.pathname + parsed.search;
    req.method = method;
    req.headers = rawHeaders;

    return await new Promise((resolve, reject) => {
      let statusCode = 200;
      const resHeaders = {};
      const chunks = [];

      const res = {
        headersSent: false,
        writeHead(status, headersObj = {}) {
          statusCode = status;
          for (const [k, v] of Object.entries(headersObj)) {
            resHeaders[k.toLowerCase()] = String(v);
          }
          this.headersSent = true;
        },
        setHeader(name, value) {
          resHeaders[name.toLowerCase()] = String(value);
        },
        end(chunk = '') {
          if (chunk !== undefined && chunk !== null && chunk !== '') {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8'));
          }
          const fullBuf = Buffer.concat(chunks);
          const text = fullBuf.toString('utf8');
          const headerMap = new Headers(resHeaders);
          resolve({
            ok: statusCode >= 200 && statusCode < 300,
            status: statusCode,
            headers: headerMap,
            async text() {
              return text;
            },
            async json() {
              return JSON.parse(text);
            },
          });
        },
      };

      Promise.resolve(handler(req, res)).catch(reject);
    });
  };
}
