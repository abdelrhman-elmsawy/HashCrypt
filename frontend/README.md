# HashCrypt frontend

The new dashboard is an isolated Astro + React + Tailwind application. It is intentionally kept separate from the Flask-rendered dashboard while API integration and browser coverage are developed.

## Requirements

- Node.js 22+
- npm 10+

## Development

From this directory:

```bash
npm install
npm run dev
```

Astro serves the preview at `http://127.0.0.1:4321`.

## Production build

```bash
npm run build
npm run preview
```

The build is written to `frontend/dist/`. It does not overwrite Flask's packaged static assets.

## Browser tests

Install the Playwright Chromium browser once:

```bash
npx playwright install chromium
npm run test:e2e
```

The browser suite covers the desktop navigation, overview rendering, and mobile layout. CI installs Chromium with its system dependencies.

## Integration boundary

- The overview and hash-analysis panels use the versioned backend adapter. The wider operational dashboard is still being migrated.
- No live job counts or audit records are fabricated; the page clearly indicates that a backend is not configured.
- The shared backend adapter remains the contract boundary for Python and Rust APIs.
- Hash identification and digest calculation are integrated. Wordlist management, audit-history views, and job lifecycle controls remain separate migration milestones.
- The existing Flask dashboard remains the supported application until the new frontend has complete API parity, browser coverage, packaging, and release validation.


## Backend connection

The dashboard uses the same adapter source as the existing Flask dashboard. The CI suite checks that the public frontend copy remains byte-for-byte identical to `hashcrypt/static/backend-adapter.js`.

- By default, API requests use the same origin as the frontend.
- During local development, Astro proxies `/api/*` to the Rust service at `127.0.0.1:5001`.
- To point the built frontend at another v1 API origin, set `PUBLIC_HASHCRYPT_API_URL` at build time (for example, `https://127.0.0.1:5001`).
- The overview reads `GET /api/v1/formats` and `GET /api/v1/jobs`. Hash analysis uses `POST /api/v1/identify` and `POST /api/v1/hash` through the same adapter. It does not create, pause, resume, cancel, or checkpoint jobs.
- Do not put bearer tokens in `PUBLIC_*` environment variables or static build output. Authenticated deployment needs a server-side session/proxy design before enabling credentials.
