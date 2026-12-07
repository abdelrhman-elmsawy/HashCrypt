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

- The current screen is a UI foundation, not a live operational dashboard.
- No live job counts or audit records are fabricated; the page clearly indicates that a backend is not configured.
- The shared backend adapter remains the contract boundary for Python and Rust APIs.
- The next integration step is read-only format/job data, followed by capability-gated lifecycle controls.
- The existing Flask dashboard remains the supported application until the new frontend has complete API parity, browser coverage, packaging, and release validation.
