import { defineConfig, devices } from "@playwright/test";

const pythonDataDir = process.env.HASHCRYPT_PYTHON_DATA_DIR || "/tmp/hashcrypt-python-live";
const rustDataDir = process.env.HASHCRYPT_RUST_DATA_DIR || "/tmp/hashcrypt-rust-live";

export default defineConfig({
  testDir: "./tests/live",
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  workers: 1,
  reporter: "list",
  use: {
    baseURL: "http://127.0.0.1:4321",
    trace: "retain-on-failure"
  },
  projects: [
    { name: "live-backend-chromium", use: { ...devices["Desktop Chrome"] } }
  ],
  webServer: [
    {
      command: "npm run dev -- --port 4321",
      url: "http://127.0.0.1:4321",
      reuseExistingServer: !process.env.CI,
      timeout: 30_000
    },
    {
      command: "python -m hashcrypt web --host 127.0.0.1 --port 5001",
      url: "http://127.0.0.1:5001/healthz",
      reuseExistingServer: false,
      timeout: 30_000,
      env: {
        HASHCRYPT_DATA_DIR: pythonDataDir,
        ...(process.env.HASHCRYPT_ENCRYPTION_PASSPHRASE
          ? { HASHCRYPT_ENCRYPTION_PASSPHRASE: process.env.HASHCRYPT_ENCRYPTION_PASSPHRASE }
          : {})
      }
    },
    {
      command: "cargo run --manifest-path ../rust/Cargo.toml -- serve --bind 127.0.0.1:5002",
      url: "http://127.0.0.1:5002/healthz",
      reuseExistingServer: false,
      timeout: 120_000,
      env: {
        HASHCRYPT_DATA_DIR: rustDataDir,
        ...(process.env.HASHCRYPT_ENCRYPTION_PASSPHRASE
          ? { HASHCRYPT_ENCRYPTION_PASSPHRASE: process.env.HASHCRYPT_ENCRYPTION_PASSPHRASE }
          : {})
      }
    }
  ]
});
