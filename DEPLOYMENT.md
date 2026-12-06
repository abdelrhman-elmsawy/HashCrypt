# HashCrypt protected web deployment

This repository includes a Render Blueprint for a **private, password-protected, single-operator dashboard**. It does not publish an anonymous hash-cracking service.

## Why this deployment is protected

The local dashboard was originally designed for localhost. It keeps one active job in process memory and writes its SQLite audit database and resume checkpoint to the configured data directory. The remote mode therefore:

- Requires HTTP Basic Authentication on every dashboard/API/history/export route.
- Accepts only exact hostnames in the allowlist. Render's `RENDER_EXTERNAL_HOSTNAME` is added automatically; set `HASHCRYPT_WEB_ALLOWED_HOSTS` for any custom domain.
- Requires same-origin HTTPS for state-changing browser requests.
- Returns private, non-cacheable responses for authenticated dashboard data.
- Exposes only a minimal `/healthz` endpoint without authentication.
- Uses one Waitress process with multiple request threads. Waitress trusts only the Render proxy's `X-Forwarded-Proto` header so the app can enforce HTTPS; other forwarded headers are not trusted. Do not scale this service to multiple instances: the job state is in memory and the SQLite disk is attached to one instance.
- The Waitress `--trusted-proxy='*'` option is specific to this Render setup: the service's inbound port is reachable through Render's load balancer, not directly from the public internet. Do not reuse this wildcard trust setting on a self-hosted server or any host where untrusted clients can connect directly; configure the exact proxy IP/network there.
- Keeps the default behavior of not saving recovered plaintext unless the operator explicitly opts in.

This is appropriate for one trusted operator. It is not a multi-user/tenant application and should not be shared as an anonymous public service.

## Deploy on Render

1. Push the repository to GitHub's `main` branch.
2. Sign in to Render and choose **New → Blueprint**.
3. Connect `abdelrhman-elmsawy/HashCrypt`, select `main`, and let Render read `render.yaml`.
4. The Blueprint creates a Python web service, installs the `web`, `secure`, and `server` extras, starts Waitress, and attaches a 1 GB persistent disk at `/var/data`.
5. When Render asks for the two values marked `sync: false`, enter:
   - `HASHCRYPT_WEB_USERNAME`: a username you choose.
   - `HASHCRYPT_WEB_PASSWORD`: a unique random password of at least 24 characters.
6. Complete the Blueprint deployment. Render assigns an `onrender.com` hostname, which the app automatically adds to its exact Host allowlist.
7. Open the generated HTTPS URL. Your browser will show its standard Basic Authentication prompt; enter the username and password you configured.

Generate a strong password locally, for example:

```powershell
py -c "import secrets; print(secrets.token_urlsafe(32))"
```

Save it in a password manager. Never commit it, put it in this repository, or send it in a chat.

### Custom domain

After adding a custom domain in Render, add its hostname to the service's environment:

```text
HASHCRYPT_WEB_ALLOWED_HOSTS=hashcrypt.example.com
```

Use hostnames only (no scheme, path, wildcard, or trailing slash). The Render-provided hostname remains accepted automatically.

### Persistent data and plan

The Blueprint uses a paid `starter` web-service plan because Render persistent disks are available only on paid services. The disk preserves the SQLite audit database and checkpoint files at `/var/data` across deploys and restarts. Free Render services have an ephemeral filesystem and cannot attach persistent disks, so they are not suitable for preserving this app's local SQLite/checkpoint data.

The disk is attached to one service instance; keep this deployment at one instance. A persistent-disk deployment has short downtime during deploys while Render swaps the instance.

## Local Windows version remains unchanged

The Windows/local workflow continues to use the normal CLI and localhost dashboard. For example:

```powershell
py -m pip install -e ".[web,secure]"
hashcrypt web --host 127.0.0.1 --port 5000
```

The public deployment uses Waitress and protected remote mode; it does not change the default local launcher.

## Important usage notes

- The web form's wordlist path refers to a path on the **server**, not a path on your Windows computer. The packaged demo wordlist is available by default. This initial deployment does not upload arbitrary local wordlist files.
- Remote wordlist selections are matched against regular files discovered directly inside the persistent data directory (`/var/data`), the bundled wordlist directory, or trusted directories explicitly listed in `HASHCRYPT_WEB_WORDLIST_DIRS`. The submitted form value is only used as a lookup key; it is never used to construct a filesystem path. On Render, separate multiple directories with colons, for example `HASHCRYPT_WEB_WORDLIST_DIRS=/var/data/wordlists:/var/data/shared-lists`. Each directory must already exist and be readable by the service. Put files directly in each trusted directory, or list a specific subdirectory as another trusted root. Symbolic links are not followed. Avoid broad roots such as `/`.
- Keep the dashboard restricted to yourself. Do not share the Basic Auth password or remove the authentication/hostname/HTTPS checks.
- Use only hashes and systems you own or are explicitly authorized to audit.
- SQLite audit records can contain target hashes, notes, and operational metadata. Treat the persistent disk and exports as sensitive.
- Recovered plaintext is not stored by default. Do not enable unencrypted plaintext retention on an internet-hosted instance.
- The service supports one active job at a time and is not designed for multiple independent users.

## Troubleshooting

- **503 on the dashboard:** confirm the Blueprint prompts were completed and both username/password environment variables are set. The password must be at least 24 characters.
- **403 Host rejection:** use the Render-generated hostname, or add your custom hostname to `HASHCRYPT_WEB_ALLOWED_HOSTS`.
- **Login prompt repeats:** check that you are using the exact username and password saved in Render's Environment settings.
- **Dashboard loses job state after restart:** completed audit history and saved checkpoints live on the persistent disk, but the currently running in-memory job does not survive a process restart. Use the saved checkpoint resume control after the service restarts.
