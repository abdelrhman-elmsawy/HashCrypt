# HashCrypt 2.2.1 — Portable Builds

This archive contains the HashCrypt command-line application and its local browser dashboard.

## Windows x64

Open PowerShell in the extracted folder:

```powershell
.\hashcrypt.exe --version
.\hashcrypt.exe --help
.\hashcrypt.exe web
```

Open http://127.0.0.1:5000 in your browser. Press Ctrl+C in PowerShell to stop the dashboard.

## Linux x86_64

Open a terminal in the extracted folder:

```bash
chmod +x ./hashcrypt
./hashcrypt --version
./hashcrypt --help
./hashcrypt web
```

Open http://127.0.0.1:5000 in your browser. Press Ctrl+C in the terminal to stop the dashboard.

The Linux binary is built on Ubuntu 22.04. It targets x86_64 Linux systems with a compatible glibc.

## Data and privacy

HashCrypt stores its SQLite audit database and dashboard checkpoint in the current user's application-data directory by default. Set `HASHCRYPT_DATA_DIR` before launching the program to select another directory.

The local dashboard binds only to loopback by default. Do not expose it directly to the network. For a password-protected remote website, deploy the Render Blueprint from the repository and follow [DEPLOYMENT.md](https://github.com/abdelrhman-elmsawy/HashCrypt/blob/main/DEPLOYMENT.md).

Recovered plaintext is not saved by default. Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.

## Notes

- These archives contain portable console executables, not native desktop GUI installers.
- The Windows executable is not code-signed. Windows SmartScreen may show an unknown-publisher warning.
- The release is built for Windows x64 and Linux x86_64. Other architectures and macOS are not included in this release.
- Verify downloaded release archives with the `SHA256SUMS.txt` file attached to the GitHub Release.
