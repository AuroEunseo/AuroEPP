# AuroEPP

Windows PC fleet management console and endpoint agent for an on-premises network.

## Current scope

- Agent enrollment with administrator approval, device inventory, and ring-based registry policy.
- Windows Update scan and KB allow/block/install rules. Windows Update search results include the updates returned by Windows Update Agent, including drivers offered to the device.
- MSI/EXE package catalog and deployment tracking.
- Operational event, access, deployment, and endpoint telemetry retention settings.
- Change-based network profile logs, removable-storage connection logs (USB disks including UAS SSDs, SD cards, MTP phones).
- Per-device removable-storage policy: allow / read-only / block, with time-limited temporary allow.
- Removable-storage file write/delete logs (Windows "Audit Removable Storage" events, grouped per minute).
- Mainboard serial number collection for asset identification.

This project does not implement antivirus or ransomware detection. Keep Microsoft Defender enabled and separately managed.

## On-premises deployment

Install the server on a stable Windows PC or server reachable by managed endpoints. Configure `server_config.json` for the server's LAN address and port, then build and distribute the agent package with that server address configured. No Active Directory domain or Intune tenant is required. Endpoints enroll as pending and must be approved in the console.

The first server start creates an administrator account and writes its one-time temporary password to `initial_admin_password.txt` in the server data directory. Change it after the first login. Create individual operator/admin accounts in the console; do not share a built-in secret embedded in the console executable.

## Retention

- Windows Update availability and installation observations: 90 days.
- General operational, network-profile, removable-storage, package, and console access logs: 30 days.

Network telemetry records link/profile changes (Wi-Fi SSID or Ethernet profile/interface). It does not record websites, URLs, traffic contents, or packet payloads. USB telemetry records the storage device model, serial and device identifiers; file reads are not recorded.

Storage policy is scoped to a selected Windows PC. "Block" sets the Windows removable-storage deny-all policy
(USB disks, SD cards, phones/cameras over MTP, CD/DVD) and immediately disables connected USB/SD disk devices;
"Read-only" sets the deny-write policies and marks connected USB disks read-only. Keyboards, mice and other
non-storage USB peripherals are not affected. Switching back to "Allow" restores the original registry values.

File-transfer logs record the file path, user and process for writes/deletes on removable storage. File contents
are never read. The agent enables the "Removable Storage" advanced audit subcategory, which adds events to the
Windows Security log; size the Security log accordingly.

## Security hardening (v2.4)

- **HTTPS with certificate pinning** — set `"tls": true` in `server_config.json` (or Settings › 보안 상태) and restart.
  The server creates a self-signed certificate (`server_tls.crt/.key`, replaceable with an internal-CA certificate).
  Agents 1.2.0+ pin the certificate's SHA-256 on first contact (or use `"tls_fingerprint"` preset in `agent_config.json`)
  and never fall back to HTTP afterwards. Upgrade all agents to 1.2.0 before switching TLS on.
- **Signed control payload** — policy, KB rules, storage mode (incl. temporary-allow expiry) and commands in every
  check-in response are signed with the server Ed25519 key together with the target machine and issue time.
  Agents 1.2.0+ reject tampered, re-targeted, replayed or signature-stripped responses and report it to the console.
- **Key backup** — back up `signing.key`, `accounts.key`, `server_tls.*` with the databases. If the signing key is
  regenerated the console warns; agents can be re-pinned only from the agent app with administrator rights
  (서버 연결 관리 › 서버 키 다시 고정).
- **Roles** — operators can view everything, scan/install updates, deploy packages, approve self-service requests,
  reject pending PCs and *block* storage. Approving PCs, allowing/read-only/temporary storage, token revocation,
  PC deletion, registry/KB policy, reboot/shutdown, access logs, CSV export and security settings are admin-only.
- **Enrollment protection** — per-IP registration rate limit, pending-queue cap, optional enrollment key
  (`enrollment_key` on the server, `enroll_key` in `agent_config.json`), bulk reject in the console.
- **Uploads** — content type is checked (PE / MSI); on a Windows server the Authenticode signature is recorded and
  Microsoft Defender scans the file. `require_signed_packages` rejects unsigned installers.
  `{LOG}` in install arguments is replaced with a per-deployment log path whose tail is reported on failure.
- **Web console** — no cross-origin access by default (`cors_origins`), CSP / frame / nosniff / referrer headers,
  persistent login lockout (per account+IP and per account), 24-hour absolute session lifetime.
- **Agent resilience** — unsent device/file events are kept in a disk queue and the Security-log bookmark is
  committed only after queuing; Security-log overwrite/clear and small log size are reported; the last signed
  storage policy is re-applied at service start and temporary allow expires even while offline.
- **Unregistered PC cleanup** — pending and rejected PCs can be permanently deleted (single or bulk, admin-only).
  Active PCs are never deleted by this action. An agent that is still running re-registers as pending.
- **Security log size** — the agent installer raises the Windows Security log to 128 MB if smaller, and the console
  setting `security_log_mb` (128 MB–4 GB, or 0 = unmanaged) is pushed to every PC in the signed check-in payload.
  The agent only increases the size; a value pinned by Group Policy is reported as a failure.
- **Agent app** — runs as invoker; standard users get a read-only view (status files under `public\`) and a
  "관리자 권한으로 다시 열기" button. The agent token is never shown; only its SHA-256 fingerprint.

## Security hardening (v2.5 · agent/console 1.3.0)

- **Pinned trust from the first contact** — install agents with the command shown in Settings › 보안 상태
  (`/SERVER= /PORT= /SIGNFP= [/TLSFP=] [/ENROLLKEY=]`). With `signing_fingerprint` / `tls_fingerprint` preset the agent
  never pins a different key or certificate, even if the first response is replaced on the network.
  The tray app now keeps these preset values (earlier versions overwrote `agent_config.json` with the address only).
- **Replay protection independent of the clock** — signed check-in responses carry a monotonic `seq`
  (`control_seq.json` in the server data folder). Agents 1.3.0 compare `seq`, so correcting a fast server clock no
  longer stops policy delivery; the server warns when its clock moved backwards since the last run.
- **Request limits** — 16 KB body limit for unauthenticated endpoints (login, registration), 8 MB for check-in,
  2 MB elsewhere (uploads keep their own 4 GB limit); registration fields are length-limited and stripped of control
  characters.
- **Framework** — fastapi 0.165 / starlette 1.10 (Range CPU exhaustion, Windows UNC/NTLM and request.url issues of
  starlette 0.41.3). `Range` headers are dropped and `/assets` paths with `\`, `:` or `..` are rejected as defense in depth.
  `build/build_nsis.ps1` installs the pinned requirements and refuses to build with starlette < 1.3.1.
- **Login** — the per-account lockout does not apply to the server PC itself or to `admin_allowed_ips`, and
  `--reset-password` also clears the lockout; unknown accounts cost the same hashing time; new passwords need 12+
  characters, two character classes and no username/common-word base.
- **Retention** — DB backups older than the log retention (30 days) are deleted, also during the periodic cleanup.
- **Uploads** — `require_malware_scan` rejects installers Defender could not scan; otherwise a console warning is raised.
- **Uninstall** — registry uninstallers located in user-writable places (user profiles incl. Public, AppData, Temp, or
  with a write ACE for Users/Everyone) are not executed as SYSTEM.
- **Apps** — Electron 45 with renderer sandbox and fuses (RunAsNode / NODE_OPTIONS / --inspect off, asar integrity,
  app.asar only, cookie encryption). Console fonts are bundled; the CSP has no external origins.
- **New installs** start with HTTPS (only when `server_config.json` does not exist yet). The dashboard shows
  "보안 설정 미완료" until HTTPS, admin IP allow-list, enrollment key and signed-package requirement are set.
- Regression tests: `python -m pytest tests/security -q` and `python tests/ui_smoke/run_smoke.py`.

## Operational notes

- Configure Windows Firewall to allow the server port only from the internal network.
- Back up the server data directory, including both database files and package storage, and test restoring a backup before broad deployment.
- Pilot the agent on a small ring before enrolling the full fleet.
- This project has not been security-reviewed or functionally validated as a production EDR product.
