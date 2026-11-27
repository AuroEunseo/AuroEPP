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

## Operational notes

- Configure Windows Firewall to allow the server port only from the internal network.
- Back up the server data directory, including both database files and package storage, and test restoring a backup before broad deployment.
- Pilot the agent on a small ring before enrolling the full fleet.
- This project has not been security-reviewed or functionally validated as a production EDR product.
