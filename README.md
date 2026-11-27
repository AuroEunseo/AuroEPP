# AuroEPP

Windows PC fleet management console and endpoint agent for an on-premises network.

## Current scope

- Agent enrollment with administrator approval, device inventory, and ring-based registry policy.
- Windows Update scan and KB allow/block/install rules. Windows Update search results include the updates returned by Windows Update Agent, including drivers offered to the device.
- MSI/EXE package catalog and deployment tracking.
- Operational event, access, deployment, and endpoint telemetry retention settings.
- Change-based network profile and USB mass-storage connection logs.
- Per-device USB mass-storage blocking from the device detail panel.

This project does not implement antivirus or ransomware detection. Keep Microsoft Defender enabled and separately managed.

## On-premises deployment

Install the server on a stable Windows PC or server reachable by managed endpoints. Configure `server_config.json` for the server's LAN address and port, then build and distribute the agent package with that server address configured. No Active Directory domain or Intune tenant is required. Endpoints enroll as pending and must be approved in the console.

The first server start creates an administrator account and writes its one-time temporary password to `initial_admin_password.txt` in the server data directory. Change it after the first login. Create individual operator/admin accounts in the console; do not share a built-in secret embedded in the console executable.

## Retention

- Windows Update availability and installation observations: 90 days.
- General operational, network-profile, removable-storage, package, and console access logs: 30 days.

Network telemetry records link/profile changes (Wi-Fi SSID or Ethernet profile/interface). It does not record websites, URLs, traffic contents, or packet payloads. USB telemetry records USB disk model and device identifiers; it does not record files read or copied.

USB blocking is scoped to a selected Windows PC and covers USB mass-storage devices. It does not block keyboards, mice, or other USB peripherals. The policy is delivered at the next agent check-in and may take effect after Windows applies the machine policy or the device is reconnected.

## Operational notes

- Configure Windows Firewall to allow the server port only from the internal network.
- Back up the server data directory, including both database files and package storage, and test restoring a backup before broad deployment.
- Pilot the agent on a small ring before enrolling the full fleet.
- This project has not been security-reviewed or functionally validated as a production EDR product.
