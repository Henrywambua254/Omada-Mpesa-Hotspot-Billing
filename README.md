# Hotspot Billing for TP-Link Omada (M-Pesa)

A self-hosted Wi-Fi hotspot billing platform for **TP-Link Omada EAP access points in standalone mode**
(external portal + RADIUS), with **M-Pesa STK Push** (Safaricom Daraja). Brand it with your own name.

## Features
- **Customer portal:** time-based plans, M-Pesa checkout, vouchers, free trial, "Already paid? Enter M-Pesa code",
  countdown, speed test (simulated preview before purchase), receipts, installable app, push notifications
  (expiry warnings, offers, win-back), personal exclusive offers, terms and privacy pages.
- **Admin console** (phone-friendly, installable): sales, customers, online devices (IP, Wi-Fi, AP, phone model),
  data usage, heavy-user detection, speed-test results, insights (funnel, heatmaps, retention), finance
  (ISP cycle, electricity, monthly statement PDF), vouchers, plans, notifications and automations, alerts
  (email + phone), system health, audit log, privacy tools.
- **Security:** two-step sign-in, passkeys on up to 2 trusted devices, new-device alerts, signed links,
  RADIUS device lock and access-point checks.
- **AI agent access (MCP)** with read / write / server-operation keys.

## Requirements
- Ubuntu 24.04 server with a public IP (1 GB RAM + swap works) and a domain pointing to it.
- TP-Link Omada EAP(s) in **standalone** mode with the external portal feature.
- Safaricom Daraja app with M-Pesa Express (STK Push) for your till or paybill (sandbox works for testing).

## Install
```bash
git clone <this repository> && cd <folder>
sudo ./install.sh
```
The installer asks for your brand name, domain and server IP, then installs MariaDB, FreeRADIUS, the app,
HTTPS (Caddy), timers, security updates and fail2ban, and creates your admin account.
At the end it prints the exact EAP settings to enter.

## Access point setup (each EAP, standalone)
**Wireless > Portal:** External RADIUS Server (your server IP, port 1812), accounting on (1813, interim 300 s),
External Web Portal URL `https://<your-domain>/`.

**Free Authentication Policy**, so customers without a plan can reach the portal and still receive notifications:

| Destination | Port | Purpose |
|---|---|---|
| your server IP/32 | any | portal |
| 142.250.0.0/15, 172.217.0.0/16, 74.125.0.0/16, 173.194.0.0/16, 108.177.0.0/17, 64.233.160.0/19, 216.58.192.0/19 | 5228 | Android/Chrome push |
| 17.0.0.0/8 | 5223 | iPhone push |

If your router hands out IPv6 to clients, disable LAN IPv6 (the EAP portal handles IPv4).

## After installing
1. Sign in at `https://<your-domain>/kasiadmin` and turn on **two-step sign-in** (Security).
2. **M-Pesa > Change payment account:** enter your Daraja keys, passkey, store and till; send a KSh 1 test.
3. **Plans & prices**, **Settings** (texts, trial, speeds), **Alerts** (Gmail App Password in `/etc/kasinet/config.json`
   as `smtp_user` / `smtp_pass`, then restart: `sudo systemctl restart kasinet`).
4. Optional: off-server backups. Put an upload URL in `/etc/kasinet/backup.conf` (`PAR_URL='…'`)
   and a key in `/etc/kasinet/backup.key`, then `sudo systemctl enable --now kasinet-backup.timer`.

## Notes and limits
- Standalone EAPs apply speed, blocks and time limits at login (no instant disconnect).
- HTTPS sites can't be captive-redirected; phones show the login pop-up automatically.
- You are responsible for complying with local law (e.g. Kenya's Data Protection Act) and Safaricom's terms.

## Licence
MIT. See `LICENSE`.
