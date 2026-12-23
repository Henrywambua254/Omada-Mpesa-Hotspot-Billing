<!-- Logo: add docs/logo.png and uncomment the next line -->
<!-- <p align="center"><img src="docs/logo.png" width="120" alt="logo"></p> -->

# Omada M-Pesa Hotspot Billing

**Built by [Henry Wambua](https://github.com/Henrywambua254).** I created this to run my own Wi-Fi hotspot business in Kenya, and I'm sharing it so other hotspot owners can run theirs. Contributions are welcome.

A self-hosted Wi-Fi hotspot billing platform for **TP-Link Omada EAP access points** (standalone mode, external portal + RADIUS), with **M-Pesa STK Push** payments through Safaricom Daraja. Install it on your own server, give it your own brand name, and keep 100% of your customers, data and earnings.

![Licence: MIT](https://img.shields.io/badge/licence-MIT-green) ![Status](https://img.shields.io/badge/status-in%20production-brightgreen)

### Built with
![Ubuntu](https://img.shields.io/badge/Ubuntu%2024.04-E95420?logo=ubuntu&logoColor=white)
![Python](https://img.shields.io/badge/Python%203.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![MariaDB](https://img.shields.io/badge/MariaDB-003545?logo=mariadb&logoColor=white)
![FreeRADIUS](https://img.shields.io/badge/FreeRADIUS%203-2F4F7F)
![Caddy](https://img.shields.io/badge/Caddy-1F88C0?logo=caddy&logoColor=white)
![Let's Encrypt](https://img.shields.io/badge/Let's%20Encrypt-003A70?logo=letsencrypt&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?logo=javascript&logoColor=black)
![PWA](https://img.shields.io/badge/PWA-5A0FC8?logo=pwa&logoColor=white)
![TP-Link Omada](https://img.shields.io/badge/TP--Link%20Omada-4ACBD6?logo=tplink&logoColor=white)
![M-Pesa](https://img.shields.io/badge/M--Pesa%20Daraja-00A650)
![Oracle Cloud](https://img.shields.io/badge/Oracle%20Cloud%20Free%20Tier-F80000?logo=oracle&logoColor=white)
![MCP](https://img.shields.io/badge/MCP-AI%20agents-black)

## Contents
[How it works](#how-it-works) · [Features](#features) · [Requirements](#requirements) · [Install](#install) · [Access point setup](#access-point-setup) · [After installing](#after-installing) · [Backups](#backups) · [Troubleshooting](#troubleshooting) · [Limits](#notes-and-limits) · [Roadmap](#roadmap) · [Contributing](#contributing) · [Licence](#licence)

## How it works
```mermaid
flowchart LR
  P["📱 Customer phone"]
  E["📶 TP-Link EAP<br/>standalone · external portal"]
  M["💳 M-Pesa<br/>Safaricom Daraja"]
  subgraph S["🖥️ Your server"]
    H["HTTPS<br/>Caddy"]
    A["App<br/>FastAPI"]
    R["FreeRADIUS"]
    D[("MariaDB")]
  end
  P -->|"1 · joins Wi-Fi"| E
  P -->|"2 · opens portal"| H
  H --> A
  A -->|"3 · STK Push"| M
  M -->|"4 · payment confirmed"| A
  P -->|"5 · login hand-off"| E
  E -->|"6 · RADIUS login & usage"| R
  A --- D
  R --- D
```
1. A customer joins your Wi-Fi and the EAP opens your branded portal.
2. They pick a plan and approve the M-Pesa prompt on their phone.
3. Safaricom confirms the payment, the server creates their login, and the EAP lets them online until the plan ends.

## Features
**Customer portal**
- Time-based plans, M-Pesa checkout, vouchers, free trial, "Already paid? Enter your M-Pesa code"
- Live countdown, receipts, installable app, terms and privacy pages
- Speed test (real for paying customers, clearly labelled preview before purchase)
- Push notifications: plan started, about to end, ended, win-back reminders, personal exclusive offers

**Admin console** (works great on a phone, installs as its own app)
- Sales, customers, online devices (IP, Wi-Fi, access point, phone model), data usage, heavy-user detection
- Speed-test results, insights (conversion funnel, heatmaps, retention), personal offers, notifications
- Finance: ISP payment cycle and break-even, electricity cost, monthly statement PDF
- Vouchers, plans, alerts by email and phone, system health, audit log, privacy tools

**Security**
- Two-step sign-in, passkeys on up to 2 trusted devices, new-device alerts, max 2 devices signed in
- Signed links for receipts and offers, RADIUS device lock and access-point checks
- Automatic security updates and fail2ban

**AI agent access (MCP)** with read / write / server-operation keys (works with Claude, Antigravity and other MCP apps)

## Screenshots
*Coming soon.* (Add images to a docs folder, blur any real customer data, and link them here.)

## Requirements
- **A server:** Ubuntu 24.04 with a public IP. Runs on **1 GB RAM with 2 GB swap** (e.g. Oracle Cloud Always Free).
- **A domain** pointing to the server (a free DuckDNS name works). Optional: `console.<your-domain>` for the admin app.
- **TP-Link Omada EAP(s)** in **standalone** mode with the external portal feature (tested on EAP110).
- **Safaricom Daraja** app with **M-Pesa Express (STK Push)** for your till or paybill. Start in sandbox; for real payments, complete **Daraja go-live** to get production keys and your **passkey** (Safaricom emails it).
- Cloud firewall open for **TCP 80, 443** and **UDP 1812, 1813**.

## Install
```bash
git clone https://github.com/Henrywambua254/Omada-Mpesa-Hotspot-Billing.git
cd Omada-Mpesa-Hotspot-Billing
sudo ./install.sh
```
The installer asks for your **brand name**, **domain** and **server IP**, then installs and configures MariaDB, FreeRADIUS, the app, HTTPS, timers, security updates and fail2ban, and creates your admin account. At the end it prints the exact settings for your access points.

## Access point setup
On each EAP (standalone): **Wireless → Portal**
- Authentication: **External RADIUS Server**, your server IP, port **1812**
- Accounting: on, port **1813**, interim update **300 s**
- RADIUS password: printed by the installer (also in `/etc/kasinet/config.json`)
- External Web Portal URL: `https://<your-domain>/`

**Free Authentication Policy** (lets customers without a plan reach the portal and still receive notifications):

| Destination | Port | Purpose |
|---|---|---|
| `<your server IP>/32` | any | the portal |
| `142.250.0.0/15` | 5228 | Android / Chrome notifications |
| `172.217.0.0/16` | 5228 | Android / Chrome notifications |
| `74.125.0.0/16` | 5228 | Android / Chrome notifications |
| `173.194.0.0/16` | 5228 | Android / Chrome notifications |
| `108.177.0.0/17` | 5228 | Android / Chrome notifications |
| `64.233.160.0/19` | 5228 | Android / Chrome notifications |
| `216.58.192.0/19` | 5228 | Android / Chrome notifications |
| `17.0.0.0/8` | 5223 | iPhone notifications |

If your router gives clients IPv6 addresses, turn off LAN IPv6 (the EAP portal works on IPv4).

## After installing
1. Sign in at `https://<your-domain>/kasiadmin` and turn on **two-step sign-in** (Security). Then trust your phone and laptop and add passkeys.
2. **M-Pesa → Change payment account:** enter your Daraja keys, passkey, store and till, then send a **KSh 1 test**.
3. **Plans & prices** and **Settings** (portal texts, free trial, speeds).
4. **Email alerts:** add a Gmail address and App Password to `/etc/kasinet/config.json` (`smtp_user`, `smtp_pass`), then run `sudo systemctl restart kasinet`.

## Backups
Daily encrypted backups to any storage that accepts uploads by URL (e.g. an Oracle Object Storage pre-authenticated request):
```bash
sudo sh -c 'openssl rand -hex 32 > /etc/kasinet/backup.key && chmod 600 /etc/kasinet/backup.key'
echo "PAR_URL='https://your-upload-url/'" | sudo tee /etc/kasinet/backup.conf >/dev/null && sudo chmod 600 /etc/kasinet/backup.conf
sudo systemctl enable --now kasinet-backup.timer
```
Keep a copy of `backup.key` somewhere safe off the server: without it, backups can't be decrypted.

## Troubleshooting
| Problem | Check |
|---|---|
| Portal doesn't appear on phones | EAP portal settings and the Free Authentication Policy entry for your server |
| Payment prompt never arrives | Daraja keys and passkey (production vs sandbox), and that the till/store numbers match |
| Customers paid but aren't online | Admin → Payments; the 2-minute checker re-confirms missed payments |
| Notifications don't arrive without a plan | The push entries in the Free Authentication Policy |
| Anything else | `sudo journalctl -u kasinet -n 100 --no-pager` and `sudo freeradius -XC` |

## Notes and limits
- Standalone EAPs apply speed limits, blocks and session times **at login** (no instant disconnect).
- HTTPS websites can't be redirected to a portal; phones show the Wi-Fi login pop-up automatically instead.
- You are responsible for complying with local law (e.g. Kenya's Data Protection Act) and Safaricom's terms.

## Roadmap
- MikroTik support (instant control, fair use, anti-tethering)
- Omada controller (OC200) integration: signal strength, hostnames, roaming
- Swahili portal, QR voucher cards, staff accounts

## Contributing
Contributions are very welcome: bug fixes, translations, new access point support, design and logos. See **[CONTRIBUTING.md](CONTRIBUTING.md)**. For security problems, please follow **[SECURITY.md](SECURITY.md)** instead of opening a public issue.

## Licence
MIT © Henry Wambua. See [LICENSE](LICENSE).
