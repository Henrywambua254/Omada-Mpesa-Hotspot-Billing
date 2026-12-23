#Hotspot Billing for TP-Link Omada (M-Pesa)
A self-hosted Wi-Fi hotspot billing platform for TP-Link Omada EAP access points in standalone mode (external portal + RADIUS), with M-Pesa STK Push (Safaricom Daraja). Brand it with your own name.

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
<!-- Add images to docs/ (blur any real customer data) and list them here, e.g.:
![Customer portal](docs/portal.png) ![Admin console](docs/admin.png) -->
*Coming soon.*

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
4. **Email alerts:** add a Gmail address and App Password to `/etc/kasinet/config.json` (`smtp_user`, `smtp_pass`), then `sudo systemctl restart kasinet`.

## Backups
Daily encrypted backups to any storage that accepts uploads by URL (e.g. an Oracle Object Storage pre-authenticated request):
```bash
sudo sh -c 'openssl rand -hex 32 > /etc/kasinet/backup.key && chmod 600 /etc/kasinet/backup.key'
echo "PAR_URL='https://…your upload URL…/'" | sudo tee /etc/kasinet/backup.conf >/dev/null && sudo chmod 600 /etc/kasinet/backup.conf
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
EOF
cat > CONTRIBUTING.md <<'EOF'
# Contributing

Thanks for helping improve this project!

1. **Open an issue first** for anything bigger than a small fix, so we can agree on the approach.
2. **Fork** the repository, create a branch, make your change, and open a **pull request** with a clear description and screenshots for UI changes.
3. **Never include real data:** no phone numbers, M-Pesa codes, keys, passwords or customer details in code, issues or screenshots.
4. Keep the portal **light and mobile-first** (many customers use low-end phones), and keep customer-facing text short and plain.
5. Test on a real setup if you can (Ubuntu 24.04 + a TP-Link Omada EAP), and say what you tested.

Ideas that are especially welcome: translations (Kiswahili first), support for more access points or routers, logo and design work, and documentation.
EOF
cat > SECURITY.md <<'EOF'
# Security

If you find a security problem, **please don't open a public issue**. Report it privately through GitHub:
**Security → Report a vulnerability** on this repository.

Please include what you found, how to reproduce it, and what it could allow. You'll get a reply as soon as possible, and credit once it's fixed (unless you'd rather stay anonymous).
EOF
git add README.md CONTRIBUTING.md SECURITY.md
git -c user.name="Henrywambua254" -c user.email="Henrywambua254@users.noreply.github.com" commit -q -m "Improve README; add contributing and security guides" && echo "COMMITTED"
read -rsp "Paste your GitHub token (hidden): " GHT; echo
git push "https://Henrywambua254:$GHT@github.com/Henrywambua254/Omada-Mpesa-Hotspot-Billing.git" main && echo "PUSHED"
unset GHT
