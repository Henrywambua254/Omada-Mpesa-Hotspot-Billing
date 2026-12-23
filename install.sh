#!/usr/bin/env bash
# Installer: hotspot billing platform for TP-Link Omada EAPs (standalone, external portal) + M-Pesa.
# Ubuntu 24.04, run as root on a fresh server: sudo ./install.sh
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] || { echo "Please run: sudo ./install.sh"; exit 1; }
echo "== Hotspot billing installer =="
read -rp "Brand name customers will see (e.g. FastNet): " BRAND
read -rp "Domain for the portal, already pointing to this server (e.g. wifi.example.com): " DOMAIN
read -rp "This server's public IP address: " SERVER_IP
read -rp "Also serve the admin app at console.$DOMAIN (needs that name to point here too)? [y/N]: " CONSOLE
read -rp "Is this an Oracle Cloud Always Free server (install the idle keep-alive)? [y/N]: " ORACLE
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq mariadb-server freeradius freeradius-mysql python3-venv python3-pip caddy openssl curl unattended-upgrades fail2ban python3-systemd >/dev/null
DBPASS=$(openssl rand -hex 16); RADSECRET=$(openssl rand -hex 12); CBTOKEN=$(openssl rand -hex 16)

echo "-- database"
mysql -e "CREATE DATABASE IF NOT EXISTS radius CHARACTER SET utf8mb4; CREATE USER IF NOT EXISTS 'radius'@'localhost' IDENTIFIED BY '$DBPASS';
          ALTER USER 'radius'@'localhost' IDENTIFIED BY '$DBPASS'; GRANT ALL ON radius.* TO 'radius'@'localhost'; FLUSH PRIVILEGES;"
mysql radius < /etc/freeradius/3.0/mods-config/sql/main/mysql/schema.sql 2>/dev/null || true
mysql radius < sql/schema.sql
sed "s/{{BRAND}}/$BRAND/g" sql/seed.sql | mysql radius

echo "-- FreeRADIUS"
cat > /etc/freeradius/3.0/mods-available/sql <<EOF
sql {
	dialect = "mysql"
	driver = "rlm_sql_mysql"
	mysql {
		warnings = auto
	}
	server = "localhost"
	port = 3306
	login = "radius"
	password = "$DBPASS"
	radius_db = "radius"
	acct_table1 = "radacct"
	acct_table2 = "radacct"
	postauth_table = "radpostauth"
	authcheck_table = "radcheck"
	groupcheck_table = "radgroupcheck"
	authreply_table = "radreply"
	groupreply_table = "radgroupreply"
	usergroup_table = "radusergroup"
	delete_stale_sessions = yes
	pool {
		start = 2
		min = 1
		max = 10
		spare = 3
		uses = 0
		retry_delay = 30
		lifetime = 0
		idle_timeout = 60
	}
	read_clients = no
	client_table = "nas"
	group_attribute = "SQL-Group"
	\$INCLUDE \${modconfdir}/\${.:name}/main/\${dialect}/queries.conf
}
EOF
chgrp freerad /etc/freeradius/3.0/mods-available/sql; chmod 640 /etc/freeradius/3.0/mods-available/sql
ln -sf ../mods-available/sql /etc/freeradius/3.0/mods-enabled/sql
grep -q "client hotspot-aps" /etc/freeradius/3.0/clients.conf || cat >> /etc/freeradius/3.0/clients.conf <<EOF

client hotspot-aps {
	ipaddr = 0.0.0.0/0
	secret = $RADSECRET
	shortname = hotspot-aps
}
EOF
cp radius/kasinet.policy /etc/freeradius/3.0/policy.d/kasinet
python3 - <<'PY'
p = '/etc/freeradius/3.0/sites-available/default'
s = open(p).read()
if 'kasinet_checks' not in s:
    i = s.index('\nauthorize {'); j = s.index('\n\t-sql', i); k = s.index('\n', j + 1)
    s = s[:k] + '\n\tkasinet_checks' + s[k:]
    open(p, 'w').write(s)
PY
freeradius -XC >/dev/null 2>&1 && echo "   RADIUS config OK" || { echo "   RADIUS config problem: run 'freeradius -XC' to see why"; exit 1; }

echo "-- application"
id kasinet >/dev/null 2>&1 || useradd --system --home /opt/kasinet --shell /usr/sbin/nologin kasinet
mkdir -p /opt/kasinet/static /etc/kasinet /var/lib/kasinet /var/www/kasinet-errors /var/backups/kasinet
cp app/app.py /opt/kasinet/; cp app/static/* /opt/kasinet/static/
[ -f deploy/web/maintenance.html ] && cp deploy/web/maintenance.html /var/www/kasinet-errors/
for f in /opt/kasinet/app.py /opt/kasinet/static/*.html /opt/kasinet/static/*.js /var/www/kasinet-errors/*.html; do
  [ -f "$f" ] && sed -i -e "s/{{BRAND}}/$BRAND/g" -e "s/{{DOMAIN}}/$DOMAIN/g" -e "s/{{SERVER_IP}}/$SERVER_IP/g" "$f"; done
python3 -m venv /opt/kasinet/venv
/opt/kasinet/venv/bin/pip install --quiet fastapi "uvicorn[standard]" pymysql httpx pillow pywebpush segno reportlab "webauthn>=2.0"
openssl ecparam -name prime256v1 -genkey -noout -out /etc/kasinet/vapid_private.pem
VAPID_PUB=$(openssl ec -in /etc/kasinet/vapid_private.pem -pubout -outform DER 2>/dev/null | tail -c 65 | base64 | tr '/+' '_-' | tr -d '=\n')
python3 - "$DBPASS" "$RADSECRET" "$CBTOKEN" "$DOMAIN" "$SERVER_IP" "$VAPID_PUB" <<'PY'
import json, sys
db, rad, cb, dom, ip, vp = sys.argv[1:7]
cfg = json.load(open("config.example.json"))
cfg.update({"db_user": "radius", "db_pass": db, "db_name": "radius", "public_url": "https://" + dom, "public_ip": ip, "callback_token": cb,
            "radius_secret": rad, "vapid_public": vp, "mpesa_env": "sandbox", "mpesa_type": "CustomerBuyGoodsOnline", "smtp_host": "smtp.gmail.com", "smtp_port": 587})
json.dump(cfg, open("/etc/kasinet/config.json", "w"), indent=2)
PY
echo "{}" > /etc/kasinet/mpesa.json; echo "{}" > /etc/kasinet/mpesa.prev.json; echo "{}" > /etc/kasinet/payhero.json
chown root:kasinet /etc/kasinet /etc/kasinet/config.json /etc/kasinet/vapid_private.pem
chmod 750 /etc/kasinet; chmod 640 /etc/kasinet/config.json /etc/kasinet/vapid_private.pem
chown kasinet:kasinet /etc/kasinet/mpesa.json /etc/kasinet/mpesa.prev.json /etc/kasinet/payhero.json /var/lib/kasinet
chmod 600 /etc/kasinet/mpesa.json /etc/kasinet/mpesa.prev.json /etc/kasinet/payhero.json
chown -R root:kasinet /opt/kasinet; chmod -R g+rX /opt/kasinet

echo "-- services"
cp deploy/systemd/* /etc/systemd/system/ 2>/dev/null || true
cp deploy/scripts/* /usr/local/bin/ 2>/dev/null || true; chmod 755 /usr/local/bin/kasinet-* 2>/dev/null || true
[ -f deploy/sudoers/kasinet-agent ] && install -m 440 deploy/sudoers/kasinet-agent /etc/sudoers.d/kasinet-agent && visudo -cf /etc/sudoers.d/kasinet-agent >/dev/null
systemctl daemon-reload
systemctl enable --now kasinet kasinet-sweep.timer >/dev/null 2>&1
[ -f /etc/systemd/system/kasinet-update-report.timer ] && systemctl enable --now kasinet-update-report.timer >/dev/null 2>&1 || true
case "$ORACLE" in [yY]*) systemctl enable --now kasinet-keepalive >/dev/null 2>&1 || true;; esac
systemctl restart freeradius

echo "-- security updates and fail2ban"
cp deploy/security/52kasinet-unattended /etc/apt/apt.conf.d/ 2>/dev/null || true
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
cp deploy/security/fail2ban-jail.local /etc/fail2ban/jail.local 2>/dev/null || true
systemctl enable --now unattended-upgrades fail2ban >/dev/null 2>&1 || true

echo "-- web server (HTTPS)"
{
echo "$DOMAIN {"
echo "	encode zstd gzip"
echo "	reverse_proxy 127.0.0.1:8000"
echo "	handle_errors {"
echo "		@down expression \`{err.status_code} in [502, 503, 504]\`"
echo "		handle @down {"
echo "			root * /var/www/kasinet-errors"
echo "			rewrite * /maintenance.html"
echo "			file_server"
echo "		}"
echo "	}"
echo "}"
case "$CONSOLE" in [yY]*)
echo ""
echo "console.$DOMAIN {"
echo "	encode zstd gzip"
echo "	@root path /"
echo "	rewrite @root /kasiadmin"
echo "	reverse_proxy 127.0.0.1:8000"
echo "}";; esac
echo ""
echo ":80 {"
echo "	redir https://$DOMAIN{uri}"
echo "}"
} > /etc/caddy/Caddyfile
systemctl reload caddy || systemctl restart caddy

echo "-- create the admin account"
cd /opt/kasinet && sudo -u kasinet /opt/kasinet/venv/bin/python app.py set-admin

cat <<DONE

==========================================================
 Installed. Portal:   https://$DOMAIN/
            Admin:    https://$DOMAIN/kasiadmin
 Open these ports in your cloud firewall: TCP 80, 443 and UDP 1812, 1813.

 Configure each TP-Link EAP (standalone) > Wireless > Portal:
   Authentication: External RADIUS Server, $SERVER_IP port 1812 (accounting 1813, interim 300 s)
   RADIUS password: $RADSECRET
   External web portal URL: https://$DOMAIN/
   Free Authentication Policy: $SERVER_IP/32 (all ports)
     + Google push ranges on port 5228 and Apple 17.0.0.0/8 on port 5223 (see README)

 Next, in the admin console: turn on two-step sign-in (Security),
 then add your M-Pesa Daraja details (M-Pesa > Change payment account).
 The RADIUS password is also stored in /etc/kasinet/config.json.
==========================================================
DONE
