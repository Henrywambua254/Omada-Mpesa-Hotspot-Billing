"""{{BRAND}} hotspot backend: portal API, M-Pesa STK, vouchers, trials, profiles, speed test, admin API."""
import base64, datetime as dt, hashlib, json, os, re, secrets, sys, time
from contextlib import contextmanager

import httpx, pymysql
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

CFG = json.load(open(os.environ.get("KASINET_CONFIG", "/etc/kasinet/config.json")))
MPESA_OVR = "/etc/kasinet/mpesa.json"
_MP_KEYS = ("mpesa_env", "mpesa_key", "mpesa_secret", "mpesa_shortcode", "mpesa_passkey", "mpesa_type", "mpesa_partyb")
try:
    for _k, _v in json.load(open(MPESA_OVR)).items():
        if _k in _MP_KEYS and _v:
            CFG[_k] = _v
except Exception:
    pass
BASE = os.path.dirname(os.path.abspath(__file__))
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
ALPH = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
# Daraja codes that mean the customer definitely did not pay (cancelled, wrong PIN, unreachable, expired)
FINAL_FAIL = {"1", "1001", "1019", "1025", "1032", "1037", "2001", "9999"}
SITE_KEYS = ("brand_name", "headline", "subheadline", "promo_text", "whatsapp")

# ---------------- helpers ----------------
def connect():
    return pymysql.connect(host="localhost", user=CFG["db_user"], password=CFG["db_pass"],
                           database=CFG["db_name"], charset="utf8mb4",
                           cursorclass=pymysql.cursors.DictCursor, autocommit=False)

@contextmanager
def tx():
    conn = connect()
    try:
        with conn.cursor() as cur:
            yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def now():
    return dt.datetime.now().replace(microsecond=0)

def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()

def norm_mac(m):
    h = re.sub(r"[^0-9A-Fa-f]", "", m or "").upper()
    if len(h) != 12:
        raise HTTPException(400, "We could not identify your device. Disconnect from the Wi-Fi, reconnect and try again.")
    return "-".join(h[i:i + 2] for i in range(0, 12, 2))

def norm_phone(p):
    d = re.sub(r"\D", "", p or "")
    if len(d) == 10 and d.startswith("0"):
        d = "254" + d[1:]
    elif len(d) == 9:
        d = "254" + d
    if not re.fullmatch(r"254[17]\d{8}", d):
        raise HTTPException(400, "Enter a valid M-Pesa number, e.g. 0712345678.")
    return d

def local_phone(d):
    return ("0" + d[3:]) if d else ""

def mask_phone(d):
    return ("0" + d[3:6] + "***" + d[-3:]) if d else ""

def clean_text(s, n):
    return re.sub(r"[<>]", "", s or "").strip()[:n]

_hits = {}
def limit(key, n, window):
    t = time.time()
    q = [x for x in _hits.get(key, []) if t - x < window]
    if len(q) >= n:
        raise HTTPException(429, "Too many attempts. Please wait a few minutes and try again.")
    q.append(t)
    _hits[key] = q

def settings(cur):
    cur.execute("SELECT k, v FROM kn_settings")
    return {r["k"]: r["v"] for r in cur.fetchall()}

def audit(cur, actor, action, details=""):
    cur.execute("INSERT INTO kn_audit (actor, action, details) VALUES (%s,%s,%s)", (actor[:40], action[:60], str(details)[:500]))

def get_plan(cur, pid, active_only=True):
    cur.execute("SELECT * FROM kn_plans WHERE id=%s" + (" AND active=1" if active_only else ""), (pid,))
    p = cur.fetchone()
    if not p:
        raise HTTPException(404, "That plan is not available.")
    return p

def trial_plan(st):
    return {"id": None, "name": "Free trial",
            "down_mbps": int(st.get("trial_down_mbps", 25)), "up_mbps": int(st.get("trial_up_mbps", 25))}

def plan_for_access(cur, a):
    return get_plan(cur, a["plan_id"], active_only=False) if a["plan_id"] else trial_plan(settings(cur))

def device_speed(cur, mac):
    st = settings(cur)
    down, up = int(st.get("default_down_mbps", 12)), int(st.get("default_up_mbps", 12))
    blocked = False
    if mac:
        cur.execute("SELECT speed_down, speed_up, blocked FROM kn_customers WHERE mac=%s", (mac,))
        c = cur.fetchone()
        if c:
            down = int(c["speed_down"] or down)
            up = int(c["speed_up"] or up)
            blocked = bool(c["blocked"])
    return down, up, blocked, int(st.get("max_session_min", 0) or 0)

def write_radius(cur, user, pw, expires, plan=None):
    cur.execute("SELECT mac FROM kn_access WHERE username=%s", (user,))
    r = cur.fetchone()
    down, up, blocked, cap = device_speed(cur, r["mac"] if r else None)
    cur.execute("DELETE FROM radcheck WHERE username=%s", (user,))
    cur.execute("DELETE FROM radreply WHERE username=%s", (user,))
    checks = [(user, "Cleartext-Password", ":=", pw),
              (user, "Expiration", ":=", expires.strftime("%b %d %Y %H:%M:%S"))]
    if blocked:
        checks.append((user, "Auth-Type", ":=", "Reject"))
    cur.executemany("INSERT INTO radcheck (username, attribute, op, value) VALUES (%s,%s,%s,%s)", checks)
    replies = [(user, "Acct-Interim-Interval", ":=", "300"),
               (user, "WISPr-Bandwidth-Max-Down", ":=", str(down * 1000000)),
               (user, "WISPr-Bandwidth-Max-Up", ":=", str(up * 1000000))]
    if cap > 0:
        replies.append((user, "Session-Timeout", ":=", str(cap * 60)))
    cur.executemany("INSERT INTO radreply (username, attribute, op, value) VALUES (%s,%s,%s,%s)", replies)

def rewrite_device(cur, mac):
    cur.execute("SELECT username, password, expires_at FROM kn_access WHERE mac=%s AND expires_at>NOW()", (mac,))
    for a in cur.fetchall():
        write_radius(cur, a["username"], a["password"], a["expires_at"])

def assert_not_blocked(mac):
    with tx() as cur:
        cur.execute("SELECT blocked FROM kn_customers WHERE mac=%s", (mac,))
        r = cur.fetchone()
    if r and r["blocked"]:
        raise HTTPException(403, "This device can't use {{BRAND}} right now. Please contact us on WhatsApp.")

def active_access(cur, mac, lock=False):
    cur.execute("SELECT a.*, p.name AS plan_name FROM kn_access a LEFT JOIN kn_plans p ON p.id=a.plan_id "
                "WHERE a.mac=%s AND a.expires_at>NOW() ORDER BY a.expires_at DESC LIMIT 1"
                + (" FOR UPDATE" if lock else ""), (mac,))
    return cur.fetchone()

def creds(user, pw, expires, plan_name):
    return {"username": user, "password": pw, "expires_at": expires.isoformat(),
            "seconds_left": max(0, int((expires - now()).total_seconds())), "plan": plan_name}

def grant(cur, mac, plan, source, ref, minutes=None, phone=None):
    minutes = int(minutes or plan["duration_min"])
    cur_access = active_access(cur, mac, lock=True)
    if cur_access:  # top up: extend the current login
        user, pw = cur_access["username"], cur_access["password"]
        expires = cur_access["expires_at"] + dt.timedelta(minutes=minutes)
        cur.execute("UPDATE kn_access SET expires_at=%s, plan_id=%s, source=%s, ref=%s, phone=COALESCE(%s, phone) WHERE id=%s",
                    (expires, plan["id"], source, ref, phone, cur_access["id"]))
    else:
        user, pw = "kn" + secrets.token_hex(5), secrets.token_urlsafe(9)
        expires = now() + dt.timedelta(minutes=minutes)
        cur.execute("INSERT INTO kn_access (username, password, mac, phone, plan_id, source, ref, starts_at, expires_at) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,NOW(),%s)", (user, pw, mac, phone, plan["id"], source, ref, expires))
    write_radius(cur, user, pw, expires, plan)
    return creds(user, pw, expires, plan.get("name"))

# ---------------- M-Pesa (Daraja) ----------------
_token = {"v": None, "exp": 0}

def daraja_base():
    return "https://api.safaricom.co.ke" if CFG.get("mpesa_env") == "production" else "https://sandbox.safaricom.co.ke"

def daraja_token():
    if _token["v"] and time.time() < _token["exp"]:
        return _token["v"]
    r = httpx.get(daraja_base() + "/oauth/v1/generate?grant_type=client_credentials",
                  auth=(CFG["mpesa_key"], CFG["mpesa_secret"]), timeout=20)
    r.raise_for_status()
    j = r.json()
    _token.update(v=j["access_token"], exp=time.time() + int(j.get("expires_in", 3599)) - 60)
    return _token["v"]

def stk_password():
    ts = dt.datetime.now().strftime("%Y%m%d%H%M%S")
    return base64.b64encode((CFG["mpesa_shortcode"] + CFG["mpesa_passkey"] + ts).encode()).decode(), ts

def stk_push(phone, amount):
    pw, ts = stk_password()
    r = httpx.post(daraja_base() + "/mpesa/stkpush/v1/processrequest", timeout=30,
                   headers={"Authorization": "Bearer " + daraja_token()},
                   json={"BusinessShortCode": CFG["mpesa_shortcode"], "Password": pw, "Timestamp": ts,
                         "TransactionType": CFG.get("mpesa_type", "CustomerPayBillOnline"), "Amount": int(amount),
                         "PartyA": phone, "PartyB": CFG.get("mpesa_partyb") or CFG["mpesa_shortcode"],
                         "PhoneNumber": phone,
                         "CallBackURL": CFG["public_url"] + "/api/hooks/payment/" + CFG["callback_token"],
                         "AccountReference": "{{BRAND}}", "TransactionDesc": "{{BRAND}} WiFi"})
    return r.json()

def stk_query(checkout_id):
    pw, ts = stk_password()
    r = httpx.post(daraja_base() + "/mpesa/stkpushquery/v1/query", timeout=20,
                   headers={"Authorization": "Bearer " + daraja_token()},
                   json={"BusinessShortCode": CFG["mpesa_shortcode"], "Password": pw, "Timestamp": ts,
                         "CheckoutRequestID": checkout_id})
    return r.json()

def settle(pid, ok, receipt=None, desc=None, amount=None):
    with tx() as cur:
        cur.execute("SELECT * FROM kn_payments WHERE id=%s FOR UPDATE", (pid,))
        p = cur.fetchone()
        if not p:
            return
        if p["status"] == "paid":
            if receipt and not p["receipt"]:
                cur.execute("UPDATE kn_payments SET receipt=%s WHERE id=%s", (receipt, pid))
            return
        if p["status"] not in ("pending", "timeout", "failed"):
            return
        if p["status"] == "failed" and not ok:
            return
        if ok and amount is not None and int(float(amount)) < p["amount"]:
            ok, desc = False, "Amount paid was less than the plan price"
        if ok:
            plan = get_plan(cur, p["plan_id"], active_only=False)
            _om = _offer_on_paid(cur, p)
            grant(cur, p["mac"], plan, "mpesa", receipt or "PAY%d" % pid, minutes=_om, phone=p["phone"])
            cur.execute("UPDATE kn_payments SET status='paid', receipt=%s, result_desc=%s, updated_at=NOW() WHERE id=%s",
                        (receipt, (desc or "Paid")[:255], pid))
        elif p["status"] == "pending":
            cur.execute("UPDATE kn_payments SET status='failed', result_desc=%s, updated_at=NOW() WHERE id=%s",
                        ((desc or "Payment was not completed")[:255], pid))

# ---------------- customer portal API ----------------
class MacIn(BaseModel):
    mac: str

class VoucherIn(BaseModel):
    mac: str
    code: str

class PayIn(BaseModel):
    mac: str
    phone: str
    plan_id: int

class ProfileIn(BaseModel):
    mac: str
    name: str = ""
    phone: str = ""

@app.get("/api/plans")
def plans():
    with tx() as cur:
        cur.execute("SELECT id, name, price, duration_min, down_mbps, up_mbps, popular FROM kn_plans WHERE active=1 ORDER BY sort, price")
        rows = cur.fetchall()
        st = settings(cur)
    return {"plans": rows,
            "site": {k: st.get(k, "") for k in SITE_KEYS},
            "ap_login_method": st.get("ap_login_method", "get"),
            "mpesa_ready": bool(CFG.get("mpesa_key")) and st.get("mpesa_paused") != "1",
            "vapid_public": CFG.get("vapid_public", ""),
            "trial": {"enabled": st.get("trial_enabled") == "1", "minutes": int(st.get("trial_minutes", 10)), "window_days": int(st.get("trial_window_days", 1) or 1)}, "payee": (st.get("mpesa_payee_name") or "").strip().upper()}

@app.get("/api/me")
def me(mac: str):
    mac = norm_mac(mac)
    with tx() as cur:
        a = active_access(cur, mac)
        st = settings(cur)
        cur.execute("SELECT used_at FROM kn_trials WHERE mac=%s ORDER BY used_at DESC LIMIT 1", (mac,))
        t = cur.fetchone()
        cur.execute("SELECT name, phone FROM kn_customers WHERE mac=%s", (mac,))
        prof = cur.fetchone() or {}
        cur.execute("SELECT p.id, p.amount, p.status, p.receipt, p.created_at, p.phone, pl.name AS plan FROM kn_payments p "
                    "LEFT JOIN kn_plans pl ON pl.id=p.plan_id WHERE p.mac=%s ORDER BY p.id DESC LIMIT 5", (mac,))
        pays = cur.fetchall()
        usage = 0
        if a:
            cur.execute("SELECT COALESCE(SUM(acctinputoctets+acctoutputoctets),0) AS b FROM radacct WHERE username=%s", (a["username"],))
            usage = int(cur.fetchone()["b"])
    window = int(st.get("trial_window_days", 7))
    next_trial = (t["used_at"] + dt.timedelta(days=window)) if t else None
    trial_ok = st.get("trial_enabled") == "1" and not a and (next_trial is None or next_trial <= now())
    return {"active": bool(a),
            "access": creds(a["username"], a["password"], a["expires_at"], a["plan_name"] or "Free trial") if a else None,
            "usage_bytes": usage, "trial_available": trial_ok,
            "trial_minutes": int(st.get("trial_minutes", 10)),
            "next_trial_at": next_trial.isoformat() if next_trial and next_trial > now() else None,
            "profile": {"name": prof.get("name") or "", "phone": mask_phone(prof.get("phone"))},
            "payments": [{"id": p["id"], "amount": p["amount"], "status": p["status"], "receipt": p["receipt"],
                          "plan": p["plan"], "phone": mask_phone(p["phone"]), "at": p["created_at"].isoformat()} for p in pays]}

@app.post("/api/profile")
def profile(b: ProfileIn):
    mac = norm_mac(b.mac)
    limit("profile:" + mac, 10, 600)
    name = clean_text(b.name, 60)
    phone = norm_phone(b.phone) if (b.phone or "").strip() else None
    with tx() as cur:
        cur.execute("INSERT INTO kn_customers (mac, name, phone) VALUES (%s,%s,%s) "
                    "ON DUPLICATE KEY UPDATE name=COALESCE(VALUES(name), name), phone=COALESCE(VALUES(phone), phone)", (mac, name or None, phone))
        cur.execute("SELECT name, phone FROM kn_customers WHERE mac=%s", (mac,))
        r = cur.fetchone()
    return {"ok": True, "profile": {"name": r["name"] or "", "phone": mask_phone(r["phone"])}}

@app.post("/api/trial")
def trial(b: MacIn):
    mac = norm_mac(b.mac)
    limit("trial:" + mac, 5, 600)
    assert_not_blocked(mac)
    with tx() as cur:
        st = settings(cur)
        if st.get("trial_enabled") != "1":
            raise HTTPException(403, "The free trial is not available right now.")
        if active_access(cur, mac):
            raise HTTPException(409, "You already have an active plan on this device.")
        cur.execute("SELECT used_at FROM kn_trials WHERE mac=%s AND used_at > NOW() - INTERVAL %s DAY LIMIT 1",
                    (mac, int(st.get("trial_window_days", 7))))
        if cur.fetchone():
            raise HTTPException(409, "This device has already used its free trial. You can try again %s after your last one." % ("24 hours" if int(st.get("trial_window_days", 1) or 1) == 1 else "%d days" % int(st.get("trial_window_days", 1))))
        cur.execute("INSERT INTO kn_trials (mac) VALUES (%s)", (mac,))
        return grant(cur, mac, trial_plan(st), "trial", "trial", minutes=int(st.get("trial_minutes", 10)))

@app.post("/api/voucher")
def voucher(b: VoucherIn):
    mac = norm_mac(b.mac)
    limit("voucher:" + mac, 8, 600)
    assert_not_blocked(mac)
    code = re.sub(r"[^A-Z0-9]", "", (b.code or "").upper())
    if len(code) < 6:
        raise HTTPException(400, "Enter the full voucher code.")
    with tx() as cur:
        cur.execute("SELECT * FROM kn_vouchers WHERE code=%s FOR UPDATE", (code,))
        v = cur.fetchone()
        if not v or v["status"] != "unused":
            raise HTTPException(404, "That voucher code is not valid or has already been used.")
        if v["redeem_by"] and v["redeem_by"] < dt.date.today():
            raise HTTPException(410, "That voucher has expired.")
        plan = get_plan(cur, v["plan_id"], active_only=False)
        cur.execute("UPDATE kn_vouchers SET status='used', used_mac=%s, used_at=NOW() WHERE code=%s", (mac, code))
        return grant(cur, mac, plan, "voucher", code, minutes=v["duration_min"] or plan["duration_min"])

@app.post("/api/pay")
def pay(b: PayIn):
    mac, phone = norm_mac(b.mac), norm_phone(b.phone)
    assert_not_blocked(mac)
    if not CFG.get("mpesa_key"):
        raise HTTPException(503, "M-Pesa payments are not set up yet. Please use a voucher.")
    with tx() as cur:
        plan = get_plan(cur, b.plan_id)
        if settings(cur).get("mpesa_paused") == "1":
            raise HTTPException(503, "M-Pesa payments are paused right now. Please use a voucher.")
        cur.execute("SELECT COUNT(*) AS n FROM kn_payments WHERE (mac=%s OR phone=%s) AND created_at > NOW() - INTERVAL 10 MINUTE", (mac, phone))
        if cur.fetchone()["n"] >= 4:
            raise HTTPException(429, "Too many payment requests. Please wait a few minutes.")
        cur.execute("INSERT INTO kn_payments (mac, phone, plan_id, amount) VALUES (%s,%s,%s,%s)", (mac, phone, plan["id"], plan["price"]))
        pid = cur.lastrowid
        cur.execute("INSERT INTO kn_customers (mac, phone) VALUES (%s,%s) ON DUPLICATE KEY UPDATE phone=COALESCE(phone, VALUES(phone))", (mac, phone))
    try:
        j = stk_push(phone, plan["price"])
    except Exception as e:
        j = {"errorMessage": "Could not reach M-Pesa: %s" % type(e).__name__}
    ok = str(j.get("ResponseCode")) == "0"
    with tx() as cur:
        if ok:
            cur.execute("UPDATE kn_payments SET merchant_request_id=%s, checkout_request_id=%s WHERE id=%s",
                        (j.get("MerchantRequestID"), j.get("CheckoutRequestID"), pid))
        else:
            cur.execute("UPDATE kn_payments SET status='failed', result_desc=%s, updated_at=NOW() WHERE id=%s",
                        (str(j.get("errorMessage") or j.get("ResponseDescription") or "Request failed")[:255], pid))
    if not ok:
        raise HTTPException(502, "M-Pesa did not accept the request. Check the number and try again.")
    return {"payment_id": pid, "message": "Check your phone and enter your M-Pesa PIN."}

@app.get("/api/pay/{pid}")
def pay_status(pid: int, mac: str):
    mac = norm_mac(mac)
    query = None
    with tx() as cur:
        cur.execute("SELECT * FROM kn_payments WHERE id=%s AND mac=%s FOR UPDATE", (pid, mac))
        p = cur.fetchone()
        if not p:
            raise HTTPException(404, "Payment not found.")
        age = (now() - p["created_at"]).total_seconds()
        if p["status"] == "pending" and age > 300:
            cur.execute("UPDATE kn_payments SET status='timeout', result_desc='No confirmation received yet', updated_at=NOW() WHERE id=%s", (pid,))
        elif (p["status"] == "pending" and p["checkout_request_id"] and age > 20
              and (not p["last_query_at"] or (now() - p["last_query_at"]).total_seconds() > 15)):
            cur.execute("UPDATE kn_payments SET last_query_at=NOW() WHERE id=%s", (pid,))
            query = p["checkout_request_id"]
    if query:
        try:
            q = stk_query(query)
            rc = str(q.get("ResultCode", "")).strip()
            if rc == "0":
                settle(pid, True, None, q.get("ResultDesc"))
            elif rc in FINAL_FAIL:
                settle(pid, False, None, q.get("ResultDesc"))
        except Exception:
            pass
    with tx() as cur:
        cur.execute("SELECT status, result_desc FROM kn_payments WHERE id=%s", (pid,))
        p = cur.fetchone()
        out = {"status": p["status"], "message": p["result_desc"]}
        if p["status"] == "paid":
            a = active_access(cur, mac)
            if a:
                out["access"] = creds(a["username"], a["password"], a["expires_at"], a["plan_name"] or "Plan")
    return out

@app.post("/api/hooks/payment/{token}")
async def mpesa_callback(token: str, request: Request):
    if not secrets.compare_digest(token, CFG["callback_token"]):
        raise HTTPException(404)
    try:
        body = await request.json()
    except Exception:
        return {"ResultCode": 0, "ResultDesc": "Ignored"}
    s = (body.get("Body") or {}).get("stkCallback") or {}
    items = {i.get("Name"): i.get("Value") for i in ((s.get("CallbackMetadata") or {}).get("Item") or [])}

    def handle():
        with tx() as cur:
            cur.execute("SELECT id FROM kn_payments WHERE checkout_request_id=%s", (s.get("CheckoutRequestID"),))
            r = cur.fetchone()
            audit(cur, "M-Pesa", "Callback", json.dumps(s))
        if r:
            settle(r["id"], str(s.get("ResultCode")) == "0", items.get("MpesaReceiptNumber"),
                   s.get("ResultDesc"), items.get("Amount"))
    await run_in_threadpool(handle)
    return {"ResultCode": 0, "ResultDesc": "Accepted"}

class ReceiptIn(BaseModel):
    mac: str
    receipt: str
    phone: str = ""

@app.post("/api/receipt")
def receipt_claim(b: ReceiptIn):
    mac = norm_mac(b.mac)
    limit("receipt:" + mac, 8, 600)
    assert_not_blocked(mac)
    code = re.sub(r"[^A-Z0-9]", "", (b.receipt or "").upper())
    if not re.fullmatch(r"[A-Z0-9]{10}", code):
        raise HTTPException(400, "Enter the 10-character M-Pesa code from your SMS, for example SLH7XK2P9Q.")
    phone = norm_phone(b.phone) if (b.phone or "").strip() else None
    with tx() as cur:
        cur.execute("SELECT id FROM kn_payments WHERE receipt=%s", (code,))
        known = cur.fetchone()
    # Code not on record yet: with the paying number we can ask Safaricom directly
    if not known and phone:
        with tx() as cur:
            cur.execute("SELECT id, checkout_request_id FROM kn_payments WHERE phone=%s AND status IN ('pending','timeout','failed') "
                        "AND checkout_request_id IS NOT NULL AND created_at > NOW() - INTERVAL 2 DAY ORDER BY id DESC LIMIT 5", (phone,))
            unsettled = cur.fetchall()
        for r in unsettled:
            try:
                q = stk_query(r["checkout_request_id"])
            except Exception:
                continue
            if str(q.get("ResultCode", "")).strip() == "0":
                settle(r["id"], True, None, q.get("ResultDesc"))
        with tx() as cur:
            cur.execute("SELECT id FROM kn_payments WHERE phone=%s AND status='paid' AND receipt IS NULL "
                        "AND created_at > NOW() - INTERVAL 2 DAY ORDER BY id DESC LIMIT 1 FOR UPDATE", (phone,))
            r = cur.fetchone()
            if r:
                cur.execute("UPDATE kn_payments SET receipt=%s WHERE id=%s", (code, r["id"]))
                audit(cur, "Customer", "M-Pesa code entered", "payment #%d code %s" % (r["id"], code))
    with tx() as cur:
        cur.execute("SELECT * FROM kn_payments WHERE receipt=%s FOR UPDATE", (code,))
        p = cur.fetchone()
        if not p or p["status"] != "paid":
            if phone:
                raise HTTPException(404, "We couldn't find a completed payment with that code. Check it and try again. If you paid just now, wait a minute.")
            raise HTTPException(404, "We couldn't find that code yet. Add the number that paid so we can check with M-Pesa, or wait a minute and try again.")
        holder = p["moved_to"] or p["mac"]
        cur.execute("SELECT a.*, pl.name AS plan_name FROM kn_access a LEFT JOIN kn_plans pl ON pl.id=a.plan_id "
                    "WHERE a.mac=%s ORDER BY a.expires_at DESC LIMIT 1 FOR UPDATE", (holder,))
        a = cur.fetchone()
        if not a or a["expires_at"] <= now():
            raise HTTPException(410, "The time from this payment has already ended.")
        if holder == mac:
            return creds(a["username"], a["password"], a["expires_at"], a["plan_name"] or "Plan")
        if settings(cur).get("code_move_enabled", "1") != "1":
            raise HTTPException(403, "This plan is on another device. Please contact us on WhatsApp to move it.")
        if active_access(cur, mac):
            raise HTTPException(409, "This device already has an active plan. Use the code on a device without a plan.")
        # Move the plan: new login details, so the previous device can't log in with the old ones
        user, pw = "kn" + secrets.token_hex(5), secrets.token_urlsafe(9)
        cur.execute("DELETE FROM radcheck WHERE username=%s", (a["username"],))
        cur.execute("DELETE FROM radreply WHERE username=%s", (a["username"],))
        cur.execute("UPDATE kn_access SET mac=%s, username=%s, password=%s WHERE id=%s", (mac, user, pw, a["id"]))
        write_radius(cur, user, pw, a["expires_at"], plan_for_access(cur, a))
        cur.execute("UPDATE kn_payments SET moved_to=%s WHERE id=%s", (mac, p["id"]))
        audit(cur, "Customer", "Plan moved by M-Pesa code", "%s: %s -> %s" % (code, holder, mac))
        return creds(user, pw, a["expires_at"], a["plan_name"] or "Plan")

@app.get("/api/status")
def status():
    with tx() as cur:
        cur.execute("SELECT id, title, body, state, created_at, updated_at FROM kn_announcements "
                    "WHERE state IN ('active','resolved') ORDER BY state='active' DESC, id DESC LIMIT 20")
        return {"announcements": cur.fetchall()}

# ---------------- speed test ----------------
CHUNK = os.urandom(256 * 1024)

@app.get("/api/speed/ping")
def speed_ping():
    return {"t": time.time()}

SPEED_GAP = 120
_speed_tokens = {}
_speed_last = {}

class SpeedStartIn(BaseModel):
    mac: str = ""

@app.post("/api/speed/start")
def speed_start(b: SpeedStartIn, request: Request):
    h = re.sub(r"[^0-9A-Fa-f]", "", b.mac or "").upper()
    key = h if len(h) == 12 else "ip:" + (request.client.host if request.client else "?")
    t = time.time()
    for k in [k for k, v in _speed_tokens.items() if v < t]:
        _speed_tokens.pop(k, None)
    with tx() as cur:
        gap = int(settings(cur).get("speedtest_gap", SPEED_GAP) or SPEED_GAP)
    wait = int(gap - (t - _speed_last.get(key, 0)))
    if wait > 0:
        return {"ok": False, "wait": wait}
    _speed_last[key] = t
    tok = secrets.token_urlsafe(16)
    _speed_tokens[tok] = t + 90
    return {"ok": True, "token": tok, "gap": gap}

def speed_ok(tok):
    exp = _speed_tokens.get(tok or "")
    if not exp or exp < time.time():
        raise HTTPException(403, "Start a new speed test.")

@app.get("/api/speed/down")
def speed_down(mb: int = 10, t: str = ""):
    speed_ok(t)
    mb = max(1, min(mb, 25))
    def gen():
        for _ in range(mb * 4):
            yield CHUNK
    return StreamingResponse(gen(), media_type="application/octet-stream",
                             headers={"Cache-Control": "no-store", "Content-Length": str(mb * 4 * len(CHUNK))})

@app.post("/api/speed/up")
async def speed_up(request: Request):
    speed_ok(request.query_params.get("t"))
    n = 0
    async for c in request.stream():
        n += len(c)
        if n > 30 * 1024 * 1024:
            break
    return {"bytes": n}

# ---------------- pages ----------------
@app.get("/")
def portal_page():
    return FileResponse(os.path.join(BASE, "static", "portal.html"), headers={"Cache-Control": "no-store"})

@app.get("/kasiadmin")
def admin_page(request: Request):
    if request.url.scheme != "https":
        raise HTTPException(403, "Open the admin console using https://")
    return FileResponse(os.path.join(BASE, "static", "admin.html"), headers={"Cache-Control": "no-store"})

# ---------------- admin auth ----------------
def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1)
    return "scrypt$%s$%s" % (salt.hex(), h.hex())

def check_pw(pw, stored):
    try:
        _, s, h = stored.split("$")
        return secrets.compare_digest(hash_pw(pw, bytes.fromhex(s)).split("$")[2], h)
    except Exception:
        return False

def admin_user(request: Request, response: Response):
    if request.url.scheme != "https":
        raise HTTPException(403, "HTTPS required")
    tok = request.cookies.get("kn_admin", "")
    if not tok:
        raise HTTPException(401, "Please sign in")
    with tx() as cur:
        cur.execute("SELECT a.username, s.device_id, s.last_seen_at, d.trusted, d.id AS did FROM kn_admin_sessions s JOIN kn_admins a ON a.id=s.admin_id "
                    "LEFT JOIN kn_admin_devices d ON d.id=s.device_id AND d.revoked=0 "
                    "WHERE s.token=%s AND s.expires_at>NOW()", (sha(tok),))
        r = cur.fetchone()
        if not r or (r["device_id"] and not r["did"]):
            raise HTTPException(401, "Please sign in")
        if request.cookies.get("kn_ck") != "2":
            _age = 30 * 86400 if (r["device_id"] and r["trusted"]) else 12 * 3600
            response.delete_cookie("kn_admin", path="/"); response.set_cookie("kn_admin", tok, httponly=True, secure=True, samesite="strict", max_age=_age, path="/", domain=COOKIE_DOMAIN)
            _kd = request.cookies.get("kn_dev")
            if _kd:
                response.delete_cookie("kn_dev", path="/"); response.set_cookie("kn_dev", _kd, httponly=True, secure=True, samesite="strict", max_age=400 * 86400, path="/", domain=COOKIE_DOMAIN)
            response.set_cookie("kn_ck", "2", secure=True, samesite="strict", max_age=400 * 86400, path="/", domain=COOKIE_DOMAIN)
        stale = not r["last_seen_at"] or (now() - r["last_seen_at"]).total_seconds() > 3600
        if stale:
            if r["device_id"] and r["trusted"]:
                cur.execute("UPDATE kn_admin_sessions SET expires_at=NOW()+INTERVAL 30 DAY, last_seen_at=NOW() WHERE token=%s", (sha(tok),))
                response.delete_cookie("kn_admin", path="/"); response.set_cookie("kn_admin", tok, httponly=True, secure=True, samesite="strict", max_age=30 * 86400, path="/", domain=COOKIE_DOMAIN)
            else:
                cur.execute("UPDATE kn_admin_sessions SET last_seen_at=NOW() WHERE token=%s", (sha(tok),))
            if r["device_id"]:
                cur.execute("UPDATE kn_admin_devices SET last_seen_at=NOW() WHERE id=%s", (r["device_id"],))
    return r["username"]

class LoginIn(BaseModel):
    username: str
    password: str
    code: str = ""

@app.post("/api/admin/login")
def admin_login(b: LoginIn, request: Request, response: Response):
    if request.url.scheme != "https":
        raise HTTPException(403, "HTTPS required")
    limit("login:" + (request.client.host if request.client else "?"), 5, 900)
    _tickets_clean()
    alert = None
    with tx() as cur:
        cur.execute("SELECT * FROM kn_admins WHERE username=%s", (b.username.strip(),))
        a = cur.fetchone()
        if not a or not check_pw(b.password, a["pw_hash"]):
            raise HTTPException(401, "Wrong username or password.")
        device = _dev_from_req(cur, request, a["id"])
        code = (b.code or "").strip()
        if device and device["trusted"] and not code:
            cur.execute("SELECT credential_id FROM kn_admin_passkeys WHERE admin_id=%s AND device_id=%s", (a["id"], device["id"]))
            creds_ = [x["credential_id"] for x in cur.fetchall()]
            if creds_:
                w, b2, b64, st_ = _wa()
                opts = w.generate_authentication_options(rp_id=RP_ID, timeout=120000,
                                                         allow_credentials=[st_.PublicKeyCredentialDescriptor(id=b2(c)) for c in creds_],
                                                         user_verification=st_.UserVerificationRequirement.REQUIRED)
                ticket = secrets.token_urlsafe(24)
                _login_tickets[ticket] = {"stage": "passkey", "admin_id": a["id"], "device_id": device["id"], "challenge": opts.challenge, "exp": time.time() + 180}
                return {"step": "passkey", "ticket": ticket, "options": json.loads(w.options_to_json(opts))}
        if a.get("totp_secret"):
            if not code:
                raise HTTPException(401, "2FA_REQUIRED")
            if not totp_ok(a["totp_secret"], code):
                raise HTTPException(401, "Wrong sign-in code. Check your authenticator app and try again.")
            method = "authenticator code"
        else:
            method = "password only"
        payload, alert = _gate(cur, a, device, request, response, method)
    if alert:
        try:
            notify(*alert)
        except Exception:
            pass
    return payload

@app.post("/api/admin/logout")
def admin_logout(request: Request, response: Response):
    tok = request.cookies.get("kn_admin", "")
    if tok:
        with tx() as cur:
            cur.execute("DELETE FROM kn_admin_sessions WHERE token=%s", (sha(tok),))
    response.delete_cookie("kn_admin", path="/"); response.delete_cookie("kn_admin", path="/", domain=COOKIE_DOMAIN)
    return {"ok": True}

@app.get("/api/admin/me")
def admin_me(who: str = Depends(admin_user)):
    return {"username": who}

# ---------------- admin data ----------------
ONLINE = "r.acctstoptime IS NULL AND COALESCE(r.acctupdatetime, r.acctstarttime) > NOW() - INTERVAL 15 MINUTE"

@app.get("/api/admin/overview")
def a_overview(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("""SELECT COALESCE(SUM(CASE WHEN created_at>=CURDATE() THEN amount END),0) AS today,
                              COALESCE(SUM(CASE WHEN created_at>=NOW()-INTERVAL 7 DAY THEN amount END),0) AS d7,
                              COALESCE(SUM(CASE WHEN created_at>=NOW()-INTERVAL 30 DAY THEN amount END),0) AS d30,
                              COALESCE(SUM(created_at>=CURDATE()),0) AS n_today
                       FROM kn_payments WHERE status='paid'""")
        rev = cur.fetchone()
        cur.execute("SELECT COUNT(*) AS n FROM kn_access WHERE expires_at>NOW()")
        active = cur.fetchone()["n"]
        cur.execute("SELECT COUNT(*) AS n FROM radacct r WHERE " + ONLINE)
        online = cur.fetchone()["n"]
        cur.execute("SELECT COUNT(*) AS n FROM kn_trials WHERE used_at>NOW()-INTERVAL 7 DAY")
        trials = cur.fetchone()["n"]
        cur.execute("SELECT COUNT(*) AS n FROM kn_payments WHERE status IN ('pending','timeout') AND created_at>NOW()-INTERVAL 1 DAY")
        pending = cur.fetchone()["n"]
        cur.execute("SELECT COUNT(*) AS n FROM kn_customers")
        customers = cur.fetchone()["n"]
        cur.execute("SELECT DATE(created_at) AS d, SUM(amount) AS total, COUNT(*) AS n FROM kn_payments "
                    "WHERE status='paid' AND created_at>=CURDATE()-INTERVAL 13 DAY GROUP BY DATE(created_at) ORDER BY d")
        daily = cur.fetchall()
        cur.execute("SELECT COALESCE(pl.name,'Unknown') AS plan, COUNT(*) AS n, SUM(p.amount) AS total FROM kn_payments p "
                    "LEFT JOIN kn_plans pl ON pl.id=p.plan_id WHERE p.status='paid' AND p.created_at>=NOW()-INTERVAL 30 DAY "
                    "GROUP BY plan ORDER BY total DESC")
        by_plan = cur.fetchall()
        cur.execute("SELECT MAX(COALESCE(acctupdatetime, acctstarttime)) AS t FROM radacct")
        last_seen = cur.fetchone()["t"]
    return {"revenue": rev, "active_plans": active, "online": online, "trials_7d": trials, "pending": pending,
            "customers": customers, "daily": daily, "by_plan": by_plan, "ap_last_accounting": last_seen}

@app.get("/api/admin/payments")
def a_payments(status: str = "", who: str = Depends(admin_user)):
    with tx() as cur:
        sql = ("SELECT p.id, p.mac, p.phone, p.amount, p.status, p.receipt, p.result_desc, p.created_at, p.updated_at, "
               "COALESCE(pl.name,'Unknown') AS plan, c.name AS customer FROM kn_payments p "
               "LEFT JOIN kn_plans pl ON pl.id=p.plan_id LEFT JOIN kn_customers c ON c.mac=p.mac")
        if status:
            cur.execute(sql + " WHERE p.status=%s ORDER BY p.id DESC LIMIT 300", (status,))
        else:
            cur.execute(sql + " ORDER BY p.id DESC LIMIT 300")
        return {"payments": cur.fetchall()}

@app.get("/api/admin/customers")
def a_customers(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT c.mac, c.name, c.phone, c.created_at, c.updated_at, "
                    "(SELECT MAX(expires_at) FROM kn_access a WHERE a.mac=c.mac) AS last_expiry, "
                    "(SELECT COALESCE(SUM(amount),0) FROM kn_payments p WHERE p.mac=c.mac AND p.status='paid') AS spent "
                    "FROM kn_customers c ORDER BY c.updated_at DESC LIMIT 500")
        return {"customers": cur.fetchall()}

@app.get("/api/admin/access")
def a_access(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT a.id, a.username, a.mac, a.phone, a.source, a.ref, a.starts_at, a.expires_at, "
                    "(a.expires_at>NOW()) AS active, COALESCE(p.name,'Free trial') AS plan, c.name AS customer FROM kn_access a "
                    "LEFT JOIN kn_plans p ON p.id=a.plan_id LEFT JOIN kn_customers c ON c.mac=a.mac "
                    "ORDER BY a.expires_at>NOW() DESC, a.id DESC LIMIT 300")
        return {"access": cur.fetchall()}

class AdjustIn(BaseModel):
    minutes: int
    reason: str

@app.post("/api/admin/access/{aid}/adjust")
def a_adjust(aid: int, b: AdjustIn, who: str = Depends(admin_user)):
    if not b.reason.strip():
        raise HTTPException(400, "Enter a reason.")
    if b.minutes < 0 or b.minutes > 525600:
        raise HTTPException(400, "Minutes must be 0 (end now) or a positive number.")
    with tx() as cur:
        cur.execute("SELECT * FROM kn_access WHERE id=%s FOR UPDATE", (aid,))
        a = cur.fetchone()
        if not a:
            raise HTTPException(404, "Not found")
        new = now() if b.minutes == 0 else max(a["expires_at"], now()) + dt.timedelta(minutes=b.minutes)
        cur.execute("UPDATE kn_access SET expires_at=%s WHERE id=%s", (new, aid))
        write_radius(cur, a["username"], a["password"], new, plan_for_access(cur, a))
        audit(cur, who, "Access ended" if b.minutes == 0 else "Access extended",
              "%s %s -> %s. %s" % (a["mac"], a["expires_at"], new, b.reason.strip()))
    return {"ok": True, "expires_at": new}

@app.get("/api/admin/sessions")
def a_sessions(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT r.username, r.callingstationid AS mac, r.framedipaddress AS ip, r.nasipaddress AS nas, "
                    "r.acctstarttime AS started, COALESCE(r.acctupdatetime, r.acctstarttime) AS updated, "
                    "(r.acctinputoctets + r.acctoutputoctets) AS bytes, a.phone, a.expires_at, "
                    "COALESCE(p.name,'Free trial') AS plan, c.name AS customer "
                    "FROM radacct r LEFT JOIN kn_access a ON a.username=r.username LEFT JOIN kn_plans p ON p.id=a.plan_id "
                    "LEFT JOIN kn_customers c ON c.mac=a.mac WHERE " + ONLINE + " ORDER BY r.acctstarttime DESC")
        return {"sessions": cur.fetchall()}

class PlanIn(BaseModel):
    name: str
    price: int
    duration_min: int
    down_mbps: int = 25
    up_mbps: int = 25
    popular: bool = False
    active: bool = True
    sort: int = 0

def check_plan(b):
    if (not b.name.strip() or not 1 <= b.price <= 100000 or not 1 <= b.duration_min <= 525600
            or not 1 <= b.down_mbps <= 1000 or not 1 <= b.up_mbps <= 1000):
        raise HTTPException(400, "Check the plan name, price, duration and speeds.")

@app.get("/api/admin/plans")
def a_plans(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT * FROM kn_plans ORDER BY sort, price")
        return {"plans": cur.fetchall()}

@app.post("/api/admin/plans")
def a_plan_create(b: PlanIn, who: str = Depends(admin_user)):
    check_plan(b)
    with tx() as cur:
        cur.execute("INSERT INTO kn_plans (name, price, duration_min, down_mbps, up_mbps, popular, active, sort) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                    (clean_text(b.name, 60), b.price, b.duration_min, b.down_mbps, b.up_mbps, int(b.popular), int(b.active), b.sort))
        audit(cur, who, "Plan created", "%s KSh %d" % (b.name, b.price))
    return {"ok": True}

@app.put("/api/admin/plans/{pid}")
def a_plan_update(pid: int, b: PlanIn, who: str = Depends(admin_user)):
    check_plan(b)
    with tx() as cur:
        cur.execute("UPDATE kn_plans SET name=%s, price=%s, duration_min=%s, down_mbps=%s, up_mbps=%s, popular=%s, active=%s, sort=%s WHERE id=%s",
                    (clean_text(b.name, 60), b.price, b.duration_min, b.down_mbps, b.up_mbps, int(b.popular), int(b.active), b.sort, pid))
        audit(cur, who, "Plan updated", "#%d %s KSh %d %s" % (pid, b.name, b.price, "active" if b.active else "hidden"))
    return {"ok": True}

class VoucherGenIn(BaseModel):
    plan_id: int
    count: int = 1
    duration_min: int | None = None
    note: str = ""
    redeem_by: dt.date | None = None

@app.get("/api/admin/vouchers")
def a_vouchers(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT v.*, p.name AS plan FROM kn_vouchers v LEFT JOIN kn_plans p ON p.id=v.plan_id ORDER BY v.created_at DESC LIMIT 500")
        return {"vouchers": cur.fetchall()}

@app.post("/api/admin/vouchers")
def a_voucher_gen(b: VoucherGenIn, who: str = Depends(admin_user)):
    if not 1 <= b.count <= 200:
        raise HTTPException(400, "Create between 1 and 200 vouchers at a time.")
    if b.duration_min is not None and not 1 <= b.duration_min <= 525600:
        raise HTTPException(400, "Custom duration must be between 1 minute and 1 year.")
    codes = []
    with tx() as cur:
        plan = get_plan(cur, b.plan_id, active_only=False)
        while len(codes) < b.count:
            c = "KN" + "".join(secrets.choice(ALPH) for _ in range(8))
            cur.execute("INSERT IGNORE INTO kn_vouchers (code, plan_id, duration_min, note, redeem_by) VALUES (%s,%s,%s,%s,%s)",
                        (c, plan["id"], b.duration_min, clean_text(b.note, 100), b.redeem_by))
            if cur.rowcount:
                codes.append(c)
        audit(cur, who, "Vouchers created", "%d x %s" % (b.count, plan["name"]))
    return {"codes": codes}

@app.post("/api/admin/vouchers/{code}/void")
def a_voucher_void(code: str, who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("UPDATE kn_vouchers SET status='void' WHERE code=%s AND status='unused'", (code,))
        if not cur.rowcount:
            raise HTTPException(409, "Only unused vouchers can be voided.")
        audit(cur, who, "Voucher voided", code)
    return {"ok": True}

class AnnIn(BaseModel):
    title: str
    body: str = ""
    state: str = "active"

@app.get("/api/admin/announcements")
def a_anns(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT * FROM kn_announcements ORDER BY id DESC LIMIT 100")
        return {"announcements": cur.fetchall()}

@app.post("/api/admin/announcements")
def a_ann_create(b: AnnIn, who: str = Depends(admin_user)):
    if not b.title.strip() or b.state not in ("active", "resolved", "hidden"):
        raise HTTPException(400, "Enter a title.")
    with tx() as cur:
        cur.execute("INSERT INTO kn_announcements (title, body, state) VALUES (%s,%s,%s)", (clean_text(b.title, 120), clean_text(b.body, 2000), b.state))
        audit(cur, who, "Status update posted", b.title)
    return {"ok": True}

@app.put("/api/admin/announcements/{aid}")
def a_ann_update(aid: int, b: AnnIn, who: str = Depends(admin_user)):
    if not b.title.strip() or b.state not in ("active", "resolved", "hidden"):
        raise HTTPException(400, "Check the title and state.")
    with tx() as cur:
        cur.execute("UPDATE kn_announcements SET title=%s, body=%s, state=%s WHERE id=%s", (clean_text(b.title, 120), clean_text(b.body, 2000), b.state, aid))
        audit(cur, who, "Status update changed", "#%d %s (%s)" % (aid, b.title, b.state))
    return {"ok": True}

NUM_KEYS = {"auto_started": (0, 1), "auto_warn": (0, 1), "auto_ended": (0, 1), "auto_winback": (0, 1), "retain_usage_months": (1, 120), "retain_customer_months": (1, 120), "retain_phone_months": (1, 120), "retain_audit_months": (1, 120), "alert_push_enabled": (0, 1), "alert_heavy": (0, 1), "heavy_gb_hour": (0, 100), "weekly_report_enabled": (0, 1), "monthly_report_enabled": (0, 1), "elec_enabled": (0, 1), "elec_token_ksh": (0, 100000), "isp_cycle_days": (1, 366), "alert_wa_enabled": (0, 1), "alert_email_enabled": (0, 1), "alert_services": (0, 1), "alert_ap": (0, 1), "alert_payfail": (0, 1), "alert_backup": (0, 1), "alert_isp": (0, 1), "alert_capacity": (0, 1), "daily_summary_enabled": (0, 1), "alert_bigsale_min": (0, 1000000), "isp_line_mbps": (0, 10000), "code_move_enabled": (0, 1), "reminder_minutes": (5, 120), "speedtest_gap": (30, 3600), "mpesa_paused": (0, 1), "isp_monthly_cost": (0, 100000000), "isp_due_day": (1, 28), "default_down_mbps": (1, 1000), "default_up_mbps": (1, 1000), "max_session_min": (0, 1440), "trial_enabled": (0, 1), "trial_minutes": (1, 120), "trial_window_days": (1, 90),
            "trial_down_mbps": (1, 1000), "trial_up_mbps": (1, 1000)}
TEXT_KEYS = {"mpesa_payee_name": 40, "legal_email": 120, "elec_watts": 8, "elec_token_kwh": 8, "alert_email_to": 120, "daily_summary_time": 5, "isp_name": 60, "brand_name": 40, "headline": 80, "subheadline": 160, "promo_text": 160, "whatsapp": 15}

@app.get("/api/admin/settings")
def a_settings(who: str = Depends(admin_user)):
    with tx() as cur:
        return {"settings": settings(cur), "mpesa_env": CFG.get("mpesa_env"), "mpesa_ready": bool(CFG.get("mpesa_key"))}

@app.put("/api/admin/settings")
def a_settings_update(b: dict, who: str = Depends(admin_user)):
    with tx() as cur:
        for k, v in b.items():
            if k in NUM_KEYS:
                lo, hi = NUM_KEYS[k]
                try:
                    n = int(v)
                except (TypeError, ValueError):
                    raise HTTPException(400, "Invalid value for %s" % k)
                if not lo <= n <= hi:
                    raise HTTPException(400, "%s must be between %d and %d" % (k, lo, hi))
                val = str(n)
            elif k in TEXT_KEYS:
                val = clean_text(str(v), TEXT_KEYS[k])
                if k == "alert_email_to" and val and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", val):
                    raise HTTPException(400, "Enter a valid email address.")
                if k == "daily_summary_time" and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", val):
                    raise HTTPException(400, "Summary time must look like 21:00.")
                if k in ("elec_watts", "elec_token_kwh"):
                    try:
                        fv = float(val)
                    except ValueError:
                        raise HTTPException(400, "Enter a number, e.g. 3.3")
                    if not 0 <= fv <= 1000:
                        raise HTTPException(400, "Enter a number between 0 and 1000.")
                if k == "legal_email" and val and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", val):
                    raise HTTPException(400, "Enter a valid contact email, or leave it empty.")
                if k == "whatsapp" and val and not re.fullmatch(r"254\d{9}", val):
                    raise HTTPException(400, "WhatsApp number must look like 2547XXXXXXXX")
            elif k in ("check_ap", "check_device"):
                if v not in ("off", "log", "enforce"):
                    raise HTTPException(400, "Choose off, log or enforce.")
                val = v
            elif k == "ap_login_method":
                if v not in ("get", "post"):
                    raise HTTPException(400, "Login method must be get or post")
                val = v
            else:
                continue
            cur.execute("REPLACE INTO kn_settings (k, v) VALUES (%s,%s)", (k, val))
        if any(k in b for k in ("default_down_mbps", "default_up_mbps", "max_session_min")):
            cur.execute("SELECT username, password, expires_at FROM kn_access WHERE expires_at>NOW()")
            for a in cur.fetchall():
                write_radius(cur, a["username"], a["password"], a["expires_at"])
        audit(cur, who, "Settings changed", json.dumps(b))
    return {"ok": True}

@app.get("/api/admin/audit")
def a_audit(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT * FROM kn_audit ORDER BY id DESC LIMIT 300")
        return {"audit": cur.fetchall()}

# ---------------- network / access points ----------------
def hexmac(m):
    return re.sub(r"[^0-9A-Fa-f]", "", m or "").upper()

class APIn(BaseModel):
    name: str
    location: str = ""
    nas_id: str = ""
    ap_mac: str = ""
    notes: str = ""
    enabled: bool = True

def check_ap(b):
    if not b.name.strip():
        raise HTTPException(400, "Enter a name for the access point.")
    if b.nas_id.strip() and not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", b.nas_id.strip()):
        raise HTTPException(400, "NAS ID can only use letters, numbers, dots, dashes and underscores.")
    if not b.ap_mac.strip():
        return None
    h = hexmac(b.ap_mac)
    if len(h) != 12:
        raise HTTPException(400, "AP MAC should look like AA-BB-CC-00-00-01.")
    return "-".join(h[i:i + 2] for i in range(0, 12, 2))

@app.get("/api/admin/network")
def a_network(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT * FROM kn_aps ORDER BY id")
        aps = cur.fetchall()
        cur.execute("SELECT LEFT(REPLACE(REPLACE(UPPER(calledstationid),'-',''),':',''),12) AS apmac, "
                    "MAX(COALESCE(acctupdatetime, acctstarttime)) AS last_seen, "
                    "SUM(acctstoptime IS NULL AND COALESCE(acctupdatetime, acctstarttime) > NOW() - INTERVAL 15 MINUTE) AS online, "
                    "COUNT(DISTINCT CASE WHEN acctstarttime > NOW() - INTERVAL 1 DAY THEN callingstationid END) AS devices_24h "
                    "FROM radacct WHERE acctstarttime > NOW() - INTERVAL 30 DAY GROUP BY apmac")
        seen = {r["apmac"]: r for r in cur.fetchall() if r["apmac"] and re.fullmatch(r"[0-9A-F]{12}", r["apmac"])}
    known = set()
    for a in aps:
        h = hexmac(a["ap_mac"])
        s = seen.get(h) if h else None
        a["last_seen"] = s["last_seen"] if s else None
        a["online"] = int(s["online"] or 0) if s else 0
        a["devices_24h"] = int(s["devices_24h"] or 0) if s else 0
        if h:
            known.add(h)
    unknown = [{"ap_mac": "-".join(k[i:i + 2] for i in range(0, 12, 2)), "last_seen": v["last_seen"],
                "devices_24h": int(v["devices_24h"] or 0)} for k, v in seen.items() if k not in known]
    ip = CFG.get("public_ip", "")
    return {"setup": {"radius_ip": ip, "auth_port": 1812, "acct_port": 1813, "secret": CFG.get("radius_secret", ""),
                      "portal_url": CFG["public_url"] + "/", "interim": 300, "free_auth_ip": ip + " / 32"},
            "aps": aps, "unknown": unknown}

@app.post("/api/admin/aps")
def a_ap_create(b: APIn, who: str = Depends(admin_user)):
    mac = check_ap(b)
    with tx() as cur:
        cur.execute("INSERT INTO kn_aps (name, location, nas_id, ap_mac, notes, enabled) VALUES (%s,%s,%s,%s,%s,%s)",
                    (clean_text(b.name, 60), clean_text(b.location, 80), b.nas_id.strip() or None, mac, clean_text(b.notes, 200), int(b.enabled)))
        audit(cur, who, "Access point added", "%s %s" % (b.name, mac or ""))
    return {"ok": True}

@app.put("/api/admin/aps/{aid}")
def a_ap_update(aid: int, b: APIn, who: str = Depends(admin_user)):
    mac = check_ap(b)
    with tx() as cur:
        cur.execute("UPDATE kn_aps SET name=%s, location=%s, nas_id=%s, ap_mac=%s, notes=%s, enabled=%s WHERE id=%s",
                    (clean_text(b.name, 60), clean_text(b.location, 80), b.nas_id.strip() or None, mac, clean_text(b.notes, 200), int(b.enabled), aid))
        audit(cur, who, "Access point updated", "#%d %s %s" % (aid, b.name, "enabled" if b.enabled else "disabled"))
    return {"ok": True}

@app.delete("/api/admin/aps/{aid}")
def a_ap_delete(aid: int, who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("DELETE FROM kn_aps WHERE id=%s", (aid,))
        audit(cur, who, "Access point removed", "#%d" % aid)
    return {"ok": True}

# ---------------- installable app + expiry reminders ----------------
from fastapi.responses import JSONResponse

@app.get("/manifest.webmanifest")
def web_manifest():
    with tx() as cur:
        st = settings(cur)
    b = st.get("brand_name") or "{{BRAND}}"
    return JSONResponse({"name": b + " Wi-Fi", "short_name": b, "start_url": "/?source=app", "scope": "/",
                         "display": "standalone", "background_color": "#0f172a", "theme_color": "#0f172a",
                         "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
                                   {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"}]},
                        media_type="application/manifest+json")

@app.get("/sw.js")
def service_worker():
    return FileResponse(os.path.join(BASE, "static", "sw.js"), media_type="application/javascript",
                        headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})

def _icon(fn):
    def handler():
        return FileResponse(os.path.join(BASE, "static", fn), media_type="image/png", headers={"Cache-Control": "public, max-age=604800"})
    return handler
for _fn in ("icon-192.png", "icon-512.png", "apple-touch-icon.png"):
    app.get("/" + _fn)(_icon(_fn))

class PushSubIn(BaseModel):
    mac: str
    endpoint: str
    p256dh: str
    auth: str

class PushUnsubIn(BaseModel):
    endpoint: str

@app.post("/api/push/subscribe")
def push_subscribe(b: PushSubIn):
    mac = norm_mac(b.mac)
    limit("push:" + mac, 10, 600)
    if not b.endpoint.startswith("https://") or len(b.endpoint) > 500 or len(b.p256dh) > 200 or len(b.auth) > 100:
        raise HTTPException(400, "Could not turn on reminders on this browser.")
    with tx() as cur:
        cur.execute("INSERT INTO kn_push (mac, endpoint, p256dh, auth) VALUES (%s,%s,%s,%s) "
                    "ON DUPLICATE KEY UPDATE mac=VALUES(mac), p256dh=VALUES(p256dh), auth=VALUES(auth)",
                    (mac, b.endpoint, b.p256dh, b.auth))
    return {"ok": True}

@app.post("/api/push/unsubscribe")
def push_unsubscribe(b: PushUnsubIn):
    with tx() as cur:
        cur.execute("DELETE FROM kn_push WHERE endpoint=%s", (b.endpoint,))
    return {"ok": True}

def push_reminders():
    try:
        with tx() as _c:
            if settings(_c).get("auto_warn", "1") == "1":
                return
    except Exception:
        pass
    from pywebpush import webpush, WebPushException
    with tx() as cur:
        cur.execute("SELECT p.id, p.endpoint, p.p256dh, p.auth, p.reminded_for, p.ended_for, a.expires_at, a.starts_at, "
                    "COALESCE(c.name,'') AS name FROM kn_push p "
                    "JOIN kn_access a ON a.mac=p.mac AND a.expires_at=(SELECT MAX(expires_at) FROM kn_access WHERE mac=p.mac) "
                    "LEFT JOIN kn_customers c ON c.mac=p.mac "
                    "WHERE a.expires_at BETWEEN NOW() - INTERVAL 10 MINUTE AND NOW() + INTERVAL 125 MINUTE")
        rows = cur.fetchall()
        RM = int(settings(cur).get("reminder_minutes", 15) or 15)
    for r in rows:
        exp = r["expires_at"]
        left = (exp - now()).total_seconds()
        first = (r["name"] or "").strip().split(" ")[0]
        hi = (first + ", ") if first else ""
        if 0 < left <= RM * 60 and r["reminded_for"] != exp and (now() - r["starts_at"]).total_seconds() > 20 * 60:
            msg, col = {"title": "Your Wi-Fi ends in %d min" % max(1, round(left / 60)),
                        "body": hi + "top up now to stay connected.", "url": "/"}, "reminded_for"
        elif left <= 0 and r["ended_for"] != exp:
            msg, col = {"title": "Your Wi-Fi plan has ended",
                        "body": hi + "tap to pick a new plan and get back online.", "url": "/"}, "ended_for"
        else:
            continue
        try:
            webpush({"endpoint": r["endpoint"], "keys": {"p256dh": r["p256dh"], "auth": r["auth"]}}, json.dumps(msg),
                    vapid_private_key="/etc/kasinet/vapid_private.pem", vapid_claims={"sub": CFG["public_url"]}, ttl=900)
            with tx() as cur:
                cur.execute("UPDATE kn_push SET " + col + "=%s WHERE id=%s", (exp, r["id"]))
        except WebPushException as e:
            code = getattr(getattr(e, "response", None), "status_code", None)
            if code in (404, 410):
                with tx() as cur:
                    cur.execute("DELETE FROM kn_push WHERE id=%s", (r["id"],))

# ---------------- data usage & device controls ----------------
def _bounds(period):
    if re.fullmatch(r"\d{4}-\d{2}", period or ""):
        return "'%s-01'" % period, "('%s-01' + INTERVAL 1 MONTH)" % period
    return ({"today": "CURDATE()", "7d": "NOW() - INTERVAL 7 DAY", "30d": "NOW() - INTERVAL 30 DAY"}.get(period, "CURDATE()"),
            "NOW() + INTERVAL 1 DAY")

@app.get("/api/admin/usage")
def a_usage(period: str = "today", who: str = Depends(admin_user)):
    since, until = _bounds(period)
    with tx() as cur:
        st = settings(cur)
        cur.execute("SELECT a.mac, SUM(r.acctoutputoctets) AS down_b, SUM(r.acctinputoctets) AS up_b, COUNT(*) AS sessions, "
                    "MAX(r.acctstoptime IS NULL AND COALESCE(r.acctupdatetime, r.acctstarttime) > NOW() - INTERVAL 15 MINUTE) AS online, "
                    "MAX(COALESCE(r.acctupdatetime, r.acctstarttime)) AS last_seen "
                    "FROM radacct r JOIN kn_access a ON a.username=r.username "
                    "WHERE COALESCE(r.acctupdatetime, r.acctstarttime) >= " + since + " AND COALESCE(r.acctupdatetime, r.acctstarttime) < " + until + " GROUP BY a.mac")
        rows = {r["mac"]: r for r in cur.fetchall()}
        cur.execute("SELECT * FROM kn_customers")
        cust = {c["mac"]: c for c in cur.fetchall()}
        cur.execute("SELECT a.mac, a.expires_at, COALESCE(p.name,'Free trial') AS plan FROM kn_access a "
                    "LEFT JOIN kn_plans p ON p.id=a.plan_id WHERE a.expires_at>NOW()")
        act = {a["mac"]: a for a in cur.fetchall()}
    dd, du = int(st.get("default_down_mbps", 12)), int(st.get("default_up_mbps", 12))
    macs = set(rows) | set(act) | {m for m, c in cust.items() if c["blocked"] or c["speed_down"]}
    out = []
    for m in macs:
        r, c, a = rows.get(m) or {}, cust.get(m) or {}, act.get(m)
        down_b, up_b = int(r.get("down_b") or 0), int(r.get("up_b") or 0)
        out.append({"mac": m, "name": c.get("name") or "", "phone": c.get("phone") or "",
                    "down_b": down_b, "up_b": up_b, "total_b": down_b + up_b, "sessions": int(r.get("sessions") or 0),
                    "online": bool(r.get("online")), "last_seen": r.get("last_seen"),
                    "plan": a["plan"] if a else None, "expires_at": a["expires_at"] if a else None,
                    "speed_down": c.get("speed_down") or dd, "speed_up": c.get("speed_up") or du,
                    "custom_speed": bool(c.get("speed_down")), "blocked": bool(c.get("blocked")), "note": c.get("note") or ""})
    out.sort(key=lambda x: x["total_b"], reverse=True)
    return {"period": period, "devices": out, "total_down": sum(x["down_b"] for x in out),
            "total_up": sum(x["up_b"] for x in out), "default_down": dd, "default_up": du}

@app.get("/api/admin/device/{mac}")
def a_device(mac: str, who: str = Depends(admin_user)):
    mac = norm_mac(mac)
    with tx() as cur:
        st = settings(cur)
        cur.execute("SELECT * FROM kn_customers WHERE mac=%s", (mac,))
        c = cur.fetchone() or {}
        cur.execute("SELECT a.id, a.source, a.ref, a.starts_at, a.expires_at, (a.expires_at>NOW()) AS active, "
                    "COALESCE(p.name,'Free trial') AS plan FROM kn_access a LEFT JOIN kn_plans p ON p.id=a.plan_id "
                    "WHERE a.mac=%s ORDER BY a.expires_at DESC LIMIT 20", (mac,))
        acc = cur.fetchall()
        cur.execute("SELECT r.acctstarttime AS started, r.acctstoptime AS stopped, r.acctsessiontime AS secs, "
                    "r.acctoutputoctets AS down_b, r.acctinputoctets AS up_b, r.framedipaddress AS ip, r.acctterminatecause AS cause "
                    "FROM radacct r JOIN kn_access a ON a.username=r.username WHERE a.mac=%s ORDER BY r.radacctid DESC LIMIT 30", (mac,))
        sess = cur.fetchall()
        cur.execute("SELECT "
                    "COALESCE(SUM(CASE WHEN COALESCE(r.acctupdatetime,r.acctstarttime)>=CURDATE() THEN r.acctoutputoctets+r.acctinputoctets END),0) AS today, "
                    "COALESCE(SUM(CASE WHEN COALESCE(r.acctupdatetime,r.acctstarttime)>=NOW()-INTERVAL 7 DAY THEN r.acctoutputoctets+r.acctinputoctets END),0) AS d7, "
                    "COALESCE(SUM(r.acctoutputoctets+r.acctinputoctets),0) AS total "
                    "FROM radacct r JOIN kn_access a ON a.username=r.username WHERE a.mac=%s", (mac,))
        use = cur.fetchone()
        cur.execute("SELECT id, amount, status, receipt, created_at FROM kn_payments WHERE mac=%s OR moved_to=%s ORDER BY id DESC LIMIT 20", (mac, mac))
        pays = cur.fetchall()
        cur.execute("SELECT COUNT(*) AS n, MAX(used_at) AS last FROM kn_trials WHERE mac=%s", (mac,))
        trials = cur.fetchone()
        try:
            cur.execute("SELECT COUNT(*) AS n FROM kn_push WHERE mac=%s", (mac,))
            push = cur.fetchone()["n"]
        except Exception:
            push = 0
    cur_plan = next((x for x in acc if x["active"]), None)
    customer = {"name": c.get("name") or "", "phone": c.get("phone") or "", "speed_down": c.get("speed_down"),
                "speed_up": c.get("speed_up"), "blocked": bool(c.get("blocked")), "block_reason": c.get("block_reason") or "",
                "note": c.get("note") or "", "created_at": c.get("created_at")}
    return {"mac": mac, "customer": customer, "current": cur_plan, "access": acc, "sessions": sess,
            "usage": {"today": int(use["today"]), "d7": int(use["d7"]), "total": int(use["total"])},
            "payments": pays, "trials": {"n": int(trials["n"]), "last": trials["last"]}, "push": int(push),
            "default_down": int(st.get("default_down_mbps", 12)), "default_up": int(st.get("default_up_mbps", 12))}

class DeviceIn(BaseModel):
    name: str = ""
    speed_down: int | None = None
    speed_up: int | None = None
    blocked: bool = False
    block_reason: str = ""
    note: str = ""

@app.put("/api/admin/device/{mac}")
def a_device_update(mac: str, b: DeviceIn, who: str = Depends(admin_user)):
    mac = norm_mac(mac)
    for v in (b.speed_down, b.speed_up):
        if v is not None and not 1 <= v <= 1000:
            raise HTTPException(400, "Speed must be between 1 and 1000 Mbps.")
    with tx() as cur:
        cur.execute("INSERT INTO kn_customers (mac, name, speed_down, speed_up, blocked, block_reason, note) VALUES (%s,%s,%s,%s,%s,%s,%s) "
                    "ON DUPLICATE KEY UPDATE name=VALUES(name), speed_down=VALUES(speed_down), speed_up=VALUES(speed_up), "
                    "blocked=VALUES(blocked), block_reason=VALUES(block_reason), note=VALUES(note)",
                    (mac, clean_text(b.name, 60) or None, b.speed_down, b.speed_up, int(b.blocked),
                     clean_text(b.block_reason, 200), clean_text(b.note, 200)))
        rewrite_device(cur, mac)
        audit(cur, who, "Device updated", "%s speed %s/%s%s" % (mac, b.speed_down or "default", b.speed_up or "default",
                                                             " BLOCKED: " + b.block_reason if b.blocked else ""))
    return {"ok": True}

@app.get("/api/admin/traffic")
def a_traffic(hours: int = 24, who: str = Depends(admin_user)):
    hours = max(1, min(hours, 720))
    with tx() as cur:
        cur.execute("SELECT at, online, total_bytes, active_plans FROM kn_stats WHERE at > NOW() - INTERVAL %s HOUR ORDER BY at", (hours,))
        rows = cur.fetchall()
        cur.execute("SELECT "
                    "COALESCE(SUM(CASE WHEN COALESCE(acctupdatetime,acctstarttime)>=CURDATE() THEN acctinputoctets+acctoutputoctets END),0) AS today, "
                    "COALESCE(SUM(CASE WHEN COALESCE(acctupdatetime,acctstarttime)>=NOW()-INTERVAL 7 DAY THEN acctinputoctets+acctoutputoctets END),0) AS d7 "
                    "FROM radacct")
        tot = cur.fetchone()
        cur.execute("SELECT COALESCE(MAX(online),0) AS peak FROM kn_stats WHERE at>=CURDATE()")
        peak = cur.fetchone()["peak"]
    points, prev = [], None
    for r in rows:
        rate = None
        if prev:
            dt = (r["at"] - prev["at"]).total_seconds()
            if dt > 0:
                rate = round(max(0, int(r["total_bytes"]) - int(prev["total_bytes"])) * 8 / dt / 1e6, 2)
        points.append({"at": r["at"], "online": r["online"], "mbps": rate, "active": r["active_plans"]})
        prev = r
    return {"points": points, "data_today": int(tot["today"]), "data_7d": int(tot["d7"]), "peak_online_today": int(peak or 0)}

# ---------------- usage breakdown (per access point, per day) ----------------
@app.get("/api/admin/usage/breakdown")
def a_usage_breakdown(period: str = "today", who: str = Depends(admin_user)):
    since, until = _bounds(period)
    W = "COALESCE(r.acctupdatetime, r.acctstarttime)"
    rng = W + " >= " + since + " AND " + W + " < " + until
    with tx() as cur:
        cur.execute("SELECT LEFT(REPLACE(REPLACE(UPPER(r.calledstationid),'-',''),':',''),12) AS apmac, "
                    "SUM(r.acctoutputoctets) AS down_b, SUM(r.acctinputoctets) AS up_b, COUNT(DISTINCT r.username) AS logins "
                    "FROM radacct r WHERE " + rng + " GROUP BY apmac")
        aprows = cur.fetchall()
        cur.execute("SELECT DATE(" + W + ") AS d, SUM(r.acctoutputoctets) AS down_b, SUM(r.acctinputoctets) AS up_b "
                    "FROM radacct r WHERE " + rng + " GROUP BY d ORDER BY d")
        daily = cur.fetchall()
        cur.execute("SELECT name, ap_mac FROM kn_aps")
        aps = cur.fetchall()
    names = {re.sub(r"[^0-9A-F]", "", (a["ap_mac"] or "").upper()): a["name"] for a in aps if a["ap_mac"]}
    out = []
    for r in aprows:
        k = r["apmac"] or ""
        if k in names:
            nm = names[k]
        elif re.fullmatch(r"[0-9A-F]{12}", k):
            nm = "Unregistered " + "-".join(k[i:i + 2] for i in range(0, 12, 2))
        else:
            nm = "Unknown access point"
        out.append({"ap": nm, "ap_mac": k, "down_b": int(r["down_b"] or 0), "up_b": int(r["up_b"] or 0), "logins": int(r["logins"] or 0)})
    for k, nm in names.items():
        if not any(o["ap_mac"] == k for o in out):
            out.append({"ap": nm, "ap_mac": k, "down_b": 0, "up_b": 0, "logins": 0})
    for o in out:
        o["total_b"] = o["down_b"] + o["up_b"]
    out.sort(key=lambda x: x["total_b"], reverse=True)
    return {"aps": out, "daily": [{"d": x["d"], "down_b": int(x["down_b"] or 0), "up_b": int(x["up_b"] or 0)} for x in daily]}

# ---------------- finance ----------------
class LedgerIn(BaseModel):
    date: dt.date
    kind: str = "expense"
    category: str
    amount: int
    note: str = ""

@app.get("/api/admin/finance")
def a_finance(month: str = "", who: str = Depends(admin_user)):
    import math
    today = dt.date.today()
    if not re.fullmatch(r"\d{4}-\d{2}", month or ""):
        month = today.strftime("%Y-%m")
    y, m = map(int, month.split("-"))
    start = dt.date(y, m, 1)
    end = dt.date(y + (m == 12), m % 12 + 1, 1)
    days_in = (end - start).days
    current = start <= today < end
    elapsed = (today - start).days + 1 if current else (days_in if today >= end else 0)
    with tx() as cur:
        st = settings(cur)
        cur.execute("SELECT COALESCE(SUM(amount),0) AS rev, COUNT(*) AS n FROM kn_payments WHERE status='paid' AND created_at >= %s AND created_at < %s", (start, end))
        pay = cur.fetchone()
        cur.execute("SELECT DATE(created_at) AS d, SUM(amount) AS total, COUNT(*) AS n FROM kn_payments WHERE status='paid' "
                    "AND created_at >= %s AND created_at < %s GROUP BY d ORDER BY d", (start, end))
        daily = cur.fetchall()
        cur.execute("SELECT COALESCE(pl.name,'Unknown') AS plan, COUNT(*) AS n, SUM(p.amount) AS total FROM kn_payments p "
                    "LEFT JOIN kn_plans pl ON pl.id=p.plan_id WHERE p.status='paid' AND p.created_at >= %s AND p.created_at < %s "
                    "GROUP BY plan ORDER BY total DESC", (start, end))
        by_plan = cur.fetchall()
        cur.execute("SELECT * FROM kn_ledger WHERE date >= %s AND date < %s ORDER BY date DESC, id DESC", (start, end))
        ledger = cur.fetchall()
        cur.execute("SELECT name, price FROM kn_plans WHERE active=1 ORDER BY popular DESC, sort LIMIT 1")
        pop = cur.fetchone()
    mpesa = int(pay["rev"])
    other_in = sum(x["amount"] for x in ledger if x["kind"] == "income")
    expenses = sum(x["amount"] for x in ledger if x["kind"] == "expense")
    isp_cost = int(st.get("isp_monthly_cost", 0) or 0)
    isp_recorded = any(x["kind"] == "expense" and x["category"].strip().lower() == "internet (isp)" for x in ledger)
    costs = expenses + (0 if isp_recorded else isp_cost)
    income = mpesa + other_in
    daily_avg = income / elapsed if elapsed else 0
    projected = round(daily_avg * days_in) if current else income
    remaining = max(0, costs - income)
    be = {"reached": costs > 0 and income >= costs, "remaining": remaining, "eta": None, "on_track": None,
          "sales_needed": None, "sales_plan": None}
    if current and remaining > 0 and daily_avg > 0:
        eta = today + dt.timedelta(days=math.ceil(remaining / daily_avg))
        be["eta"], be["on_track"] = eta.isoformat(), eta < end
    if remaining > 0 and pop and pop["price"]:
        be["sales_needed"], be["sales_plan"] = math.ceil(remaining / pop["price"]), pop["name"]
    due_day = min(int(st.get("isp_due_day", 1) or 1), 28)
    nxt = dt.date(today.year, today.month, due_day)
    if nxt < today:
        nxt = dt.date(today.year + (today.month == 12), today.month % 12 + 1, due_day)
    return {"month": month, "current": current, "days_in": days_in, "elapsed": elapsed,
            "mpesa": mpesa, "mpesa_count": int(pay["n"]), "other_income": other_in, "income": income,
            "expenses": expenses, "costs": costs, "profit": income - costs,
            "daily_avg": round(daily_avg), "projected": projected, "breakeven": be,
            "isp": {"name": st.get("isp_name", ""), "monthly": isp_cost, "due_day": due_day, "next_due": nxt.isoformat(), "recorded": isp_recorded},
            "daily": daily, "by_plan": by_plan, "ledger": ledger}

@app.post("/api/admin/ledger")
def a_ledger_add(b: LedgerIn, who: str = Depends(admin_user)):
    if b.kind not in ("income", "expense") or not b.category.strip() or not 1 <= b.amount <= 100000000:
        raise HTTPException(400, "Check the type, category and amount.")
    with tx() as cur:
        cur.execute("INSERT INTO kn_ledger (date, kind, category, amount, note, created_by) VALUES (%s,%s,%s,%s,%s,%s)",
                    (b.date, b.kind, clean_text(b.category, 40), b.amount, clean_text(b.note, 200), who))
        audit(cur, who, "Income added" if b.kind == "income" else "Expense added", "%s KSh %d %s" % (b.category, b.amount, b.note))
    return {"ok": True}

@app.delete("/api/admin/ledger/{lid}")
def a_ledger_delete(lid: int, who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT * FROM kn_ledger WHERE id=%s", (lid,))
        x = cur.fetchone()
        if not x:
            raise HTTPException(404, "Not found")
        cur.execute("DELETE FROM kn_ledger WHERE id=%s", (lid,))
        audit(cur, who, "Ledger entry removed", "%s %s KSh %d on %s" % (x["kind"], x["category"], x["amount"], x["date"]))
    return {"ok": True}

# ---------------- security: two-step sign-in & admin accounts ----------------
import hmac as _hmac, struct as _struct
_totp_pending = {}

def totp_now(secret, t=None, step=30):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((t if t is not None else time.time()) // step)
    h = _hmac.new(key, _struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return "%06d" % ((_struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)

def totp_ok(secret, code):
    code = re.sub(r"\D", "", code or "")
    if len(code) != 6:
        return False
    t = time.time()
    return any(secrets.compare_digest(totp_now(secret, t + d * 30), code) for d in (-1, 0, 1))

class CodeIn(BaseModel):
    code: str = ""

class AdminNewIn(BaseModel):
    username: str
    password: str

class PwIn(BaseModel):
    current: str
    new: str

def _admin_row(cur, who):
    cur.execute("SELECT * FROM kn_admins WHERE username=%s", (who,))
    return cur.fetchone()

@app.get("/api/admin/admins")
def a_admins(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT id, username, (totp_secret IS NOT NULL) AS totp, created_at FROM kn_admins ORDER BY id")
        rows = cur.fetchall()
    return {"admins": rows, "me": next((r for r in rows if r["username"] == who), None)}

@app.post("/api/admin/admins")
def a_admin_add(b: AdminNewIn, who: str = Depends(admin_user)):
    u = b.username.strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{3,40}", u):
        raise HTTPException(400, "Username: 3-40 letters, numbers, dots, dashes or underscores.")
    if len(b.password) < 10:
        raise HTTPException(400, "Password must be at least 10 characters.")
    with tx() as cur:
        cur.execute("SELECT id FROM kn_admins WHERE username=%s", (u,))
        if cur.fetchone():
            raise HTTPException(409, "That username already exists.")
        cur.execute("INSERT INTO kn_admins (username, pw_hash) VALUES (%s,%s)", (u, hash_pw(b.password)))
        audit(cur, who, "Admin added", u)
    return {"ok": True}

@app.delete("/api/admin/admins/{aid}")
def a_admin_del(aid: int, who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT username FROM kn_admins WHERE id=%s", (aid,))
        r = cur.fetchone()
        if not r:
            raise HTTPException(404, "Not found")
        if r["username"] == who:
            raise HTTPException(400, "You can't remove your own account.")
        cur.execute("DELETE FROM kn_admin_sessions WHERE admin_id=%s", (aid,))
        cur.execute("DELETE FROM kn_admins WHERE id=%s", (aid,))
        audit(cur, who, "Admin removed", r["username"])
    return {"ok": True}

@app.post("/api/admin/password")
def a_password(b: PwIn, request: Request, who: str = Depends(admin_user)):
    if len(b.new) < 10:
        raise HTTPException(400, "New password must be at least 10 characters.")
    with tx() as cur:
        a = _admin_row(cur, who)
        if not check_pw(b.current, a["pw_hash"]):
            raise HTTPException(400, "Current password is wrong.")
        cur.execute("UPDATE kn_admins SET pw_hash=%s WHERE id=%s", (hash_pw(b.new), a["id"]))
        cur.execute("DELETE FROM kn_admin_sessions WHERE admin_id=%s AND token<>%s", (a["id"], sha(request.cookies.get("kn_admin", ""))))
        audit(cur, who, "Password changed", "other devices signed out")
    return {"ok": True}

@app.post("/api/admin/signout-others")
def a_signout_others(request: Request, who: str = Depends(admin_user)):
    with tx() as cur:
        a = _admin_row(cur, who)
        cur.execute("DELETE FROM kn_admin_sessions WHERE admin_id=%s AND token<>%s", (a["id"], sha(request.cookies.get("kn_admin", ""))))
        n = cur.rowcount
        audit(cur, who, "Signed out other devices", "%d session(s)" % n)
    return {"ok": True, "count": n}

@app.post("/api/admin/2fa/setup")
def a_2fa_setup(who: str = Depends(admin_user)):
    import io, urllib.parse, segno
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    _totp_pending[who] = secret
    uri = "otpauth://totp/{{BRAND}}:%s?secret=%s&issuer={{BRAND}}" % (urllib.parse.quote(who), secret)
    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=5, border=2, xmldecl=False)
    return {"secret": secret, "svg": buf.getvalue().decode()}

@app.post("/api/admin/2fa/enable")
def a_2fa_enable(b: CodeIn, who: str = Depends(admin_user)):
    secret = _totp_pending.get(who)
    if not secret:
        raise HTTPException(400, "Start the setup again.")
    if not totp_ok(secret, b.code):
        raise HTTPException(400, "That code didn't match. Check the time on your phone and try the newest code.")
    with tx() as cur:
        cur.execute("UPDATE kn_admins SET totp_secret=%s WHERE username=%s", (secret, who))
        audit(cur, who, "Two-step sign-in turned on")
    _totp_pending.pop(who, None)
    return {"ok": True}

@app.post("/api/admin/2fa/disable")
def a_2fa_disable(b: CodeIn, who: str = Depends(admin_user)):
    with tx() as cur:
        a = _admin_row(cur, who)
        if not a.get("totp_secret") or not totp_ok(a["totp_secret"], b.code):
            raise HTTPException(400, "Enter the current code from your app to turn it off.")
        cur.execute("UPDATE kn_admins SET totp_secret=NULL WHERE id=%s", (a["id"],))
        audit(cur, who, "Two-step sign-in turned off")
    return {"ok": True}

# ---------------- M-Pesa panel ----------------
class MTestIn(BaseModel):
    phone: str

@app.get("/api/admin/mpesa")
def a_mpesa(who: str = Depends(admin_user)):
    with tx() as cur:
        st = settings(cur)
        cur.execute("SELECT status, COUNT(*) AS n, COALESCE(SUM(amount),0) AS total FROM kn_payments WHERE created_at > NOW() - INTERVAL 1 DAY GROUP BY status")
        last24 = cur.fetchall()
        cur.execute("SELECT MAX(at) AS t FROM kn_audit WHERE actor='M-Pesa'")
        last_cb = cur.fetchone()["t"]
        cur.execute("SELECT MAX(updated_at) AS t FROM kn_payments WHERE status='paid'")
        last_paid = cur.fetchone()["t"]
    return {"payee": st.get("mpesa_payee_name", ""), "env": CFG.get("mpesa_env"), "ready": bool(CFG.get("mpesa_key")), "paused": st.get("mpesa_paused") == "1",
            "store": CFG.get("mpesa_shortcode"), "till": CFG.get("mpesa_partyb"), "type": CFG.get("mpesa_type"),
            "last_callback": last_cb, "last_paid": last_paid, "last24": last24}

@app.post("/api/admin/mpesa/test")
def a_mpesa_test(b: MTestIn, who: str = Depends(admin_user)):
    phone = norm_phone(b.phone)
    limit("mtest", 3, 600)
    try:
        j = stk_push(phone, 1)
    except Exception as e:
        j = {"errorMessage": type(e).__name__}
    ok = str(j.get("ResponseCode")) == "0"
    with tx() as cur:
        audit(cur, who, "M-Pesa test prompt", "%s %s" % (mask_phone(phone), "accepted" if ok else (j.get("errorMessage") or "failed")))
    return {"ok": ok, "message": j.get("CustomerMessage") or j.get("errorMessage") or j.get("ResponseDescription") or "No answer"}

# ---------------- system health ----------------
@app.get("/api/admin/health")
def a_health(who: str = Depends(admin_user)):
    import shutil, subprocess
    svc = {}
    for u in ("freeradius", "mariadb", "caddy", "kasinet", "kasinet-sweep.timer", "kasinet-backup.timer", "kasinet-keepalive"):
        try:
            svc[u] = subprocess.run(["systemctl", "is-active", u], capture_output=True, text=True, timeout=5).stdout.strip() or "unknown"
        except Exception:
            svc[u] = "unknown"
    du = shutil.disk_usage("/")
    mem = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":", 1)
        mem[k] = int(v.strip().split()[0]) * 1024
    with tx() as cur:
        st = settings(cur)
        cur.execute("SELECT at, details FROM kn_audit WHERE actor='System' AND action='Backup' ORDER BY id DESC LIMIT 1")
        bk = cur.fetchone()
        cur.execute("SELECT MAX(COALESCE(acctupdatetime, acctstarttime)) AS t FROM radacct")
        acct = cur.fetchone()["t"]
        cur.execute("SELECT COALESCE(SUM(reply='Access-Accept'),0) AS ok, COALESCE(SUM(reply='Access-Reject'),0) AS bad FROM radpostauth WHERE authdate > NOW() - INTERVAL 1 DAY")
        auth = cur.fetchone()
        cur.execute("SELECT COALESCE(SUM(data_length+index_length),0) AS b FROM information_schema.tables WHERE table_schema=DATABASE()")
        dbb = cur.fetchone()["b"]
        cur.execute("SELECT at, action, details FROM kn_audit WHERE actor='RADIUS' ORDER BY id DESC LIMIT 10")
        radlog = cur.fetchall()
    return {"services": svc,
            "disk": {"total": du.total, "used": du.used},
            "memory": {"total": mem.get("MemTotal", 0), "available": mem.get("MemAvailable", 0),
                       "swap_total": mem.get("SwapTotal", 0), "swap_free": mem.get("SwapFree", 0)},
            "load": os.getloadavg(), "uptime": float(open("/proc/uptime").read().split()[0]),
            "db_bytes": int(dbb), "last_backup": bk, "last_sweep": st.get("last_sweep"), "last_ap_report": acct,
            "logins_24h": {"accepted": int(auth["ok"]), "rejected": int(auth["bad"])},
            "checks": {"ap": st.get("check_ap", "log"), "device": st.get("check_device", "log")}, "radius_log": radlog}

# ---------------- portal: link this browser to a device ----------------
class LinkIn(BaseModel):
    receipt: str

@app.post("/api/link")
def link_browser(b: LinkIn, request: Request):
    limit("link:" + (request.client.host if request.client else "?"), 20, 600)
    code = re.sub(r"[^A-Z0-9]", "", (b.receipt or "").upper())
    if not re.fullmatch(r"[A-Z0-9]{10}", code):
        raise HTTPException(400, "Enter the 10-character M-Pesa code from your SMS.")
    with tx() as cur:
        cur.execute("SELECT mac, moved_to FROM kn_payments WHERE receipt=%s AND status='paid'", (code,))
        p = cur.fetchone()
    if not p:
        raise HTTPException(404, "We couldn't find a payment with that code. Check it and try again.")
    return {"mac": p["moved_to"] or p["mac"]}

# ---------------- owner alerts & daily summary ----------------
import smtplib as _smtp, ssl as _ssl, subprocess as _sub, shutil as _shutil
from email.message import EmailMessage as _Email
ALERT_STATE = "/var/lib/kasinet/alerts.json"

def _astate():
    try:
        return json.load(open(ALERT_STATE))
    except Exception:
        return {}

def _astate_put(fn):
    st = _astate()
    fn(st)
    try:
        tmp = ALERT_STATE + ".tmp"
        json.dump(st, open(tmp, "w"), default=str)
        os.replace(tmp, ALERT_STATE)
    except Exception:
        pass

def _flag(k, default=None):
    return _astate().get("flags", {}).get(k, default)

def _flag_set(k, v):
    _astate_put(lambda st: st.setdefault("flags", {}).__setitem__(k, v))

def _settings_safe():
    try:
        with tx() as cur:
            return settings(cur)
    except Exception:
        return None

def _svc(u):
    try:
        return _sub.run(["systemctl", "is-active", u], capture_output=True, text=True, timeout=5).stdout.strip() or "unknown"
    except Exception:
        return "unknown"

def send_whatsapp(text):
    phone, key = CFG.get("alert_wa_phone"), CFG.get("alert_wa_key")
    if not phone or not key:
        return "not set up"
    r = httpx.get("https://api.callmebot.com/whatsapp.php", params={"phone": phone, "text": text, "apikey": key}, timeout=30)
    return "sent" if r.status_code == 200 else "failed (%s)" % r.status_code

def send_email(subject, text, to=None):
    user, pw = CFG.get("smtp_user"), CFG.get("smtp_pass")
    if not user or not pw:
        return "not set up"
    m = _Email()
    m["Subject"], m["From"], m["To"] = subject, "{{BRAND}} <%s>" % user, to or user
    m.set_content(text)
    with _smtp.SMTP(CFG.get("smtp_host", "smtp.gmail.com"), int(CFG.get("smtp_port", 587)), timeout=30) as sm:
        sm.starttls(context=_ssl.create_default_context())
        sm.login(user, pw)
        sm.send_message(m)
    return "sent"

def notify(title, body="", key=None, every_min=0, st=None, force=False):
    if key and every_min and not force:
        last = _astate().get("sent", {}).get(key, 0)
        if time.time() - last < every_min * 60:
            return "suppressed"
    st = st or _settings_safe() or {}
    text = "{{BRAND}}: " + title + ("\n" + body if body else "")
    res = []
    if st.get("alert_wa_enabled", "0") == "1":
        try:
            res.append("WhatsApp " + send_whatsapp(text))
        except Exception as e:
            res.append("WhatsApp error " + type(e).__name__)
    if st.get("alert_email_enabled", "1") == "1":
        try:
            res.append("email " + send_email("{{BRAND}}: " + title, text, st.get("alert_email_to") or None))
        except Exception as e:
            res.append("email error " + type(e).__name__)
    if st.get("alert_push_enabled", "1") == "1":
        try:
            n = _admin_push_send(title, body, _alert_url(title, body))
            if n >= 0:
                res.append("phone %d" % n)
        except Exception as e:
            res.append("phone error " + type(e).__name__)
    result = ", ".join(res) or "no channel enabled"
    def upd(s):
        if key:
            s.setdefault("sent", {})[key] = time.time()
        h = s.setdefault("history", [])
        h.insert(0, {"at": now().isoformat(), "title": title, "body": body[:400], "result": result})
        del h[60:]
    _astate_put(upd)
    return result

def _gb(b):
    b = int(b or 0)
    return "%.1f GB" % (b / 1e9) if b >= 1e9 else "%.0f MB" % (b / 1e6)

def _isp_cycle_info():
    try:
        return a_isp_cycle(who="system")
    except Exception:
        return None

def _app_ok():
    try:
        return httpx.get("http://127.0.0.1:8000/api/status", timeout=10).status_code == 200
    except Exception:
        return False

def _ok_with_retry(fn, tries=3, wait=5):
    for i in range(tries):
        try:
            if fn():
                return True
        except Exception:
            pass
        if i < tries - 1:
            time.sleep(wait)
    return False

def run_monitors():
    st = _settings_safe()
    if st is None:
        notify("Database not responding", "The billing database didn't answer. Logins and payments may fail.",
               key="db", every_min=30, st={"alert_email_enabled": "1"})
        return
    on = lambda k: st.get(k, "1") == "1"
    if on("alert_services"):
        checks = [(u, name, (lambda u=u: _svc(u) == "active")) for u, name in
                  (("freeradius", "RADIUS (customer logins)"), ("caddy", "Web server / HTTPS"), ("mariadb", "Database"))]
        checks.append(("app", "Portal app", _app_ok))
        for key, name, fn in checks:
            k = "svc:" + key
            fails = int(_flag(k + ":fails", 0) or 0)
            if _ok_with_retry(fn):
                if _flag(k + ":alerted"):
                    notify(name + " is back up", "It's working normally again.", st=st)
                    _flag_set(k + ":alerted", False)
                if fails:
                    _flag_set(k + ":fails", 0)
            else:
                fails += 1
                _flag_set(k + ":fails", fails)
                if fails >= 3 and not _flag(k + ":alerted"):
                    notify(name + " is down", "It has failed every check for about 6 minutes. Customers may not be able to log in or pay.", st=st)
                    _flag_set(k + ":alerted", True)
        du = _shutil.disk_usage("/")
        if du.used / du.total > 0.85:
            notify("Server disk almost full", "%d%% used." % (du.used * 100 // du.total), key="disk", every_min=720, st=st)
    with tx() as cur:
        if on("alert_ap"):
            cur.execute("SELECT LEFT(REPLACE(REPLACE(UPPER(calledstationid),'-',''),':',''),12) AS ap, COUNT(*) AS n, "
                        "MAX(COALESCE(acctupdatetime, acctstarttime)) AS t FROM radacct "
                        "WHERE acctstoptime IS NULL AND acctstarttime > NOW() - INTERVAL 1 DAY GROUP BY ap")
            rows = cur.fetchall()
            cur.execute("SELECT name, ap_mac FROM kn_aps")
            names = {re.sub(r"[^0-9A-F]", "", (a["ap_mac"] or "").upper()): a["name"] for a in cur.fetchall()}
            for r in rows:
                if not r["t"] or not r["ap"]:
                    continue
                age = (now() - r["t"]).total_seconds() / 60
                k, nm = "ap:" + r["ap"], names.get(r["ap"], "Access point " + r["ap"])
                if 20 <= age <= 180 and not _flag(k):
                    notify(nm + " stopped reporting", "%d customer session(s) went quiet %d minutes ago. The EAP or its internet line may be down." % (r["n"], age), st=st)
                    _flag_set(k, True)
                elif age < 15 and _flag(k):
                    notify(nm + " is back online", "Reports are arriving again.", st=st)
                    _flag_set(k, False)
        if on("alert_payfail"):
            cur.execute("SELECT COALESCE(SUM(status IN ('failed','timeout')),0) AS bad, COALESCE(SUM(status='paid'),0) AS ok "
                        "FROM kn_payments WHERE created_at > NOW() - INTERVAL 30 MINUTE")
            p = cur.fetchone()
            if int(p["bad"]) >= 3 and int(p["ok"]) == 0:
                cur.execute("SELECT result_desc FROM kn_payments WHERE status IN ('failed','timeout') ORDER BY id DESC LIMIT 1")
                last = (cur.fetchone() or {}).get("result_desc") or "unknown"
                notify("M-Pesa payments failing", "%d failed or unconfirmed in the last 30 minutes, none paid. Last reason: %s" % (int(p["bad"]), last), key="payfail", every_min=60, st=st)
        thr = int(st.get("alert_bigsale_min", 180) or 0)
        cur.execute("SELECT COALESCE(MAX(id),0) AS m FROM kn_payments WHERE status='paid'")
        maxid = int(cur.fetchone()["m"])
        last_id = _flag("bigsale_last")
        if last_id is None:
            _flag_set("bigsale_last", maxid)
        elif maxid > int(last_id):
            if thr > 0:
                cur.execute("SELECT p.amount, p.phone, COALESCE(pl.name,'Plan') AS plan FROM kn_payments p LEFT JOIN kn_plans pl ON pl.id=p.plan_id "
                            "WHERE p.status='paid' AND p.id > %s AND p.amount >= %s ORDER BY p.id LIMIT 5", (int(last_id), thr))
                for x in cur.fetchall():
                    notify("Big sale: KSh %d" % x["amount"], "%s from %s." % (x["plan"], mask_phone(x["phone"])), st=st)
            _flag_set("bigsale_last", maxid)
        if on("alert_backup"):
            cur.execute("SELECT at, details FROM kn_audit WHERE actor='System' AND action='Backup' ORDER BY id DESC LIMIT 1")
            b = cur.fetchone()
            if not b or (now() - b["at"]).total_seconds() > 26 * 3600:
                notify("Backup didn't run", "No backup in over 26 hours. Check the backup timer.", key="backup:stale", every_min=720, st=st)
            elif "FAILED" in (b["details"] or ""):
                notify("Off-server backup copy failed", b["details"], key="backup:" + str(b["at"])[:10], every_min=1440, st=st)
        line = int(st.get("isp_line_mbps", 0) or 0)
        if on("alert_capacity") and line > 0:
            cur.execute("SELECT at, total_bytes FROM kn_stats WHERE at > NOW() - INTERVAL 16 MINUTE ORDER BY at")
            pts = cur.fetchall()
            if len(pts) >= 3:
                dt_ = (pts[-1]["at"] - pts[0]["at"]).total_seconds()
                rate = max(0, int(pts[-1]["total_bytes"]) - int(pts[0]["total_bytes"])) * 8 / dt_ / 1e6 if dt_ > 0 else 0
                if rate >= 0.8 * line:
                    notify("Network is busy", "About %.0f Mbps of your %d Mbps line (%d%%) over the last 15 minutes. If this happens often, consider a bigger ISP package." % (rate, line, rate * 100 / line), key="capacity", every_min=120, st=st)
    if on("alert_isp"):
        c = _isp_cycle_info()
        if c and c.get("has_cycle"):
            left = c["days_left"]
            if 0 < left <= 3:
                notify("ISP expires in %d day%s" % (left, "" if left == 1 else "s"), "%s ends on %s. Pay KSh %d to avoid downtime." % (c["provider"] or "Your ISP", c["expires_on"], c["amount"]),
                       key="isp:%s:%d" % (c["expires_on"], left), every_min=1440, st=st)
            elif -3 < left <= 0:
                notify("ISP has expired", "%s ended on %s. Record the renewal in Finance once paid." % (c["provider"] or "Your ISP", c["expires_on"]),
                       key="isp:exp:%s" % c["expires_on"], every_min=1440, st=st)

def daily_summary_text():
    with tx() as cur:
        q = lambda sql: (cur.execute(sql), cur.fetchone())[1]
        today = q("SELECT COUNT(*) AS n, COALESCE(SUM(amount),0) AS s, COUNT(DISTINCT mac) AS buyers FROM kn_payments WHERE status='paid' AND created_at >= CURDATE()")
        yest = q("SELECT COALESCE(SUM(amount),0) AS s FROM kn_payments WHERE status='paid' AND created_at >= CURDATE() - INTERVAL 1 DAY AND created_at < CURDATE()")
        new = q("SELECT COUNT(*) AS n FROM (SELECT mac, MIN(created_at) AS f FROM kn_payments WHERE status='paid' GROUP BY mac HAVING f >= CURDATE()) x")
        trials = q("SELECT COUNT(*) AS n FROM kn_trials WHERE used_at >= CURDATE()")
        t2p = q("SELECT COUNT(DISTINCT p.mac) AS n FROM kn_payments p JOIN kn_trials t ON t.mac=p.mac WHERE p.status='paid' AND p.created_at >= CURDATE() AND t.used_at < p.created_at")
        data = q("SELECT COALESCE(SUM(acctinputoctets+acctoutputoctets),0) AS b FROM radacct WHERE COALESCE(acctupdatetime, acctstarttime) >= CURDATE()")
        peak = q("SELECT COALESCE(MAX(online),0) AS n FROM kn_stats WHERE at >= CURDATE()")
        active = q("SELECT COUNT(*) AS n FROM kn_access WHERE expires_at > NOW()")
        bad = q("SELECT COUNT(*) AS n FROM kn_payments WHERE status IN ('failed','timeout') AND created_at >= CURDATE()")
        vouch = q("SELECT COUNT(*) AS n FROM kn_vouchers WHERE used_at >= CURDATE()")
        bk = q("SELECT at, details FROM kn_audit WHERE actor='System' AND action='Backup' ORDER BY id DESC LIMIT 1")
    alerts = sum(1 for h in _astate().get("history", []) if str(h.get("at", "")).startswith(dt.date.today().isoformat()) and not h["title"].startswith("Daily summary"))
    lines = [
        "💰 Sales: KSh %s from %d payment%s (yesterday KSh %s)" % (format(int(today["s"]), ","), today["n"], "" if today["n"] == 1 else "s", format(int(yest["s"]), ",")),
        "🧑 New paying customers: %d · Returning: %d" % (new["n"], max(0, today["buyers"] - new["n"])),
        "🎁 Free trials: %d · Trial users who paid today: %d" % (trials["n"], t2p["n"]),
        "🎟 Vouchers redeemed: %d" % vouch["n"],
        "📶 Data used: %s · Peak online: %d" % (_gb(data["b"]), peak["n"]),
        "✅ Active plans right now: %d" % active["n"],
    ]
    c = _isp_cycle_info()
    if c and c.get("has_cycle"):
        lines.append("🌐 ISP: %s · cycle profit KSh %s%s" % (("%d days left" % c["days_left"]) if c["days_left"] > 0 else "EXPIRED",
                     format(int(c["profit"]), ","), " (break-even reached)" if c["reached"] else " (KSh %s to break even)" % format(int(c["remaining"]), ",")))
    lines.append("⚠ Issues: %d failed/unconfirmed payment%s · %d alert%s today" % (bad["n"], "" if bad["n"] == 1 else "s", alerts, "" if alerts == 1 else "s"))
    lines.append("💾 Backup: " + (("%s · %s" % (str(bk["at"])[:16], "off-server OK" if "copied off-server" in (bk["details"] or "") else "check it")) if bk else "none yet"))
    return "\n".join(lines)

def maybe_daily_summary():
    st = _settings_safe()
    if not st or st.get("daily_summary_enabled", "1") != "1":
        return
    if now().strftime("%H:%M") < st.get("daily_summary_time", "21:00"):
        return
    d = dt.date.today().isoformat()
    if _flag("summary_day") == d:
        return
    _flag_set("summary_day", d)
    notify("Daily summary · " + dt.date.today().strftime("%a %d %b"), daily_summary_text(), st=st)

@app.get("/api/health/ping")
def health_ping():
    try:
        with tx() as cur:
            cur.execute("SELECT 1")
    except Exception:
        raise HTTPException(503, "degraded")
    if _svc("freeradius") != "active":
        raise HTTPException(503, "degraded")
    return {"status": "ok"}

class AlertTestIn(BaseModel):
    kind: str = "test"

@app.get("/api/admin/alerts")
def a_alerts(who: str = Depends(admin_user)):
    with tx() as cur:
        st = settings(cur)
    su = CFG.get("smtp_user") or ""
    keys = ["alert_email_enabled", "alert_email_to", "alert_services", "alert_ap", "alert_payfail",
            "alert_backup", "alert_isp", "alert_capacity", "alert_bigsale_min", "isp_line_mbps", "daily_summary_enabled", "daily_summary_time", "alert_heavy", "heavy_gb_hour", "weekly_report_enabled", "monthly_report_enabled", "alert_push_enabled"]
    return {"email": {"ready": bool(su and CFG.get("smtp_pass")), "from": su},
            "settings": {k: st.get(k, "") for k in keys}, "history": _astate().get("history", [])[:30]}

@app.post("/api/admin/alerts/test")
def a_alert_test(b: AlertTestIn, who: str = Depends(admin_user)):
    limit("alerttest", 5, 600)
    if b.kind in ("weekly", "monthly"):
        r = send_report(b.kind)
    elif b.kind == "summary":
        r = notify("Daily summary (preview) · " + dt.date.today().strftime("%a %d %b"), daily_summary_text())
    else:
        r = notify("Test alert", "If you can read this, {{BRAND}} alerts reach you. Sent by %s." % who)
    with tx() as cur:
        audit(cur, who, "Alert test sent", r)
    return {"result": r}

# ---------------- insights: funnel, heatmaps, capacity, retention, win-back ----------------
class VisitIn(BaseModel):
    mac: str

@app.post("/api/visit")
def portal_visit(b: VisitIn):
    try:
        mac = norm_mac(b.mac)
        limit("visit:" + mac, 30, 600)
    except HTTPException:
        return {"ok": False}
    with tx() as cur:
        cur.execute("INSERT INTO kn_visits (day, mac, first_at, visits) VALUES (CURDATE(), %s, NOW(), 1) "
                    "ON DUPLICATE KEY UPDATE visits=visits+1", (mac,))
    return {"ok": True}

@app.get("/api/admin/insights")
def a_insights(days: int = 30, who: str = Depends(admin_user)):
    days = max(1, min(days, 365))
    since = now() - dt.timedelta(days=days)
    with tx() as cur:
        def one(sql, args=None):
            cur.execute(sql, args)
            return cur.fetchone()
        visitors = int(one("SELECT COUNT(DISTINCT mac) AS n FROM kn_visits WHERE day >= %s", (since.date(),))["n"])
        visit_start = one("SELECT MIN(day) AS d FROM kn_visits")["d"]
        trialists = int(one("SELECT COUNT(DISTINCT mac) AS n FROM kn_trials WHERE used_at >= %s", (since,))["n"])
        buyers = int(one("SELECT COUNT(DISTINCT mac) AS n FROM kn_payments WHERE status='paid' AND created_at >= %s", (since,))["n"])
        repeaters = int(one("SELECT COUNT(*) AS n FROM (SELECT mac FROM kn_payments WHERE status='paid' AND created_at >= %s GROUP BY mac HAVING COUNT(*) >= 2) x", (since,))["n"])
        first_time = int(one("SELECT COUNT(*) AS n FROM (SELECT mac, MIN(created_at) AS f FROM kn_payments WHERE status='paid' GROUP BY mac HAVING f >= %s) x", (since,))["n"])
        vouchers = int(one("SELECT COUNT(DISTINCT used_mac) AS n FROM kn_vouchers WHERE used_at >= %s", (since,))["n"])
        t2p = one("SELECT COUNT(*) AS total, COALESCE(SUM(EXISTS(SELECT 1 FROM kn_payments p WHERE p.mac=x.mac AND p.status='paid' "
                  "AND p.created_at >= x.f AND p.created_at < x.f + INTERVAL 7 DAY)),0) AS conv "
                  "FROM (SELECT mac, MIN(used_at) AS f FROM kn_trials GROUP BY mac HAVING f >= %s) x", (since,))
        cur.execute("SELECT WEEKDAY(created_at) AS dow, HOUR(created_at) AS h, COUNT(*) AS n, SUM(amount) AS s FROM kn_payments "
                    "WHERE status='paid' AND created_at >= %s GROUP BY dow, h", (since,))
        sales = [{"dow": int(r["dow"]), "h": int(r["h"]), "n": int(r["n"]), "s": int(r["s"] or 0)} for r in cur.fetchall()]
        cur.execute("SELECT at, online, total_bytes FROM kn_stats WHERE at >= %s ORDER BY at", (since,))
        stats = cur.fetchall()
        st = settings(cur)
        cur.execute("SELECT p.mac, COUNT(*) AS n, SUM(p.amount) AS total, MIN(p.created_at) AS first, MAX(p.created_at) AS last, "
                    "MAX(p.phone) AS pay_phone, MAX(c.name) AS name, MAX(c.phone) AS phone FROM kn_payments p "
                    "LEFT JOIN kn_customers c ON c.mac=p.mac WHERE p.status='paid' GROUP BY p.mac")
        custs = cur.fetchall()
        cur.execute("SELECT note, status, used_at, created_at FROM kn_vouchers WHERE note LIKE 'Win-back for %' ORDER BY created_at DESC")
        wbrows = cur.fetchall()
    # network heatmap + daily peaks (rates over ~10-minute windows, since EAPs report every 5 minutes)
    net, peaks = {}, {}
    for i in range(len(stats) - 5):
        a, b = stats[i], stats[i + 5]
        dtp = (b["at"] - a["at"]).total_seconds()
        if dtp <= 0 or dtp > 1500:
            continue
        rate = max(0, int(b["total_bytes"]) - int(a["total_bytes"])) * 8 / dtp / 1e6
        k = (b["at"].weekday(), b["at"].hour)
        e = net.setdefault(k, [0.0, 0, 0.0])
        e[0] += rate; e[1] += 1; e[2] += b["online"]
        d = b["at"].date().isoformat()
        peaks[d] = max(peaks.get(d, 0.0), rate)
    network = [{"dow": k[0], "h": k[1], "mbps": round(v[0] / v[1], 2), "online": round(v[2] / v[1], 1)} for k, v in net.items()]
    # retention
    t = now()
    wb = {}
    for v in wbrows:
        m = v["note"].replace("Win-back for ", "")[:17]
        if m not in wb:
            wb[m] = {"sent": v["created_at"], "redeemed": v["status"] == "used", "redeemed_at": v["used_at"]}
    cl, repeat_rev, total_rev, gaps = [], 0, 0, []
    for c in custs:
        n, tot = int(c["n"]), int(c["total"] or 0)
        since_last = (t - c["last"]).days
        gap = ((c["last"] - c["first"]).total_seconds() / 86400 / (n - 1)) if n > 1 else None
        if gap is not None:
            gaps.append(gap)
            repeat_rev += tot
        total_rev += tot
        seg = "active" if since_last <= 7 else ("at_risk" if since_last <= 14 else "lapsed")
        cl.append({"mac": c["mac"], "name": c["name"] or "", "phone": c["phone"] or c["pay_phone"] or "", "purchases": n, "total": tot,
                   "first": c["first"], "last": c["last"], "days_since": since_last, "avg_gap": round(gap, 1) if gap is not None else None,
                   "segment": seg, "winback": wb.get(c["mac"])})
    nc = len(cl)
    retention = {"customers": nc, "repeat": sum(1 for x in cl if x["purchases"] > 1),
                 "avg_spend": round(total_rev / nc) if nc else 0,
                 "avg_purchases": round(sum(x["purchases"] for x in cl) / nc, 1) if nc else 0,
                 "avg_gap_days": round(sum(gaps) / len(gaps), 1) if gaps else None,
                 "repeat_revenue_pct": round(repeat_rev * 100 / total_rev) if total_rev else 0,
                 "segments": {s_: sum(1 for x in cl if x["segment"] == s_) for s_ in ("active", "at_risk", "lapsed")},
                 "winback_sent": len(wb), "winback_redeemed": sum(1 for v in wb.values() if v["redeemed"])}
    candidates = sorted([x for x in cl if x["segment"] != "active"], key=lambda x: (-x["total"], x["days_since"]))[:100]
    return {"days": days, "visit_tracking_since": visit_start,
            "funnel": {"visitors": visitors, "trialists": trialists, "buyers": buyers, "repeaters": repeaters,
                       "first_time": first_time, "voucher_users": vouchers,
                       "trial_users": int(t2p["total"] or 0), "trial_paid_7d": int(t2p["conv"] or 0)},
            "sales": sales, "network": network,
            "capacity": {"line_mbps": int(st.get("isp_line_mbps", 0) or 0),
                         "daily_peak": [{"d": d, "mbps": round(v, 1)} for d, v in sorted(peaks.items())[-30:]]},
            "retention": retention, "candidates": candidates}

class WinbackIn(BaseModel):
    mac: str
    plan_id: int
    valid_days: int = 14

@app.post("/api/admin/winback")
def a_winback(b: WinbackIn, who: str = Depends(admin_user)):
    import urllib.parse
    mac = norm_mac(b.mac)
    if not 1 <= b.valid_days <= 90:
        raise HTTPException(400, "Valid for 1 to 90 days.")
    with tx() as cur:
        plan = get_plan(cur, b.plan_id, active_only=False)
        cur.execute("SELECT name, phone FROM kn_customers WHERE mac=%s", (mac,))
        c = cur.fetchone() or {}
        phone = c.get("phone")
        if not phone:
            cur.execute("SELECT phone FROM kn_payments WHERE mac=%s AND status='paid' ORDER BY id DESC LIMIT 1", (mac,))
            r = cur.fetchone()
            phone = r["phone"] if r else None
        until = dt.date.today() + dt.timedelta(days=b.valid_days)
        while True:
            code = "KN" + "".join(secrets.choice(ALPH) for _ in range(8))
            cur.execute("INSERT IGNORE INTO kn_vouchers (code, plan_id, note, redeem_by) VALUES (%s,%s,%s,%s)",
                        (code, plan["id"], "Win-back for " + mac, until))
            if cur.rowcount:
                break
        st = settings(cur)
        audit(cur, who, "Win-back offer created", "%s %s %s" % (mac, plan["name"], code))
    pretty = code[:2] + "-" + code[2:6] + "-" + code[6:]
    first = (c.get("name") or "").strip().split(" ")[0]
    brand = st.get("brand_name") or "{{BRAND}}"
    msg = ("Hi%s! We miss you at %s Wi-Fi. Here's a FREE %s on us: %s\n"
           "Connect to %s Wi-Fi, open My Wi-Fi and tap Redeem voucher. Valid until %s."
           % ((" " + first) if first else "", brand, plan["name"], pretty, brand, until.strftime("%d %b")))
    return {"code": pretty, "message": msg, "phone": phone,
            "wa": ("https://wa.me/%s?text=%s" % (phone, urllib.parse.quote(msg))) if phone else None}

# ---------------- ISP billing cycle ----------------
class IspPayIn(BaseModel):
    paid_on: dt.date
    amount: int
    provider: str = ""
    cycle_days: int = 30

@app.post("/api/admin/isp/payment")
def a_isp_pay(b: IspPayIn, who: str = Depends(admin_user)):
    if not 1 <= b.amount <= 100000000:
        raise HTTPException(400, "Enter the amount you paid.")
    if not 1 <= b.cycle_days <= 366:
        raise HTTPException(400, "Cycle length must be between 1 and 366 days.")
    if b.paid_on > dt.date.today() + dt.timedelta(days=1):
        raise HTTPException(400, "The payment date can't be in the future.")
    prov = clean_text(b.provider, 60)
    with tx() as cur:
        cur.execute("INSERT INTO kn_ledger (date, kind, category, amount, note, created_by) VALUES (%s,'expense','Internet (ISP)',%s,%s,%s)",
                    (b.paid_on, b.amount, prov, who))
        if prov:
            cur.execute("REPLACE INTO kn_settings (k, v) VALUES ('isp_name', %s)", (prov,))
        cur.execute("REPLACE INTO kn_settings (k, v) VALUES ('isp_monthly_cost', %s)", (str(b.amount),))
        cur.execute("REPLACE INTO kn_settings (k, v) VALUES ('isp_cycle_days', %s)", (str(b.cycle_days),))
        audit(cur, who, "ISP payment recorded", "%s KSh %d paid %s, %d-day cycle" % (prov, b.amount, b.paid_on, b.cycle_days))
    return {"ok": True}

@app.get("/api/admin/isp/cycle")
def a_isp_cycle(who: str = Depends(admin_user)):
    import math
    today = dt.date.today()
    with tx() as cur:
        st = settings(cur)
        cur.execute("SELECT * FROM kn_ledger WHERE kind='expense' AND category='Internet (ISP)' ORDER BY date DESC, id DESC LIMIT 1")
        last = cur.fetchone()
        isp = {"name": st.get("isp_name", ""), "amount": int(st.get("isp_monthly_cost", 0) or 0),
               "cycle_days": int(st.get("isp_cycle_days", 30) or 30)}
        if not last:
            return {"has_cycle": False, "isp": isp}
        days = isp["cycle_days"]
        start = last["date"]
        end = start + dt.timedelta(days=days)
        upto = min(end, today + dt.timedelta(days=1))
        cur.execute("SELECT COALESCE(SUM(amount),0) AS rev, COUNT(*) AS n FROM kn_payments WHERE status='paid' AND created_at >= %s AND created_at < %s", (start, upto))
        pay = cur.fetchone()
        cur.execute("SELECT kind, COALESCE(SUM(amount),0) AS total FROM kn_ledger WHERE date >= %s AND date < %s AND id<>%s GROUP BY kind", (start, end, last["id"]))
        other = {r["kind"]: int(r["total"]) for r in cur.fetchall()}
        cur.execute("SELECT name, price FROM kn_plans WHERE active=1 ORDER BY popular DESC, sort LIMIT 1")
        pop = cur.fetchone()
    elapsed = max(1, min(days, (today - start).days + 1))
    left = (end - today).days
    mpesa = int(pay["rev"])
    income = mpesa + other.get("income", 0)
    costs = int(last["amount"]) + other.get("expense", 0)
    avg = income / elapsed
    remaining = max(0, costs - income)
    eta, on_track, need = None, None, None
    if remaining > 0 and avg > 0 and left > 0:
        e = today + dt.timedelta(days=math.ceil(remaining / avg))
        eta, on_track = e.isoformat(), e < end
    if remaining > 0 and pop and pop["price"]:
        need = {"count": math.ceil(remaining / pop["price"]), "plan": pop["name"]}
    return {"has_cycle": True, "isp": isp, "provider": last["note"] or isp["name"], "paid_on": start.isoformat(),
            "amount": int(last["amount"]), "expires_on": end.isoformat(), "days": days, "elapsed": elapsed,
            "days_left": left, "expired": left <= 0, "mpesa": mpesa, "mpesa_count": int(pay["n"]),
            "other_income": other.get("income", 0), "other_expenses": other.get("expense", 0),
            "income": income, "costs": costs, "profit": income - costs, "daily_avg": round(avg),
            "projected_income": round(avg * days), "projected_profit": round(avg * days) - costs - round(_elec_daily() * max(0, days - elapsed)),
            "remaining": remaining, "reached": income >= costs, "eta": eta, "on_track": on_track, "need": need}

# ---------------- electricity running cost ----------------
def _elec_daily(st=None):
    if st is None:
        try:
            with tx() as cur:
                st = settings(cur)
        except Exception:
            return 0.0
    if st.get("elec_enabled", "1") != "1":
        return 0.0
    try:
        w = float(st.get("elec_watts", "3.3") or 0)
        ksh = float(st.get("elec_token_ksh", "50") or 0)
        kwh = float(st.get("elec_token_kwh", "2") or 0)
    except ValueError:
        return 0.0
    return w * 24 / 1000 * (ksh / kwh) if kwh > 0 else 0.0

def post_electricity():
    with tx() as cur:
        st = settings(cur)
        t = now()
        last = st.get("elec_last_at")
        if not last:
            cur.execute("REPLACE INTO kn_settings (k, v) VALUES ('elec_last_at', %s)", (t.isoformat(timespec="seconds"),))
            return
        daily = _elec_daily(st)
        carry = float(st.get("elec_carry", "0") or 0) + daily * max(0, (t - dt.datetime.fromisoformat(last)).total_seconds()) / 86400
        if carry >= 10:
            amt = int(carry)
            kwh = float(st.get("elec_token_kwh", "2") or 2)
            price = float(st.get("elec_token_ksh", "50") or 0) / kwh if kwh else 0
            cur.execute("INSERT INTO kn_ledger (date, kind, category, amount, note, created_by) VALUES (%s,'expense','Electricity',%s,%s,'System')",
                        (t.date(), amt, "Auto: %s W running 24/7 at KSh %.2f/kWh" % (st.get("elec_watts", "3.3"), price)))
            carry -= amt
        cur.execute("REPLACE INTO kn_settings (k, v) VALUES ('elec_last_at', %s), ('elec_carry', %s)", (t.isoformat(timespec="seconds"), "%.4f" % carry))

@app.get("/api/admin/electricity")
def a_electricity(who: str = Depends(admin_user)):
    with tx() as cur:
        st = settings(cur)
        cur.execute("SELECT COALESCE(SUM(amount),0) AS s FROM kn_ledger WHERE category='Electricity' AND date >= DATE_FORMAT(CURDATE(),'%Y-%m-01')")
        month = int(cur.fetchone()["s"])
    d = _elec_daily(st)
    return {"enabled": st.get("elec_enabled", "1") == "1", "watts": st.get("elec_watts", "3.3"),
            "token_ksh": st.get("elec_token_ksh", "50"), "token_kwh": st.get("elec_token_kwh", "2"),
            "daily": round(d, 2), "per_30_days": round(d * 30), "per_year": round(d * 365),
            "posted_this_month": month, "pending": round(float(st.get("elec_carry", "0") or 0), 2)}

# ---------------- admin app manifest ----------------
@app.get("/admin.webmanifest")
def admin_manifest(request: Request):
    from fastapi.responses import Response as _R
    m = {"name": "{{BRAND}} Console", "short_name": "KN Console", "description": "{{BRAND}} owner console",
         "id": "/kasiadmin?app=console", "start_url": "/kasiadmin?app=console", "scope": "/kasiadmin",
         "display": "standalone", "background_color": "#0b1220", "theme_color": "#0b1220",
         "icons": [{"src": "/console-192.png", "sizes": "192x192", "type": "image/png"},
                   {"src": "/console-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
                   {"src": "/console-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"}]}
    if (request.headers.get("host") or "").startswith("console."):
        m.update(id="/", start_url="/", scope="/")
    return _R(json.dumps(m), media_type="application/manifest+json")

@app.get("/console-{size}.png", include_in_schema=False)
def console_icon(size: str):
    from fastapi.responses import FileResponse as _FR
    if size not in ("180", "192", "512"):
        raise HTTPException(404, "Not found")
    return _FR("/opt/kasinet/static/console-%s.png" % size, media_type="image/png")

# ---------------- heavy-user detection ----------------
def snapshot_devices():
    with tx() as cur:
        cur.execute("SELECT MAX(at) AS t FROM kn_dev_snap")
        last = cur.fetchone()["t"]
        if last and (now() - last).total_seconds() < 540:
            return
        cur.execute("INSERT IGNORE INTO kn_dev_snap (at, mac, bytes) SELECT %s, a.mac, SUM(r.acctinputoctets + r.acctoutputoctets) "
                    "FROM radacct r JOIN kn_access a ON a.username=r.username "
                    "WHERE COALESCE(r.acctupdatetime, r.acctstarttime) > NOW() - INTERVAL 3 DAY GROUP BY a.mac",
                    (now().replace(microsecond=0),))
        cur.execute("DELETE FROM kn_dev_snap WHERE at < NOW() - INTERVAL 2 DAY")

def heavy_users(minutes=60):
    with tx() as cur:
        cur.execute("SELECT MAX(at) AS t FROM kn_dev_snap")
        latest = cur.fetchone()["t"]
        if not latest:
            return None, None, []
        cur.execute("SELECT MAX(at) AS t FROM kn_dev_snap WHERE at <= %s", (latest - dt.timedelta(minutes=minutes - 5),))
        prev = cur.fetchone()["t"]
        if not prev:
            return latest, None, []
        cur.execute("SELECT c.mac, c.bytes - p.bytes AS used, cu.name, cu.blocked FROM kn_dev_snap c "
                    "JOIN kn_dev_snap p ON p.mac=c.mac AND p.at=%s LEFT JOIN kn_customers cu ON cu.mac=c.mac "
                    "WHERE c.at=%s ORDER BY used DESC LIMIT 15", (prev, latest))
        rows = [dict(r, used=max(0, int(r["used"] or 0))) for r in cur.fetchall()]
    return latest, prev, rows

def check_heavy():
    st = _settings_safe() or {}
    if st.get("alert_heavy", "1") != "1":
        return
    thr = float(st.get("heavy_gb_hour", 5) or 0)
    if thr <= 0:
        return
    latest, prev, rows = heavy_users(60)
    if not prev:
        return
    mins = max(1, round((latest - prev).total_seconds() / 60))
    for r in rows:
        if r["used"] >= thr * 1e9 and not r.get("blocked"):
            notify("Heavy data use: %.1f GB in %d minutes" % (r["used"] / 1e9, mins),
                   "Device %s%s used %.1f GB in the last %d minutes (your limit is %g GB per hour). This can mean tethering, torrents or reselling.\n"
                   "Open it to limit speed or block: %s/kasiadmin#device=%s"
                   % (r["mac"], (" (" + r["name"] + ")") if r.get("name") else "", r["used"] / 1e9, mins, thr, CFG["public_url"], r["mac"]),
                   key="heavy:" + r["mac"], every_min=120, st=st)

@app.get("/api/admin/heavy")
def a_heavy(who: str = Depends(admin_user)):
    latest, prev, rows = heavy_users(60)
    with tx() as cur:
        st = settings(cur)
    return {"from": prev, "to": latest, "threshold_gb": float(st.get("heavy_gb_hour", 5) or 0), "devices": rows[:10]}

# ---------------- weekly & monthly reports ----------------
def _period_stats(cur, start, end):
    def one(sql, args):
        cur.execute(sql, args)
        return cur.fetchone()
    p = one("SELECT COUNT(*) AS n, COALESCE(SUM(amount),0) AS s, COUNT(DISTINCT mac) AS buyers FROM kn_payments WHERE status='paid' AND created_at >= %s AND created_at < %s", (start, end))
    new = one("SELECT COUNT(*) AS n FROM (SELECT mac, MIN(created_at) AS f FROM kn_payments WHERE status='paid' GROUP BY mac HAVING f >= %s AND f < %s) x", (start, end))
    tr = one("SELECT COUNT(*) AS n FROM kn_trials WHERE used_at >= %s AND used_at < %s", (start, end))
    t2p = one("SELECT COUNT(*) AS total, COALESCE(SUM(EXISTS(SELECT 1 FROM kn_payments q WHERE q.mac=x.mac AND q.status='paid' AND q.created_at >= x.f "
              "AND q.created_at < x.f + INTERVAL 7 DAY)),0) AS conv FROM (SELECT mac, MIN(used_at) AS f FROM kn_trials GROUP BY mac HAVING f >= %s AND f < %s) x", (start, end))
    data = one("SELECT COALESCE(SUM(acctinputoctets+acctoutputoctets),0) AS b FROM radacct WHERE acctstarttime >= %s AND acctstarttime < %s", (start, end))
    peak = one("SELECT COALESCE(MAX(online),0) AS n FROM kn_stats WHERE at >= %s AND at < %s", (start, end))
    plan = one("SELECT COALESCE(pl.name,'Other') AS name, SUM(p.amount) AS s, COUNT(*) AS n FROM kn_payments p LEFT JOIN kn_plans pl ON pl.id=p.plan_id "
               "WHERE p.status='paid' AND p.created_at >= %s AND p.created_at < %s GROUP BY p.plan_id, pl.name ORDER BY s DESC LIMIT 1", (start, end))
    day = one("SELECT DATE(created_at) AS d, SUM(amount) AS s FROM kn_payments WHERE status='paid' AND created_at >= %s AND created_at < %s "
              "GROUP BY DATE(created_at) ORDER BY s DESC LIMIT 1", (start, end))
    hour = one("SELECT HOUR(created_at) AS h, COUNT(*) AS n FROM kn_payments WHERE status='paid' AND created_at >= %s AND created_at < %s "
               "GROUP BY HOUR(created_at) ORDER BY n DESC LIMIT 1", (start, end))
    exp = one("SELECT COALESCE(SUM(amount),0) AS s FROM kn_ledger WHERE kind='expense' AND category<>'Internet (ISP)' AND date >= %s AND date < %s", (start.date(), end.date()))
    inc = one("SELECT COALESCE(SUM(amount),0) AS s FROM kn_ledger WHERE kind='income' AND date >= %s AND date < %s", (start.date(), end.date()))
    st = settings(cur)
    days = max(1, (end - start).days)
    isp = int(st.get("isp_monthly_cost", 0) or 0) / max(1, int(st.get("isp_cycle_days", 30) or 30)) * days
    revenue = int(p["s"]) + int(inc["s"])
    costs = round(isp) + int(exp["s"])
    return {"revenue": revenue, "sales": int(p["n"]), "buyers": int(p["buyers"]), "new": int(new["n"]), "trials": int(tr["n"]),
            "t2p_total": int(t2p["total"] or 0), "t2p_conv": int(t2p["conv"] or 0), "data": int(data["b"]), "peak": int(peak["n"]),
            "plan": plan, "day": day, "hour": hour, "costs": costs, "profit": revenue - costs}

def _chg(a, b):
    if not b:
        return " (new)" if a else ""
    d = (a - b) * 100 / b
    return " (%s %d%%)" % ("▲" if d >= 0 else "▼", abs(round(d)))

def _fm(x):
    return format(int(x), ",")

def report_text(start, end, pstart, pend):
    with tx() as cur:
        c = _period_stats(cur, start, end)
        b = _period_stats(cur, pstart, pend)
    lines = [
        "💰 Revenue: KSh %s%s (before: KSh %s)" % (_fm(c["revenue"]), _chg(c["revenue"], b["revenue"]), _fm(b["revenue"])),
        "🧾 Sales: %d%s · Buyers: %d%s" % (c["sales"], _chg(c["sales"], b["sales"]), c["buyers"], _chg(c["buyers"], b["buyers"])),
        "🧑 New customers: %d · Returning: %d" % (c["new"], max(0, c["buyers"] - c["new"])),
        "🎁 Free trials: %d · Trial → paid within 7 days: %d%%" % (c["trials"], round(c["t2p_conv"] * 100 / c["t2p_total"]) if c["t2p_total"] else 0),
        "📶 Data used: %s · Peak online: %d" % (_gb(c["data"]), c["peak"]),
    ]
    if c["plan"]:
        lines.append("🏆 Best plan: %s (KSh %s, %d sold)" % (c["plan"]["name"], _fm(c["plan"]["s"]), c["plan"]["n"]))
    if c["day"]:
        lines.append("📆 Best day: %s (KSh %s)%s" % (c["day"]["d"].strftime("%a %d %b"), _fm(c["day"]["s"]),
                     (" · Busiest hour: %02d:00" % c["hour"]["h"]) if c["hour"] else ""))
    lines.append("💸 Costs (ISP share + expenses): KSh %s · Profit: KSh %s%s" % (_fm(c["costs"]), _fm(c["profit"]), _chg(c["profit"], b["profit"]) if b["profit"] > 0 else ""))
    lines.append("💳 Average spend per buyer: KSh %s" % (_fm(c["revenue"] / c["buyers"]) if c["buyers"] else "0"))
    return "\n".join(lines)

def _last_week():
    mon = dt.date.today() - dt.timedelta(days=dt.date.today().weekday())
    end = dt.datetime.combine(mon, dt.time())
    start = end - dt.timedelta(days=7)
    return start, end, start - dt.timedelta(days=7), start

def _last_month():
    first = dt.date.today().replace(day=1)
    pm = (first - dt.timedelta(days=1)).replace(day=1)
    ppm = (pm - dt.timedelta(days=1)).replace(day=1)
    c = lambda d: dt.datetime.combine(d, dt.time())
    return c(pm), c(first), c(ppm), c(pm)

def send_report(kind):
    if kind == "weekly":
        s_, e_, ps, pe = _last_week()
        title = "Weekly report · %s – %s" % (s_.strftime("%d %b"), (e_ - dt.timedelta(days=1)).strftime("%d %b"))
    else:
        s_, e_, ps, pe = _last_month()
        title = "Monthly report · " + s_.strftime("%B %Y")
    return notify(title, report_text(s_, e_, ps, pe))

def maybe_reports():
    st = _settings_safe()
    if not st or now().strftime("%H:%M") < st.get("daily_summary_time", "21:00"):
        return
    today = dt.date.today()
    if st.get("weekly_report_enabled", "1") == "1" and today.weekday() == 0:
        wk = _last_week()[0].date().isoformat()
        if _flag("report_week") != wk:
            _flag_set("report_week", wk)
            send_report("weekly")
    if st.get("monthly_report_enabled", "1") == "1" and today.day == 1:
        mo = _last_month()[0].strftime("%Y-%m")
        if _flag("report_month") != mo:
            _flag_set("report_month", mo)
            send_report("monthly")

# ---------------- admin phone notifications ----------------
def _alert_url(title, body):
    m = re.search(r"#device=([0-9A-F-]{17})", body or "")
    if m:
        return "/kasiadmin#device=" + m.group(1)
    t = (title or "").lower()
    for words, page in ((("summary", "report"), "overview"), (("payment", "sale"), "payments"), (("isp",), "finance"),
                        (("access point", "eap", "stopped reporting", "back online", "down", "back up", "backup", "disk", "database", "radius", "portal app"), "health"),
                        (("signed in", "new device", "passkey", "trusted"), "security"), (("test",), "alerts")):
        if any(w in t for w in words):
            return "/kasiadmin#page=" + page
    return "/kasiadmin#page=alerts"

def _admin_push_send(title, body, url):
    """Returns how many devices got it, or -1 if no device is set up."""
    from pywebpush import webpush, WebPushException
    with tx() as cur:
        cur.execute("SELECT id, endpoint, p256dh, auth FROM kn_admin_push")
        subs = cur.fetchall()
    if not subs:
        return -1
    sent, dead = 0, []
    payload = json.dumps({"title": "{{BRAND}}: " + title, "body": (body or "")[:240], "url": url})
    for sub in subs:
        try:
            webpush(subscription_info={"endpoint": sub["endpoint"], "keys": {"p256dh": sub["p256dh"], "auth": sub["auth"]}},
                    data=payload, vapid_private_key="/etc/kasinet/vapid_private.pem",
                    vapid_claims={"sub": "mailto:" + (CFG.get("smtp_user") or "admin@example.com")}, ttl=6 * 3600, headers={"Urgency": "high"})
            sent += 1
        except WebPushException as e:
            if e.response is not None and e.response.status_code in (404, 410):
                dead.append(sub["id"])
        except Exception:
            pass
    if dead:
        with tx() as cur:
            cur.execute("DELETE FROM kn_admin_push WHERE id IN (%s)" % ",".join(["%s"] * len(dead)), dead)
    return sent

class APushIn(BaseModel):
    sub: dict
    label: str = ""

class AEndIn(BaseModel):
    endpoint: str

@app.get("/api/admin/push")
def a_push(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT id, label, created_by, created_at, RIGHT(endpoint, 24) AS tail FROM kn_admin_push ORDER BY id")
        rows = cur.fetchall()
    return {"vapid": CFG.get("vapid_public"), "devices": rows}

@app.post("/api/admin/push/subscribe")
def a_push_sub(b: APushIn, who: str = Depends(admin_user)):
    ep = str(b.sub.get("endpoint") or "")
    keys = b.sub.get("keys") or {}
    if not ep.startswith("https://") or len(ep) > 600 or not keys.get("p256dh") or not keys.get("auth"):
        raise HTTPException(400, "This browser gave an invalid notification address. Try again.")
    with tx() as cur:
        cur.execute("INSERT INTO kn_admin_push (endpoint, p256dh, auth, label, created_by) VALUES (%s,%s,%s,%s,%s) "
                    "ON DUPLICATE KEY UPDATE p256dh=VALUES(p256dh), auth=VALUES(auth), label=VALUES(label), created_by=VALUES(created_by)",
                    (ep, str(keys["p256dh"])[:200], str(keys["auth"])[:100], clean_text(b.label, 60), who))
        audit(cur, who, "Phone notifications on", clean_text(b.label, 60))
    return {"ok": True}

@app.post("/api/admin/push/unsubscribe")
def a_push_unsub(b: AEndIn, who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("DELETE FROM kn_admin_push WHERE endpoint=%s", (b.endpoint,))
        audit(cur, who, "Phone notifications off", "this device")
    return {"ok": True}

@app.delete("/api/admin/push/{pid}")
def a_push_del(pid: int, who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("DELETE FROM kn_admin_push WHERE id=%s", (pid,))
        audit(cur, who, "Phone notifications removed", "device %d" % pid)
    return {"ok": True}

@app.post("/api/admin/push/test")
def a_push_test(who: str = Depends(admin_user)):
    limit("pushtest", 6, 600)
    n = _admin_push_send("Test notification", "Alerts from {{BRAND}} will pop up like this. Tap to open Alerts.", "/kasiadmin#page=alerts")
    return {"sent": max(0, n)}

# ---------------- friendly pages for every unhappy path ----------------
import html as _html_mod, traceback as _tb
from starlette.exceptions import HTTPException as _SHTTP
from fastapi.exception_handlers import http_exception_handler as _fx_http
from fastapi.exceptions import RequestValidationError as _RVE
from fastapi.responses import HTMLResponse as _HTML, JSONResponse as _JSON, RedirectResponse as _Redir, FileResponse as _File, PlainTextResponse as _Txt

_PAGE_REDIRECTS = {"/index.html": "/", "/index.htm": "/", "/portal": "/", "/login": "/", "/hotspot": "/", "/home": "/",
                   "/wifi": "/", "/buy": "/", "/plans": "/", "/status": "/", "/pay": "/", "/kasiadmin/": "/kasiadmin"}

def _err_html(code, icon, title, msg, retry=False):
    wa = "254700000000"
    try:
        with tx() as cur:
            wa = settings(cur).get("whatsapp") or wa
    except Exception:
        pass
    e = _html_mod.escape
    again = '<button onclick="location.reload()" class="b s">Try again</button>' if retry else ''
    page = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>%s · {{BRAND}}</title><link rel="icon" href="/icon-192.png"><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:radial-gradient(circle at 20%% 0%%,#134e4a 0,#0b1220 55%%);color:#e2e8f0}
.c{max-width:420px;width:100%%;text-align:center}.i{font-size:54px}.k{display:inline-block;margin:10px 0 4px;padding:4px 10px;border-radius:999px;background:#0f766e33;color:#5eead4;font-weight:800;font-size:12px;letter-spacing:.08em}
h1{font-size:24px;margin:6px 0 8px;color:#fff}p{color:#94a3b8;line-height:1.55;margin:0 0 22px}.b{display:block;width:100%%;padding:14px;border-radius:14px;border:0;font:inherit;font-weight:800;font-size:15px;text-decoration:none;margin-top:10px;cursor:pointer;background:#fbbf24;color:#1f2937}.s{background:#ffffff14;color:#e2e8f0}
.brand{display:flex;align-items:center;justify-content:center;gap:10px;margin-bottom:26px;font-weight:900;font-size:18px;color:#fff}.brand img{width:36px;height:36px;border-radius:10px}
</style></head><body><main class="c"><div class="brand"><img src="/icon-192.png" alt="">{{BRAND}}</div><div class="i">%s</div><div class="k">ERROR %d</div><h1>%s</h1><p>%s</p><a class="b" href="/">Go to {{BRAND}} Wi-Fi</a>%s<a class="b s" href="https://wa.me/%s">Chat with us on WhatsApp</a></main></body></html>""" % (e(title), icon, code, e(title), e(msg), again, e(wa))
    return _HTML(page, status_code=code)

@app.exception_handler(_SHTTP)
async def _on_http_error(request, exc):
    path = request.url.path
    if path.startswith("/api/"):
        return await _fx_http(request, exc)
    if exc.status_code in (404, 405):
        to = _PAGE_REDIRECTS.get(path) or _PAGE_REDIRECTS.get(path.rstrip("/").lower())
        if to and to != path:
            return _Redir(to, status_code=302)
        return _err_html(404, "📡", "Page not found", "This page doesn't exist on {{BRAND}}. Head back to the Wi-Fi portal to buy a plan, check your time left or get help.")
    if exc.status_code == 429:
        return _err_html(429, "⏳", "Slow down a little", "Too many requests from your device. Wait a minute, then try again.", retry=True)
    if exc.status_code >= 500:
        return _err_html(exc.status_code, "🛠️", "Something went wrong", "It's on our side, not yours. Please try again in a moment.", retry=True)
    return _err_html(exc.status_code, "⚠️", "Something isn't right", str(exc.detail), retry=True)

@app.exception_handler(_RVE)
async def _on_bad_input(request, exc):
    if request.url.path.startswith("/api/"):
        fields = sorted({str(x.get("loc", ["?"])[-1]) for x in exc.errors()})
        return _JSON({"detail": "Some information is missing or not valid (%s). Please check and try again." % ", ".join(fields)}, status_code=422)
    return _err_html(400, "⚠️", "That link isn't valid", "Something in the address is wrong. Head back to the portal and try again.")

@app.exception_handler(Exception)
async def _on_crash(request, exc):
    print("UNHANDLED ERROR", request.method, request.url.path, "".join(_tb.format_exception(type(exc), exc, exc.__traceback__))[-3000:], flush=True)
    if request.url.path.startswith("/api/"):
        return _JSON({"detail": "Something went wrong on our side. Please try again in a moment."}, status_code=500)
    return _err_html(500, "🛠️", "Something went wrong", "It's on our side, not yours. Please try again in a moment.", retry=True)

@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return _File("/opt/kasinet/static/icon-192.png", media_type="image/png")

@app.get("/robots.txt", include_in_schema=False)
def robots():
    return _Txt("User-agent: *\nDisallow: /\n")

# ---------------- AI agent access: MCP server "kasinet" ----------------
from starlette.concurrency import run_in_threadpool as _mcp_tp
from fastapi.responses import JSONResponse as _MJ, Response as _MR
import decimal as _dec

MCP_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
MCP_INSTRUCTIONS = ("{{BRAND}} is a Wi-Fi hotspot business in Kenya (currency KSh). Customers buy time-based plans with M-Pesa, vouchers or a free trial; "
                    "devices are identified by MAC address. Use the read tools to answer questions about sales, customers, devices, data usage, finance "
                    "and system health. Phone numbers are masked on purpose. Write tools change live data that customers see: always confirm with the "
                    "owner before ANY change (vouchers, plans, customers, settings, restarts). Call get_system_guide first to understand how {{BRAND}} works.")

def _mcp_jd(o):
    if isinstance(o, _dec.Decimal):
        return int(o) if o == o.to_integral_value() else float(o)
    if isinstance(o, (dt.datetime, dt.date)):
        return o.isoformat()
    return str(o)

def _q(cur, sql, args=None, one=False):
    cur.execute(sql, args)
    return cur.fetchone() if one else cur.fetchall()

def _since(period):
    t = now()
    if period == "7d":
        return t - dt.timedelta(days=7)
    if period == "30d":
        return t - dt.timedelta(days=30)
    if period == "month":
        return dt.datetime.combine(dt.date.today().replace(day=1), dt.time())
    return dt.datetime.combine(dt.date.today(), dt.time())

def _pcode(c):
    return c[:2] + "-" + c[2:6] + "-" + c[6:] if c and len(c) == 10 else c

def _int_arg(a, k, default, lo, hi):
    try:
        v = int(a.get(k, default))
    except (TypeError, ValueError):
        raise ValueError("%s must be a whole number" % k)
    if not lo <= v <= hi:
        raise ValueError("%s must be between %d and %d" % (k, lo, hi))
    return v

def t_summary(a, tk):
    period = a.get("period", "today")
    if period not in ("today", "7d", "30d", "month"):
        raise ValueError("period must be one of: today, 7d, 30d, month")
    since = _since(period)
    with tx() as cur:
        p = _q(cur, "SELECT COUNT(*) AS sales, COALESCE(SUM(amount),0) AS revenue, COUNT(DISTINCT mac) AS buyers FROM kn_payments WHERE status='paid' AND created_at >= %s", (since,), True)
        new = _q(cur, "SELECT COUNT(*) AS n FROM (SELECT mac, MIN(created_at) AS f FROM kn_payments WHERE status='paid' GROUP BY mac HAVING f >= %s) x", (since,), True)
        bad = _q(cur, "SELECT COUNT(*) AS n FROM kn_payments WHERE status IN ('failed','timeout') AND created_at >= %s", (since,), True)
        trials = _q(cur, "SELECT COUNT(*) AS n FROM kn_trials WHERE used_at >= %s", (since,), True)
        vouch = _q(cur, "SELECT COUNT(*) AS n FROM kn_vouchers WHERE used_at >= %s", (since,), True)
        data = _q(cur, "SELECT COALESCE(SUM(acctinputoctets),0) AS up, COALESCE(SUM(acctoutputoctets),0) AS down FROM radacct WHERE COALESCE(acctupdatetime, acctstarttime) >= %s", (since,), True)
        active = _q(cur, "SELECT COUNT(*) AS n FROM kn_access WHERE expires_at > NOW()", None, True)
        online = _q(cur, "SELECT COUNT(*) AS n FROM radacct WHERE acctstoptime IS NULL AND COALESCE(acctupdatetime, acctstarttime) > NOW() - INTERVAL 15 MINUTE", None, True)
        top = _q(cur, "SELECT COALESCE(pl.name,'Other') AS plan, COUNT(*) AS sold, SUM(p.amount) AS revenue FROM kn_payments p LEFT JOIN kn_plans pl ON pl.id=p.plan_id "
                      "WHERE p.status='paid' AND p.created_at >= %s GROUP BY p.plan_id, pl.name ORDER BY revenue DESC LIMIT 5", (since,))
    return {"period": period, "since": since, "currency": "KSh", "revenue": p["revenue"], "sales": p["sales"], "buyers": p["buyers"],
            "new_customers": new["n"], "failed_or_unconfirmed_payments": bad["n"], "free_trials": trials["n"], "vouchers_redeemed": vouch["n"],
            "data_download_gb": round(int(data["down"]) / 1e9, 2), "data_upload_gb": round(int(data["up"]) / 1e9, 2),
            "active_plans_now": active["n"], "devices_online_now": online["n"], "sales_by_plan": top}

def t_payments(a, tk):
    limit_ = _int_arg(a, "limit", 20, 1, 100)
    days = _int_arg(a, "days", 7, 1, 365)
    sql = ("SELECT p.id, p.created_at, p.status, p.amount, COALESCE(pl.name,'') AS plan, p.phone, p.receipt, p.mac, p.result_desc "
           "FROM kn_payments p LEFT JOIN kn_plans pl ON pl.id=p.plan_id WHERE p.created_at >= NOW() - INTERVAL %s DAY")
    args = [days]
    st_ = a.get("status")
    if st_:
        if st_ not in ("paid", "pending", "failed", "timeout"):
            raise ValueError("status must be paid, pending, failed or timeout")
        sql += " AND p.status=%s"
        args.append(st_)
    sql += " ORDER BY p.id DESC LIMIT %s"
    args.append(limit_)
    with tx() as cur:
        rows = _q(cur, sql, args)
    for r in rows:
        r["phone"] = mask_phone(r["phone"]) if r.get("phone") else ""
    return {"payments": rows, "note": "status 'timeout' means Safaricom never confirmed; it can still turn into paid."}

def t_active(a, tk):
    limit_ = _int_arg(a, "limit", 50, 1, 200)
    with tx() as cur:
        rows = _q(cur, "SELECT a.mac, c.name, COALESCE(pl.name, 'Free trial') AS plan, a.source, a.starts_at, a.expires_at, "
                       "TIMESTAMPDIFF(MINUTE, NOW(), a.expires_at) AS minutes_left FROM kn_access a LEFT JOIN kn_plans pl ON pl.id=a.plan_id "
                       "LEFT JOIN kn_customers c ON c.mac=a.mac WHERE a.expires_at > NOW() ORDER BY a.expires_at LIMIT %s", (limit_,))
    return {"active_plans": rows, "count": len(rows)}

def t_online(a, tk):
    with tx() as cur:
        rows = _q(cur, "SELECT a.mac, c.name, r.acctstarttime AS online_since, r.acctoutputoctets AS download_bytes, r.acctinputoctets AS upload_bytes, "
                       "r.calledstationid AS access_point FROM radacct r LEFT JOIN kn_access a ON a.username=r.username LEFT JOIN kn_customers c ON c.mac=a.mac "
                       "WHERE r.acctstoptime IS NULL AND COALESCE(r.acctupdatetime, r.acctstarttime) > NOW() - INTERVAL 15 MINUTE ORDER BY r.acctstarttime")
    return {"online": rows, "count": len(rows), "note": "Access points report every 5 minutes, so this can lag a few minutes."}

def t_device(a, tk):
    mac = norm_mac(a.get("mac", ""))
    with tx() as cur:
        c = _q(cur, "SELECT name, phone, blocked, block_reason, speed_down, speed_up, note FROM kn_customers WHERE mac=%s", (mac,), True) or {}
        acc = _q(cur, "SELECT COALESCE(pl.name,'Free trial') AS plan, a.source, a.starts_at, a.expires_at FROM kn_access a LEFT JOIN kn_plans pl ON pl.id=a.plan_id "
                      "WHERE a.mac=%s AND a.expires_at > NOW() ORDER BY a.expires_at DESC LIMIT 1", (mac,), True)
        use = _q(cur, "SELECT COALESCE(SUM(CASE WHEN COALESCE(r.acctupdatetime,r.acctstarttime) >= CURDATE() THEN r.acctinputoctets+r.acctoutputoctets END),0) AS today_bytes, "
                      "COALESCE(SUM(CASE WHEN COALESCE(r.acctupdatetime,r.acctstarttime) >= NOW() - INTERVAL 7 DAY THEN r.acctinputoctets+r.acctoutputoctets END),0) AS last_7_days_bytes, "
                      "COALESCE(SUM(r.acctinputoctets+r.acctoutputoctets),0) AS all_time_bytes FROM radacct r JOIN kn_access a ON a.username=r.username WHERE a.mac=%s", (mac,), True)
        pays = _q(cur, "SELECT p.created_at, p.status, p.amount, COALESCE(pl.name,'') AS plan, p.receipt, p.moved_to FROM kn_payments p "
                       "LEFT JOIN kn_plans pl ON pl.id=p.plan_id WHERE p.mac=%s ORDER BY p.id DESC LIMIT 10", (mac,))
        tr = _q(cur, "SELECT COUNT(*) AS trials, MAX(used_at) AS last_trial FROM kn_trials WHERE mac=%s", (mac,), True)
    if c.get("phone"):
        c["phone"] = mask_phone(c["phone"])
    return {"mac": mac, "profile": c or None, "active_plan": acc, "usage": use, "recent_payments": pays, "trials": tr}

def t_isp(a, tk):
    if "a_isp_cycle" not in globals():
        raise ValueError("ISP cycle tracking isn't installed")
    return a_isp_cycle(who="ai-agent")

def t_insights(a, tk):
    if "a_insights" not in globals():
        raise ValueError("Insights aren't installed")
    d = a_insights(days=_int_arg(a, "days", 30, 1, 365), who="ai-agent")
    hours = {}
    for x in d["sales"]:
        hours[x["h"]] = hours.get(x["h"], 0) + x["n"]
    busiest = [{"hour": "%02d:00" % h, "sales": n} for h, n in sorted(hours.items(), key=lambda kv: -kv[1])[:5]]
    wb = [{"name": c["name"], "phone": mask_phone(c["phone"]) if c["phone"] else "", "purchases": c["purchases"], "total_spent": c["total"],
           "days_since_last": c["days_since"], "segment": c["segment"], "winback_offer": c["winback"]} for c in d["candidates"][:15]]
    return {"days": d["days"], "funnel": d["funnel"], "retention": d["retention"], "busiest_sales_hours": busiest,
            "capacity": d["capacity"], "win_back_candidates": wb}

def t_health(a, tk):
    if "a_health" not in globals():
        raise ValueError("System health isn't installed")
    return a_health(who="ai-agent")

def t_plans(a, tk):
    with tx() as cur:
        rows = _q(cur, "SELECT id, name, price, duration_min, down_mbps AS shown_down_mbps, up_mbps AS shown_up_mbps, popular, active, sort FROM kn_plans ORDER BY sort, id")
        st = settings(cur)
    return {"plans": rows, "actual_speed_mbps": {"down": st.get("default_down_mbps"), "up": st.get("default_up_mbps")},
            "note": "Speeds on plans are what the portal shows; the speed devices actually get is actual_speed_mbps unless a device has an override."}

def t_vouchers(a, tk):
    limit_ = _int_arg(a, "limit", 30, 1, 200)
    sql = ("SELECT v.code, COALESCE(pl.name,'') AS plan, v.duration_min, v.status, v.note, v.redeem_by, v.used_mac, v.used_at FROM kn_vouchers v "
           "LEFT JOIN kn_plans pl ON pl.id=v.plan_id")
    args = []
    if a.get("status"):
        if a["status"] not in ("unused", "used", "void"):
            raise ValueError("status must be unused, used or void")
        sql += " WHERE v.status=%s"
        args.append(a["status"])
    sql += " ORDER BY v.code DESC LIMIT %s"
    args.append(limit_)
    with tx() as cur:
        rows = _q(cur, sql, args)
    for r in rows:
        r["code"] = _pcode(r["code"])
    return {"vouchers": rows}

def t_status_list(a, tk):
    with tx() as cur:
        rows = _q(cur, "SELECT * FROM kn_announcements ORDER BY id DESC LIMIT 20")
    return {"status_updates": rows}

def t_alerts(a, tk):
    if "_astate" not in globals():
        return {"alerts": []}
    return {"alerts": _astate().get("history", [])[:_int_arg(a, "limit", 20, 1, 60)]}

def t_create_vouchers(a, tk):
    count = _int_arg(a, "count", 1, 1, 50)
    plan_id = _int_arg(a, "plan_id", 0, 1, 10 ** 9)
    dur = _int_arg(a, "duration_minutes", 0, 0, 525600) if a.get("duration_minutes") else None
    days = _int_arg(a, "valid_days", 0, 0, 365) if a.get("valid_days") else None
    note = clean_text(a.get("note") or ("By AI agent: " + tk["name"]), 100)
    until = dt.date.today() + dt.timedelta(days=days) if days else None
    codes = []
    with tx() as cur:
        plan = get_plan(cur, plan_id, active_only=False)
        while len(codes) < count:
            code = "KN" + "".join(secrets.choice(ALPH) for _ in range(8))
            cur.execute("INSERT IGNORE INTO kn_vouchers (code, plan_id, duration_min, note, redeem_by) VALUES (%s,%s,%s,%s,%s)",
                        (code, plan["id"], dur or None, note, until))
            if cur.rowcount:
                codes.append(_pcode(code))
        audit(cur, "AI agent: " + tk["name"], "Vouchers created", "%d x %s%s" % (count, plan["name"], (" (%d min)" % dur) if dur else ""))
    return {"created": len(codes), "plan": plan["name"], "duration_minutes": dur or plan["duration_min"], "redeem_by": until, "codes": codes}

def t_void_voucher(a, tk):
    code = re.sub(r"[^A-Z0-9]", "", str(a.get("code", "")).upper())
    with tx() as cur:
        cur.execute("UPDATE kn_vouchers SET status='void' WHERE code=%s AND status='unused'", (code,))
        if not cur.rowcount:
            raise ValueError("No unused voucher with that code")
        audit(cur, "AI agent: " + tk["name"], "Voucher voided", _pcode(code))
    return {"voided": _pcode(code)}

def t_post_status(a, tk):
    title = clean_text(a.get("title", ""), 80)
    body = clean_text(a.get("body", ""), 500)
    if not title:
        raise ValueError("title is required")
    with tx() as cur:
        cur.execute("INSERT INTO kn_announcements (title, body, state) VALUES (%s,%s,'active')", (title, body))
        nid = cur.lastrowid
        audit(cur, "AI agent: " + tk["name"], "Status update posted", title)
    return {"id": nid, "title": title, "state": "active", "note": "Customers now see this on the portal."}

def t_resolve_status(a, tk):
    sid = _int_arg(a, "id", 0, 1, 10 ** 9)
    with tx() as cur:
        cur.execute("UPDATE kn_announcements SET state='resolved' WHERE id=%s", (sid,))
        if not cur.rowcount:
            raise ValueError("No status update with that id")
        audit(cur, "AI agent: " + tk["name"], "Status update resolved", str(sid))
    return {"id": sid, "state": "resolved"}

def t_update_plan(a, tk):
    pid = _int_arg(a, "plan_id", 0, 1, 10 ** 9)
    sets, args, changed = [], [], []
    if "price" in a and a["price"] is not None:
        sets.append("price=%s"); args.append(_int_arg(a, "price", 0, 1, 100000)); changed.append("price %s" % args[-1])
    for k in ("active", "popular"):
        if k in a and a[k] is not None:
            sets.append(k + "=%s"); args.append(1 if a[k] in (True, 1, "1", "true", "yes") else 0); changed.append("%s %s" % (k, args[-1]))
    if not sets:
        raise ValueError("Give at least one of: price, active, popular")
    with tx() as cur:
        plan = get_plan(cur, pid, active_only=False)
        cur.execute("UPDATE kn_plans SET " + ", ".join(sets) + " WHERE id=%s", args + [pid])
        audit(cur, "AI agent: " + tk["name"], "Plan updated", "%s: %s" % (plan["name"], ", ".join(changed)))
    return {"plan_id": pid, "plan": plan["name"], "changed": changed}

def _obj(props=None, req=None):
    o = {"type": "object", "properties": props or {}, "additionalProperties": False}
    if req:
        o["required"] = req
    return o

MCP_TOOLS = {
 "get_business_summary": (t_summary, False, "Business summary", "Sales, revenue, buyers, new customers, failed payments, trials, vouchers, data used, active plans and devices online.",
     _obj({"period": {"type": "string", "enum": ["today", "7d", "30d", "month"], "description": "Time range (default today)"}})),
 "list_payments": (t_payments, False, "List payments", "Recent M-Pesa payments with plan, amount, status and receipt. Phone numbers are masked.",
     _obj({"status": {"type": "string", "enum": ["paid", "pending", "failed", "timeout"]}, "days": {"type": "integer", "minimum": 1, "maximum": 365},
           "limit": {"type": "integer", "minimum": 1, "maximum": 100}})),
 "list_active_plans": (t_active, False, "Active plans", "Devices with an active plan, trial or voucher, with minutes left.",
     _obj({"limit": {"type": "integer", "minimum": 1, "maximum": 200}})),
 "list_online_devices": (t_online, False, "Devices online", "Devices connected right now with data used this session.", _obj()),
 "get_device": (t_device, False, "Device details", "One device by MAC address: profile, active plan, data usage, payments, trials.",
     _obj({"mac": {"type": "string", "description": "MAC address, e.g. AA-BB-CC-DD-EE-FF"}}, ["mac"])),
 "get_isp_cycle": (t_isp, False, "ISP cycle", "Current internet (ISP) 30-day cycle: days left, income, costs, profit and break-even.", _obj()),
 "get_insights": (t_insights, False, "Insights", "Conversion funnel, retention, busiest sales hours, capacity and win-back candidates.",
     _obj({"days": {"type": "integer", "minimum": 1, "maximum": 365}})),
 "get_system_health": (t_health, False, "System health", "Services, disk, memory, last backup, last checks and flagged logins.", _obj()),
 "list_plans": (t_plans, False, "List plans", "All plans with prices, durations and visibility, plus the real speed devices get.", _obj()),
 "list_vouchers": (t_vouchers, False, "List vouchers", "Vouchers and their status.",
     _obj({"status": {"type": "string", "enum": ["unused", "used", "void"]}, "limit": {"type": "integer", "minimum": 1, "maximum": 200}})),
 "list_status_updates": (t_status_list, False, "Status updates", "Notices shown to customers on the portal.", _obj()),
 "get_recent_alerts": (t_alerts, False, "Recent alerts", "Alerts recently sent to the owner (outages, failed payments, heavy users...).",
     _obj({"limit": {"type": "integer", "minimum": 1, "maximum": 60}})),
 "create_vouchers": (t_create_vouchers, True, "Create vouchers", "Create 1-50 voucher codes for a plan. Confirm with the owner first.",
     _obj({"plan_id": {"type": "integer"}, "count": {"type": "integer", "minimum": 1, "maximum": 50},
           "duration_minutes": {"type": "integer", "minimum": 1, "maximum": 525600, "description": "Optional custom length instead of the plan's"},
           "valid_days": {"type": "integer", "minimum": 1, "maximum": 365, "description": "Optional: must be redeemed within this many days"},
           "note": {"type": "string", "maxLength": 100}}, ["plan_id", "count"])),
 "void_voucher": (t_void_voucher, True, "Void voucher", "Cancel an unused voucher.", _obj({"code": {"type": "string"}}, ["code"])),
 "post_status_update": (t_post_status, True, "Post status update", "Show a notice to customers on the portal (e.g. an outage). Confirm wording with the owner first.",
     _obj({"title": {"type": "string", "maxLength": 80}, "body": {"type": "string", "maxLength": 500}}, ["title"])),
 "resolve_status_update": (t_resolve_status, True, "Resolve status update", "Mark a status update as resolved.", _obj({"id": {"type": "integer"}}, ["id"])),
 "update_plan": (t_update_plan, True, "Update plan", "Change a plan's price, show or hide it, or mark it popular. Confirm with the owner first.",
     _obj({"plan_id": {"type": "integer"}, "price": {"type": "integer", "minimum": 1, "maximum": 100000}, "active": {"type": "boolean"},
           "popular": {"type": "boolean"}}, ["plan_id"])),
}

def _mcp_tools_for(tk):
    out = []
    for name, (fn, write, title, desc, schema) in MCP_TOOLS.items():
        if not _mcp_allowed(write, tk):
            continue
        out.append({"name": name, "title": title, "description": desc, "inputSchema": schema,
                    "annotations": {"title": title, "readOnlyHint": not write, "destructiveHint": False, "openWorldHint": False}})
    return out

def _mcp_call(params, tk):
    name = params.get("name")
    args = params.get("arguments") or {}
    if name not in MCP_TOOLS:
        raise KeyError(name)
    fn, write, title, desc, schema = MCP_TOOLS[name]
    if not _mcp_allowed(write, tk):
        return {"content": [{"type": "text", "text": "This access key is read only. Ask the owner for a read & write key."}], "isError": True}
    try:
        res = json.loads(json.dumps(fn(args, tk), default=_mcp_jd))
        return {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=1)}], "structuredContent": res, "isError": False}
    except HTTPException as e:
        return {"content": [{"type": "text", "text": "Error: %s" % e.detail}], "isError": True}
    except (ValueError, KeyError, TypeError) as e:
        return {"content": [{"type": "text", "text": "Error: %s" % e}], "isError": True}
    except Exception as e:
        print("MCP tool error", name, type(e).__name__, e, flush=True)
        return {"content": [{"type": "text", "text": "Error: the server couldn't complete this. Try again."}], "isError": True}

def _mcp_one(msg, tk):
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    mid, method, params = msg.get("id"), msg["method"], msg.get("params") or {}
    if "id" not in msg or method.startswith("notifications/"):
        return None
    try:
        if method == "initialize":
            v = params.get("protocolVersion")
            res = {"protocolVersion": v if v in MCP_VERSIONS else MCP_VERSIONS[0], "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": "kasinet", "title": "{{BRAND}} Billing", "version": "1.0.0"}, "instructions": MCP_INSTRUCTIONS}
        elif method == "ping":
            res = {}
        elif method == "tools/list":
            res = {"tools": _mcp_tools_for(tk)}
        elif method == "tools/call":
            res = _mcp_call(params, tk)
        else:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found: " + method}}
    except KeyError as e:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "Unknown tool: %s" % e}}
    return {"jsonrpc": "2.0", "id": mid, "result": res}

def _mcp_handle(token, body):
    if not token:
        return _MJ({"error": "missing_token", "detail": "Send your {{BRAND}} access key as: Authorization: Bearer <key>"}, status_code=401,
                   headers={"WWW-Authenticate": 'Bearer realm="kasinet"'})
    with tx() as cur:
        cur.execute("SELECT id, name, access FROM kn_mcp_tokens WHERE token_hash=%s AND revoked=0", (hashlib.sha256(token.encode()).hexdigest(),))
        tk = cur.fetchone()
        if tk:
            cur.execute("UPDATE kn_mcp_tokens SET last_used_at=NOW(), uses=uses+1 WHERE id=%s", (tk["id"],))
    if not tk:
        return _MJ({"error": "invalid_token", "detail": "This access key is wrong or has been revoked."}, status_code=401,
                   headers={"WWW-Authenticate": 'Bearer realm="kasinet", error="invalid_token"'})
    try:
        limit("mcp:%d" % tk["id"], 120, 60)
    except HTTPException:
        return _MJ({"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "Too many requests. Slow down and try again in a minute."}}, status_code=429)
    if isinstance(body, list):
        out = [r for r in (_mcp_one(m, tk) for m in body) if r is not None]
        return _MJ(out) if out else _MR(status_code=202)
    r = _mcp_one(body, tk)
    return _MJ(r) if r is not None else _MR(status_code=202)

async def _mcp_entry(request, tok=""):
    auth = request.headers.get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else tok
    try:
        body = await request.json()
    except Exception:
        return _MJ({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, status_code=400)
    try:
        return await _mcp_tp(_mcp_handle, token, body)
    except Exception as e:
        print("MCP error", type(e).__name__, e, flush=True)
        return _MJ({"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": "Internal error"}}, status_code=500)

@app.post("/mcp")
async def mcp_post(request: Request):
    return await _mcp_entry(request)

@app.post("/mcp/t/{tok}")
async def mcp_post_tok(tok: str, request: Request):
    return await _mcp_entry(request, tok)

@app.get("/mcp")
@app.delete("/mcp")
@app.get("/mcp/t/{tok}")
async def mcp_other(tok: str = ""):
    return _MJ({"detail": "{{BRAND}} MCP server. Use POST with JSON-RPC."}, status_code=405, headers={"Allow": "POST"})

class McpTokIn(BaseModel):
    name: str
    access: str = "read"

@app.get("/api/admin/mcp")
def a_mcp(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT id, name, access, created_by, created_at, last_used_at, uses FROM kn_mcp_tokens WHERE revoked=0 ORDER BY id DESC")
        rows = cur.fetchall()
    return {"url": CFG["public_url"] + "/mcp", "tokens": rows,
            "tools": [{"name": n, "title": v[2], "description": v[3], "write": v[1]} for n, v in MCP_TOOLS.items()]}

@app.post("/api/admin/mcp/tokens")
def a_mcp_new(b: McpTokIn, who: str = Depends(admin_user)):
    name = clean_text(b.name, 40)
    if not name:
        raise HTTPException(400, "Give this access a name, e.g. Claude on my laptop.")
    if b.access not in ("read", "write", "ops"):
        raise HTTPException(400, "Access must be read or write.")
    token = "kn_mcp_" + secrets.token_urlsafe(32)
    with tx() as cur:
        cur.execute("INSERT INTO kn_mcp_tokens (name, token_hash, access, created_by) VALUES (%s,%s,%s,%s)",
                    (name, hashlib.sha256(token.encode()).hexdigest(), b.access, who))
        audit(cur, who, "AI agent key created", "%s (%s)" % (name, b.access))
    return {"token": token, "url": CFG["public_url"] + "/mcp", "name": name, "access": b.access}

@app.delete("/api/admin/mcp/tokens/{tid}")
def a_mcp_revoke(tid: int, who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("UPDATE kn_mcp_tokens SET revoked=1 WHERE id=%s", (tid,))
        audit(cur, who, "AI agent key revoked", str(tid))
    return {"ok": True}

# ---------------- MCP: system guide, business controls, server operations ----------------
import subprocess as _msub, platform as _plat

def _mcp_allowed(write, tk):
    if not write:
        return True
    if write == "ops":
        return tk["access"] == "ops"
    return tk["access"] in ("write", "ops")

SYSTEM_GUIDE = """# {{BRAND}} billing system: how it works

## Business
{{BRAND}} is a Wi-Fi hotspot in Kenya (currency KSh). Customers connect to the {{BRAND}} Wi-Fi, see a captive portal, and buy
time-based unlimited plans (e.g. 1 hour KSh 5, 24 hours KSh 30, 7 days KSh 180) with M-Pesa, a voucher, or a free trial
(10 minutes, once per device every 24 hours by default). Devices are identified by their Wi-Fi MAC address (AA-BB-CC-DD-EE-FF).

## Architecture
- Server: Oracle Cloud Always Free VM (AMD E2.1.Micro, 1 GB RAM + 2 GB swap), Ubuntu 24.04, timezone Africa/Nairobi.
  Public domain {{DOMAIN}} (DuckDNS). A keep-alive service makes short low-priority CPU bursts so Oracle
  doesn't reclaim the idle free VM.
- Caddy: HTTPS (Let's Encrypt) reverse proxy to the app on 127.0.0.1:8000; shows a "{{BRAND}} is updating" page if the app is down.
- App: one Python FastAPI file (/opt/kasinet/app.py), static pages in /opt/kasinet/static (portal.html, admin.html, sw.js),
  config in /etc/kasinet (secrets live there; never ask for them). Runs as service "kasinet".
- Database: MariaDB, database "radius": FreeRADIUS tables (radcheck, radreply, radacct, radpostauth) plus kn_* app tables
  (kn_plans, kn_access, kn_payments, kn_vouchers, kn_trials, kn_customers, kn_settings, kn_ledger, kn_stats, kn_audit, ...).
- FreeRADIUS 3: authenticates hotspot logins (UDP 1812) and receives usage accounting (UDP 1813) every 5 minutes.
  Custom login checks (policy kasinet_checks) can require registered access points and lock a plan to its device.
- Access point: TP-Link EAP 110 in standalone mode with an external portal. It redirects new devices to the portal,
  then logs them in via RADIUS. Limits: it applies speed, blocks and time limits only at login; there is no instant
  disconnect or mid-session speed change (a MikroTik would be needed for that).
- M-Pesa: Safaricom Daraja STK Push, Buy Goods till. The customer gets a PIN prompt; Safaricom confirms via a callback,
  and a checker re-queries unconfirmed payments every 2 minutes. Status 'timeout' = not yet confirmed (can still become paid).

## How access works
- A paid plan, voucher or trial creates a login (kn_access + radcheck/radreply) tied to the device MAC, with an expiry.
  Buying again while active adds time. The portal hands the login to the access point automatically.
- Speed: every device gets the default speed (settings default_down_mbps / default_up_mbps) unless it has a custom
  speed in kn_customers. Plan speeds are only what the portal displays.
- Blocked devices cannot log in, start trials, redeem vouchers or pay.
- A customer can move a paid plan to a new device by entering its M-Pesa code (if code moving is enabled).

## Owner tools
- Admin console at a private path (works on phones, installable). Alerts by email and phone notifications
  (service down, access point quiet, payments failing, heavy data use, big sales, backups, ISP expiry, capacity),
  a daily summary, and weekly/monthly reports.
- Finance: M-Pesa income, ISP 30-day cycle with break-even, electricity running cost, other income/expenses.
- Insights: conversion funnel, sales heatmap, retention, win-back offers.
- Backups: daily at 03:30, encrypted, copied to Oracle Object Storage.

## Working rules for AI agents
- Confirm with the owner before any change. Explain the effect in plain words first.
- Changes to speed, blocks and ended plans take effect at the device's next login (EAP limitation).
- Never try to obtain passwords, keys or full phone numbers. Phone numbers are masked on purpose.
- Code or configuration changes are not possible through this connection; the owner does those over SSH.
"""

def t_guide(a, tk):
    return {"guide": SYSTEM_GUIDE}

def t_sysinfo(a, tk):
    def run(cmd):
        try:
            return _msub.run(cmd, capture_output=True, text=True, timeout=5).stdout.strip().split("\n")[0][:200]
        except Exception:
            return "unknown"
    osr = {}
    try:
        for l in open("/etc/os-release"):
            if "=" in l:
                k, v = l.rstrip().split("=", 1)
                osr[k] = v.strip('"')
    except Exception:
        pass
    with tx() as cur:
        st = settings(cur)
        ver = _q(cur, "SELECT VERSION() AS v", None, True)["v"]
        aps = _q(cur, "SELECT * FROM kn_aps")
        plans = _q(cur, "SELECT id, name, price, duration_min, active, popular FROM kn_plans ORDER BY sort, id")
        counts = _q(cur, "SELECT (SELECT COUNT(*) FROM kn_customers) AS customers, (SELECT COUNT(*) FROM kn_payments) AS payments, "
                         "(SELECT COUNT(*) FROM kn_vouchers) AS vouchers, (SELECT COUNT(*) FROM radacct) AS sessions", None, True)
    svc = {u: (_svc(u) if "_svc" in globals() else "unknown") for u in
           ("kasinet", "freeradius", "mariadb", "caddy", "kasinet-sweep.timer", "kasinet-backup.timer", "kasinet-keepalive")}
    hide = ("vapid_public", "elec_last_at", "elec_carry")
    return {"os": osr.get("PRETTY_NAME"), "python": _plat.python_version(), "mariadb": ver, "freeradius": run(["/usr/sbin/freeradius", "-v"]),
            "caddy": run(["caddy", "version"]), "services": svc, "public_url": CFG["public_url"],
            "settings": {k: v for k, v in st.items() if k not in hide}, "access_points": aps, "plans": plans, "record_counts": counts}

# --- business controls ---
def _act(cur, mac):
    return _q(cur, "SELECT id, username, expires_at FROM kn_access WHERE mac=%s AND expires_at > NOW() ORDER BY expires_at DESC LIMIT 1", (mac,), True)

def _set_attr(cur, table, user, attr, value):
    cur.execute("DELETE FROM " + table + " WHERE username=%s AND attribute=%s", (user, attr))
    if value is not None:
        cur.execute("INSERT INTO " + table + " (username, attribute, op, value) VALUES (%s,%s,':=',%s)", (user, attr, str(value)))

def _exp(t):
    return t.strftime("%b %d %Y %H:%M:%S")

def _bps_factor(cur, st):
    r = _q(cur, "SELECT value FROM radreply WHERE attribute='WISPr-Bandwidth-Max-Down' LIMIT 1", None, True)
    try:
        d = float(st.get("default_down_mbps") or 12)
        return 1048576 if r and abs(int(r["value"]) / d - 1048576) < abs(int(r["value"]) / d - 1000000) else 1000000
    except Exception:
        return 1000000

def _apply_speed(cur, user, mac, st, factor):
    c = _q(cur, "SELECT speed_down, speed_up FROM kn_customers WHERE mac=%s", (mac,), True) or {}
    d = float(c.get("speed_down") or st.get("default_down_mbps") or 12)
    u = float(c.get("speed_up") or st.get("default_up_mbps") or 12)
    _set_attr(cur, "radreply", user, "WISPr-Bandwidth-Max-Down", int(d * factor))
    _set_attr(cur, "radreply", user, "WISPr-Bandwidth-Max-Up", int(u * factor))
    return d, u

def _who(tk):
    return "AI agent: " + tk["name"]

def _reason(a):
    r = clean_text(a.get("reason", ""), 120)
    if not r:
        raise ValueError("reason is required")
    return r

def t_extend(a, tk):
    mac = norm_mac(a.get("mac", ""))
    m = _int_arg(a, "minutes", 0, 1, 10080)
    r = _reason(a)
    with tx() as cur:
        acc = _act(cur, mac)
        if not acc:
            raise ValueError("This device has no active plan to extend. Use create_vouchers or send_winback_offer instead.")
        new = acc["expires_at"] + dt.timedelta(minutes=m)
        cur.execute("UPDATE kn_access SET expires_at=%s WHERE id=%s", (new, acc["id"]))
        _set_attr(cur, "radcheck", acc["username"], "Expiration", _exp(new))
        audit(cur, _who(tk), "Plan extended", "%s +%d min: %s" % (mac, m, r))
    return {"mac": mac, "added_minutes": m, "new_expiry": new}

def t_end(a, tk):
    mac = norm_mac(a.get("mac", ""))
    r = _reason(a)
    with tx() as cur:
        acc = _act(cur, mac)
        if not acc:
            raise ValueError("This device has no active plan.")
        t = now()
        cur.execute("UPDATE kn_access SET expires_at=%s WHERE id=%s", (t, acc["id"]))
        _set_attr(cur, "radcheck", acc["username"], "Expiration", _exp(t))
        audit(cur, _who(tk), "Plan ended", "%s: %s" % (mac, r))
    return {"mac": mac, "ended_at": t, "note": "The device can't log in again. Its current session may continue until the access point next re-checks it."}

def t_compensate(a, tk):
    m = _int_arg(a, "minutes", 0, 1, 1440)
    r = _reason(a)
    n = 0
    with tx() as cur:
        for acc in _q(cur, "SELECT id, username, expires_at FROM kn_access WHERE expires_at > NOW()"):
            new = acc["expires_at"] + dt.timedelta(minutes=m)
            cur.execute("UPDATE kn_access SET expires_at=%s WHERE id=%s", (new, acc["id"]))
            _set_attr(cur, "radcheck", acc["username"], "Expiration", _exp(new))
            n += 1
        audit(cur, _who(tk), "Compensated all active plans", "%d plans +%d min: %s" % (n, m, r))
    return {"plans_extended": n, "added_minutes": m}

def t_speed(a, tk):
    mac = norm_mac(a.get("mac", ""))
    reset = a.get("reset_to_default") in (True, 1, "true")
    d = None if reset else _int_arg(a, "down_mbps", 0, 1, 1000)
    u = None if reset else _int_arg(a, "up_mbps", a.get("down_mbps", 0), 1, 1000)
    with tx() as cur:
        st = settings(cur)
        cur.execute("INSERT INTO kn_customers (mac, speed_down, speed_up) VALUES (%s,%s,%s) "
                    "ON DUPLICATE KEY UPDATE speed_down=VALUES(speed_down), speed_up=VALUES(speed_up)", (mac, d, u))
        acc = _act(cur, mac)
        eff = _apply_speed(cur, acc["username"], mac, st, _bps_factor(cur, st)) if acc else None
        audit(cur, _who(tk), "Device speed set", "%s %s" % (mac, "default" if reset else "%s/%s Mbps" % (d, u)))
    return {"mac": mac, "speed": "default" if reset else {"down_mbps": d, "up_mbps": u}, "applied_to_active_login": bool(acc),
            "effective_mbps": eff, "note": "Takes effect at the device's next login."}

def t_block(a, tk):
    mac = norm_mac(a.get("mac", ""))
    r = _reason(a)
    with tx() as cur:
        cur.execute("INSERT INTO kn_customers (mac, blocked, block_reason) VALUES (%s,1,%s) "
                    "ON DUPLICATE KEY UPDATE blocked=1, block_reason=VALUES(block_reason)", (mac, r))
        acc = _act(cur, mac)
        if acc:
            _set_attr(cur, "radcheck", acc["username"], "Auth-Type", "Reject")
        audit(cur, _who(tk), "Device blocked", "%s: %s" % (mac, r))
    return {"mac": mac, "blocked": True, "note": "It can't log in, pay, redeem vouchers or start trials. A session already running may continue until it next logs in."}

def t_unblock(a, tk):
    mac = norm_mac(a.get("mac", ""))
    with tx() as cur:
        cur.execute("UPDATE kn_customers SET blocked=0, block_reason=NULL WHERE mac=%s", (mac,))
        acc = _act(cur, mac)
        if acc:
            _set_attr(cur, "radcheck", acc["username"], "Auth-Type", None)
        audit(cur, _who(tk), "Device unblocked", mac)
    return {"mac": mac, "blocked": False}

SET_RULES = {"trial_enabled": (0, 1), "trial_minutes": (1, 120), "trial_window_days": (1, 30), "default_down_mbps": (1, 1000),
             "default_up_mbps": (1, 1000), "reminder_minutes": (5, 120), "speedtest_gap": (30, 3600), "code_move_enabled": (0, 1),
             "mpesa_paused": (0, 1), "alert_bigsale_min": (0, 1000000), "heavy_gb_hour": (0, 100), "isp_line_mbps": (0, 10000),
             "daily_summary_time": "time", "headline": 120, "subheadline": 200, "promo_text": 200}

def t_settings(a, tk):
    ch = a.get("changes") or {}
    if not isinstance(ch, dict) or not ch:
        raise ValueError("changes must be an object like {\"trial_minutes\": 15}")
    clean = {}
    for k, v in ch.items():
        rule = SET_RULES.get(k)
        if rule is None:
            raise ValueError("%s can't be changed by the agent. Allowed: %s" % (k, ", ".join(SET_RULES)))
        if isinstance(rule, tuple):
            try:
                iv = int(v)
            except (TypeError, ValueError):
                raise ValueError("%s must be a whole number" % k)
            if not rule[0] <= iv <= rule[1]:
                raise ValueError("%s must be between %d and %d" % (k, rule[0], rule[1]))
            clean[k] = str(iv)
        elif rule == "time":
            if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(v)):
                raise ValueError("%s must look like 21:00" % k)
            clean[k] = str(v)
        else:
            clean[k] = clean_text(str(v), rule)
    n = 0
    with tx() as cur:
        before = settings(cur)
        for k, v in clean.items():
            cur.execute("REPLACE INTO kn_settings (k, v) VALUES (%s,%s)", (k, v))
        if "default_down_mbps" in clean or "default_up_mbps" in clean:
            st = settings(cur)
            f = _bps_factor(cur, st)
            for acc in _q(cur, "SELECT a.username, a.mac FROM kn_access a LEFT JOIN kn_customers c ON c.mac=a.mac "
                               "WHERE a.expires_at > NOW() AND c.speed_down IS NULL"):
                _apply_speed(cur, acc["username"], acc["mac"], st, f)
                n += 1
        audit(cur, _who(tk), "Settings changed", ", ".join("%s: %s -> %s" % (k, before.get(k, ""), v) for k, v in clean.items())[:500])
    return {"changed": {k: {"from": before.get(k), "to": v} for k, v in clean.items()}, "active_logins_updated": n}

def t_winback(a, tk):
    if "a_winback" not in globals():
        raise ValueError("Win-back offers aren't installed")
    return a_winback(WinbackIn(mac=a.get("mac", ""), plan_id=_int_arg(a, "plan_id", 0, 1, 10 ** 9),
                               valid_days=_int_arg(a, "valid_days", 14, 1, 90)), who=_who(tk))

# --- server operations (exact allowed commands only) ---
_REDACT = [(re.compile(r"(?i)\b(pass(word|key)?|secret|token|api[_-]?key|authorization|bearer|cookie)\b(\s*[:=]\s*|\s+)\S+"), r"\1\3[hidden]"),
           (re.compile(r"[A-Za-z0-9_\-+/=]{28,}"), "[hidden]"),
           (re.compile(r"\b(254\d)\d{5}(\d{3})\b"), r"\1*****\2"),
           (re.compile(r"\b(0[17])\d{5}(\d{3})\b"), r"\1*****\2")]

def _sudo(args, timeout=20):
    r = _msub.run(["sudo", "-n"] + args, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise ValueError("The server refused: " + (r.stderr.strip()[:200] or "not allowed"))
    return r.stdout

def t_backup_now(a, tk):
    _sudo(["/usr/bin/systemctl", "start", "--no-block", "kasinet-backup.service"])
    with tx() as cur:
        audit(cur, _who(tk), "Backup started", "manual")
    return {"started": True, "note": "Takes about a minute. Check get_system_health or get_recent_alerts afterwards."}

def t_checker_now(a, tk):
    _sudo(["/usr/bin/systemctl", "start", "--no-block", "kasinet-sweep.service"])
    return {"started": True, "note": "Unconfirmed M-Pesa payments are being re-checked now."}

def t_restart(a, tk):
    svc = {"app": "kasinet.service", "radius": "freeradius.service"}.get(a.get("service"))
    if not svc:
        raise ValueError("service must be app or radius")
    with tx() as cur:
        audit(cur, _who(tk), "Service restart", svc + ": " + _reason(a))
    _sudo(["/usr/bin/systemctl", "restart", "--no-block", svc])
    return {"restarting": svc, "note": "Back in a few seconds. Customers already online stay connected."}

def t_logs(a, tk):
    svc = {"app": "kasinet.service", "radius": "freeradius.service"}.get(a.get("service", "app"))
    if not svc:
        raise ValueError("service must be app or radius")
    n = _int_arg(a, "lines", 40, 5, 80)
    out = _sudo(["/usr/bin/journalctl", "-u", svc, "-n", "80", "--no-pager", "-o", "short-iso"]).splitlines()[-n:]
    for rx, rep in _REDACT:
        out = [rx.sub(rep, l) for l in out]
    return {"service": svc, "lines": out, "note": "Passwords, keys, tokens and phone numbers are hidden."}

MCP_TOOLS.update({
 "get_system_guide": (t_guide, False, "System guide", "How {{BRAND}} works: architecture, components, access flow, M-Pesa, alerts, backups, limits and rules for agents. Read this first.", _obj()),
 "get_system_info": (t_sysinfo, False, "System info", "Live facts: OS and software versions, service status, all current settings, plans, access points, record counts.", _obj()),
 "extend_plan": (t_extend, True, "Extend a plan", "Add minutes to one device's active plan. Confirm with the owner first.",
     _obj({"mac": {"type": "string"}, "minutes": {"type": "integer", "minimum": 1, "maximum": 10080}, "reason": {"type": "string"}}, ["mac", "minutes", "reason"])),
 "end_plan": (t_end, True, "End a plan", "End one device's active plan now. Confirm with the owner first.",
     _obj({"mac": {"type": "string"}, "reason": {"type": "string"}}, ["mac", "reason"])),
 "compensate_all_active": (t_compensate, True, "Compensate everyone", "Add minutes to every active plan (e.g. after an outage). Confirm with the owner first.",
     _obj({"minutes": {"type": "integer", "minimum": 1, "maximum": 1440}, "reason": {"type": "string"}}, ["minutes", "reason"])),
 "set_device_speed": (t_speed, True, "Set device speed", "Give one device a custom speed, or reset it to the default. Takes effect at next login.",
     _obj({"mac": {"type": "string"}, "down_mbps": {"type": "integer", "minimum": 1, "maximum": 1000}, "up_mbps": {"type": "integer", "minimum": 1, "maximum": 1000},
           "reset_to_default": {"type": "boolean"}}, ["mac"])),
 "block_device": (t_block, True, "Block a device", "Stop a device logging in, paying or using trials and vouchers. Confirm with the owner first.",
     _obj({"mac": {"type": "string"}, "reason": {"type": "string"}}, ["mac", "reason"])),
 "unblock_device": (t_unblock, True, "Unblock a device", "Allow a blocked device again.", _obj({"mac": {"type": "string"}}, ["mac"])),
 "update_settings": (t_settings, True, "Update settings",
     "Change business settings: " + ", ".join(SET_RULES) + ". Security settings can't be changed here. Confirm with the owner first.",
     _obj({"changes": {"type": "object", "description": "e.g. {\"trial_minutes\": 15, \"default_down_mbps\": 12}"}}, ["changes"])),
 "send_winback_offer": (t_winback, True, "Send win-back offer", "Create a free voucher for a lapsed customer plus a ready WhatsApp message and link.",
     _obj({"mac": {"type": "string"}, "plan_id": {"type": "integer"}, "valid_days": {"type": "integer", "minimum": 1, "maximum": 90}}, ["mac", "plan_id"])),
 "run_backup_now": (t_backup_now, "ops", "Run backup now", "Start a full encrypted backup now (also copied off-server).", _obj()),
 "run_payment_checker": (t_checker_now, "ops", "Re-check payments", "Re-check unconfirmed M-Pesa payments right away.", _obj()),
 "restart_service": (t_restart, "ops", "Restart a service", "Restart the app or RADIUS. Confirm with the owner first.",
     _obj({"service": {"type": "string", "enum": ["app", "radius"]}, "reason": {"type": "string"}}, ["service", "reason"])),
 "get_recent_logs": (t_logs, "ops", "Recent logs", "Last lines of the app or RADIUS logs, with secrets and phone numbers hidden.",
     _obj({"service": {"type": "string", "enum": ["app", "radius"]}, "lines": {"type": "integer", "minimum": 5, "maximum": 80}})),
})

# ---------------- privacy notice, terms, data retention ----------------
def _legal_page(title, body_html):
    import html as _h
    page = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s · {{BRAND}}</title><link rel="icon" href="/icon-192.png"><style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f1f5f9;color:#1e293b;line-height:1.6}
header{background:radial-gradient(circle at 20%% 0%%,#134e4a 0,#0b1220 60%%);color:#fff;padding:22px 18px 26px}header a{color:#5eead4;text-decoration:none;font-weight:800;font-size:14px}
header h1{margin:10px 0 2px;font-size:24px}header p{margin:0;color:#94a3b8;font-size:13px}
main{max-width:760px;margin:-14px auto 30px;background:#fff;border-radius:16px;padding:20px 20px 26px;box-shadow:0 8px 30px #0f172a14}
h2{font-size:17px;margin:22px 0 6px;color:#0f766e}ul{padding-left:20px;margin:6px 0}li{margin:3px 0}table{width:100%%;border-collapse:collapse;font-size:14px;margin:8px 0}
td,th{border-bottom:1px solid #e2e8f0;padding:8px 6px;text-align:left;vertical-align:top}th{color:#475569;font-size:12px;text-transform:uppercase;letter-spacing:.05em}
.back{display:block;text-align:center;margin:26px 0 0;padding:13px;border-radius:12px;background:#0f766e;color:#fff;font-weight:800;text-decoration:none}
</style></head><body><header><a href="/">← Back to {{BRAND}} Wi-Fi</a><h1>%s</h1><p>Last updated %s</p></header><main>%s<a class="back" href="/">Back to {{BRAND}} Wi-Fi</a></main></body></html>"""
    return _HTML(page % (_h.escape(title), _h.escape(title), dt.date.today().strftime("%d %B %Y"), body_html))

def _legal_vars():
    import html as _h
    with tx() as cur:
        st = settings(cur)
    wa = st.get("whatsapp") or "254700000000"
    em = st.get("legal_email") or ""
    v = {"name": _h.escape(st.get("brand_name") or "{{BRAND}}"), "wa": _h.escape(wa), "wa_show": "0" + _h.escape(wa[3:]) if wa.startswith("254") else _h.escape(wa),
         "email": _h.escape(em), "trial": int(st.get("trial_minutes", 10) or 10), "trial_days": int(st.get("trial_window_days", 1) or 1)}
    for k, d in (("usage", 12), ("customer", 12), ("phone", 24), ("audit", 24)):
        v[k] = int(st.get("retain_%s_months" % k, d) or d)
    v["contact"] = ('WhatsApp <a href="https://wa.me/%s">%s</a>' % (v["wa"], v["wa_show"])) + ((' or email <a href="mailto:%s">%s</a>' % (v["email"], v["email"])) if em else "")
    return v

@app.get("/privacy", include_in_schema=False)
def privacy_page():
    v = _legal_vars()
    body = """
<p>This notice explains what personal data <b>{name}</b> collects when you use our Wi-Fi, why, who it is shared with, how long we keep it and your rights.
We handle your data under Kenya's <b>Data Protection Act, 2019</b>.</p>
<h2>Who we are</h2><p>{name} is a Wi-Fi hotspot service in Kenya. Contact us on {contact}.</p>
<h2>What we collect</h2><ul>
<li><b>Device ID</b>: your phone's or laptop's Wi-Fi address (MAC), so we can connect the plan you bought to your device.</li>
<li><b>M-Pesa phone number</b> and payment details (amount, M-Pesa receipt code, time), when you pay.</li>
<li><b>First name</b>, only if you choose to give it.</li>
<li><b>Usage records</b>: when you were connected and how much data you used, reported by our access point.</li>
<li><b>Device details</b>: your phone or computer model, system and browser version, screen size, language, approximate memory, whether Data Saver is on, and your browser's rough connection-quality estimate, to help us support you and keep the Wi-Fi working well.</li>
<li><b>Technical details</b>: which pages of our portal you opened, your IP address in our server logs, and, if you turn on expiry reminders, a notification address from your browser.</li></ul>
<p><b>We do not record which websites you visit or what you do online.</b> If you run the speed test while on a plan, we save the result (speed, ping and data used) to help keep the network fast.</p>
<h2>Why we use it</h2><ul>
<li>To connect you, start and end your plan, and apply the right speed (<i>performing our contract with you</i>).</li>
<li>To take payment and keep financial records required by Kenyan tax law (<i>legal obligation</i>).</li>
<li>To prevent abuse such as reselling, sharing or repeated free trials, and to keep the network running well (<i>legitimate interest</i>).</li>
<li>To send notifications (plan expiry reminders, offers, outage and compensation notices), only if you turn them on (<i>your consent</i>, which you can withdraw any time).</li></ul>
<h2>Who we share it with</h2><ul>
<li><b>Safaricom (M-Pesa)</b>: to process your payment.</li>
<li><b>Oracle Cloud</b>: hosts our server. The server is in our hosting provider's data centre, so your data is stored <b>outside Kenya</b>; we use Oracle's security protections and encrypt our backups.</li>
<li><b>Your browser's notification service</b> (e.g. Google or Apple): only if you turn on notifications.</li>
<li><b>Cloudflare</b>: if you run the speed test, your device connects to Cloudflare's test servers directly.</li>
<li>Tools we use to run the business (for example email and AI assistants used by the owner), which see phone numbers only in masked form.</li></ul>
<p>We never sell your data. We share it with authorities only when the law requires.</p>
<h2>How long we keep it</h2><table><tr><th>Data</th><th>Kept for</th></tr>
<tr><td>Usage records and portal visits</td><td>{usage} months</td></tr>
<tr><td>Your name, phone number and reminder settings, if you stop using our Wi-Fi</td><td>{customer} months after your last visit</td></tr>
<tr><td>Payment records (amount, receipt, date)</td><td>As long as tax law requires; your phone number on them is masked after {phone} months</td></tr>
<tr><td>Free-trial records</td><td>90 days</td></tr></table>
<h2>How we protect it</h2><p>Encrypted connections (HTTPS), restricted admin access with strong passwords, encrypted backups, and phone numbers masked wherever the full number isn't needed.</p>
<h2>Your rights</h2><p>You can ask to <b>see</b> the data we hold about you, <b>correct</b> it, <b>delete</b> it, or <b>object</b> to how we use it. Contact us on {contact} and tell us your device or M-Pesa number.
We keep payment records where the law requires, but we can remove your name and mask your number on them.</p>
<p>If you're unhappy with how we handle your data, you can complain to the <b>Office of the Data Protection Commissioner (ODPC)</b>: <a href="https://www.odpc.go.ke">www.odpc.go.ke</a>.</p>
<h2>Changes</h2><p>We may update this notice. The date at the top shows the latest version.</p>""".format(**v)
    return _legal_page("Privacy notice", body)

@app.get("/terms", include_in_schema=False)
def terms_page():
    v = _legal_vars()
    body = """
<p>By buying a plan, redeeming a voucher or using the free trial on <b>{name}</b> Wi-Fi, you agree to these terms.</p>
<h2>The service</h2><ul>
<li>Plans give unlimited internet for the time you buy. Time starts when the plan starts and runs continuously, whether or not you are online.</li>
<li>Speeds are shown as "up to"; actual speed depends on signal, your device and how many people are online.</li>
<li><b>One plan is for one device.</b> A plan is linked to the device it was bought on. You can move it to another device with its M-Pesa code where this feature is on.</li>
<li>The free trial is {trial} minutes, once per device every {trial_days} day(s).</li>
<li>Vouchers must be used before any expiry date shown, and can be used once.</li></ul>
<h2>Fair use</h2><p>To keep the network fast for everyone, you must not:</p><ul>
<li>resell, share or rebroadcast the connection (including hotspot/tethering to other devices);</li>
<li>use the service for anything illegal, or to attack, spam or harm others;</li>
<li>try to get around payments, time limits or device limits.</li></ul>
<p>We may slow down, suspend or block a device that breaks these rules, without refund.</p>
<h2>Payments and refunds</h2><ul>
<li>Payments are made with M-Pesa to our till. Your plan starts once Safaricom confirms the payment.</li>
<li>If you were charged but didn't get your plan, enter your M-Pesa code under "Already paid?" or contact us. We will activate the plan or refund you.</li>
<li>Plans can't be refunded once started, except where our service failed.</li></ul>
<h2>Outages</h2><p>We work to keep the Wi-Fi available, but outages can happen (power, our internet provider, maintenance). For significant outages caused by us, we may add free time to affected plans.</p>
<h2>Liability</h2><p>The service is provided as is. As far as the law allows, we are not liable for indirect losses or for content you access online. Nothing here limits your rights under Kenyan consumer law.</p>
<h2>Your data</h2><p>See our <a href="/privacy">Privacy notice</a>.</p>
<h2>Contact and law</h2><p>Questions or complaints: {contact}. These terms are governed by the laws of Kenya.</p>""".format(**v)
    return _legal_page("Terms of use", body)

def privacy_cleanup():
    with tx() as cur:
        st = settings(cur)
        mo = lambda k, d: max(1, int(st.get(k, d) or d))
        u, c, ph, au = mo("retain_usage_months", 12), mo("retain_customer_months", 12), mo("retain_phone_months", 24), mo("retain_audit_months", 24)
        res = {}
        cur.execute("DELETE FROM radacct WHERE COALESCE(acctstoptime, acctupdatetime, acctstarttime) < NOW() - INTERVAL %s MONTH", (u,)); res["usage_sessions"] = cur.rowcount
        cur.execute("DELETE FROM kn_visits WHERE day < CURDATE() - INTERVAL %s MONTH", (u,)); res["portal_visits"] = cur.rowcount
        cur.execute("DELETE FROM kn_speedtests WHERE at < NOW() - INTERVAL %s MONTH", (u,)); res["speed_tests"] = cur.rowcount
        cur.execute("DELETE FROM kn_access WHERE expires_at < NOW() - INTERVAL %s MONTH", (u,)); res["old_logins"] = cur.rowcount
        cur.execute("DELETE FROM kn_trials WHERE used_at < NOW() - INTERVAL 90 DAY"); res["trial_records"] = cur.rowcount
        cur.execute("DELETE c FROM kn_customers c WHERE COALESCE(c.blocked,0)=0 "
                    "AND NOT EXISTS (SELECT 1 FROM kn_access a WHERE a.mac=c.mac AND a.expires_at > NOW() - INTERVAL %s MONTH) "
                    "AND NOT EXISTS (SELECT 1 FROM kn_payments p WHERE p.mac=c.mac AND p.created_at > NOW() - INTERVAL %s MONTH)", (c, c)); res["inactive_profiles"] = cur.rowcount
        cur.execute("DELETE FROM kn_device_info WHERE updated_at < NOW() - INTERVAL %s MONTH", (c,)); res["device_details"] = cur.rowcount
        cur.execute("DELETE p FROM kn_push p WHERE NOT EXISTS (SELECT 1 FROM kn_access a WHERE a.mac=p.mac AND a.expires_at > NOW() - INTERVAL %s MONTH)", (c,)); res["reminder_subscriptions"] = cur.rowcount
        cur.execute("UPDATE kn_payments SET phone=CONCAT(LEFT(phone,4),'*****',RIGHT(phone,3)) WHERE created_at < NOW() - INTERVAL %s MONTH AND phone IS NOT NULL AND phone NOT LIKE %s", (ph, "%*%")); res["phones_masked"] = cur.rowcount
        cur.execute("DELETE FROM kn_audit WHERE at < NOW() - INTERVAL %s MONTH", (au,)); res["audit_entries"] = cur.rowcount
        cur.execute("REPLACE INTO kn_settings (k, v) VALUES ('privacy_last', %s)", (json.dumps({"at": now().isoformat(timespec="minutes"), "removed": res}),))
    return res

def maybe_privacy_cleanup():
    t = now()
    if t.hour != 3 or t.minute < 45:
        return
    with tx() as cur:
        last = settings(cur).get("privacy_day")
    if last == t.date().isoformat():
        return
    with tx() as cur:
        cur.execute("REPLACE INTO kn_settings (k, v) VALUES ('privacy_day', %s)", (t.date().isoformat(),))
    privacy_cleanup()

@app.get("/api/admin/privacy")
def a_privacy(who: str = Depends(admin_user)):
    with tx() as cur:
        st = settings(cur)
    try:
        last = json.loads(st.get("privacy_last") or "null")
    except Exception:
        last = None
    return {"settings": {k: st.get(k, "") for k in ("legal_email", "retain_usage_months", "retain_customer_months", "retain_phone_months", "retain_audit_months")}, "last": last}

@app.post("/api/admin/privacy/cleanup")
def a_privacy_run(who: str = Depends(admin_user)):
    res = privacy_cleanup()
    with tx() as cur:
        audit(cur, who, "Data clean-up run", json.dumps(res))
    return {"removed": res}

@app.post("/api/admin/device/{mac}/forget")
def a_forget(mac: str, who: str = Depends(admin_user)):
    mac = norm_mac(mac)
    with tx() as cur:
        users = [r["username"] for r in _q(cur, "SELECT username FROM kn_access WHERE mac=%s", (mac,))]
        sess = 0
        for u in users:
            cur.execute("DELETE FROM radacct WHERE username=%s", (u,)); sess += cur.rowcount
            cur.execute("DELETE FROM radpostauth WHERE username=%s", (u,))
        cur.execute("UPDATE kn_payments SET phone=CONCAT(LEFT(phone,4),'*****',RIGHT(phone,3)) WHERE mac=%s AND phone IS NOT NULL AND phone NOT LIKE %s", (mac, "%*%"))
        masked = cur.rowcount
        out = {"usage_sessions": sess, "payments_phone_masked": masked}
        for t_ in ("kn_customers", "kn_push", "kn_visits", "kn_trials", "kn_dev_snap", "kn_device_info"):
            cur.execute("DELETE FROM " + t_ + " WHERE mac=%s", (mac,)); out[t_.replace("kn_", "")] = cur.rowcount
        audit(cur, who, "Customer data erased", mac)
    return {"mac": mac, "removed": out, "note": "Payment amounts and receipts are kept for tax records, with the phone number masked. Any active plan keeps running."}

# ---------------- change M-Pesa account from admin (requires a fresh two-step code) ----------------
import threading as _thr
_MP_PREV = "/etc/kasinet/mpesa.prev.json"
_used_codes = {}

def _need_code(who, code):
    limit("mpcfg:" + who, 5, 900)
    with tx() as cur:
        cur.execute("SELECT totp_secret FROM kn_admins WHERE username=%s", (who,))
        a = cur.fetchone()
    if not a or not a.get("totp_secret"):
        raise HTTPException(403, "Turn on two-step sign-in (Security page) before changing M-Pesa settings.")
    c = re.sub(r"\D", "", code or "")
    if _used_codes.get(who) == c:
        raise HTTPException(400, "That code was already used. Wait for the next code in your app.")
    if not totp_ok(a["totp_secret"], c):
        raise HTTPException(400, "Wrong code. Use the current 6-digit code from your authenticator app.")
    _used_codes[who] = c

def _mp_view():
    try:
        ovr = json.load(open(MPESA_OVR))
    except Exception:
        ovr = {}
    try:
        prev = json.load(open(_MP_PREV))
    except Exception:
        prev = {}
    tail = lambda v: ("…" + v[-4:]) if v else ""
    t = CFG.get("mpesa_type") or ""
    return {"env": CFG.get("mpesa_env") or "sandbox", "type": "paybill" if t == "CustomerPayBillOnline" else "till",
            "shortcode": CFG.get("mpesa_shortcode") or "", "till": CFG.get("mpesa_partyb") or "",
            "key": tail(CFG.get("mpesa_key") or ""), "secret": tail(CFG.get("mpesa_secret") or ""), "passkey": tail(CFG.get("mpesa_passkey") or ""),
            "changed_in_admin": bool(ovr), "can_undo": bool(prev)}

def _mp_check_keys(env, key, secret):
    base = "https://api.safaricom.co.ke" if env == "production" else "https://sandbox.safaricom.co.ke"
    try:
        r = httpx.get(base + "/oauth/v1/generate?grant_type=client_credentials", auth=(key, secret), timeout=20)
        ok = r.status_code == 200 and "access_token" in r.text
    except Exception:
        raise HTTPException(502, "Couldn't reach Safaricom to check the keys. Nothing was changed. Try again.")
    if not ok:
        raise HTTPException(400, "Safaricom rejected this consumer key and secret for %s mode. Nothing was changed." % env)

def _restart_soon():
    def go():
        try:
            import subprocess
            subprocess.run(["sudo", "-n", "/usr/bin/systemctl", "restart", "--no-block", "kasinet.service"], timeout=10)
        except Exception as e:
            print("restart failed:", e, flush=True)
    _thr.Timer(1.5, go).start()

class MpCfgIn(BaseModel):
    code: str
    env: str
    type: str
    shortcode: str
    till: str = ""
    key: str = ""
    secret: str = ""
    passkey: str = ""

class CodeOnlyIn(BaseModel):
    code: str

@app.get("/api/admin/mpesa/config")
def a_mp_cfg(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT totp_secret IS NOT NULL AS t FROM kn_admins WHERE username=%s", (who,))
        r = cur.fetchone()
    v = _mp_view()
    v["you_have_2fa"] = bool(r and r["t"])
    return v

@app.post("/api/admin/mpesa/config")
def a_mp_cfg_save(b: MpCfgIn, request: Request, who: str = Depends(admin_user)):
    _need_code(who, b.code)
    if b.env not in ("production", "sandbox"):
        raise HTTPException(400, "Mode must be live or sandbox.")
    if b.type not in ("till", "paybill"):
        raise HTTPException(400, "Type must be Buy Goods (till) or Paybill.")
    sc, till = re.sub(r"\D", "", b.shortcode), re.sub(r"\D", "", b.till)
    if not 5 <= len(sc) <= 7:
        raise HTTPException(400, "The store / head office number should be 5 to 7 digits.")
    if b.type == "till" and not 5 <= len(till) <= 8:
        raise HTTPException(400, "The till number should be 5 to 8 digits.")
    key = b.key.strip() or CFG.get("mpesa_key") or ""
    secret = b.secret.strip() or CFG.get("mpesa_secret") or ""
    passkey = b.passkey.strip() or CFG.get("mpesa_passkey") or ""
    for name, val in (("consumer key", key), ("consumer secret", secret), ("passkey", passkey)):
        if not 16 <= len(val) <= 120 or re.search(r"\s", val):
            raise HTTPException(400, "The %s looks wrong. Paste it again exactly as Safaricom gave it." % name)
    if b.env == "production" and passkey == "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919":
        raise HTTPException(400, "That's the public sandbox passkey. Live mode needs the passkey from your go-live email.")
    _mp_check_keys(b.env, key, secret)
    new = {"mpesa_env": b.env, "mpesa_key": key, "mpesa_secret": secret, "mpesa_shortcode": sc, "mpesa_passkey": passkey,
           "mpesa_type": "CustomerPayBillOnline" if b.type == "paybill" else "CustomerBuyGoodsOnline",
           "mpesa_partyb": sc if b.type == "paybill" else till}
    old = {k: CFG.get(k) for k in _MP_KEYS}
    with open(_MP_PREV, "w") as f:
        json.dump(old, f)
    with open(MPESA_OVR, "w") as f:
        json.dump(new, f)
    CFG.update(new)
    changed = [n for n, k in (("keys", "mpesa_key"), ("secret", "mpesa_secret"), ("passkey", "mpesa_passkey")) if old.get(k) != new[k]]
    summary = "%s %s, store %s%s%s" % ("LIVE" if b.env == "production" else "SANDBOX", "Paybill" if b.type == "paybill" else "till " + till,
                                         sc, (", new " + "/".join(changed)) if changed else "", "")
    with tx() as cur:
        audit(cur, who, "M-Pesa account changed", summary + " from " + (request.client.host if request.client else "?"))
    try:
        notify("M-Pesa account changed by " + who, "Payments now go to: " + summary + ".\nIf this wasn't you, sign in and press Undo on the M-Pesa page, then change your admin password.")
    except Exception:
        pass
    _restart_soon()
    return {"ok": True, "summary": summary}

@app.post("/api/admin/mpesa/config/undo")
def a_mp_cfg_undo(b: CodeOnlyIn, who: str = Depends(admin_user)):
    _need_code(who, b.code)
    try:
        prev = json.load(open(_MP_PREV))
    except Exception:
        prev = {}
    if not prev:
        raise HTTPException(400, "There's no earlier M-Pesa account to go back to.")
    cur_now = {k: CFG.get(k) for k in _MP_KEYS}
    with open(MPESA_OVR, "w") as f:
        json.dump(prev, f)
    with open(_MP_PREV, "w") as f:
        json.dump(cur_now, f)
    CFG.update({k: v for k, v in prev.items() if v})
    summary = "%s store %s, %s" % ("LIVE" if prev.get("mpesa_env") == "production" else "SANDBOX", prev.get("mpesa_shortcode"), prev.get("mpesa_partyb"))
    with tx() as cur:
        audit(cur, who, "M-Pesa account restored", summary)
    try:
        notify("M-Pesa account restored by " + who, "Payments go to: " + summary + ".")
    except Exception:
        pass
    _restart_soon()
    return {"ok": True, "summary": summary}

# ---------------- monthly statement PDF ----------------
@app.get("/api/admin/statement")
def a_statement(month: str = "", receipts: int = 1, who: str = Depends(admin_user)):
    import io
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import mm
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image, PageBreak
    from reportlab.graphics.shapes import Drawing
    from reportlab.graphics.charts.barcharts import VerticalBarChart
    from fastapi.responses import Response as _PR

    today = dt.date.today()
    month = month or today.strftime("%Y-%m")
    if not re.fullmatch(r"\d{4}-\d{2}", month):
        raise HTTPException(400, "Month must look like 2026-12.")
    y, m = int(month[:4]), int(month[5:])
    if not 1 <= m <= 12:
        raise HTTPException(400, "Month must look like 2026-12.")
    start = dt.date(y, m, 1)
    if start > today:
        raise HTTPException(400, "That month hasn't started yet.")
    nxt = lambda d: dt.date(d.year + (d.month == 12), 1 if d.month == 12 else d.month + 1, 1)
    prv = lambda d: dt.date(d.year - (d.month == 1), 12 if d.month == 1 else d.month - 1, 1)
    end = nxt(start)

    def one(cur, sql, args):
        cur.execute(sql, args)
        return cur.fetchone()

    def _stmt_extra(cur, a, b):
        f = one(cur, "SELECT MIN(created_at) AS f FROM kn_payments WHERE status='paid'", None)["f"]
        if not f or a < dt.date(f.year, f.month, 1) or a > today:
            return []
        rec = int(one(cur, "SELECT COALESCE(SUM(amount),0) AS s FROM kn_ledger WHERE kind='expense' AND category='Internet (ISP)' AND date >= %s AND date < %s", (a, b))["s"])
        mc = int(settings(cur).get("isp_monthly_cost", 0) or 0)
        return [("Internet (ISP), expected (not yet recorded)", mc)] if (mc and not rec) else []

    def totals(cur, a, b):
        sl = one(cur, "SELECT COUNT(*) AS n, COALESCE(SUM(amount),0) AS s, COUNT(DISTINCT mac) AS buyers FROM kn_payments WHERE status='paid' AND created_at >= %s AND created_at < %s", (a, b))
        oi = one(cur, "SELECT COALESCE(SUM(amount),0) AS s FROM kn_ledger WHERE kind='income' AND date >= %s AND date < %s", (a, b))
        ex = one(cur, "SELECT COALESCE(SUM(amount),0) AS s FROM kn_ledger WHERE kind='expense' AND date >= %s AND date < %s", (a, b))
        extra = _stmt_extra(cur, a, b)
        costs = int(ex["s"]) + sum(v for k, v in extra)
        inc = int(sl["s"]) + int(oi["s"])
        return {"sales_n": int(sl["n"]), "sales": int(sl["s"]), "buyers": int(sl["buyers"]), "other": int(oi["s"]),
                "income": inc, "costs": costs, "profit": inc - costs, "extra": extra}

    with tx() as cur:
        st = settings(cur)
        T = totals(cur, start, end)
        P = totals(cur, prv(start), start)
        trend, d0 = [], start
        for _ in range(5):
            d0 = prv(d0)
        while d0 <= start:
            t = totals(cur, d0, nxt(d0))
            trend.append((d0, t))
            d0 = nxt(d0)
        cur.execute("SELECT COALESCE(pl.name,'Other') AS plan, COUNT(*) AS n, SUM(p.amount) AS s FROM kn_payments p LEFT JOIN kn_plans pl ON pl.id=p.plan_id "
                    "WHERE p.status='paid' AND p.created_at >= %s AND p.created_at < %s GROUP BY p.plan_id, pl.name ORDER BY s DESC", (start, end))
        by_plan = cur.fetchall()
        cur.execute("SELECT DAY(created_at) AS d, COALESCE(SUM(amount),0) AS s FROM kn_payments WHERE status='paid' AND created_at >= %s AND created_at < %s GROUP BY DAY(created_at)", (start, end))
        daily = {int(r["d"]): int(r["s"]) for r in cur.fetchall()}
        cur.execute("SELECT kind, category, COALESCE(SUM(amount),0) AS s FROM kn_ledger WHERE date >= %s AND date < %s GROUP BY kind, category ORDER BY kind, s DESC", (start, end))
        cats = cur.fetchall()
        cur.execute("SELECT date, kind, category, note, amount FROM kn_ledger WHERE date >= %s AND date < %s ORDER BY date, id", (start, end))
        ledger = cur.fetchall()
        new = int(one(cur, "SELECT COUNT(*) AS n FROM (SELECT mac, MIN(created_at) AS f FROM kn_payments WHERE status='paid' GROUP BY mac HAVING f >= %s AND f < %s) x", (start, end))["n"])
        trials = int(one(cur, "SELECT COUNT(*) AS n FROM kn_trials WHERE used_at >= %s AND used_at < %s", (start, end))["n"])
        vouch = int(one(cur, "SELECT COUNT(*) AS n FROM kn_vouchers WHERE used_at >= %s AND used_at < %s", (start, end))["n"])
        data = int(one(cur, "SELECT COALESCE(SUM(acctinputoctets+acctoutputoctets),0) AS b FROM radacct WHERE acctstarttime >= %s AND acctstarttime < %s", (start, end))["b"])
        rc = []
        if receipts:
            cur.execute("SELECT p.created_at, p.receipt, COALESCE(pl.name,'') AS plan, p.amount, p.phone FROM kn_payments p LEFT JOIN kn_plans pl ON pl.id=p.plan_id "
                        "WHERE p.status='paid' AND p.created_at >= %s AND p.created_at < %s ORDER BY p.created_at LIMIT 5000", (start, end))
            rc = cur.fetchall()
        audit(cur, who, "Monthly statement downloaded", month)

    brand = st.get("brand_name") or "{{BRAND}}"
    wa = st.get("whatsapp") or ""
    contact = " · ".join(x for x in (("WhatsApp 0" + wa[3:]) if wa.startswith("254") else wa, st.get("legal_email") or "", CFG.get("public_url", "").replace("https://", "")) if x)
    mname = start.strftime("%B %Y")
    ksh = lambda v: "KSh {:,.0f}".format(v)
    def chg(a, b):
        if not b:
            return "new" if a else "-"
        d = (a - b) * 100.0 / abs(b)
        return ("+" if d >= 0 else "") + "%d%% vs %s" % (round(d), prv(start).strftime("%b"))

    TEAL, NAVY, LINE, SOFT = colors.HexColor("#0f766e"), colors.HexColor("#0b1220"), colors.HexColor("#e2e8f0"), colors.HexColor("#f1f5f9")
    ss = getSampleStyleSheet()
    H = ParagraphStyle("h", parent=ss["Heading2"], textColor=TEAL, fontSize=12.5, spaceBefore=12, spaceAfter=5)
    N = ParagraphStyle("n", parent=ss["Normal"], fontSize=9, leading=12)
    S = ParagraphStyle("s", parent=N, fontSize=7.5, leading=10, textColor=colors.HexColor("#64748b"))
    def table(rows, widths, right=(), head=True, total=False):
        t = Table(rows, colWidths=widths, repeatRows=1 if head else 0)
        sty = [("FONT", (0, 0), (-1, -1), "Helvetica", 8.5), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
               ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
        if head:
            sty += [("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 8), ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#475569")), ("BACKGROUND", (0, 0), (-1, 0), SOFT)]
        if total:
            sty += [("FONT", (0, -1), (-1, -1), "Helvetica-Bold", 8.5), ("LINEABOVE", (0, -1), (-1, -1), 0.8, NAVY)]
        for c in right:
            sty.append(("ALIGN", (c, 0), (c, -1), "RIGHT"))
        t.setStyle(TableStyle(sty))
        return t

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=14 * mm, bottomMargin=16 * mm,
                            title="%s monthly statement %s" % (brand, month), author=brand)
    def footer(c, d):
        c.saveState()
        c.setFont("Helvetica", 7.5)
        c.setFillColor(colors.HexColor("#64748b"))
        c.drawString(16 * mm, 9 * mm, "%s · Monthly statement · %s" % (brand, mname))
        c.drawRightString(A4[0] - 16 * mm, 9 * mm, "Page %d" % d.page)
        c.restoreState()

    el = []
    try:
        logo = Image("/opt/kasinet/static/icon-192.png", 15 * mm, 15 * mm)
    except Exception:
        logo = ""
    head = Table([[logo, Paragraph("<font size=17><b>%s</b></font><br/><font size=10 color='#0f766e'>Monthly statement · %s</font>" % (brand, mname), N),
                   Paragraph("<para alignment='right'><font size=8 color='#64748b'>Produced %s<br/>%s</font></para>" % (today.strftime("%d %B %Y"), contact), N)]],
                 colWidths=[19 * mm, 95 * mm, 64 * mm])
    head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LINEBELOW", (0, 0), (-1, 0), 1.2, TEAL), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    el += [head, Spacer(1, 10)]

    margin = ("%d%%" % round(T["profit"] * 100.0 / T["income"])) if T["income"] else "-"
    cards = Table([[Paragraph("<font size=8 color='#64748b'>%s</font><br/><font size=14><b>%s</b></font><br/><font size=7.5 color='#64748b'>%s</font>" % (a, b, c), N)
                    for a, b, c in (("INCOME", ksh(T["income"]), chg(T["income"], P["income"])), ("COSTS", ksh(T["costs"]), chg(T["costs"], P["costs"])),
                                    ("NET PROFIT", ksh(T["profit"]), chg(T["profit"], P["profit"])), ("PROFIT MARGIN", margin, "profit / income"))]],
                  colWidths=[44.5 * mm] * 4)
    cards.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), SOFT), ("BOX", (0, 0), (-1, -1), 0.5, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.white),
                               ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8), ("LEFTPADDING", (0, 0), (-1, -1), 8)]))
    el += [cards]

    el += [Paragraph("Income", H), table([["Source", "Details", "Amount"],
                                         ["M-Pesa sales", "%d payments confirmed by Safaricom" % T["sales_n"], ksh(T["sales"])],
                                         ["Other income", "Recorded in Finance (e.g. cash voucher sales)", ksh(T["other"])],
                                         ["Total income", "", ksh(T["income"])]], [45 * mm, 98 * mm, 35 * mm], right=(2,), total=True)]
    exp_rows = [["Category", "Amount"]] + [[r["category"], ksh(r["s"])] for r in cats if r["kind"] == "expense"] + [[k, ksh(v)] for k, v in T["extra"]] + [["Total costs", ksh(T["costs"])]]
    el += [Paragraph("Costs", H), table(exp_rows, [143 * mm, 35 * mm], right=(1,), total=True)]
    if not any(r["kind"] == "expense" and r["category"] == "Internet (ISP)" for r in cats):
        el.append(Paragraph(("No ISP payment was recorded for this month, so your monthly ISP cost (%s) is shown as expected. Record the payment in Finance to replace it with the actual amount." % ksh(T["extra"][0][1])) if T["extra"] else "No internet (ISP) payment or monthly ISP cost is recorded for this month.", S))

    days = (end - start).days
    dr = Drawing(178 * mm, 46 * mm)
    bc = VerticalBarChart()
    bc.x, bc.y, bc.width, bc.height = 10 * mm, 7 * mm, 165 * mm, 36 * mm
    bc.data = [[daily.get(d, 0) for d in range(1, days + 1)]]
    bc.categoryAxis.categoryNames = [str(d) if d == 1 or d % 5 == 0 else "" for d in range(1, days + 1)]
    bc.categoryAxis.labels.fontSize = 6.5
    bc.valueAxis.labels.fontSize = 6.5
    bc.valueAxis.valueMin = 0
    bc.bars[0].fillColor = TEAL
    bc.bars[0].strokeColor = None
    dr.add(bc)
    el += [Paragraph("Daily M-Pesa sales (KSh)", H), dr]

    el.append(PageBreak())
    plan_rows = [["Plan", "Sold", "Revenue", "Share"]] + [[r["plan"], str(r["n"]), ksh(r["s"]), ("%d%%" % round(int(r["s"]) * 100.0 / T["sales"])) if T["sales"] else "-"] for r in by_plan]
    if len(plan_rows) == 1:
        plan_rows.append(["No sales this month", "", "", ""])
    el += [Paragraph("Sales by plan", H), table(plan_rows, [88 * mm, 25 * mm, 40 * mm, 25 * mm], right=(1, 2, 3))]
    avg = ksh(T["sales"] / T["buyers"]) if T["buyers"] else "-"
    el += [Paragraph("Customers and usage", H), table([
        ["Paying customers", str(T["buyers"])], ["New customers (first purchase this month)", str(new)], ["Returning customers", str(max(0, T["buyers"] - new))],
        ["Average spend per paying customer", avg], ["Free trials used", str(trials)], ["Vouchers redeemed", str(vouch)],
        ["Data used by customers", ("%.1f GB" % (data / 1e9)) if data else "-"]], [143 * mm, 35 * mm], right=(1,), head=False)]
    tr_rows = [["Month", "Income", "Costs", "Profit"]] + [[d.strftime("%b %Y"), ksh(t["income"]), ksh(t["costs"]), ksh(t["profit"])] for d, t in trend]
    el += [Paragraph("Six-month trend", H), table(tr_rows, [58 * mm, 40 * mm, 40 * mm, 40 * mm], right=(1, 2, 3))]
    if ledger:
        lr = [["Date", "Type", "Category", "Note", "Amount"]] + [[r["date"].strftime("%d %b"), "Income" if r["kind"] == "income" else "Expense", r["category"],
                                                                 Paragraph((r["note"] or "")[:80], S), ksh(r["amount"])] for r in ledger]
        el += [Paragraph("Recorded income and expenses", H), table(lr, [20 * mm, 20 * mm, 38 * mm, 70 * mm, 30 * mm], right=(4,))]
    el += [Spacer(1, 10), Paragraph("Basis: money actually received and paid during %s. Sales are M-Pesa payments confirmed by Safaricom%s. "
                                    "Costs and other income are as recorded in the %s billing system. Produced from the %s billing system records." %
                                    (mname, " (receipt codes listed in the appendix)" if receipts else "", brand, brand), S)]
    if receipts:
        el.append(PageBreak())
        rr = [["Date and time", "M-Pesa receipt", "Plan", "Phone", "Amount"]] + [[r["created_at"].strftime("%d %b %Y %H:%M"), r["receipt"] or "-", r["plan"],
                                                                                 mask_phone(r["phone"]) if r["phone"] else "-", ksh(r["amount"])] for r in rc]
        if len(rr) == 1:
            rr.append(["No M-Pesa payments this month", "", "", "", ""])
        el += [Paragraph("Appendix: M-Pesa receipts (%d)" % len(rc), H), table(rr, [36 * mm, 32 * mm, 52 * mm, 30 * mm, 28 * mm], right=(4,))]
    doc.build(el, onFirstPage=footer, onLaterPages=footer)
    fname = "%s-statement-%s.pdf" % (re.sub(r"[^A-Za-z0-9]+", "", brand) or "{{BRAND}}", month)
    return _PR(buf.getvalue(), media_type="application/pdf", headers={"Content-Disposition": 'attachment; filename="%s"' % fname})

# ---------------- customer payment receipts ----------------
import hmac as _rh
def _rsig(pid):
    return _rh.new((CFG.get("callback_token", "") + ":receipt").encode(), str(pid).encode(), hashlib.sha256).hexdigest()[:20]

@app.get("/api/receipts")
def customer_receipts(mac: str):
    mac = norm_mac(mac)
    try:
        limit("receipts:" + mac, 30, 600)
    except HTTPException:
        return {"receipts": []}
    with tx() as cur:
        cur.execute("SELECT p.id, p.created_at, p.amount, p.receipt, COALESCE(pl.name,'Plan') AS plan FROM kn_payments p "
                    "LEFT JOIN kn_plans pl ON pl.id=p.plan_id WHERE (p.mac=%s OR p.moved_to=%s) AND p.status='paid' ORDER BY p.id DESC LIMIT 10", (mac, mac))
        rows = cur.fetchall()
    return {"receipts": [{"date": r["created_at"].strftime("%d %b %Y, %H:%M"), "amount": int(r["amount"]), "plan": r["plan"],
                          "code": r["receipt"] or "", "url": "/receipt/%d-%s" % (r["id"], _rsig(r["id"]))} for r in rows]}

@app.get("/receipt/{rid}", include_in_schema=False)
def receipt_page(rid: str):
    import html as _h
    m = re.fullmatch(r"(\d+)-([0-9a-f]{20})", rid or "")
    if not m or not _rh.compare_digest(_rsig(int(m.group(1))), m.group(2)):
        raise HTTPException(404, "Not found")
    pid = int(m.group(1))
    with tx() as cur:
        cur.execute("SELECT p.*, pl.name AS plan_name, pl.duration_min FROM kn_payments p LEFT JOIN kn_plans pl ON pl.id=p.plan_id WHERE p.id=%s AND p.status='paid'", (pid,))
        p = cur.fetchone()
        st = settings(cur)
    if not p:
        raise HTTPException(404, "Not found")
    e = _h.escape
    brand = st.get("brand_name") or "{{BRAND}}"
    wa = st.get("whatsapp") or ""
    dm = int(p.get("duration_min") or 0)
    dur = ("%d day%s" % (dm // 1440, "" if dm // 1440 == 1 else "s")) if dm and dm % 1440 == 0 else (("%d hour%s" % (dm // 60, "" if dm // 60 == 1 else "s")) if dm and dm % 60 == 0 else ("%d minutes" % dm if dm else ""))
    rows = [("Date and time", p["created_at"].strftime("%d %B %Y, %H:%M")), ("Plan", (p.get("plan_name") or "Plan") + ((" · " + dur) if dur else "")),
            ("Amount", "KSh {:,}".format(int(p["amount"]))), ("M-Pesa code", p.get("receipt") or "Pending"),
            ("Paid to", "%s · M-Pesa till %s" % (brand, CFG.get("mpesa_partyb") or "")), ("Paid from", mask_phone(p["phone"]) if p.get("phone") else "")]
    if p.get("moved_to"):
        rows.append(("Note", "This plan was later moved to another device using its M-Pesa code."))
    trs = "".join("<tr><td>%s</td><td><b>%s</b></td></tr>" % (e(a), e(str(b))) for a, b in rows if b)
    contact = ('<a href="https://wa.me/%s">WhatsApp 0%s</a>' % (e(wa), e(wa[3:]))) if wa.startswith("254") else ""
    page = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Receipt KN-R-%06d · %s</title><link rel="icon" href="/icon-192.png"><style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f1f5f9;color:#1e293b;padding:18px}
.r{max-width:460px;margin:0 auto;background:#fff;border-radius:18px;box-shadow:0 8px 30px #0f172a14;overflow:hidden}
.top{background:radial-gradient(circle at 20%% 0%%,#134e4a 0,#0b1220 70%%);color:#fff;padding:20px;display:flex;align-items:center;gap:12px}
.top img{width:40px;height:40px;border-radius:11px}.top b{font-size:19px;display:block}.top span{color:#94a3b8;font-size:12px}
.paid{margin:18px 20px 4px;display:flex;justify-content:space-between;align-items:center}.badge{background:#dcfce7;color:#166534;font-weight:900;padding:6px 12px;border-radius:999px;font-size:13px}
.amt{font-size:28px;font-weight:900}table{width:calc(100%% - 40px);margin:10px 20px;border-collapse:collapse;font-size:14px}td{padding:9px 0;border-bottom:1px solid #e2e8f0;vertical-align:top}td:first-child{color:#64748b;width:42%%}
.foot{padding:14px 20px 20px;font-size:12px;color:#64748b;text-align:center}.foot a{color:#0f766e;font-weight:700;text-decoration:none}
.btns{display:flex;gap:8px;max-width:460px;margin:14px auto 0}.btns a,.btns button{flex:1;text-align:center;padding:12px;border-radius:12px;border:0;font:inherit;font-weight:800;font-size:14px;cursor:pointer;text-decoration:none}
.p{background:#0f766e;color:#fff}.s{background:#e2e8f0;color:#1e293b}
@media print{body{background:#fff;padding:0}.btns{display:none}.r{box-shadow:none}}
</style></head><body><div class="r"><div class="top"><img src="/icon-192.png" alt=""><div><b>%s</b><span>Payment receipt · KN-R-%06d</span></div></div>
<div class="paid"><span class="amt">KSh %s</span><span class="badge">PAID ✓</span></div><div style="margin:0 20px;color:#64748b;font-size:12px">Confirmed by M-Pesa</div>
<table>%s</table><div class="foot">Thank you for using %s Wi-Fi.%s</div></div>
<div class="btns"><button class="p" onclick="window.print()">Print / Save as PDF</button><button class="s" id="sh">Share</button></div>
<div class="btns"><a class="s" href="/">Back to %s Wi-Fi</a></div>
<script>document.getElementById('sh').onclick=function(){var d={title:'%s receipt',url:location.href};if(navigator.share)navigator.share(d).catch(function(){});else if(navigator.clipboard)navigator.clipboard.writeText(location.href).then(function(){alert('Receipt link copied')})}</script>
</body></html>""" % (pid, e(brand), e(brand), pid, "{:,}".format(int(p["amount"])), trs, e(brand), (" Questions? " + contact) if contact else "", e(brand), e(brand))
    return _HTML(page)

# ---------------- speed test results (real tests by customers with an active plan) ----------------
class SpeedResIn(BaseModel):
    mac: str
    down: float
    up: float
    ping: float = 0
    jitter: float = 0
    bytes_down: int = 0
    bytes_up: int = 0
    server: str = ""
    cloudflare: bool = False
    at: int = 0

@app.post("/api/speed/result")
def speed_result(b: SpeedResIn):
    try:
        mac = norm_mac(b.mac)
        limit("speedres:" + mac, 40, 600)
    except HTTPException:
        return {"ok": False}
    if not (0 <= b.down <= 2000 and 0 <= b.up <= 2000 and 0 <= b.ping <= 10000 and 0 <= b.jitter <= 10000):
        return {"ok": False}
    with tx() as cur:
        cur.execute("SELECT 1 FROM kn_access WHERE mac=%s AND expires_at > NOW() - INTERVAL 30 DAY LIMIT 1", (mac,))
        if not cur.fetchone():
            return {"ok": False}
        when = now()
        if b.at:
            try:
                t_ = dt.datetime.fromtimestamp(int(b.at) / 1000)
                if now() - dt.timedelta(days=30) <= t_ <= now() + dt.timedelta(minutes=5):
                    when = t_.replace(microsecond=0)
            except (ValueError, OverflowError, OSError):
                pass
        cur.execute("SELECT 1 FROM kn_speedtests WHERE mac=%s AND at=%s LIMIT 1", (mac, when))
        if cur.fetchone():
            return {"ok": True, "duplicate": True}
        st = settings(cur)
        cur.execute("SELECT speed_down, speed_up FROM kn_customers WHERE mac=%s", (mac,))
        c = cur.fetchone() or {}
        ld = int(c.get("speed_down") or st.get("default_down_mbps") or 0) or None
        lu = int(c.get("speed_up") or st.get("default_up_mbps") or 0) or None
        cur.execute("SELECT r.calledstationid AS cs, r.nasipaddress AS nas FROM radacct r JOIN kn_access a ON a.username=r.username "
                    "WHERE a.mac=%s ORDER BY r.radacctid DESC LIMIT 1", (mac,))
        r = cur.fetchone() or {}
        hexmac = re.sub(r"[^0-9A-F]", "", str(r.get("cs") or "").upper())[:12]
        ap = ""
        if hexmac:
            cur.execute("SELECT name, ap_mac FROM kn_aps")
            for a in cur.fetchall():
                if re.sub(r"[^0-9A-F]", "", (a["ap_mac"] or "").upper()) == hexmac:
                    ap = a["name"]
            ap = ap or ("AP " + hexmac)
        cur.execute("INSERT INTO kn_speedtests (at, mac, ap, server, cloudflare, down_mbps, up_mbps, ping_ms, jitter_ms, bytes_down, bytes_up, limit_down, limit_up) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (when, mac, ap[:60], clean_text(b.server, 80), 1 if b.cloudflare else 0, round(b.down, 2), round(b.up, 2), round(b.ping, 1), round(b.jitter, 1),
                     max(0, int(b.bytes_down)), max(0, int(b.bytes_up)), ld, lu))
    return {"ok": True}

def _median(xs):
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    n = len(xs)
    return round(xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2, 1)

@app.get("/api/admin/speedtests")
def a_speedtests(days: int = 7, who: str = Depends(admin_user)):
    days = max(1, min(days, 365))
    with tx() as cur:
        cur.execute("SELECT t.*, c.name FROM kn_speedtests t LEFT JOIN kn_customers c ON c.mac=t.mac "
                    "WHERE t.at >= NOW() - INTERVAL %s DAY ORDER BY t.id DESC LIMIT 1000", (days,))
        rows = cur.fetchall()
    for r in rows:
        for k in ("down_mbps", "up_mbps", "ping_ms", "jitter_ms"):
            r[k] = float(r[k]) if r[k] is not None else None
    good = [r for r in rows if r["limit_down"] and r["down_mbps"] >= 0.8 * r["limit_down"]]
    aps = {}
    for r in rows:
        aps.setdefault(r["ap"] or "Unknown", []).append(r)
    hours = {}
    for r in rows:
        hours.setdefault(r["at"].hour, []).append(r["down_mbps"])
    return {"days": days, "summary": {
                "tests": len(rows), "devices": len({r["mac"] for r in rows}),
                "median_down": _median([r["down_mbps"] for r in rows]), "median_up": _median([r["up_mbps"] for r in rows]),
                "median_ping": _median([r["ping_ms"] for r in rows if r["cloudflare"]]) or _median([r["ping_ms"] for r in rows]),
                "reached_limit_pct": round(len(good) * 100 / len([r for r in rows if r["limit_down"]])) if any(r["limit_down"] for r in rows) else None,
                "data_bytes": sum(int(r["bytes_down"] or 0) + int(r["bytes_up"] or 0) for r in rows)},
            "by_ap": [{"ap": k, "tests": len(v), "median_down": _median([x["down_mbps"] for x in v]), "median_up": _median([x["up_mbps"] for x in v]),
                       "median_ping": _median([x["ping_ms"] for x in v])} for k, v in sorted(aps.items(), key=lambda kv: -len(kv[1]))],
            "by_hour": [{"h": h, "tests": len(v), "median_down": _median(v)} for h, v in sorted(hours.items())],
            "tests": rows[:300]}

# ---------------- customer notifications: opt-in, admin messages, delivery tracking ----------------
import threading as _nthr, hmac as _nh
def _nsig(i):
    return _nh.new((CFG.get("callback_token", "") + ":notify").encode(), str(i).encode(), hashlib.sha256).hexdigest()[:16]

class NSubIn(BaseModel):
    mac: str
    sub: dict
    ua: str = ""

@app.post("/api/notify/subscribe")
def n_subscribe(b: NSubIn):
    mac = norm_mac(b.mac)
    limit("nsub:" + mac, 10, 600)
    ep = str(b.sub.get("endpoint") or "")
    keys = b.sub.get("keys") or {}
    if not ep.startswith("https://") or len(ep) > 600 or not keys.get("p256dh") or not keys.get("auth"):
        raise HTTPException(400, "Your browser gave an invalid notification address. Please try again.")
    with tx() as cur:
        cur.execute("SELECT 1 FROM kn_customers WHERE mac=%s AND blocked=1", (mac,))
        if cur.fetchone():
            raise HTTPException(403, "Notifications aren't available for this device.")
        cur.execute("DELETE FROM kn_push WHERE endpoint=%s", (ep,))
        cur.execute("INSERT INTO kn_push (mac, endpoint, p256dh, auth, created_at, ua) VALUES (%s,%s,%s,%s,NOW(),%s)",
                    (mac, ep, str(keys["p256dh"])[:200], str(keys["auth"])[:100], clean_text(b.ua, 120)))
    return {"ok": True}

class NAckIn(BaseModel):
    nid: int
    k: str
    ev: str

@app.post("/api/notify/ack")
def n_ack(b: NAckIn):
    if b.ev not in ("shown", "clicked") or not _nh.compare_digest(_nsig(b.nid), str(b.k)):
        return {"ok": False}
    with tx() as cur:
        if b.ev == "clicked":
            cur.execute("UPDATE kn_notify_log SET clicked_at=COALESCE(clicked_at, NOW()), shown_at=COALESCE(shown_at, NOW()) WHERE id=%s", (b.nid,))
        else:
            cur.execute("UPDATE kn_notify_log SET shown_at=COALESCE(shown_at, NOW()) WHERE id=%s", (b.nid,))
    return {"ok": True}

_N_AUD = {"all": "", "active": " AND EXISTS (SELECT 1 FROM kn_access a WHERE a.mac=p.mac AND a.expires_at > NOW())",
          "inactive": " AND NOT EXISTS (SELECT 1 FROM kn_access a WHERE a.mac=p.mac AND a.expires_at > NOW())",
          "lapsed": " AND NOT EXISTS (SELECT 1 FROM kn_access a WHERE a.mac=p.mac AND a.expires_at > NOW())"
                    " AND EXISTS (SELECT 1 FROM kn_payments q WHERE q.mac=p.mac AND q.status='paid')"
                    " AND NOT EXISTS (SELECT 1 FROM kn_payments q WHERE q.mac=p.mac AND q.status='paid' AND q.created_at > NOW() - INTERVAL 7 DAY)"}

def _n_audience(cur, aud, mac=None):
    base = ("SELECT p.id, p.mac, p.endpoint, p.p256dh, p.auth, c.name FROM kn_push p LEFT JOIN kn_customers c ON c.mac=p.mac "
            "WHERE COALESCE(c.blocked,0)=0")
    if aud == "device":
        cur.execute(base + " AND p.mac=%s", (mac,))
    else:
        cur.execute(base + _N_AUD[aud])
    return cur.fetchall()

def _n_send_batch(mid, subs, title, body, url):
    from pywebpush import webpush, WebPushException
    ok = fail = 0
    for x in subs:
        first = ((x.get("name") or "").strip().split(" ") or [""])[0] or "there"
        t, bd = title.replace("{name}", first), body.replace("{name}", first)
        with tx() as cur:
            cur.execute("INSERT INTO kn_notify_log (msg_id, mac, push_id) VALUES (%s,%s,%s)", (mid, x["mac"], x["id"]))
            lid = cur.lastrowid
        payload = json.dumps({"title": t, "body": bd, "url": url, "nid": lid, "k": _nsig(lid), "tag": "kn-msg-%d" % mid})
        status, detail = "sent", ""
        try:
            r_ = webpush(subscription_info={"endpoint": x["endpoint"], "keys": {"p256dh": x["p256dh"], "auth": x["auth"]}}, data=payload,
                         vapid_private_key="/etc/kasinet/vapid_private.pem",
                         vapid_claims={"sub": "mailto:" + (CFG.get("smtp_user") or "admin@example.com")}, ttl=24 * 3600, headers={"Urgency": "high"})
            detail = "HTTP %s" % getattr(r_, "status_code", "?")
            ok += 1
        except WebPushException as e:
            fail += 1
            code = e.response.status_code if e.response is not None else None
            text = (e.response.text if e.response is not None else str(e))[:150]
            detail = "HTTP %s %s" % (code, text)
            status = "failed"
            if code == 410:
                status = "expired"
                with tx() as cur:
                    cur.execute("DELETE FROM kn_push WHERE id=%s", (x["id"],))
        except Exception as e:
            fail += 1
            status, detail = "failed", (type(e).__name__ + " " + str(e))[:150]
        print("notify #%s to %s: %s %s" % (mid, x["mac"], status, detail), flush=True)
        with tx() as cur:
            cur.execute("UPDATE kn_notify_log SET status=%s, sent_at=NOW(), detail=%s WHERE id=%s", (status, detail[:200], lid))
    with tx() as cur:
        cur.execute("UPDATE kn_notify_msgs SET sent=%s, failed=%s, done=1 WHERE id=%s", (ok, fail, mid))

class NSendIn(BaseModel):
    audience: str
    mac: str = ""
    title: str
    body: str
    url: str = "/"

@app.get("/api/admin/notify")
def a_notify(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT p.id, p.mac, p.created_at, p.ua, c.name, c.phone, "
                    "(SELECT MAX(expires_at) FROM kn_access a WHERE a.mac=p.mac) AS plan_until, "
                    "(SELECT COUNT(*) FROM kn_notify_log l WHERE l.mac=p.mac AND l.status='sent') AS got, "
                    "(SELECT COUNT(*) FROM kn_notify_log l WHERE l.mac=p.mac AND l.clicked_at IS NOT NULL) AS clicks "
                    "FROM kn_push p LEFT JOIN kn_customers c ON c.mac=p.mac ORDER BY p.created_at DESC LIMIT 500")
        subs = cur.fetchall()
        counts = {}
        for k in ("all", "active", "inactive", "lapsed"):
            counts[k] = len(_n_audience(cur, k))
        cur.execute("SELECT m.*, (SELECT COUNT(*) FROM kn_notify_log l WHERE l.msg_id=m.id AND l.shown_at IS NOT NULL) AS shown, "
                    "(SELECT COUNT(*) FROM kn_notify_log l WHERE l.msg_id=m.id AND l.clicked_at IS NOT NULL) AS clicked "
                    "FROM kn_notify_msgs m WHERE m.kind IS NULL ORDER BY m.id DESC LIMIT 40")
        msgs = cur.fetchall()
        cur.execute("SELECT COALESCE(SUM(l.status='sent'),0) AS sent, COALESCE(SUM(l.clicked_at IS NOT NULL),0) AS clicks "
                    "FROM kn_notify_log l WHERE l.sent_at > NOW() - INTERVAL 30 DAY")
        st30 = cur.fetchone()
    now_ = now()
    for x in subs:
        x["phone"] = mask_phone(x["phone"]) if x.get("phone") else ""
        x["active"] = bool(x["plan_until"] and x["plan_until"] > now_)
    return {"subscribers": subs, "counts": counts, "messages": msgs, "sent_30d": int(st30["sent"]), "clicks_30d": int(st30["clicks"])}

@app.get("/api/admin/notify/msg/{mid}")
def a_notify_msg(mid: int, who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT l.mac, l.status, l.detail, l.sent_at, l.shown_at, l.clicked_at, c.name FROM kn_notify_log l "
                    "LEFT JOIN kn_customers c ON c.mac=l.mac WHERE l.msg_id=%s ORDER BY l.id", (mid,))
        return {"log": cur.fetchall()}

@app.post("/api/admin/notify/send")
def a_notify_send(b: NSendIn, who: str = Depends(admin_user)):
    title, body = clean_text(b.title, 60), clean_text(b.body, 200)
    if not title or not body:
        raise HTTPException(400, "Write a title and a message.")
    if b.audience not in ("device", "all", "active", "inactive", "lapsed"):
        raise HTTPException(400, "Choose who to send it to.")
    url = b.url if b.url in ("/", "/?go=plans") else "/"
    mac = norm_mac(b.mac) if b.audience == "device" else None
    limit("nsend", 30, 3600)
    with tx() as cur:
        subs = _n_audience(cur, b.audience, mac)
        if not subs:
            raise HTTPException(400, "Nobody in that group has notifications turned on yet.")
        cur.execute("INSERT INTO kn_notify_msgs (created_by, audience, mac, title, body, url, recipients) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    (who, b.audience, mac, title, body, url, len(subs)))
        mid = cur.lastrowid
        audit(cur, who, "Notification sent", "%s to %s (%d): %s" % ("#%d" % mid, mac or b.audience, len(subs), title))
    _nthr.Thread(target=_n_send_batch, args=(mid, subs, title, body, url), daemon=True).start()
    return {"id": mid, "recipients": len(subs)}

# ---------------- automatic customer notifications: started, about to end, ended, win-back ----------------
AUTO_LABELS = {"auto_started": "Automatic · Plan started", "auto_warn": "Automatic · About to end",
               "auto_ended": "Automatic · Plan ended", "auto_winback": "Automatic · Win-back series"}
WINBACK_DAYS = [1, 3, 7, 14, 30]

@app.get("/badge-96.png", include_in_schema=False)
def badge_png():
    from fastapi.responses import FileResponse as _FR
    return _FR("/opt/kasinet/static/badge-96.png", media_type="image/png")

def _auto_msg_id(cur, kind):
    cur.execute("SELECT id FROM kn_notify_msgs WHERE kind=%s ORDER BY id LIMIT 1", (kind,))
    r = cur.fetchone()
    if r:
        return r["id"]
    cur.execute("INSERT INTO kn_notify_msgs (created_by, audience, title, body, url, kind, done) VALUES ('automation','auto',%s,'','/',%s,1)",
                (AUTO_LABELS[kind], kind))
    return cur.lastrowid

def _personal(text, name):
    first = (name or "").strip().split(" ")[0] if name else ""
    if first:
        return text.replace("{name}", first)
    return text.replace(", {name}", "").replace(" {name}", "").replace("{name}", "")

def _n_push_mac(mac, kind, title, body, url="/", tag=None):
    from pywebpush import webpush, WebPushException
    with tx() as cur:
        cur.execute("SELECT p.id, p.endpoint, p.p256dh, p.auth, c.name FROM kn_push p LEFT JOIN kn_customers c ON c.mac=p.mac "
                    "WHERE p.mac=%s AND COALESCE(c.blocked,0)=0", (mac,))
        subs = cur.fetchall()
        if not subs:
            return 0
        mid = _auto_msg_id(cur, kind)
    sent = 0
    for x in subs:
        t, bd = _personal(title, x.get("name")), _personal(body, x.get("name"))
        with tx() as cur:
            cur.execute("INSERT INTO kn_notify_log (msg_id, mac, push_id) VALUES (%s,%s,%s)", (mid, mac, x["id"]))
            lid = cur.lastrowid
            cur.execute("UPDATE kn_notify_msgs SET recipients=recipients+1 WHERE id=%s", (mid,))
        payload = json.dumps({"title": t, "body": bd, "url": url, "nid": lid, "k": _nsig(lid), "tag": tag or ("kn-%s-%d" % (kind, lid))})
        status, detail = "sent", ""
        try:
            r_ = webpush(subscription_info={"endpoint": x["endpoint"], "keys": {"p256dh": x["p256dh"], "auth": x["auth"]}}, data=payload,
                         vapid_private_key="/etc/kasinet/vapid_private.pem",
                         vapid_claims={"sub": "mailto:" + (CFG.get("smtp_user") or "admin@example.com")}, ttl=6 * 3600, headers={"Urgency": "high"})
            detail = "HTTP %s" % getattr(r_, "status_code", "?")
            sent += 1
        except WebPushException as e:
            code = e.response.status_code if e.response is not None else None
            detail = "HTTP %s %s" % (code, (e.response.text if e.response is not None else str(e))[:150])
            status = "expired" if code == 410 else "failed"
            if code == 410:
                with tx() as cur:
                    cur.execute("DELETE FROM kn_push WHERE id=%s", (x["id"],))
        except Exception as e:
            status, detail = "failed", (type(e).__name__ + " " + str(e))[:150]
        with tx() as cur:
            cur.execute("UPDATE kn_notify_log SET status=%s, sent_at=NOW(), detail=%s WHERE id=%s", (status, detail[:200], lid))
            cur.execute("UPDATE kn_notify_msgs SET sent=sent+%s, failed=failed+%s WHERE id=%s", (1 if status == "sent" else 0, 0 if status == "sent" else 1, mid))
        print("auto %s to %s: %s %s" % (kind, mac, status, detail), flush=True)
    return sent

def _plan_facts(cur):
    cur.execute("SELECT name, price, duration_min, popular FROM kn_plans WHERE active=1 ORDER BY price")
    ps = cur.fetchall()
    if not ps:
        return {"cheap": 5, "cheap_name": "1 hour", "pop": "24 hours", "pp": 30, "week": "7 days", "wp": 180, "perday": 26}
    cheap = ps[0]
    pop = next((x for x in ps if int(x["popular"] or 0)), ps[len(ps) // 2])
    wk = max(ps, key=lambda x: int(x["duration_min"]))
    return {"cheap": int(cheap["price"]), "cheap_name": cheap["name"], "pop": pop["name"], "pp": int(pop["price"]),
            "week": wk["name"], "wp": int(wk["price"]), "perday": max(1, round(int(wk["price"]) / max(1, int(wk["duration_min"]) / 1440)))}

def _when(t):
    n = now()
    hm = t.strftime("%I:%M %p").lstrip("0").lower()
    if t.date() == n.date():
        return hm
    if t.date() == (n + dt.timedelta(days=1)).date():
        return hm + " tomorrow"
    return hm + " on " + t.strftime("%a %d %b")

def _left(m):
    if m < 60:
        return "%d minute%s" % (m, "" if m == 1 else "s")
    if m < 1440:
        return "%d hour%s" % (m // 60, "" if m // 60 == 1 else "s")
    return "%d day%s" % (m // 1440, "" if m // 1440 == 1 else "s")

def _thresholds(d):
    if d <= 15:
        return [3]
    if d <= 90:
        return [10]
    if d <= 720:
        return [15]
    if d <= 1440:
        return [60, 10]
    return [1440, 60]

def _auto_tick():
    with tx() as cur:
        st = settings(cur)
        on = lambda k: st.get(k, "1") == "1"
        cur.execute("SELECT a.id, a.mac, a.plan_id, a.source, a.starts_at, a.expires_at, COALESCE(pl.name,'') AS plan, "
                    "s.started_for, s.warned, s.ended_for, (s.access_id IS NULL) AS fresh FROM kn_access a "
                    "JOIN (SELECT DISTINCT mac FROM kn_push) p ON p.mac=a.mac LEFT JOIN kn_plans pl ON pl.id=a.plan_id "
                    "LEFT JOIN kn_notify_auto s ON s.access_id=a.id WHERE a.expires_at > NOW() - INTERVAL 15 MINUTE")
        rows = cur.fetchall()
        facts = _plan_facts(cur)
        boot = st.get("auto_boot") == "1"
    t = now()
    for r in rows:
        exp = r["expires_at"]
        start = r["starts_at"] or exp
        dur = max(1, int((exp - start).total_seconds() // 60))
        left = (exp - t).total_seconds() / 60
        trial = (r["source"] == "trial") or not r["plan_id"]
        plan = "Free trial" if trial else (r["plan"] or "Your plan")
        warned = set(x for x in (r["warned"] or "").split(",") if x)
        started_for, ended_for, changed = r["started_for"], r["ended_for"], False
        tag = "kn-plan-%d" % r["id"]
        if int(r["fresh"]):
            with tx() as cur:
                cur.execute("INSERT IGNORE INTO kn_notify_auto (access_id, mac, expiry, warned) VALUES (%s,%s,%s,'')", (r["id"], r["mac"], exp))
            changed = True
            if not boot:
                started_for = exp
                warned = set(str(x) for x in _thresholds(dur) if left <= x)
        if exp > t and started_for != exp:
            recent = (t - start).total_seconds() < 1800
            topup = started_for is not None and exp > started_for
            if on("auto_started") and (recent or topup):
                if trial:
                    title, body = "🎁 Free trial started", "You have %d minutes of fast, unlimited Wi-Fi. Enjoy!" % dur
                elif topup and not recent:
                    title, body = "✅ Time added", "%s now runs until %s. Enjoy!" % (plan, _when(exp))
                elif r["source"] == "offer":
                    title, body = "🎁 Your gift is active", "Enjoy your free time until %s!" % _when(exp)
                elif r["source"] == "voucher":
                    title, body = "🎟 Voucher activated", "%s is active until %s. Enjoy fast, unlimited Wi-Fi!" % (plan, _when(exp))
                else:
                    title, body = "✅ You're connected", "%s is active until %s. Enjoy fast, unlimited Wi-Fi!" % (plan, _when(exp))
                _n_push_mac(r["mac"], "auto_started", title, body, "/", tag)
            if topup:
                warned = set(str(x) for x in _thresholds(dur) if left <= x - 5)
            started_for, changed = exp, True
        if exp > t:
            for th in _thresholds(dur):
                k = str(th)
                if k in warned:
                    continue
                if left <= th and (left > th - 5 or th <= 5) and left > 0.5:
                    if on("auto_warn"):
                        if trial:
                            title, body = "⏳ %s left of your free trial" % _left(th), "Keep going from just KSh %d. Tap to choose a plan." % facts["cheap"]
                        elif th >= 1440:
                            title, body = "⏰ Your plan ends tomorrow", "%s ends at %s. Top up anytime to stay connected." % (plan, _when(exp))
                        elif th >= 60:
                            title, body = "⏰ 1 hour left on your plan", "%s ends at %s. Top up now so you're not cut off." % (plan, _when(exp))
                        else:
                            title, body = "⏳ %s left on your plan" % _left(th), "Top up now to stay connected. Plans from just KSh %d." % facts["cheap"]
                        _n_push_mac(r["mac"], "auto_warn", title, body, "/?go=plans", tag)
                    warned.add(k)
                    changed = True
                    break
                if left <= th - 5 and th > 5:
                    warned.add(k)
                    changed = True
        if exp <= t and ended_for != exp:
            if on("auto_ended") and (t - exp).total_seconds() < 900:
                with tx() as cur:
                    cur.execute("SELECT 1 FROM kn_access WHERE mac=%s AND expires_at > NOW() LIMIT 1", (r["mac"],))
                    other = cur.fetchone()
                if not other:
                    if trial:
                        title, body = "Your free trial has ended", "Loved it? Stay online from just KSh %d. Tap to pick a plan." % facts["cheap"]
                    else:
                        title, body = "Your plan has ended", "Get back online in seconds: %s for KSh %d. Tap to renew." % (facts["pop"], facts["pp"])
                    _n_push_mac(r["mac"], "auto_ended", title, body, "/?go=plans", tag)
            ended_for, changed = exp, True
        if changed:
            with tx() as cur:
                cur.execute("UPDATE kn_notify_auto SET expiry=%s, started_for=%s, warned=%s, ended_for=%s WHERE access_id=%s",
                            (exp, started_for, ",".join(sorted(warned)), ended_for, r["id"]))
    if not boot:
        with tx() as cur:
            cur.execute("REPLACE INTO kn_settings (k, v) VALUES ('auto_boot','1')")

def _winback_pitch(i, f):
    return [("We miss you already, {name} 💚", "Get back online in seconds: %s for just KSh %d." % (f["pop"], f["pp"])),
            ("📶 Your Wi-Fi is waiting", "No bundles, no data caps: stream, chat and browse freely. Plans from just KSh %d." % f["cheap"]),
            ("⚡ Back online for KSh %d" % f["cheap"], "%s for just KSh %d. Tap and you're online in seconds." % (f["cheap_name"], f["cheap"])),
            ("Need internet this week, {name}?", "%s for KSh %d: about KSh %d a day for unlimited Wi-Fi." % (f["week"], f["wp"], f["perday"])),
            ("We'd love to have you back 💚", "{{BRAND}} is ready when you are. Plans from just KSh %d, and no data caps." % f["cheap"])][min(i, 4)]

def _auto_winback(force_mac=None, force_stage=None):
    t = now()
    with tx() as cur:
        st = settings(cur)
        facts = _plan_facts(cur)
        if force_mac is not None:
            title, body = _winback_pitch(force_stage or 0, facts)
            return _n_push_mac(force_mac, "auto_winback", title, body, "/?go=plans", "kn-winback")
        if st.get("auto_winback", "1") != "1" or not (17 <= t.hour < 20):
            return
        cur.execute("SELECT p.mac, MAX(a.expires_at) AS last_end, w.last_end AS w_end, w.stage, w.last_sent "
                    "FROM (SELECT DISTINCT mac FROM kn_push) p JOIN kn_access a ON a.mac=p.mac "
                    "LEFT JOIN kn_customers c ON c.mac=p.mac LEFT JOIN kn_notify_win w ON w.mac=p.mac "
                    "WHERE COALESCE(c.blocked,0)=0 GROUP BY p.mac, w.last_end, w.stage, w.last_sent HAVING MAX(a.expires_at) < NOW()")
        rows = cur.fetchall()
    for r in rows:
        same = r["w_end"] == r["last_end"]
        stage = int(r["stage"] or 0) if same else 0
        if same and r["last_sent"] and (t - r["last_sent"]).total_seconds() < 20 * 3600:
            continue
        days = (t - r["last_end"]).total_seconds() / 86400
        due = [i for i, d in enumerate(WINBACK_DAYS) if days >= d]
        if not due or due[-1] < stage:
            continue
        nxt = due[-1]
        title, body = _winback_pitch(nxt, facts)
        _n_push_mac(r["mac"], "auto_winback", title, body, "/?go=plans", "kn-winback")
        with tx() as cur:
            cur.execute("REPLACE INTO kn_notify_win (mac, last_end, stage, last_sent) VALUES (%s,%s,%s,NOW())", (r["mac"], r["last_end"], nxt + 1))

def _auto_loop():
    time.sleep(15)
    print("auto notify engine started", flush=True)
    while True:
        for fn in (_auto_tick, _auto_winback):
            try:
                fn()
            except Exception as e:
                print("auto notify error:", fn.__name__, type(e).__name__, e, flush=True)
        time.sleep(20)

if "uvicorn" in (sys.argv[0] if sys.argv else ""):
    _nthr.Thread(target=_auto_loop, daemon=True).start()

@app.get("/api/admin/notify/auto")
def a_notify_auto(who: str = Depends(admin_user)):
    with tx() as cur:
        st = settings(cur)
        cur.execute("SELECT m.kind, m.sent, (SELECT COUNT(*) FROM kn_notify_log l WHERE l.msg_id=m.id AND l.shown_at IS NOT NULL) AS shown, "
                    "(SELECT COUNT(*) FROM kn_notify_log l WHERE l.msg_id=m.id AND l.clicked_at IS NOT NULL) AS clicked "
                    "FROM kn_notify_msgs m WHERE m.kind IS NOT NULL")
        stats = {r["kind"]: r for r in cur.fetchall()}
    out = []
    for k, label, desc in (
            ("auto_started", "Plan started", "When a payment, voucher, M-Pesa code or free trial starts a plan, or time is added."),
            ("auto_warn", "About to end", "Trial: 3 min before · 1 hour: 10 min · 3–10 hours: 15 min · 24 hours: 1 hour and 10 min · 7 days: 1 day and 1 hour before."),
            ("auto_ended", "Plan ended", "When a plan or free trial ends, with one-tap renew. Skipped if they've already bought again."),
            ("auto_winback", "Win-back series", "No purchase since their last plan: after 1, 3, 7, 14 and 30 days, 5–8 pm, at most once a day. Stops as soon as they buy.")):
        r = stats.get(k) or {}
        out.append({"kind": k, "label": label, "desc": desc, "on": st.get(k, "1") == "1",
                    "sent": int(r.get("sent") or 0), "shown": int(r.get("shown") or 0), "clicked": int(r.get("clicked") or 0)})
    return {"automations": out}

# ---------------- personal offers (exclusive to one device) ----------------
import hmac as _oh
AUTO_LABELS["offer"] = "Personal offers"

def _osig(i):
    return _oh.new((CFG.get("callback_token", "") + ":offer").encode(), str(i).encode(), hashlib.sha256).hexdigest()[:16]

def _otok(i):
    return "%d-%s" % (i, _osig(i))

def _pct_price(price, pct):
    return max(1, int(round(int(price) * (100 - int(pct)) / 100.0)))

def _special_plan(cur):
    cur.execute("SELECT * FROM kn_plans WHERE name='Special offer' ORDER BY id LIMIT 1")
    r = cur.fetchone()
    if r:
        return r
    cur.execute("INSERT INTO kn_plans (name, price, duration_min, down_mbps, up_mbps, popular, active, sort) VALUES ('Special offer',0,60,25,25,0,0,999)")
    return get_plan(cur, cur.lastrowid, active_only=False)

def _offer_check(o, mac):
    if not o or o["mac"] != mac:
        raise HTTPException(403, "This offer isn't available on this device.")
    if o["status"] != "active" or o["used_count"] >= o["max_uses"]:
        raise HTTPException(410, "You've already used this offer." if o["status"] in ("active", "used") else "This offer is no longer available.")
    if o["expires_at"] <= now():
        raise HTTPException(410, "Sorry, this offer has expired.")

def _offer_desc(cur, o):
    if o["type"] == "free":
        return "%s free" % _left(int(o["duration_min"]))
    if o["type"] == "custom":
        return "%s for KSh %d" % (_left(int(o["duration_min"])), int(o["price"]))
    if o["type"] == "plan":
        pl = get_plan(cur, o["plan_id"], active_only=False)
        return "%s for KSh %d (normally KSh %d)" % (pl["name"], int(o["price"]), int(pl["price"]))
    return "%d%% off every plan" % int(o["percent"])

def _offer_view(cur, o):
    v = {"id": o["id"], "type": o["type"], "title": o["title"], "token": _otok(o["id"]), "until_text": _when(o["expires_at"]),
         "uses_left": int(o["max_uses"]) - int(o["used_count"])}
    if o["type"] in ("free", "custom"):
        v["duration_text"] = _left(int(o["duration_min"]))
    if o["type"] in ("custom", "plan"):
        v["price"] = int(o["price"])
    if o["type"] == "plan":
        pl = get_plan(cur, o["plan_id"], active_only=False)
        v.update(plan_id=pl["id"], plan_name=pl["name"], orig=int(pl["price"]))
    if o["type"] == "percent":
        v["percent"] = int(o["percent"])
        cur.execute("SELECT id, name, price FROM kn_plans WHERE active=1 ORDER BY sort, price")
        v["plans"] = [{"id": x["id"], "name": x["name"], "orig": int(x["price"]), "price": _pct_price(x["price"], o["percent"])} for x in cur.fetchall()]
    return v

def _offer_on_paid(cur, p):
    oid = p.get("offer_id")
    if not oid:
        return None
    cur.execute("SELECT * FROM kn_offers WHERE id=%s FOR UPDATE", (oid,))
    o = cur.fetchone()
    if not o:
        return None
    cur.execute("UPDATE kn_offers SET used_count=used_count+1, used_at=NOW(), status=IF(used_count>=max_uses,'used',status) WHERE id=%s", (oid,))
    return int(o["duration_min"]) if o["type"] == "custom" and o["duration_min"] else None

@app.get("/api/offers")
def my_offers(mac: str):
    mac = norm_mac(mac)
    try:
        limit("offers:" + mac, 60, 600)
    except HTTPException:
        return {"offers": []}
    with tx() as cur:
        cur.execute("SELECT * FROM kn_offers WHERE mac=%s AND status='active' AND expires_at > NOW() AND used_count < max_uses ORDER BY id DESC LIMIT 5", (mac,))
        return {"offers": [_offer_view(cur, o) for o in cur.fetchall()]}

@app.get("/api/offer/{tok}")
def offer_open(tok: str, mac: str = ""):
    m = re.fullmatch(r"(\d+)-([0-9a-f]{16})", tok or "")
    if not m or not _oh.compare_digest(_osig(int(m.group(1))), m.group(2)):
        return {"ok": False, "reason": "invalid"}
    if not mac:
        return {"ok": False, "reason": "device"}
    try:
        mac = norm_mac(mac)
        limit("ofopen:" + mac, 30, 600)
    except HTTPException:
        return {"ok": False, "reason": "invalid"}
    with tx() as cur:
        cur.execute("SELECT * FROM kn_offers WHERE id=%s", (int(m.group(1)),))
        o = cur.fetchone()
        if not o or o["mac"] != mac:
            return {"ok": False, "reason": "other"}
        if o["status"] == "cancelled":
            return {"ok": False, "reason": "gone"}
        if o["status"] == "used" or o["used_count"] >= o["max_uses"]:
            return {"ok": False, "reason": "used"}
        if o["expires_at"] <= now():
            return {"ok": False, "reason": "expired"}
        cur.execute("UPDATE kn_offers SET opened_at=COALESCE(opened_at, NOW()) WHERE id=%s", (o["id"],))
        return {"ok": True, "offer": _offer_view(cur, o)}

class OfferClaimIn(BaseModel):
    mac: str
    offer_id: int

@app.post("/api/offer/claim")
def offer_claim(b: OfferClaimIn):
    mac = norm_mac(b.mac)
    assert_not_blocked(mac)
    limit("ofclaim:" + mac, 10, 600)
    with tx() as cur:
        cur.execute("SELECT * FROM kn_offers WHERE id=%s FOR UPDATE", (b.offer_id,))
        o = cur.fetchone()
        _offer_check(o, mac)
        if o["type"] != "free":
            raise HTTPException(400, "This offer needs a payment. Tap Get it.")
        a = grant(cur, mac, _special_plan(cur), "offer", "OFFER%d" % o["id"], minutes=int(o["duration_min"]))
        cur.execute("UPDATE kn_offers SET used_count=used_count+1, used_at=NOW(), opened_at=COALESCE(opened_at, NOW()), "
                    "status=IF(used_count>=max_uses,'used',status) WHERE id=%s", (o["id"],))
        audit(cur, "Customer", "Offer claimed", "#%d %s" % (o["id"], mac))
    return {"access": a}

class OfferPayIn(BaseModel):
    mac: str
    offer_id: int
    phone: str
    plan_id: int = 0

@app.post("/api/offer/pay")
def offer_pay(b: OfferPayIn):
    mac, phone = norm_mac(b.mac), norm_phone(b.phone)
    assert_not_blocked(mac)
    if not CFG.get("mpesa_key"):
        raise HTTPException(503, "M-Pesa payments are not set up yet.")
    with tx() as cur:
        if settings(cur).get("mpesa_paused") == "1":
            raise HTTPException(503, "M-Pesa payments are paused right now. Please try again later.")
        cur.execute("SELECT * FROM kn_offers WHERE id=%s FOR UPDATE", (b.offer_id,))
        o = cur.fetchone()
        _offer_check(o, mac)
        if o["type"] == "free":
            raise HTTPException(400, "This offer is free. Tap Claim.")
        if o["type"] == "plan":
            plan, price = get_plan(cur, o["plan_id"], active_only=False), int(o["price"])
        elif o["type"] == "custom":
            plan, price = _special_plan(cur), int(o["price"])
        else:
            plan = get_plan(cur, b.plan_id)
            price = _pct_price(plan["price"], o["percent"])
        cur.execute("SELECT COUNT(*) AS n FROM kn_payments WHERE (mac=%s OR phone=%s) AND created_at > NOW() - INTERVAL 10 MINUTE", (mac, phone))
        if cur.fetchone()["n"] >= 4:
            raise HTTPException(429, "Too many payment requests. Please wait a few minutes.")
        cur.execute("SELECT COUNT(*) AS n FROM kn_payments WHERE offer_id=%s AND status='pending' AND created_at > NOW() - INTERVAL 2 MINUTE", (o["id"],))
        if cur.fetchone()["n"]:
            raise HTTPException(409, "A payment for this offer is already waiting. Check your phone for the M-Pesa prompt.")
        cur.execute("INSERT INTO kn_payments (mac, phone, plan_id, amount, offer_id) VALUES (%s,%s,%s,%s,%s)", (mac, phone, plan["id"], price, o["id"]))
        pid = cur.lastrowid
        cur.execute("UPDATE kn_offers SET opened_at=COALESCE(opened_at, NOW()) WHERE id=%s", (o["id"],))
        cur.execute("INSERT INTO kn_customers (mac, phone) VALUES (%s,%s) ON DUPLICATE KEY UPDATE phone=COALESCE(phone, VALUES(phone))", (mac, phone))
    try:
        j = stk_push(phone, price)
    except Exception as e:
        j = {"errorMessage": "Could not reach M-Pesa: %s" % type(e).__name__}
    ok = str(j.get("ResponseCode")) == "0"
    with tx() as cur:
        if ok:
            cur.execute("UPDATE kn_payments SET merchant_request_id=%s, checkout_request_id=%s WHERE id=%s", (j.get("MerchantRequestID"), j.get("CheckoutRequestID"), pid))
        else:
            cur.execute("UPDATE kn_payments SET status='failed', result_desc=%s, updated_at=NOW() WHERE id=%s",
                        (str(j.get("errorMessage") or j.get("ResponseDescription") or "Request failed")[:255], pid))
    if not ok:
        raise HTTPException(502, "M-Pesa did not accept the request. Check the number and try again.")
    return {"payment_id": pid, "amount": price}

class OfferNewIn(BaseModel):
    mac: str
    type: str
    plan_id: int = 0
    duration_min: int = 0
    price: int = 0
    percent: int = 0
    valid_hours: int = 48
    max_uses: int = 1
    notify: bool = True
    title: str = ""
    message: str = ""

@app.get("/api/admin/offers")
def a_offers(who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("SELECT o.*, c.name FROM kn_offers o LEFT JOIN kn_customers c ON c.mac=o.mac ORDER BY o.id DESC LIMIT 100")
        rows = cur.fetchall()
        for o in rows:
            o["desc"] = _offer_desc(cur, o)
            o["state"] = o["status"] if o["status"] != "active" else ("expired" if o["expires_at"] <= now() else ("used" if o["used_count"] >= o["max_uses"] else "active"))
            o["link"] = CFG["public_url"] + "/?offer=" + _otok(o["id"])
        cur.execute("SELECT c.mac, c.name, c.phone, EXISTS(SELECT 1 FROM kn_push p WHERE p.mac=c.mac) AS notify, "
                    "(SELECT MAX(created_at) FROM kn_payments q WHERE q.mac=c.mac AND q.status='paid') AS last_paid "
                    "FROM kn_customers c WHERE COALESCE(c.blocked,0)=0 ORDER BY notify DESC, last_paid DESC LIMIT 300")
        cust = cur.fetchall()
        cur.execute("SELECT id, name, price, duration_min FROM kn_plans WHERE active=1 ORDER BY sort, price")
        plans_ = cur.fetchall()
    for c in cust:
        c["phone"] = mask_phone(c["phone"]) if c.get("phone") else ""
    return {"offers": rows, "customers": cust, "plans": plans_}

@app.post("/api/admin/offers")
def a_offer_new(b: OfferNewIn, who: str = Depends(admin_user)):
    import urllib.parse
    mac = norm_mac(b.mac)
    if b.type not in ("free", "plan", "custom", "percent"):
        raise HTTPException(400, "Choose an offer type.")
    if not 1 <= b.valid_hours <= 720:
        raise HTTPException(400, "Valid for 1 to 720 hours.")
    if not 1 <= b.max_uses <= 10:
        raise HTTPException(400, "Uses must be 1 to 10.")
    if b.type in ("free", "custom") and not 5 <= b.duration_min <= 43200:
        raise HTTPException(400, "Enter how much time to give (at least 5 minutes).")
    if b.type in ("plan", "custom") and not 1 <= b.price <= 100000:
        raise HTTPException(400, "Enter the offer price in KSh.")
    if b.type == "percent" and not 1 <= b.percent <= 90:
        raise HTTPException(400, "Discount must be 1% to 90%.")
    with tx() as cur:
        cur.execute("SELECT name, phone FROM kn_customers WHERE mac=%s", (mac,))
        c = cur.fetchone() or {}
        until = now() + dt.timedelta(hours=b.valid_hours)
        w = _when(until)
        if b.type == "free":
            t, m = "🎁 {name}, %s free, just for you" % _left(b.duration_min), "Your exclusive gift. Tap to claim it before %s." % w
        elif b.type == "custom":
            t, m = "🎁 {name}, %s for just KSh %d" % (_left(b.duration_min), b.price), "An exclusive deal, only for you. Valid until %s. Tap to grab it." % w
        elif b.type == "plan":
            pl = get_plan(cur, b.plan_id)
            if b.price >= int(pl["price"]):
                raise HTTPException(400, "The offer price should be lower than the normal price (KSh %d)." % int(pl["price"]))
            t, m = "🎁 {name}, %s for just KSh %d" % (pl["name"], b.price), "Normally KSh %d. Your exclusive offer, valid until %s. Tap to grab it." % (int(pl["price"]), w)
        else:
            t, m = "🎁 {name}, %d%% off every plan" % b.percent, "Just for you, until %s. Tap to see your prices." % w
        t = clean_text(b.title, 100) or t
        m = clean_text(b.message, 200) or m
        cur.execute("INSERT INTO kn_offers (mac, type, title, plan_id, duration_min, price, percent, max_uses, expires_at, created_by) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (mac, b.type, _personal(t, c.get("name")), b.plan_id or None, b.duration_min or None, b.price or None, b.percent or None, b.max_uses, until, who))
        oid = cur.lastrowid
        cur.execute("SELECT * FROM kn_offers WHERE id=%s", (oid,))
        desc = _offer_desc(cur, cur.fetchone())
        phone = c.get("phone")
        if not phone:
            cur.execute("SELECT phone FROM kn_payments WHERE mac=%s AND phone IS NOT NULL ORDER BY id DESC LIMIT 1", (mac,))
            r = cur.fetchone()
            phone = r["phone"] if r else None
        audit(cur, who, "Offer created", "#%d %s: %s" % (oid, mac, desc))
    link = CFG["public_url"] + "/?offer=" + _otok(oid)
    sent = _n_push_mac(mac, "offer", t, m, "/?offer=" + _otok(oid), "kn-offer-%d" % oid) if b.notify else 0
    wa_text = "%s\n%s\n%s" % (_personal(t, c.get("name")), _personal(m, c.get("name")), link)
    return {"id": oid, "link": link, "notified": sent, "desc": desc,
            "wa": ("https://wa.me/%s?text=%s" % (phone, urllib.parse.quote(wa_text))) if phone and "*" not in str(phone) else None}

@app.post("/api/admin/offers/{oid}/cancel")
def a_offer_cancel(oid: int, who: str = Depends(admin_user)):
    with tx() as cur:
        cur.execute("UPDATE kn_offers SET status='cancelled' WHERE id=%s AND status='active'", (oid,))
        audit(cur, who, "Offer cancelled", "#%d" % oid)
    return {"ok": True}

# ---------------- admin trusted devices, passkeys, 2-device limit, sign-in alerts ----------------
from urllib.parse import urlparse as _urlparse
RP_ID = _urlparse(CFG["public_url"]).hostname
RP_ORIGIN = CFG["public_url"].rstrip("/")
RP_ORIGINS = [RP_ORIGIN, "https://console." + RP_ID]
COOKIE_DOMAIN = RP_ID
_login_tickets, _pk_reg = {}, {}
MAX_DEVICES = 2

def _wa():
    import webauthn as w
    from webauthn.helpers import base64url_to_bytes as b2, bytes_to_base64url as b64
    from webauthn.helpers import structs as st_
    return w, b2, b64, st_

def _tickets_clean():
    t = time.time()
    for d_ in (_login_tickets, _pk_reg):
        for k in [k for k, v in d_.items() if v["exp"] < t]:
            d_.pop(k, None)

def _ua_name(ua):
    ua = ua or ""
    os_ = ("Android phone" if "Android" in ua else "iPhone" if "iPhone" in ua else "iPad" if "iPad" in ua else
           "Windows PC" if "Windows" in ua else "Mac" if "Macintosh" in ua else "Linux PC" if "Linux" in ua else "Device")
    br = ("Edge" if "Edg/" in ua else "Chrome" if ("Chrome/" in ua or "CriOS" in ua) else "Firefox" if ("Firefox" in ua or "FxiOS" in ua)
          else "Safari" if "Safari" in ua else "Browser")
    return "%s · %s" % (os_, br)

def _dev_from_req(cur, request, admin_id):
    t_ = request.cookies.get("kn_dev", "")
    if not t_:
        return None
    cur.execute("SELECT * FROM kn_admin_devices WHERE token_hash=%s AND admin_id=%s AND revoked=0", (sha(t_), admin_id))
    return cur.fetchone()

def _sessions(cur, admin_id):
    cur.execute("SELECT s.token, s.device_id, s.created_at, s.last_seen_at, s.ip, s.ua, d.name, d.trusted FROM kn_admin_sessions s "
                "LEFT JOIN kn_admin_devices d ON d.id=s.device_id WHERE s.admin_id=%s AND s.expires_at>NOW() "
                "ORDER BY COALESCE(s.last_seen_at, s.created_at) DESC", (admin_id,))
    out, seen = [], set()
    for x in cur.fetchall():
        key = x["device_id"] or ("s:" + x["token"])
        if key in seen:
            continue
        seen.add(key)
        out.append({"sid": x["token"][:12], "device_id": x["device_id"], "name": x["name"] or _ua_name(x["ua"]), "trusted": bool(x["trusted"]),
                    "last_seen": x["last_seen_at"] or x["created_at"], "ip": x["ip"] or ""})
    return out

def _finish_login(cur, a, device, request, response, method):
    ua = (request.headers.get("user-agent") or "")[:160]
    ip = request.client.host if request.client else "?"
    if not device:
        dtok = secrets.token_urlsafe(32)
        cur.execute("INSERT INTO kn_admin_devices (admin_id, token_hash, name, ua, trusted, last_ip, last_seen_at) VALUES (%s,%s,%s,%s,0,%s,NOW())",
                    (a["id"], sha(dtok), _ua_name(ua), ua, ip))
        device = {"id": cur.lastrowid, "name": _ua_name(ua), "trusted": 0}
        response.delete_cookie("kn_dev", path="/"); response.set_cookie("kn_dev", dtok, httponly=True, secure=True, samesite="strict", max_age=400 * 86400, path="/", domain=COOKIE_DOMAIN)
    else:
        cur.execute("UPDATE kn_admin_devices SET last_seen_at=NOW(), last_ip=%s, ua=%s WHERE id=%s", (ip, ua, device["id"]))
    trusted = bool(device.get("trusted"))
    hours = 30 * 24 if trusted else 12
    tok = secrets.token_hex(32)
    cur.execute("DELETE FROM kn_admin_sessions WHERE expires_at<NOW()")
    cur.execute("DELETE FROM kn_admin_sessions WHERE admin_id=%s AND device_id=%s", (a["id"], device["id"]))
    cur.execute("INSERT INTO kn_admin_sessions (token, admin_id, expires_at, device_id, created_at, last_seen_at, ip, ua) "
                "VALUES (%s,%s,NOW()+INTERVAL %s HOUR,%s,NOW(),NOW(),%s,%s)", (sha(tok), a["id"], hours, device["id"], ip, ua))
    audit(cur, a["username"], "Signed in", "%s via %s%s from %s" % (device["name"], method, "" if trusted else " (not a trusted device)", ip))
    response.delete_cookie("kn_admin", path="/"); response.set_cookie("kn_admin", tok, httponly=True, secure=True, samesite="strict", max_age=hours * 3600, path="/", domain=COOKIE_DOMAIN)
    cur.execute("SELECT COUNT(*) AS n FROM kn_admin_devices WHERE admin_id=%s AND trusted=1 AND revoked=0", (a["id"],))
    slots = MAX_DEVICES - int(cur.fetchone()["n"])
    t_ = now().strftime("%H:%M")
    if trusted:
        alert = ("Signed in on %s" % device["name"], "{{BRAND}} Console · %s · %s" % (method, t_))
    else:
        alert = ("⚠️ New device signed in to {{BRAND}} Console",
                 "%s from %s at %s, using %s.\nNot you? Open Security to sign it out and change your password: %s/kasiadmin#page=security"
                 % (device["name"], ip, t_, method, CFG["public_url"]))
    return {"ok": True, "username": a["username"], "trusted": trusted, "device": device["name"], "can_trust": (not trusted) and slots > 0}, alert

def _gate(cur, a, device, request, response, method):
    others = [x for x in _sessions(cur, a["id"]) if not device or x["device_id"] != device["id"]]
    if len(others) >= MAX_DEVICES:
        ticket = secrets.token_urlsafe(24)
        _login_tickets[ticket] = {"stage": "choose", "admin_id": a["id"], "device_id": device["id"] if device else None, "method": method, "exp": time.time() + 300}
        return {"step": "choose", "ticket": ticket, "sessions": others}, None
    return _finish_login(cur, a, device, request, response, method)

class PkLoginIn(BaseModel):
    ticket: str
    credential: dict

@app.post("/api/admin/login/passkey")
def admin_login_passkey(b: PkLoginIn, request: Request, response: Response):
    if request.url.scheme != "https":
        raise HTTPException(403, "HTTPS required")
    limit("pklogin:" + (request.client.host if request.client else "?"), 10, 900)
    t = _login_tickets.pop(b.ticket, None)
    if not t or t["stage"] != "passkey" or t["exp"] < time.time():
        raise HTTPException(401, "Sign-in timed out. Enter your password again.")
    w, b2, b64, st_ = _wa()
    cid = str(b.credential.get("id") or b.credential.get("rawId") or "")
    with tx() as cur:
        cur.execute("SELECT * FROM kn_admin_passkeys WHERE admin_id=%s AND device_id=%s AND credential_id=%s", (t["admin_id"], t["device_id"], cid))
        pk = cur.fetchone()
        if not pk:
            raise HTTPException(401, "That passkey isn't registered for this device. Use your authenticator code.")
        try:
            v = w.verify_authentication_response(credential=b.credential, expected_challenge=t["challenge"], expected_rp_id=RP_ID,
                                                 expected_origin=RP_ORIGINS, credential_public_key=b2(pk["public_key"]),
                                                 credential_current_sign_count=int(pk["sign_count"]), require_user_verification=True)
        except Exception as e:
            print("passkey sign-in failed:", type(e).__name__, e, flush=True)
            raise HTTPException(401, "Passkey check failed. Try again, or use your authenticator code.")
        cur.execute("UPDATE kn_admin_passkeys SET sign_count=%s, last_used_at=NOW() WHERE id=%s", (int(v.new_sign_count), pk["id"]))
        cur.execute("SELECT * FROM kn_admins WHERE id=%s", (t["admin_id"],))
        a = cur.fetchone()
        cur.execute("SELECT * FROM kn_admin_devices WHERE id=%s AND revoked=0", (t["device_id"],))
        device = cur.fetchone()
        if not a or not device:
            raise HTTPException(401, "This device is no longer trusted. Sign in with your authenticator code.")
        payload, alert = _gate(cur, a, device, request, response, "passkey")
    if alert:
        try:
            notify(*alert)
        except Exception:
            pass
    return payload

class LoginFinishIn(BaseModel):
    ticket: str
    signout: str

@app.post("/api/admin/login/finish")
def admin_login_finish(b: LoginFinishIn, request: Request, response: Response):
    if request.url.scheme != "https":
        raise HTTPException(403, "HTTPS required")
    limit("lfinish:" + (request.client.host if request.client else "?"), 10, 900)
    t = _login_tickets.pop(b.ticket, None)
    if not t or t["stage"] != "choose" or t["exp"] < time.time():
        raise HTTPException(401, "Sign-in timed out. Enter your password again.")
    sid = re.sub(r"[^0-9a-f]", "", b.signout or "")[:12]
    if len(sid) != 12:
        raise HTTPException(400, "Choose a device to sign out.")
    with tx() as cur:
        cur.execute("SELECT token, device_id FROM kn_admin_sessions WHERE admin_id=%s AND token LIKE %s AND expires_at>NOW()", (t["admin_id"], sid + "%"))
        r = cur.fetchone()
        if r:
            if r["device_id"]:
                cur.execute("DELETE FROM kn_admin_sessions WHERE admin_id=%s AND device_id=%s", (t["admin_id"], r["device_id"]))
            else:
                cur.execute("DELETE FROM kn_admin_sessions WHERE token=%s", (r["token"],))
        cur.execute("SELECT * FROM kn_admins WHERE id=%s", (t["admin_id"],))
        a = cur.fetchone()
        device = None
        if t["device_id"]:
            cur.execute("SELECT * FROM kn_admin_devices WHERE id=%s AND revoked=0", (t["device_id"],))
            device = cur.fetchone()
        audit(cur, a["username"], "Signed out a device to sign in", sid)
        payload, alert = _gate(cur, a, device, request, response, t["method"])
    if alert:
        try:
            notify(*alert)
        except Exception:
            pass
    return payload

@app.get("/api/admin/devices")
def a_devices(request: Request, who: str = Depends(admin_user)):
    with tx() as cur:
        a = _admin_row(cur, who)
        cur_dev = _dev_from_req(cur, request, a["id"])
        cur.execute("SELECT d.id, d.name, d.trusted, d.created_at, d.last_seen_at, d.last_ip, "
                    "(SELECT COUNT(*) FROM kn_admin_passkeys p WHERE p.device_id=d.id) AS passkeys FROM kn_admin_devices d "
                    "WHERE d.admin_id=%s AND d.revoked=0 AND (d.trusted=1 OR d.id=%s) ORDER BY d.trusted DESC, d.last_seen_at DESC", (a["id"], cur_dev["id"] if cur_dev else 0))
        devs = cur.fetchall()
        sess = _sessions(cur, a["id"])
    tok = request.cookies.get("kn_admin", "")
    for x in sess:
        x["this"] = sha(tok).startswith(x["sid"]) if tok else False
    trusted_n = sum(1 for d_ in devs if d_["trusted"])
    return {"current": cur_dev["id"] if cur_dev else None, "current_trusted": bool(cur_dev and cur_dev["trusted"]),
            "current_name": cur_dev["name"] if cur_dev else "", "trusted_count": trusted_n, "max": MAX_DEVICES,
            "has_totp": bool(a.get("totp_secret")), "devices": devs, "sessions": sess}

class CodeOnly2(BaseModel):
    code: str

@app.post("/api/admin/devices/trust")
def a_device_trust(b: CodeOnly2, request: Request, response: Response, who: str = Depends(admin_user)):
    _need_code(who, b.code)
    with tx() as cur:
        a = _admin_row(cur, who)
        d_ = _dev_from_req(cur, request, a["id"])
        if not d_:
            raise HTTPException(400, "Sign out and back in on this device first.")
        if d_["trusted"]:
            return {"ok": True}
        cur.execute("SELECT COUNT(*) AS n FROM kn_admin_devices WHERE admin_id=%s AND trusted=1 AND revoked=0", (a["id"],))
        if int(cur.fetchone()["n"]) >= MAX_DEVICES:
            raise HTTPException(400, "You already have %d trusted devices. Remove one first." % MAX_DEVICES)
        cur.execute("UPDATE kn_admin_devices SET trusted=1 WHERE id=%s", (d_["id"],))
        tok = request.cookies.get("kn_admin", "")
        cur.execute("UPDATE kn_admin_sessions SET expires_at=NOW()+INTERVAL 30 DAY WHERE token=%s", (sha(tok),))
        audit(cur, who, "Device trusted", d_["name"])
    response.delete_cookie("kn_admin", path="/"); response.set_cookie("kn_admin", tok, httponly=True, secure=True, samesite="strict", max_age=30 * 86400, path="/", domain=COOKIE_DOMAIN)
    try:
        notify("Device trusted: %s" % d_["name"], "It now stays signed in to {{BRAND}} Console for 30 days at a time.")
    except Exception:
        pass
    return {"ok": True}

class DevNameIn(BaseModel):
    name: str

@app.put("/api/admin/devices/{did}")
def a_device_rename(did: int, b: DevNameIn, who: str = Depends(admin_user)):
    nm = clean_text(b.name, 60)
    if not nm:
        raise HTTPException(400, "Enter a name, e.g. My phone.")
    with tx() as cur:
        a = _admin_row(cur, who)
        cur.execute("UPDATE kn_admin_devices SET name=%s WHERE id=%s AND admin_id=%s", (nm, did, a["id"]))
    return {"ok": True}

@app.delete("/api/admin/devices/{did}")
def a_device_remove(did: int, who: str = Depends(admin_user)):
    with tx() as cur:
        a = _admin_row(cur, who)
        cur.execute("SELECT name FROM kn_admin_devices WHERE id=%s AND admin_id=%s", (did, a["id"]))
        d_ = cur.fetchone()
        if not d_:
            raise HTTPException(404, "Not found")
        cur.execute("UPDATE kn_admin_devices SET revoked=1, trusted=0 WHERE id=%s", (did,))
        cur.execute("DELETE FROM kn_admin_sessions WHERE device_id=%s", (did,))
        cur.execute("DELETE FROM kn_admin_passkeys WHERE device_id=%s", (did,))
        audit(cur, who, "Device removed", d_["name"])
    try:
        notify("Device removed from {{BRAND}} Console", "%s was signed out and can no longer use its passkey." % d_["name"])
    except Exception:
        pass
    return {"ok": True}

@app.delete("/api/admin/sessions/{sid}")
def a_session_end(sid: str, who: str = Depends(admin_user)):
    sid = re.sub(r"[^0-9a-f]", "", sid)[:12]
    if len(sid) != 12:
        raise HTTPException(400, "Unknown session")
    with tx() as cur:
        a = _admin_row(cur, who)
        cur.execute("SELECT token, device_id FROM kn_admin_sessions WHERE admin_id=%s AND token LIKE %s", (a["id"], sid + "%"))
        r = cur.fetchone()
        if r:
            if r["device_id"]:
                cur.execute("DELETE FROM kn_admin_sessions WHERE device_id=%s", (r["device_id"],))
            else:
                cur.execute("DELETE FROM kn_admin_sessions WHERE token=%s", (r["token"],))
        audit(cur, who, "Session signed out", sid)
    return {"ok": True}

@app.post("/api/admin/passkey/options")
def a_pk_options(request: Request, who: str = Depends(admin_user)):
    _tickets_clean()
    w, b2, b64, st_ = _wa()
    with tx() as cur:
        a = _admin_row(cur, who)
        d_ = _dev_from_req(cur, request, a["id"])
        if not d_ or not d_["trusted"]:
            raise HTTPException(400, "Trust this device first, then add a passkey.")
        cur.execute("SELECT credential_id FROM kn_admin_passkeys WHERE admin_id=%s", (a["id"],))
        excl = [st_.PublicKeyCredentialDescriptor(id=b2(x["credential_id"])) for x in cur.fetchall()]
    opts = w.generate_registration_options(rp_id=RP_ID, rp_name="{{BRAND}} Console", user_id=("kn-admin-%d" % a["id"]).encode(),
                                           user_name=who, user_display_name=who + " · {{BRAND}}", timeout=120000, exclude_credentials=excl,
                                           authenticator_selection=st_.AuthenticatorSelectionCriteria(resident_key=st_.ResidentKeyRequirement.PREFERRED,
                                                                                                     user_verification=st_.UserVerificationRequirement.REQUIRED))
    _pk_reg[who] = {"challenge": opts.challenge, "device_id": d_["id"], "admin_id": a["id"], "exp": time.time() + 180}
    return {"options": json.loads(w.options_to_json(opts))}

class PkRegIn(BaseModel):
    credential: dict

@app.post("/api/admin/passkey/register")
def a_pk_register(b: PkRegIn, who: str = Depends(admin_user)):
    w, b2, b64, st_ = _wa()
    t = _pk_reg.pop(who, None)
    if not t or t["exp"] < time.time():
        raise HTTPException(400, "Timed out. Tap Add passkey again.")
    try:
        v = w.verify_registration_response(credential=b.credential, expected_challenge=t["challenge"], expected_rp_id=RP_ID,
                                           expected_origin=RP_ORIGINS, require_user_verification=True)
    except Exception as e:
        print("passkey registration failed:", type(e).__name__, e, flush=True)
        raise HTTPException(400, "The passkey couldn't be verified. Please try again.")
    with tx() as cur:
        cur.execute("INSERT INTO kn_admin_passkeys (admin_id, device_id, credential_id, public_key, sign_count) VALUES (%s,%s,%s,%s,%s)",
                    (t["admin_id"], t["device_id"], b64(v.credential_id), b64(v.credential_public_key), int(v.sign_count)))
        cur.execute("SELECT name FROM kn_admin_devices WHERE id=%s", (t["device_id"],))
        nm = (cur.fetchone() or {}).get("name", "this device")
        audit(cur, who, "Passkey added", nm)
    try:
        notify("Passkey added on %s" % nm, "You can now sign in to {{BRAND}} Console there with your fingerprint, face or screen lock.")
    except Exception:
        pass
    return {"ok": True}

# ---------------- device & connection details (phone model, browser, network estimate) ----------------
_LANGS = {"en": "English", "sw": "Kiswahili", "fr": "French", "ar": "Arabic", "so": "Somali", "zh": "Chinese", "hi": "Hindi", "es": "Spanish", "pt": "Portuguese", "de": "German"}

def _brand_of(model):
    m = (model or "").strip()
    u = m.upper()
    rules = [(r"^SM-|^SAMSUNG|^GALAXY", "Samsung"), (r"^TECNO|^K[A-Z]\d", "TECNO"), (r"^INFINIX|^X6\d{3}", "Infinix"), (r"^ITEL|^A6\d{2}", "itel"),
             (r"^REDMI|^POCO|^MI |^M2\d{3}|^2\d{3}[A-Z0-9]{3,}|^XIAOMI", "Xiaomi"), (r"^CPH", "OPPO"), (r"^RMX", "realme"), (r"^V2\d{3}|^VIVO", "vivo"),
             (r"^PIXEL", "Google"), (r"^MOTO", "Motorola"), (r"^NOKIA|^TA-\d", "Nokia"), (r"^HUAWEI|^[A-Z]{3}-L[X\d]\d", "Huawei"), (r"^HONOR", "Honor"),
             (r"^ONEPLUS|^[A-Z]{2}\d{4}$", "OnePlus")]
    for rx, b in rules:
        if re.search(rx, u):
            return b
    return ""

def _parse_ua(ua):
    ua = ua or ""
    os_, br, dtype = "", "", "computer"
    m = re.search(r"Android (\d+(?:\.\d+)?)", ua)
    if m:
        os_ = "Android " + m.group(1).split(".")[0]
    elif re.search(r"iPhone|iPad|iPod", ua):
        m = re.search(r"OS (\d+)[_.](\d+)", ua)
        os_ = ("iOS %s.%s" % m.groups()) if m else "iOS"
    elif "Windows NT 10" in ua:
        os_ = "Windows 10/11"
    elif "Windows" in ua:
        os_ = "Windows"
    elif "Mac OS X" in ua:
        os_ = "macOS"
    elif "CrOS" in ua:
        os_ = "ChromeOS"
    elif "Linux" in ua:
        os_ = "Linux"
    for rx, name in ((r"Opera Mini", "Opera Mini"), (r"OPR/(\d+)", "Opera"), (r"Edg[A-Z]?/(\d+)", "Edge"), (r"SamsungBrowser/(\d+)", "Samsung Internet"),
                     (r"Firefox/(\d+)|FxiOS/(\d+)", "Firefox"), (r"CriOS/(\d+)", "Chrome"), (r"; wv\)", "Wi-Fi login window"), (r"Chrome/(\d+)", "Chrome"),
                     (r"Version/(\d+).*Safari", "Safari")):
        mm = re.search(rx, ua)
        if mm:
            ver = next((g for g in mm.groups() if g), "") if mm.groups() else ""
            br = name + ((" " + ver) if ver else "")
            break
    if re.search(r"iPad|Tablet", ua) or ("Android" in ua and "Mobile" not in ua):
        dtype = "tablet"
    elif re.search(r"Mobile|iPhone|iPod|Android", ua):
        dtype = "phone"
    return os_, br, dtype

class DevInfoIn(BaseModel):
    mac: str
    ua: str = ""
    model: str = ""
    platform: str = ""
    platform_version: str = ""
    browser: str = ""
    browser_version: str = ""
    mobile: bool = False
    screen: str = ""
    lang: str = ""
    memory: float = 0
    cores: int = 0
    net_type: str = ""
    downlink: float = 0
    rtt: int = 0
    save_data: bool = False
    opened: str = ""

@app.post("/api/device/info")
def device_info(b: DevInfoIn):
    try:
        mac = norm_mac(b.mac)
        limit("devinfo:" + mac, 20, 600)
    except HTTPException:
        return {"ok": False}
    os_, br, dtype = _parse_ua(b.ua)
    if b.platform:
        pv = (b.platform_version or "").split(".")[0]
        if b.platform == "Android" and pv:
            os_ = "Android " + pv
        elif b.platform == "Windows" and pv:
            os_ = "Windows 11" if pv.isdigit() and int(pv) >= 13 else "Windows 10"
        elif b.platform == "macOS":
            os_ = "macOS"
    if b.browser and "Chrom" not in b.browser.replace("Google Chrome", ""):
        br = (b.browser.replace("Google ", "") + (" " + b.browser_version if b.browser_version else "")).strip()
    elif b.browser:
        br = "Chrome" + (" " + b.browser_version if b.browser_version else "")
    if "; wv)" in (b.ua or ""):
        br = "Wi-Fi login window"
    if b.mobile:
        dtype = "phone" if dtype != "tablet" else dtype
    model = clean_text(b.model, 80)
    if not model:
        model = "iPhone" if "iPhone" in b.ua else ("iPad" if "iPad" in b.ua else ("" if dtype != "computer" else ("Mac" if "Mac OS X" in b.ua else "Computer")))
    brand = _brand_of(model) if model not in ("iPhone", "iPad", "Mac") else "Apple"
    opened = b.opened if b.opened in ("login window", "browser", "installed app") else ""
    scr = re.sub(r"[^0-9x]", "", b.screen)[:20]
    with tx() as cur:
        cur.execute("REPLACE INTO kn_device_info (mac, model, brand, os, browser, device_type, screen, lang, memory_gb, cores, net_type, downlink, rtt, save_data, opened_from, ua, updated_at) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NOW())",
                    (mac, model or None, brand or None, os_[:40] or None, br[:40] or None, dtype, scr or None, clean_text(b.lang, 20) or None,
                     b.memory if 0 < b.memory <= 64 else None, b.cores if 0 < b.cores <= 64 else None, re.sub(r"[^0-9a-z-]", "", b.net_type.lower())[:8] or None,
                     b.downlink if 0 < b.downlink <= 10000 else None, b.rtt if 0 < b.rtt <= 10000 else None, 1 if b.save_data else 0, opened or None, clean_text(b.ua, 250)))
    return {"ok": True}

def _lang_name(code):
    if not code:
        return ""
    p = code.replace("_", "-").split("-")
    n = _LANGS.get(p[0].lower(), code)
    return n + ((" (" + {"KE": "Kenya", "US": "US", "GB": "UK", "TZ": "Tanzania", "UG": "Uganda"}.get(p[1].upper(), p[1].upper()) + ")") if len(p) > 1 else "")

def _quality(dl, rtt):
    dl = float(dl or 0)
    if not dl and not rtt:
        return ""
    if rtt:
        if rtt < 120 and dl >= 5:
            return "good"
        if rtt < 350 and dl >= 1:
            return "fair"
        return "poor"
    return "good" if dl >= 5 else ("fair" if dl >= 1 else "poor")

def _ap_lookup(cur):
    cur.execute("SELECT name, ap_mac, band FROM kn_aps")
    return {re.sub(r"[^0-9A-F]", "", (a["ap_mac"] or "").upper()): a for a in cur.fetchall()}

def _conn_from_cs(cs, aps):
    cs = cs or ""
    apmac, _, ssid = cs.partition(":")
    hx = re.sub(r"[^0-9A-F]", "", apmac.upper())[:12]
    a = aps.get(hx) or {}
    return {"ap": a.get("name") or (("AP " + apmac) if apmac else ""), "ap_mac": apmac, "ssid": ssid, "band": a.get("band") or ""}

_SAMSUNG = {"A015": "A01", "A022": "A02", "A025": "A02s", "A032": "A03 Core", "A035": "A03", "A037": "A03s", "A042": "A04e", "A045": "A04", "A047": "A04s",
            "A055": "A05", "A057": "A05s", "A065": "A06", "A105": "A10", "A107": "A10s", "A115": "A11", "A125": "A12", "A127": "A12", "A135": "A13", "A137": "A13",
            "A145": "A14", "A146": "A14 5G", "A155": "A15", "A156": "A15 5G", "A165": "A16", "A166": "A16 5G", "A205": "A20", "A207": "A20s", "A217": "A21s",
            "A225": "A22", "A226": "A22 5G", "A235": "A23", "A236": "A23 5G", "A245": "A24", "A256": "A25", "A266": "A26", "A305": "A30", "A307": "A30s",
            "A315": "A31", "A325": "A32", "A336": "A33", "A346": "A34", "A356": "A35", "A366": "A36", "A505": "A50", "A507": "A50s", "A515": "A51",
            "A525": "A52", "A536": "A53", "A546": "A54", "A556": "A55", "A566": "A56", "S901": "S22", "S911": "S23", "S921": "S24", "S931": "S25"}

def _friendly_model(model, brand):
    m = (model or "").strip()
    if not m:
        return ""
    k = re.match(r"SM-([AS]\d{3})", m.upper())
    if k and k.group(1) in _SAMSUNG:
        return "Samsung Galaxy %s (%s)" % (_SAMSUNG[k.group(1)], m)
    if brand and brand != "Apple" and not m.upper().startswith(brand.upper()):
        return "%s %s" % (brand, m)
    return m

@app.get("/api/admin/devinfo/{mac}")
def a_devinfo(mac: str, who: str = Depends(admin_user)):
    mac = norm_mac(mac)
    with tx() as cur:
        cur.execute("SELECT * FROM kn_device_info WHERE mac=%s", (mac,))
        d = cur.fetchone() or {}
        aps = _ap_lookup(cur)
        cur.execute("SELECT r.framedipaddress, r.calledstationid, r.acctstarttime, r.acctstoptime, COALESCE(r.acctupdatetime, r.acctstarttime) AS last_seen, "
                    "r.acctinputoctets, r.acctoutputoctets, (r.acctstoptime IS NULL AND COALESCE(r.acctupdatetime, r.acctstarttime) > NOW() - INTERVAL 15 MINUTE) AS online "
                    "FROM radacct r JOIN kn_access a ON a.username=r.username WHERE a.mac=%s ORDER BY r.radacctid DESC LIMIT 1", (mac,))
        r = cur.fetchone() or {}
    conn = _conn_from_cs(r.get("calledstationid"), aps)
    conn.update({"ip": r.get("framedipaddress") or "", "online": bool(r.get("online")), "since": r.get("acctstarttime"), "last_seen": r.get("last_seen"),
                 "session_down": int(r.get("acctoutputoctets") or 0), "session_up": int(r.get("acctinputoctets") or 0)})
    phone = {}
    if d:
        phone = {"model": ((d.get("brand") + " " if d.get("brand") and not (d.get("model") or "").upper().startswith(d["brand"].upper()) and d["brand"] != "Apple" else "") + (d.get("model") or "")).strip(),
                 "brand": d.get("brand") or "", "os": d.get("os") or "", "browser": d.get("browser") or "", "type": d.get("device_type") or "",
                 "screen": (d.get("screen") or "").replace("x", " × "), "language": _lang_name(d.get("lang")),
                 "memory": ("~%g GB" % float(d["memory_gb"])) if d.get("memory_gb") else "", "cores": d.get("cores") or "",
                 "net": {"type": (d.get("net_type") or "").upper(), "downlink": float(d["downlink"]) if d.get("downlink") else None, "rtt": d.get("rtt"),
                         "quality": _quality(float(d["downlink"]) if d.get("downlink") else 0, d.get("rtt"))},
                 "save_data": bool(d.get("save_data")), "opened": d.get("opened_from") or "", "updated": d.get("updated_at")}
        phone["model"] = _friendly_model(d.get("model"), d.get("brand")) or phone["model"]
    return {"mac": mac, "connection": conn, "phone": phone}

@app.get("/api/admin/online2")
def a_online2(who: str = Depends(admin_user)):
    with tx() as cur:
        aps = _ap_lookup(cur)
        cur.execute("SELECT r.callingstationid, r.framedipaddress AS ip, r.calledstationid, r.acctstarttime, r.acctinputoctets + r.acctoutputoctets AS bytes, "
                    "a.mac, a.expires_at, a.source, COALESCE(pl.name, 'Free trial') AS plan, c.name, d.model, d.brand, d.device_type, d.os "
                    "FROM radacct r LEFT JOIN kn_access a ON a.username=r.username LEFT JOIN kn_plans pl ON pl.id=a.plan_id "
                    "LEFT JOIN kn_customers c ON c.mac=a.mac LEFT JOIN kn_device_info d ON d.mac=a.mac "
                    "WHERE r.acctstoptime IS NULL AND COALESCE(r.acctupdatetime, r.acctstarttime) > NOW() - INTERVAL 15 MINUTE ORDER BY r.acctstarttime DESC")
        rows = cur.fetchall()
    t = now()
    out = []
    for x in rows:
        c = _conn_from_cs(x["calledstationid"], aps)
        mac = x["mac"] or (x["callingstationid"] or "").upper().replace(":", "-")
        model = ((x["brand"] + " " if x["brand"] and x["model"] and not x["model"].upper().startswith(x["brand"].upper()) and x["brand"] != "Apple" else "") + (x["model"] or "")).strip()
        model = _friendly_model(x["model"], x["brand"]) or model
        out.append({"mac": mac, "name": x["name"] or "", "model": model, "type": x["device_type"] or "", "os": x["os"] or "",
                    "plan": "Free trial" if x["source"] == "trial" else x["plan"], "left_min": max(0, int((x["expires_at"] - t).total_seconds() // 60)) if x["expires_at"] else None,
                    "bytes": int(x["bytes"] or 0), "since": x["acctstarttime"], "ip": x["ip"] or "", "ssid": c["ssid"], "ap": c["ap"], "band": c["band"]})
    return {"online": out}

# ---------------- command line: create/reset admin ----------------
if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "set-admin":
    import getpass
    u = input("Admin username: ").strip()
    p = getpass.getpass("Admin password (at least 10 characters): ")
    if len(u) < 3 or len(p) < 10:
        sys.exit("Username must be 3+ characters and password 10+ characters.")
    with tx() as cur:
        cur.execute("INSERT INTO kn_admins (username, pw_hash) VALUES (%s,%s) ON DUPLICATE KEY UPDATE pw_hash=VALUES(pw_hash)", (u, hash_pw(p)))
    print("Admin saved:", u)

# ---------------- command line: re-check unconfirmed payments (run by a timer) ----------------
if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "sweep":
    with tx() as cur:
        cur.execute("SELECT id, checkout_request_id FROM kn_payments WHERE status IN ('pending','timeout') "
                    "AND checkout_request_id IS NOT NULL AND created_at > NOW() - INTERVAL 1 DAY "
                    "AND created_at < NOW() - INTERVAL 1 MINUTE ORDER BY id LIMIT 20")
        rows = cur.fetchall()
    for r in rows:
        try:
            q = stk_query(r["checkout_request_id"])
        except Exception:
            continue
        rc = str(q.get("ResultCode", "")).strip()
        if rc == "0":
            settle(r["id"], True, None, q.get("ResultDesc"))
        elif rc in FINAL_FAIL:
            settle(r["id"], False, None, q.get("ResultDesc"))
    with tx() as cur:
        cur.execute("UPDATE kn_payments SET status='timeout', result_desc=COALESCE(result_desc,'No confirmation from M-Pesa'), "
                    "updated_at=NOW() WHERE status='pending' AND created_at < NOW() - INTERVAL 30 MINUTE")

if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "sweep":
    try:
        push_reminders()
    except Exception as e:
        print("reminder error:", type(e).__name__, e)

if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "sweep":
    try:
        with tx() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM radacct r WHERE " + ONLINE)
            on = cur.fetchone()["n"]
            cur.execute("SELECT COALESCE(SUM(acctinputoctets+acctoutputoctets),0) AS b FROM radacct")
            tb = int(cur.fetchone()["b"])
            cur.execute("SELECT COUNT(*) AS n FROM kn_access WHERE expires_at>NOW()")
            ap = cur.fetchone()["n"]
            cur.execute("INSERT IGNORE INTO kn_stats (at, online, total_bytes, active_plans) VALUES (NOW(), %s, %s, %s)", (on, tb, ap))
            cur.execute("DELETE FROM kn_stats WHERE at < NOW() - INTERVAL 30 DAY")
            cur.execute("REPLACE INTO kn_settings (k, v) VALUES ('last_sweep', NOW())")
    except Exception as e:
        print("stats error:", type(e).__name__, e)

if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "sweep":
    try:
        with tx() as cur:
            cur.execute("DELETE r FROM radcheck r JOIN kn_access a ON a.username=r.username WHERE a.expires_at < NOW() - INTERVAL 1 DAY")
            cur.execute("DELETE r FROM radreply r JOIN kn_access a ON a.username=r.username WHERE a.expires_at < NOW() - INTERVAL 1 DAY")
            cur.execute("DELETE FROM radpostauth WHERE authdate < NOW() - INTERVAL 90 DAY")
            cur.execute("DELETE FROM kn_admin_sessions WHERE expires_at < NOW()")
    except Exception as e:
        print("cleanup error:", type(e).__name__, e)

if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "sweep":
    try:
        run_monitors()
    except Exception as e:
        print("monitor error:", type(e).__name__, e)
    try:
        maybe_daily_summary()
    except Exception as e:
        print("summary error:", type(e).__name__, e)

if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "sweep":
    try:
        post_electricity()
    except Exception as e:
        print("electricity error:", type(e).__name__, e)

if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "sweep":
    for _fn in (snapshot_devices, check_heavy, maybe_reports):
        try:
            _fn()
        except Exception as e:
            print(_fn.__name__, "error:", type(e).__name__, e)

if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "sweep":
    try:
        maybe_privacy_cleanup()
    except Exception as e:
        print("privacy cleanup error:", type(e).__name__, e)
