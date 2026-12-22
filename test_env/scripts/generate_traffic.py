"""Drive a running Odoo over HTTP so that it logs what a production instance would.

Usage: generate_traffic.py {info,debug,json,sql}
"""

import json
import random
import re
import sys
import xmlrpc.client
from collections import Counter
from pathlib import Path

import requests

sys.path.insert(0, "/scripts")
import fake  # noqa: E402

BASE = "http://localhost:8069"
SCENARIO_PATH = Path("/logs/scenario.json")
PUBLIC_PAGES = ["/", "/shop", "/contactus", "/jobs", "/event", "/slides", "/forum", "/blog", "/web/login", "/my/home"]
SCANNER_PATHS = ["/.env", "/wp-login.php", "/.git/config", "/phpmyadmin/", "/web/database/manager"]
CALL_KW = "/web/dataset/call_kw"
# Where each provider puts the merchant's reference, when not in a common key
REFERENCE_KEYS = {
    "alipay": ["out_trade_no"], "aps": ["merchant_reference"], "asiapay": ["Ref"], "buckaroo": ["brq_invoicenumber"],
    "dpo": ["CompanyRef"], "ecpay": ["MerchantTradeNo"], "flutterwave": ["tx_ref", "txRef"],
    "iyzico": ["tx_ref", "conversationId"], "mercado_pago": ["external_reference"], "mollie": ["ref"],
    "nuvei": ["invoice_id"], "ogone": ["ORDERID"], "paymob": ["merchant_order_id"], "paypal": ["item_number"],
    "payu": ["txnid"], "payulatam": ["referenceCode"], "payumoney": ["txnid"], "redsys": ["Ds_Order"],
    "toss_payments": ["orderId"], "xendit": ["external_id"],
}


class Traffic:
    def __init__(self):
        self.scenario = json.loads(SCENARIO_PATH.read_text())
        self.statuses = Counter()
        self.rpc_errors = Counter()
        self.host = f"{self.scenario['db']}.acme.example"

    def secret(self, kind, value):
        self.scenario["secrets"].append({"kind": kind, "value": str(value)})
        return str(value)

    def client(self):
        """A visitor with an own address, browser and cookies."""
        session = requests.Session()
        session.trust_env = False
        session.headers.update({
            "User-Agent": random.choice(fake.USER_AGENTS), "X-Forwarded-Host": self.host,
            "X-Forwarded-Proto": "http", "X-Forwarded-For": self.secret("ip", fake.client_ip()),
        })
        return session

    def request(self, session, method, path, **kwargs):
        path = re.sub(r"^https?://[^/]+", "", path)
        try:
            response = session.request(method, BASE + path, timeout=90, allow_redirects=False, **kwargs)
        except requests.RequestException as error:
            self.statuses[type(error).__name__] += 1
            print(f"request failed: {method} {path.split('?')[0]}: {type(error).__name__}")
            return None
        self.statuses[response.status_code] += 1
        return response

    def login(self, login, password):
        session = self.client()
        page = self.request(session, "GET", "/web/login")
        found = page is not None and re.search(r'csrf_token[^>]*?(?:value=|: )"([^"]+)"', page.text)
        data = {"login": login, "password": password, "csrf_token": found[1] if found else ""}
        response = self.request(session, "POST", "/web/login", data=data)
        logged_in = response is not None and response.status_code == 303
        if logged_in and (cookie := session.cookies.get("session_id")):
            self.secret("session_id", cookie)
        return session if logged_in else None

    def logins(self):
        """Log every user in, with some typical mistakes. Returns the administrator's session."""
        sessions = {}
        for user in self.scenario["users"]:
            sessions[user["login"]] = self.login(user["login"], user["password"])
        victim = random.choice(self.scenario["users"][1:])
        self.login(victim["login"], fake.password())
        # A password typed into the login field ends up in the log in clear text
        self.login(victim["password"], victim["password"])
        failed = [login for login, session in sessions.items() if session is None]
        print(f"logins: {len(sessions) - len(failed)}/{len(sessions)} successful")
        if sessions["admin"] is None:
            sys.exit("the administrator could not log in")
        return sessions

    def browse(self, sessions):
        for path in PUBLIC_PAGES + SCANNER_PATHS:
            self.request(self.client(), "GET", path)
        for session in filter(None, sessions.values()):
            self.request(session, "GET", "/my/home")
        for url in self.scenario["urls"]:
            self.request(self.client(), "GET", url)

    def callbacks(self, admin):
        for provider in self.scenario.get("oauth_providers", []):
            token = self.secret("oauth_token", f"ya29.{fake.token(80)}")
            state = json.dumps({"d": self.scenario["db"], "p": provider, "r": "/web"})
            params = {"access_token": token, "state": state, "token_type": "Bearer", "expires_in": 3599}
            self.request(self.client(), "GET", "/auth_oauth/signin", params=params)
        for path in ("/google_gmail/confirm", "/microsoft_outlook/confirm", "/google_account/authentication"):
            state = {"model": "ir.mail_server", "id": 1, "csrf_token": fake.token(40), "d": self.scenario["db"],
                     "s": "calendar", "f": "/web"}
            params = {"code": self.secret("oauth_code", f"4/0A{fake.token(60)}"), "state": json.dumps(state)}
            self.request(admin, "GET", path, params=params)

    def payment_payload(self, code):
        """Fields that providers commonly send back, under the names the controllers read."""
        reference = self.scenario["references"].get(code, "UNKNOWN")
        return {
            "reference": reference, "merchantReference": reference,
            **dict.fromkeys(REFERENCE_KEYS.get(code, ()), reference),
            "id": f"evt_{fake.token(24)}", "amount": "320.00", "currency": "EUR", "status": "paid",
            "customer_email": self.secret("email", f"buyer.{fake.token(6).lower()}@customer.example"),
            "customer_phone": self.secret("phone", fake.phone()),
            "customer_ip": self.secret("ip", fake.client_ip()),
            "card_number": self.secret("card_number", fake.card()), "card_holder": "OLENA KOVALENKO",
            "token": self.secret("payment_token", f"tok_{fake.token(24)}"),
            "client_secret": self.secret("payment_secret", f"pi_{fake.token(24)}_secret_{fake.token(24)}"),
            "signature": fake.token(64, "0123456789abcdef"),
        }

    def payments(self):
        served = Counter()
        for route in self.scenario["payments"]:
            served[route["code"]] += 1
            if served[route["code"]] > 3:  # Ogone has a dozen legacy aliases of one route
                continue
            payload = self.payment_payload(route["code"])
            if route["json"]:
                nested = {**payload, "id": payload["id"], "type": "charge.succeeded", "event": "charge.completed",
                          "data": {"object": payload}}
                self.request(self.client(), "POST", route["path"], json=nested)
            else:
                kind = "data" if route["method"] == "POST" else "params"
                self.request(self.client(), route["method"], route["path"], **{kind: payload})

    def webhooks(self):
        if not (webhook := self.scenario.get("webhook")):
            return
        payload = {
            "_model": "res.partner", "_id": webhook["partner_id"], "phone": self.secret("phone", fake.phone()),
            "api_token": self.secret("api_key", fake.token(40)), "password": self.secret("password", fake.password()),
        }
        path = f"/web/hook/{webhook['uuid']}"
        self.request(self.client(), "POST", path, json=payload)
        self.request(self.client(), "POST", path, json={**payload, "_id": 99999999})

    def call_kw(self, session, model, method, args, kwargs=None):
        params = {"model": model, "method": method, "args": args, "kwargs": kwargs or {}}
        response = self.request(session, "POST", CALL_KW, json={"jsonrpc": "2.0", "method": "call", "params": params})
        answer = response.json() if response is not None else {}
        if error := answer.get("error"):
            self.rpc_errors[f"{model}.{method}: {error.get('data', error).get('name')}"] += 1
        return answer.get("result")

    def create(self, session, model, values, context):
        """Return the new id; create() answers with an id or a list depending on the version."""
        result = self.call_kw(session, model, "create", [values], {"context": context})
        return result[0] if isinstance(result, list) else result

    def payment_links(self, admin):
        for invoice in self.scenario.get("invoices", []):
            context = {"active_model": "account.move", "active_id": invoice, "active_ids": [invoice]}
            wizard = self.create(admin, "payment.link.wizard", {"amount": 320.0}, context)
            rows = wizard and self.call_kw(admin, "payment.link.wizard", "read", [[wizard], ["link"]], {"context": context})
            if not rows or not (link := rows[0]["link"]):
                print("no payment link was generated")
                continue
            if found := re.search(r"access_token=([^&]+)", link):
                self.secret("access_token", found[1])
            self.request(self.client(), "GET", link)

    def sms(self, admin):
        for _ in range(3):
            values = {"number": self.secret("phone", fake.phone()), "body": "Your order is on the way"}
            sms = self.create(admin, "sms.sms", values, {})
            self.call_kw(admin, "sms.sms", "send", [[sms]])

    def rpc(self, admin):
        for call in self.scenario["calls"]:
            self.call_kw(admin, call["model"], call["method"], call["args"], call["kwargs"])
        user = self.scenario["users"][0]
        self.xmlrpc(user["login"], user["password"])
        self.xmlrpc(user["login"], self.secret("password", fake.password()))
        if self.scenario["version"] >= 19 and (key := self.scenario.get("api_key")):
            headers = {"Authorization": f"Bearer {key}", "X-Odoo-Database": self.scenario["db"]}
            body = {"domain": [["email", "!=", False]], "fields": ["name", "email"], "limit": 5}
            self.request(self.client(), "POST", "/json/2/res.partner/search_read", headers=headers, json=body)

    def xmlrpc(self, login, password):
        body = xmlrpc.client.dumps((self.scenario["db"], login, password, {}), "authenticate")
        self.request(self.client(), "POST", "/xmlrpc/2/common", data=body, headers={"Content-Type": "text/xml"})

    def database_manager(self):
        data = {"master_pwd": self.secret("password", fake.password()), "name": "backup", "backup_format": "zip"}
        self.request(self.client(), "POST", "/web/database/backup", data=data)

    def change_password(self, sessions):
        """The debug log gets both passwords in clear text, the SQL log gets the new hash."""
        user = self.scenario["users"][1]
        new_password = self.secret("password", fake.password())
        arguments = [user["password"], new_password]
        if self.call_kw(sessions[user["login"]], "res.users", "change_password", arguments):
            user["password"] = new_password

    def save(self):
        SCENARIO_PATH.write_text(json.dumps(self.scenario, indent=1))


def main(phase):
    traffic = Traffic()
    rounds = {"info": 3, "debug": 1, "json": 1, "sql": 1}[phase]
    for _ in range(rounds):
        sessions = traffic.logins()
        if phase == "sql":
            traffic.change_password(sessions)
            continue
        traffic.browse(sessions)
        traffic.callbacks(sessions["admin"])
        traffic.payments()
        traffic.webhooks()
        traffic.rpc(sessions["admin"])
        traffic.sms(sessions["admin"])
        traffic.payment_links(sessions["admin"])
        traffic.change_password(sessions)
        traffic.database_manager()
    traffic.save()
    print(f"{phase}: responses {dict(sorted(traffic.statuses.items(), key=str))}")
    print(f"{phase}: RPC errors {dict(traffic.rpc_errors) or 'none'}")


main(sys.argv[1])
