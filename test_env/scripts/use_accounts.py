"""Log in, make mistakes and change passwords, so that Odoo writes about it.

Usage: use_accounts.py <version> <database> {passwords,link,codes,block} [token of the link]
"""

import base64
import hashlib
import hmac
import re
import struct
import sys
import time
import xmlrpc.client

import requests

BASE = "http://localhost:8069"
ANNA, BOB, KATE = "anna@acme.example", "bob@acme.example", "kate o'neil"
TOTP_SECRET = "JBSWY3DPEHPK3PXP"  # the same as in events.sh
VERSION, DATABASE = int(sys.argv[1]), sys.argv[2]


def submit(session, path, **fields):
    page = session.get(BASE + path).text
    token = re.search(r'csrf_token[^>]*value="([^"]+)"|csrf_token: "([^"]+)"', page)
    fields["csrf_token"] = token[1] or token[2]
    answer = session.post(BASE + path, data=fields)
    print(path.split("?")[0], answer.status_code, answer.url.split("?")[0])


def log_in(login, password):
    session = requests.Session()
    submit(session, "/web/login", login=login, password=password)
    return session


def call(session, model, method, *args, **kwargs):
    params = {"model": model, "method": method, "args": args, "kwargs": kwargs}
    answer = session.post(f"{BASE}/web/dataset/call_kw/{model}/{method}",
                          json={"jsonrpc": "2.0", "method": "call", "params": params}).json()
    error = answer.get("error", {}).get("data", {}).get("message", "ok")
    print(model, method, error[:150])
    return answer.get("result")


def change_by_administrator(session, user):
    """Use the window «Change Password» of the list of users."""
    line = {"user_id": user, "user_login": BOB, "new_passwd": "Bob-pass-2"}
    window = call(session, "change.password.wizard", "create", {"user_ids": [(0, 0, line)]})
    check = call(session, "change.password.wizard", "change_password_button", [window])
    if VERSION >= 20:  # It asks the administrator for the own password first
        identity = [check["res_id"]]
        call(session, "res.users.identitycheck", "write", identity, {"auth_method": "password"})
        call(session, "res.users.identitycheck", "run_check", identity, context={"password": "admin"})


def passwords():
    anna = log_in(ANNA, "Anna-pass-1")
    log_in(ANNA, "wrong-1")
    log_in("Anna-pass-1", "Anna-pass-1")  # the password in the field of the login
    log_in(KATE, "Kate-pass-1")
    call(anna, "res.users", "change_password", "Anna-pass-1", "Anna-pass-2")
    admin = log_in("admin", "admin")
    users = call(admin, "res.users", "search", [["login", "=", BOB]])
    change_by_administrator(admin, users[0])
    call(admin, "res.users", "write", users, {"password": "Bob-pass-3"})
    log_in(BOB, "Bob-pass-3")
    submit(requests.Session(), "/web/reset_password", login=ANNA)
    common = xmlrpc.client.ServerProxy(BASE + "/xmlrpc/2/common")
    for login, password in [(ANNA, "Anna-pass-2"), (ANNA, "bad"), ("admin", "admin")]:
        print("authenticate", login, common.authenticate(DATABASE, login, password, {}))


def link(token):
    """Set a new password by the link from the email."""
    submit(requests.Session(), f"/web/reset_password?token={token}", login=ANNA, name="Anna",
           password="Anna-pass-3", confirm_password="Anna-pass-3", token=token)
    log_in(ANNA, "Anna-pass-3")


def totp(shift):
    key, moment = base64.b32decode(TOTP_SECRET), int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", moment), hashlib.sha1).digest()
    start = digest[-1] & 15
    number = struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF
    return f"{(number + shift) % 10 ** 6:06d}"


def codes():
    anna = log_in(ANNA, "Anna-pass-3")
    submit(anna, "/web/login/totp", totp_token=totp(1))
    submit(anna, "/web/login/totp", totp_token=totp(0))
    submit(log_in(KATE, "Kate-pass-1"), "/web/login/totp", totp_token="123456")  # from an email


def block():
    for _ in range(11):
        log_in(BOB, "wrong")
    log_in(BOB, "Bob-pass-3")


{"passwords": passwords, "link": link, "codes": codes, "block": block}[sys.argv[3]](*sys.argv[4:])
