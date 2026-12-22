"""Create users, documents and integrations full of fake secrets.

Runs inside `odoo shell`, which provides `env`. Writes /logs/scenario.json, the input
of generate_traffic.py. A failed step is reported and does not stop the others.
"""

import base64
import inspect
import json
import sys
from datetime import datetime, timedelta

sys.path.insert(0, "/scripts")
import fake  # noqa: E402

VERSION = int(env.cr.dbname.removeprefix("odoo"))  # noqa: F821
env = env(context=dict(env.context, tracking_disable=True, no_reset_password=True))  # noqa: F821
GROUPS_FIELD = "group_ids" if VERSION >= 19 else "groups_id"
scenario = {"version": VERSION, "db": env.cr.dbname, "users": [], "urls": [], "payments": [],
            "calls": [], "secrets": []}
failures = []


def secret(kind, value):
    scenario["secrets"].append({"kind": kind, "value": value})
    return value


def step(function):
    try:
        with env.cr.savepoint():
            function()
            env.flush_all()
        print(f"setup ok: {function.__name__}")
    except Exception as error:  # noqa: BLE001
        failures.append(function.__name__)
        print(f"setup FAILED: {function.__name__}: {error!r}")


def set_param(key, value):
    parameters = env["ir.config_parameter"].sudo()
    setter = parameters.set_str if VERSION >= 20 else parameters.set_param
    setter(key, value)


def call(model, method, *args, **kwargs):
    """Queue a method call the administrator will do over HTTP."""
    scenario["calls"].append({"model": model, "method": method, "args": args, "kwargs": kwargs})


def settings():
    for key, value in {
        "web.base.url": f"http://{env.cr.dbname}.acme.example",
        "web.base.url.freeze": "True",
        "sms.endpoint": "http://mock:8080/sms",
        "iap.endpoint": "http://mock:8080/iap",
        "auth_signup.invitation_scope": "b2c",
    }.items():
        set_param(key, value)


def users():
    admin = env.ref("base.user_admin")
    admin.write({"login": "admin", "password": secret("password", fake.password())})
    scenario["users"].append({"login": "admin", "password": scenario["secrets"][-1]["value"], "role": "admin"})
    for index, (first, last) in enumerate(fake.PEOPLE):
        role = "internal" if index < 4 else "portal"
        domain = "acme.example" if role == "internal" else "customer.example"
        login = secret("email", f"{first}.{last}.{fake.token(4).lower()}@{domain}".lower())
        password = secret("password", fake.password())
        group = env.ref("base.group_user" if role == "internal" else "base.group_portal")
        user = env["res.users"].create({
            "name": f"{first} {last}", "login": login, "email": login, "password": password,
            GROUPS_FIELD: [(6, 0, group.ids)],
        })
        user.partner_id.write({
            "phone": secret("phone", fake.phone()), "street": "Khreshchatyk 22", "city": "Kyiv",
            "country_id": env.ref("base.ua").id,
        })
        scenario["users"].append({"id": user.id, "login": login, "password": password, "role": role})
        call("res.users", "action_reset_password", [user.id])


def customers():
    return env["res.users"].browse([u["id"] for u in scenario["users"] if u["role"] == "portal"]).partner_id


def api_key():
    admin = env.ref("base.user_admin")
    arguments = ["rpc", "Warehouse integration"]
    if VERSION >= 18:
        arguments.append(datetime.now() + timedelta(days=30))
    keys = env["res.users.apikeys"].with_user(admin)
    scenario["api_key"] = secret("api_key", keys._generate(*arguments))


def add_url(url, kind=None, value=None):
    if value:
        secret(kind, value)
    scenario["urls"].append(url)


def sale_and_purchase():
    product = env["product.product"].create({"name": "Office chair", "list_price": 149.9, "type": "consu"})
    for partner in customers():
        order = env["sale.order"].create({
            "partner_id": partner.id, "order_line": [(0, 0, {"product_id": product.id, "product_uom_qty": 2})],
        })
        order.action_confirm()
        add_url(order.get_portal_url(), "access_token", order.access_token)
        add_url(order.get_portal_url(report_type="pdf"))
        purchase = env["purchase.order"].create({
            "partner_id": partner.id, "order_line": [(0, 0, {"product_id": product.id, "product_qty": 5})],
        })
        add_url(purchase.get_portal_url(), "access_token", purchase.access_token)
    draft = env["sale.order"].create({
        "partner_id": partner.id, "website_id": env["website"].search([], limit=1).id,
        "order_line": [(0, 0, {"product_id": product.id})],
    })
    add_url(f"/shop/cart?access_token={draft._portal_ensure_token()}", "access_token", draft.access_token)


def invoices():
    for partner in customers():
        invoice = env["account.move"].create({
            "move_type": "out_invoice", "partner_id": partner.id,
            "invoice_line_ids": [(0, 0, {"name": "Consulting", "price_unit": 320.0, "tax_ids": [(5,)]})],
        })
        invoice.action_post()
        add_url(invoice.get_portal_url(), "access_token", invoice.access_token)
        # The payment link needs an HTTP request to be signed, so the traffic script creates it
        scenario.setdefault("invoices", []).append(invoice.id)


def bank_accounts():
    partner = customers()[:1]
    number = secret("iban", fake.iban())
    env["res.partner.bank"].create({bank_field(): number, "partner_id": partner.id})
    # The duplicate violates a unique constraint, so Odoo logs the whole INSERT
    call("res.partner.bank", "create", {bank_field(): number, "partner_id": partner.id})


def bank_field():
    return next(name for name in ("acc_number", "account_number") if name in env["res.partner.bank"]._fields)


def token_pages():
    attachment = env["ir.attachment"].create({"name": "payroll.txt", "raw": b"confidential", "mimetype": "text/plain"})
    token = attachment.generate_access_token()[0]
    add_url(f"/web/content/{attachment.id}?access_token={token}&download=true", "access_token", token)
    survey = env["survey.survey"].create({"title": "Customer satisfaction"})
    answer = env["survey.user_input"].create({"survey_id": survey.id, "email": customers()[0].email})
    secret("access_token", survey.access_token)
    add_url(answer.get_start_url(), "access_token", answer.access_token)
    event = env["calendar.event"].create({
        "name": "Demo call", "start": datetime(2027, 1, 15, 10), "stop": datetime(2027, 1, 15, 11),
        "partner_ids": [(6, 0, customers().ids)],
    })
    for attendee in event.attendee_ids:
        token = secret("access_token", attendee.access_token)
        add_url(f"/calendar/meeting/accept?token={token}&id={event.id}")
    mailing = env["mailing.mailing"].create({
        "subject": "Winter sale", "mailing_model_id": env.ref("base.model_res_partner").id, "body_html": "<p>Hi</p>",
    })
    for partner in customers():
        add_url(f"/mailing/{mailing.id}/unsubscribe?email={partner.email}&document_id={partner.id}"
                f"&hash_token={secret('access_token', fake.token(64, '0123456789abcdef'))}")


def signup_links():
    for partner in customers():
        partner.signup_prepare(signup_type="reset")
        url = partner._get_signup_url_for_action()[partner.id]
        add_url(url, "reset_token", url.split("token=")[1].split("&")[0])


def mail_server():
    env["ir.mail_server"].search([]).unlink()
    user, password = secret("email", "erp-mailer@acme.example"), secret("password", fake.password())
    # AUTH PLAIN sends the credentials base64 encoded, and the SMTP debug log keeps them
    secret("smtp_auth_base64", base64.b64encode(f"\0{user}\0{password}".encode()).decode())
    env["ir.mail_server"].create({
        "name": "Corporate SMTP", "smtp_host": "mock", "smtp_port": 2525, "smtp_encryption": "none",
        "smtp_user": user, "smtp_pass": password, "smtp_debug": True,
    })


def oauth():
    values = {"enabled": True, "scope": "openid email", "body": "Log in", "css_class": "fa fa-fw fa-sign-in"}
    for name, endpoint in {
        "Corporate SSO": "http://mock:8080/oauth/userinfo", "Legacy SSO": "http://sso-down.acme.example/userinfo",
    }.items():
        provider = env["auth.oauth.provider"].create(dict(
            values, name=name, client_id=fake.token(24), auth_endpoint="http://mock:8080/oauth/auth",
            validation_endpoint=endpoint,
        ))
        scenario.setdefault("oauth_providers", []).append(provider.id)


SYNC_CODE = """
payload = env.context.get('payload') or {{}}
_logger.info("CRM sync request: POST https://api.crm.example/v2/contacts headers=%s body=%s",
    {{'Authorization': 'Bearer {bearer}', 'X-Api-Key': '{key}'}}, payload)
_logger.warning("CRM sync login fallback for user {login} with password={password}")
"""
FAIL_CODE = """
raise Exception("CRM sync failed: 401 for https://crm-user:{password}@api.crm.example/v2?client_secret={key}")
"""


def server_actions():
    """Administrators often log whole requests from custom server actions."""
    model = env.ref("base.model_res_partner")
    values = {
        "bearer": secret("jwt", fake.jwt()), "key": secret("api_key", fake.token(40)),
        "login": "crm-user", "password": secret("password", fake.token(16)),
    }
    fields = env["ir.model.fields"].search([("model", "=", "res.partner"), ("name", "in", ["name", "email", "phone", "vat"])])
    hook = f"T{fake.token(8).upper()}/B{fake.token(8).upper()}"
    webhook_token = secret("webhook_token", fake.token(24))
    actions = [
        {"name": "Sync contact", "state": "code", "code": SYNC_CODE.format(**values)},
        {"name": "Sync contact (failing)", "state": "code", "code": FAIL_CODE.format(**values)},
        {"name": "Notify chat", "state": "webhook", "webhook_field_ids": [(6, 0, fields.ids)],
         "webhook_url": f"http://mock:8080/services/{hook}/{webhook_token}"},
        {"name": "Notify chat (rejected)", "state": "webhook", "webhook_field_ids": [(6, 0, fields.ids)],
         "webhook_url": f"http://mock:8080/broken/{hook}?token={webhook_token}"},
    ]
    partner = customers()[0]
    for action in actions:
        record = env["ir.actions.server"].create(dict(action, model_id=model.id))
        context = {"active_model": "res.partner", "active_id": partner.id, "active_ids": partner.ids,
                   "payload": {"email": partner.email, "phone": partner.phone}}
        call("ir.actions.server", "run", [record.id], context=context)


def incoming_webhook():
    automation = env["base.automation"].create({
        "name": "Lead import", "model_id": env.ref("base.model_res_partner").id, "trigger": "on_webhook",
        "action_server_ids": [(0, 0, {
            "name": "Import", "state": "code", "model_id": env.ref("base.model_res_partner").id,
            "code": "_logger.info('Webhook payload: %s', payload)",
        })],
    })
    scenario["webhook"] = {"uuid": secret("webhook_token", automation.webhook_uuid), "partner_id": customers()[0].id}


def duplicate_user():
    """The unique login constraint fails and the INSERT lands in the log."""
    user = scenario["users"][1]
    call("res.users", "create", {"name": "Duplicate", "login": user["login"], "email": user["login"],
                                 "password": secret("password", fake.password())})


def payment_transactions():
    currency = env.ref("base.EUR")
    currency.active = True
    for provider in env["payment.provider"].search([("code", "not in", ["none", "custom", "demo"])]):
        credentials = {
            name: secret("payment_credential", fake.token(32)) for name, field in provider._fields.items()
            if getattr(field, "required_if_provider", None) == provider.code and field.type == "char" and field.store
        }
        reference = f"{provider.code.upper()}-{fake.token(8)}"
        try:
            with env.cr.savepoint():
                provider.write(credentials)
                method = provider.with_context(active_test=False).payment_method_ids[:1]
                env["payment.transaction"].create({
                    "provider_id": provider.id, "payment_method_id": method.id, "reference": reference,
                    "amount": 320.0, "currency_id": currency.id, "partner_id": customers()[0].id,
                    "provider_reference": f"pi_{fake.token(20)}",
                })
        except Exception as error:  # noqa: BLE001
            print(f"setup note: no transaction for {provider.code}: {error!r}")
        scenario.setdefault("references", {})[provider.code] = reference


def payment_routes():
    for rule in env["ir.http"].routing_map().iter_rules():
        parts = rule.rule.strip("/").split("/")
        routing = rule.endpoint.routing
        if parts[0] != "payment" or len(parts) < 3 or "<" in rule.rule or routing["type"] != "http":
            continue
        code = parts[1].replace("-", "_")
        if code not in scenario.get("references", {}):
            continue
        function = inspect.unwrap(getattr(rule.endpoint, "original_endpoint", rule.endpoint))
        reads_json = "get_json_data" in inspect.getsource(function)
        methods = [m for m in routing.get("methods") or ["GET"] if m in ("GET", "POST")]
        scenario["payments"].append({"code": code, "path": rule.rule, "json": reads_json,
                                     "method": "POST" if "POST" in methods else "GET"})


for function in (settings, users, api_key, sale_and_purchase, invoices, bank_accounts, token_pages, signup_links,
                 mail_server, oauth, server_actions, incoming_webhook, duplicate_user,
                 payment_transactions, payment_routes):
    step(function)
env.cr.commit()
with open("/logs/scenario.json", "w") as output:
    json.dump(scenario, output, indent=1, default=str)
print(f"setup done: {len(scenario['urls'])} urls, {len(scenario['calls'])} calls, "
      f"{len(scenario['payments'])} payment routes, failed steps: {failures or 'none'}")
