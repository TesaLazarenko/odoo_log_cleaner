"""Print the token that sets a new password for Anna. Runs inside `odoo shell`."""

from urllib.parse import parse_qs, urlparse

partner = env["res.users"].search([("login", "=", "anna@acme.example")]).partner_id  # noqa: F821
if "signup_token" in partner._fields and not partner.signup_token:  # Odoo 17
    partner.signup_prepare()
if hasattr(partner, "_get_signup_url_for_action"):
    url = partner._get_signup_url_for_action()[partner.id]
else:
    url = partner.signup_url
env.cr.commit()  # noqa: F821
print("TOKEN=" + parse_qs(urlparse(url).query)["token"][0])
