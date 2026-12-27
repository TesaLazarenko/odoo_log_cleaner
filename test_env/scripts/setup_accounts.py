"""Create the users of the log about logins. Runs inside `odoo shell`, which provides `env`."""

USERS = [
    ("Anna", "anna@acme.example", "Anna-pass-1"),
    ("Bob", "bob@acme.example", "Bob-pass-1"),
    ("Kate", "kate o'neil", "Kate-pass-1"),
]
users = env["res.users"].with_context(no_reset_password=True)  # noqa: F821
groups = "group_ids" if "group_ids" in users._fields else "groups_id"
internal = env.ref("base.group_user").id  # noqa: F821
for name, login, password in USERS:
    users.create({
        "name": name, "login": login, "email": "anna@acme.example", "password": password,
        groups: [(6, 0, [internal])],
    })
parameters = env["ir.config_parameter"]  # noqa: F821
if hasattr(parameters, "set_bool"):  # Odoo 20
    parameters.set_bool("auth_signup.reset_password", True)
else:
    parameters.set_param("auth_signup.reset_password", "True")
env.cr.commit()  # noqa: F821
