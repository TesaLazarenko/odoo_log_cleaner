//! Text that must stay.

use super::{assert_redacted, assert_unchanged};

#[test]
fn pairs_of_names_are_not_secrets() {
    assert_unchanged(&[
        "search_read([], ['login', 'active'])",
        "search_read([], ['login', 'partner_share'])",
        "fields ['password', 'write_date'] of res.users",
        "order [('login', 'asc'), ('phone', 'DESC')]",
        "[('api_key', 'API Key'), ('basic', 'Basic Auth')]",
    ]);
    assert_redacted(&[
        (
            "[['a', 'b'], ['login', 'bob'], ['password', 'x1']]",
            "[['a', 'b'], ['login', '[LOGIN]'], ['password', '[PASSWORD]']]",
        ),
        (
            "('password', Markup('S3cretQw'))",
            "('password', Markup('[PASSWORD]'))",
        ),
    ]);
}

#[test]
fn sums_and_counts_are_not_secrets() {
    assert_unchanged(&[
        "{'price_vat': 208.33333333333334, 'amount_vat': 1250.0000001}",
        "{'vat': 262.49999999999994} then 262.49999999999994",
        "{'vat': -1250.00, 'price_vat': '1,250.00', 'total_vat': '1.250,00 EUR'}",
        "total vat: 1234.5678",
        "Field account.tax.vat: 20.000000",
        "{'vat': 6.123233995736766e-17, 'amount_vat': 1250000}",
        "{'tokens': 1234567, 'model': 'gpt-4.1'}",
        "{'num_tokens': 152340, 'used_tokens': '128k'}",
        "Tokens: 152340 used",
        "x-ratelimit-remaining-tokens: 1499900",
        "Imported cards: 250",
        "{'cards': 250, 'passwords': 12, 'pins': 3, 'is_pinned': True}",
    ]);
    assert_redacted(&[
        ("{'vat': '06.05.1990'}", "{'vat': '[IDENTITY]'}"),
        ("{'pins': ['4821']}", "{'pins': ['[PASSWORD]']}"),
        ("{'cards': ['4111111111111111']}", "{'cards': ['[CARD]']}"),
    ]);
}

#[test]
fn ordinary_words_near_new_names_stay() {
    assert_unchanged(&[
        "module pos_pin: creating or updating database tables",
        "Field hr.employee.pin: unknown comodel_name",
        "{'credentials': 'same-origin'} Sec-Fetch-Site: same-origin",
        "GET /sk-sk/shop/category/nabytok-kancelarske-stolicky-15 HTTP/1.1",
        "GET /shop/sk-kablovy-organizer-na-stol-biely-plast-123 HTTP/1.1",
        "image SK-12345-BLACK-LARGE-STEEL-FRAME-WITH-ARMREST",
        "checksum eaa1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ffee1c0ff ok",
        "at hf_transformers_model_loading_utilities_bert_base_uncased/a",
        "npm_package_dependencies_react_router_dom",
    ]);
}

#[test]
fn values_of_a_selection_are_not_secrets() {
    assert_unchanged(&[
        "[['signature', 'Online Signature'], ['payment', 'Online Payment']]",
        "[('token', 'Payment Token'), ('login', 'User Login')]",
        "[('token', 'Invited people only'), ('public', 'Anyone with the link')]",
        "WHERE (\"ir_ui_view\".\"visibility\" IN ('password', 'connected')) SMTPServerDisconnected",
        "[('access_mode', 'in', ('token', 'public'))]",
        "[(\\\"access_mode\\\", \\\"not in\\\", ('token', 'public'))]",
        "ValueError: 'foo' not in ('password', 'connected')",
    ]);
    assert_redacted(&[(
        "[('login', 'bob'), ('token', 'Bearer aBcDeFgHiJkL')]",
        "[('login', '[LOGIN]'), ('token', 'Bearer [TOKEN]')]",
    )]);
}

#[test]
fn harmless_text_stays() {
    assert_unchanged(&[
        "SET \"password\" = \"__tmp\".\"password\"",
        "login = lower(\"res_users\".\"login\")",
        "WHERE login = other.login",
        "WHERE u.login = p.email",
        "\"login\" = p.email",
        "password = self.password",
        "could not login in Edge",
        "Resetting password in Email template",
        "[17.0.1.2>]",
        "module>17.0.1.2",
        "Mozilla/5.0 (X11; Linux x86_64) Chrome/142.0.0.0 Safari/537.36",
        "module base: version 17.0.1.3 loaded in 0.12s, 4021 queries",
        "version 17.0.1.3",
        "SELECT \"res_users\".\"id\", \"res_users\".\"login\", \"res_users\".\"password\" FROM x",
        "  File \"/usr/lib/python3/odoo/http.py\", line 7, in check\n    token = self.get_token()",
        "HTTP service (werkzeug) running on 127.0.0.1:8069",
        "invalid token: expected string",
        "<img src=\"/web/image/logo@2x.png\">",
        "2026-12-22 16:06:57.718901 order 1234567890123456 of 01.02.2026",
        "token=False, password=None, login=''",
        "boundary=\"===============2969124372614800389==\"",
        "<123.456-openerp-private@host.example>",
        "mask 255.255.255.0",
        "WHERE login = other.login",
        "code 'SO', name of the module: 'sale_management'",
    ]);
}

#[test]
fn masks_are_not_secrets() {
    assert_unchanged(&[
        "login:[EMAIL:9c1f03ab72de] from 250.1.2.3",
        "from 100::1:2:3:5",
        "'Authorization': 'Bearer [TOKEN:9c1f03ab72de]', 'signature': '[TOKEN]'",
        "https://[LOGIN:9c1f03ab72de]:[PASSWORD]@api.crm.example",
        "sent for user <[EMAIL:9c1f03ab72de]> to <[EMAIL:9c1f03ab72de]>",
    ]);
}
