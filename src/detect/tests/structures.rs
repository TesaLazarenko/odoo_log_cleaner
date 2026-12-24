//! Lists, dictionaries, calls and objects with secrets inside.

use super::{assert_redacted, assert_unchanged, redacted};

#[test]
fn a_value_inside_a_call_is_hidden() {
    assert_redacted(&[
        (
            "{'password': Markup('hunter2')}",
            "{'password': Markup('[PASSWORD]')}",
        ),
        (
            "{'name': Markup('Olena K'), 'email': 'o@acme.example'}",
            "{'name': Markup('[NAME]'), 'email': '[EMAIL]'}",
        ),
        (
            "{'password': SecretStr(hunter2)}",
            "{'password': [PASSWORD]}",
        ),
    ]);
    assert_unchanged(&["  File \"/a.py\", line 1, in x\n    password = os.environ.get('DB_PASS')"]);
}

#[test]
fn lists_inside_lists_are_read() {
    assert_redacted(&[
        (
            "{'tokens': [Token(access_token=['aB3dE6gH9jK2'], id=1)]}",
            "{'tokens': [Token(access_token=['[TOKEN]'], id=1)]}",
        ),
        (
            "tokens=['aB3dE6gH9jK2', Token(token=['zB3dE6gH9jK9'])]",
            "tokens=['[TOKEN]', Token(token=['[TOKEN]'])]",
        ),
        (
            "{'phone': [\"x 'phone': ['067 123 45 67']\"]}",
            "{'phone': [\"x 'phone': ['[PHONE]']\"]}",
        ),
    ]);
}

#[test]
fn a_password_that_looks_like_a_call_is_hidden() {
    for text in [
        "\"password\": Xk(9)pQ2z7",
        "name='pwd' value=Zq8638491(k)Kx",
        "password=Xk7Lm(\"a\")",
        "password=Zq9014319Kx(\"a\".\"b\" = 1",
    ] {
        let masked = redacted(text);
        for part in ["Xk", "pQ2", "Zq", "Kx", "\"a\""] {
            assert!(!masked.contains(part), "{masked}");
        }
    }
}

#[test]
fn arguments_with_names_are_hidden() {
    let long = "x y ".repeat(80);
    let open =
        format!("credentials=Credentials(login='bob77', password='S3cretQ1', extra='{long}')");
    let hidden = open
        .replace("bob77", "[LOGIN]")
        .replace("S3cretQ1", "[PASSWORD]")
        .replace(&long, "[PASSWORD]");
    assert_redacted(&[
        (
            "credentials=Credentials(login='bob77', password='S3cretQ1')",
            "credentials=Credentials(login='[LOGIN]', password='[PASSWORD]')",
        ),
        (
            "credentials=(login='bob77')",
            "credentials=(login='[LOGIN]')",
        ),
        (
            "tokens = Tokens(value='aB3dE6gH9jK7')",
            "tokens = Tokens([TOKEN])",
        ),
        (
            "password: Secret(value='S3cretQ1') x",
            "password: Secret([PASSWORD]) x",
        ),
        (&open, &hidden),
    ]);
    assert_unchanged(&["Failed auth, credentials=res.users(2,), 'credentials': res.users(5,)"]);
}

#[test]
fn arguments_of_nested_objects_are_hidden() {
    let secrets = ["bob77", "aB3dE6gH9jK7", "S3cretQ1", "Kx9Zq", "retQ1", "x77"];
    for text in [
        "credentials=[Credentials(login='bob77', role='x')]",
        "credentials=(Credentials(login='bob77'), 5)",
        "credentials: OAuth2Token(access_token='aB3dE6gH9jK7', x=1)",
        "credentials=OAuth2Credentials(token='aB3dE6gH9jK7', login='bob77')",
        "password=OAuth2Credentials(token='aB3dE6gH9jK7')",
        "credentials=Credentials(uid=2,password='S3cretQ1')",
        "credentials=Credentials(user=User(login='bob77'))",
        "credentials=Credentials(password=Markup('S3cretQ1'))",
        "credentials=login='bob77'",
        "passwords=[Password(value='S3cretQ1')]",
        "credentials=Credentials(login='bob77', password='ab),Kx9Zq')",
        "credentials=Credentials(login='bob77', password='S3c);retQ1')",
        "credentials=Credentials(login='bob) x77', password='S3cretQ1')",
        "password=Secret(value='ab),Kx9Zq')",
        "?password=S3cretQ1='}",
    ] {
        let json = format!("{{\"message\": {}}}", serde_json::to_string(text).unwrap());
        for text in [text, &json] {
            let found = redacted(text);
            let open = secrets.iter().find(|secret| found.contains(**secret));
            assert_eq!(open, None, "{text} -> {found}");
        }
    }
}

#[test]
fn fields_after_credentials_keep_their_kinds() {
    assert_redacted(&[
        (
            "credentials = login: bob7 password: hunter2",
            "credentials = login: [LOGIN] password: [PASSWORD]",
        ),
        (
            "tokens = access_token: 'ab12cd34'",
            "tokens = access_token: '[TOKEN]'",
        ),
        (
            "Credentials(login='bob7', type='webauthn', data='S3cret') credentials=\
             Credentials(login='bob7', type='webauthn', data='S3cret')",
            "Credentials(login='[LOGIN]', type='webauthn', data='S3cret') credentials=\
             Credentials(login='[LOGIN]', type='[PASSWORD]', data='[PASSWORD]')",
        ),
        (
            "credentials: ('bob@acme.example', 'hunter2')",
            "credentials: ('[EMAIL]', '[PASSWORD]')",
        ),
    ]);
}

#[test]
fn numbers_in_a_list_of_codes_are_hidden() {
    assert_redacted(&[
        ("pins: [4821, 7733]", "pins: [[PASSWORD], [PASSWORD]]"),
        (
            "{'pins': ['a1b2', 4821, 7]}",
            "{'pins': ['[PASSWORD]', [PASSWORD], 7]}",
        ),
        (
            "{'pins': [4821,\n  7733,\n  9911]}",
            "{'pins': [[PASSWORD],\n  [PASSWORD],\n  [PASSWORD]]}",
        ),
        ("pins: [4821, 'a1b2c3']", "pins: [[PASSWORD], '[PASSWORD]']"),
        (
            "pins: [(1, 4821), (2, 7733)]",
            "pins: [(1, [PASSWORD]), (2, [PASSWORD])]",
        ),
        ("passwords: []S3cretQw", "passwords: [PASSWORD]"),
        ("passwords=(4821)aBc", "passwords=[PASSWORD]"),
    ]);
    let list = |code: &str| format!("pins: [{}]", [code; 500].join(", "));
    assert_eq!(redacted(&list("4821")), list("[PASSWORD]"));
    assert_unchanged(&["passwords: 4821", "{'passwords': 12000}", "passwords: []"]);
}

#[test]
fn all_arguments_of_credentials_are_hidden() {
    let token = "aB3dE6gH".repeat(60);
    let long = |token: &str, data: &str| {
        format!("credentials=Credentials(login='x', token='{token}', data='{data}')")
    };
    assert_eq!(
        redacted(&long(&token, "S3cret")),
        long("[TOKEN]", "[PASSWORD]")
    );
    assert_redacted(&[
        (
            "credentials=Credentials(login='bob7', code=48213377, x=abc123xyz)",
            "credentials=Credentials(login='[LOGIN]', code=[PASSWORD], x=[PASSWORD])",
        ),
        (
            "credentials=Credentials(vat='S3cret', email='S3cret', name='S3cret', token='ab1')",
            "credentials=Credentials(vat='[PASSWORD]', email='[PASSWORD]', name='[PASSWORD]', \
             token='[PASSWORD]')",
        ),
        (
            "{'credentials': Credentials(5, 'S3cretQw')}",
            "{'credentials': Credentials([PASSWORD], '[PASSWORD]')}",
        ),
        (
            "credentials=Cred(Login='bob7', data=Markup('S3cret'), active=True)",
            "credentials=Cred(Login='[LOGIN]', data=Markup('[PASSWORD]'), active=True)",
        ),
        (
            "credentials=Cred(Raw('S3cret'), 482133, x='S3cret'), 'x'",
            "credentials=Cred(Raw('[PASSWORD]'), [PASSWORD], x='[PASSWORD]'), 'x'",
        ),
        (
            "credentials=OAuth2(access='S3cret', refresh='S3cret')",
            "credentials=OAuth2(access='[PASSWORD]', refresh='[PASSWORD]')",
        ),
        (
            "credentials=Cred('S3cret', refresh='S3cret",
            "credentials=Cred('[PASSWORD]', refresh='[PASSWORD]",
        ),
        (
            "credentials=Cred(vat=S3cretQw', 5)",
            "credentials=Cred(vat=[PASSWORD]'[PASSWORD]",
        ),
        (
            "'credentials=Cred(vat=[S3cretQw'",
            "'credentials=[PASSWORD]'",
        ),
        (
            "{'credentials': Credentials(login=bob7, x=S3cretQw), 'uid': 5}",
            "{'credentials': [PASSWORD], 'uid': 5}",
        ),
        (
            "tokens=Tokens(accessToken='ab12cd34', refresh='S3cretQw')",
            "tokens=Tokens([TOKEN])",
        ),
    ]);
}

#[test]
fn dictionaries_of_secrets_are_hidden() {
    assert_redacted(&[
        (
            "api_keys = {'stripe': 'S3cretQw', 'count': 12}",
            "api_keys = {'stripe': '[TOKEN]', 'count': 12}",
        ),
        (
            "{'passwords': {'bob': 'S3cretQw', 'eve': ['x1', 4821]}, 'note': 'abc'}",
            "{'passwords': {'bob': '[PASSWORD]', 'eve': ['[PASSWORD]', [PASSWORD]]}, 'note': 'abc'}",
        ),
        (
            "{'passwords': [('bob', 'S3cretQw')]}",
            "{'passwords': [('[PASSWORD]', '[PASSWORD]')]}",
        ),
        (
            "credentials = [{'login': 'bob7'}, 'S3cretQw']",
            "credentials = [{'login': '[LOGIN]'}, '[PASSWORD]']",
        ),
        (
            "passwords = [<Secret 'S3cretQw'>, 'x1']",
            "passwords = [<Secret '[PASSWORD]'>, '[PASSWORD]']",
        ),
        (
            "{'passwords': {'bob': 'S3cretQw",
            "{'passwords': {'bob': '[PASSWORD]",
        ),
    ]);
    assert_unchanged(&[
        "{'password': {'type': 'char', 'string': 'New Password'}}",
        "{'password': {'string': 'New Password', 'help': 'Any text', 'type': 'char'}}",
        "{'tokens': {'input': 1200, 'output': 30}}",
        "fetch(url, {credentials: 'include'})",
    ]);
}

#[test]
fn nested_secrets_are_hidden() {
    assert_redacted(&[
        (
            "{'password': {'new': 'S3cretQw', 'old': 'S3cretEr'}, 'x': 'y'}",
            "{'password': {'new': '[PASSWORD]', 'old': '[PASSWORD]'}, 'x': 'y'}",
        ),
        (
            "{'api_key': {'live': 'S3cretQw', 'test': ['S3cretEr']}}",
            "{'api_key': {'live': '[TOKEN]', 'test': ['[TOKEN]']}}",
        ),
        ("passwords = (S3cretQw)", "passwords = ([PASSWORD])"),
        (
            "passwords = S3cretQw: S3cretEr",
            "passwords = [PASSWORD]: [PASSWORD]",
        ),
        ("password={S3cret!Qw", "password=[PASSWORD]"),
        (
            "tokens = access: S3cretQw, refresh: 'S3cretEr' ok",
            "tokens = access: [TOKEN], refresh: '[TOKEN]' ok",
        ),
        (
            "passwords = 'bob': 'S3cretQw'",
            "passwords = 'bob': '[PASSWORD]'",
        ),
    ]);
    assert_unchanged(&[
        "{'password': {}, 'token': {'expires_in': 3600}}",
        "password={{ user.password }}",
        "tokens = (5, 7)",
        "{'token': {name}}",
    ]);
}
