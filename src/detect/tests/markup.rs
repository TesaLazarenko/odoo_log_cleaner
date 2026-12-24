//! XML, HTML and forms.

use super::{assert_redacted, assert_unchanged, redacted};

#[test]
fn passwords_in_xml_are_hidden() {
    assert_redacted(&[
        (
            "<wsse:Password Type=\"http://x/a#PasswordText\">hunter2</wsse:Password>",
            "<wsse:Password Type=\"http://x/a#PasswordText\">[PASSWORD]</wsse:Password>",
        ),
        (
            "<password type='x'>my long pass</password>",
            "<password type='x'>[PASSWORD]</password>",
        ),
        (
            "<member><name>password</name>\n<value><string>hunter2</string></value></member>",
            "<member><name>password</name>\n<value><string>[PASSWORD]</string></value></member>",
        ),
        (
            "<password><![CDATA[a<b>c]]></password>",
            "<password><![CDATA[[PASSWORD]]]></password>",
        ),
    ]);
    assert_unchanged(&[
        "<password/><value>5</value>",
        "<td>password</td><td>policy</td>",
    ]);
}

#[test]
fn fields_of_forms_are_hidden() {
    assert_redacted(&[
        (
            "[('password', 'hunter2'), ('login', 'olena.k'), ('pin', 4821)]",
            "[('password', '[PASSWORD]'), ('login', '[LOGIN]'), ('pin', [PASSWORD])]",
        ),
        (
            "[[\"password\", \"hunter2\"]]",
            "[[\"password\", \"[PASSWORD]\"]]",
        ),
        (
            "name='password', value='hunter2'",
            "name='password', value='[PASSWORD]'",
        ),
        (
            "{\"key\": \"password\", \"value\": \"hunter2\"}",
            "{\"key\": \"password\", \"value\": \"[PASSWORD]\"}",
        ),
        (
            "<input name=\"password\" type=\"password\" value=\"hunter2\">",
            "<input name=\"password\" type=\"password\" value=\"[PASSWORD]\">",
        ),
    ]);
    for line_break in ["\r\n", "\n", "\\r\\n"] {
        let form = |value: &str| {
            let text = format!("form-data; name=\"password\"||{value}|--b1|");
            text.replace('|', line_break)
        };
        assert_eq!(redacted(&form("hunter 2")), form("[PASSWORD]"));
    }
    assert_unchanged(&[
        "read(['login', 'password', 'name'])",
        "['password', 'login']",
        "INSERT INTO \"res_users\" (\"login\", \"id\") SELECT 1",
        "[('password', 'Password'), ('token', 'Token')]",
    ]);
}

#[test]
fn quoted_text_of_a_tag_is_hidden() {
    assert_redacted(&[
        (
            "<session_id>\"YGWLnrNIVkj1AHhE3t2g\"</session_id>",
            "<session_id>\"[SESSION]\"</session_id>",
        ),
        ("<iban>'Zq7044671Kx'</iban>", "<iban>'[IBAN]'</iban>"),
        (
            "<password>\"a\"b</password>",
            "<password>[PASSWORD]</password>",
        ),
    ]);
}

#[test]
fn other_text_in_a_tag_does_not_open_the_value() {
    assert_redacted(&[
        (
            "<phone>0671234567, 0501234567</phone>",
            "<phone>[PHONE], [PHONE]</phone>",
        ),
        (
            "<phone>0671234567 (mobile)</phone>",
            "<phone>[PHONE] (mobile)</phone>",
        ),
        (
            "<phone>067-123-45-67 ext. 5</phone>",
            "<phone>[PHONE] ext. 5</phone>",
        ),
        (
            "<acc_number>UA12345678901234 (UAH)</acc_number>",
            "<acc_number>[IBAN] (UAH)</acc_number>",
        ),
        (
            "<card_number>4821480000001234 (Visa)</card_number>",
            "<card_number>[CARD] (Visa)</card_number>",
        ),
        (
            "<session_id>aB3dE6gH9jK2lmNoP expired</session_id>",
            "<session_id>[SESSION] expired</session_id>",
        ),
    ]);
}

#[test]
fn elements_with_the_name_of_a_field_are_hidden() {
    assert_redacted(&[
        (
            "<field name=\"password\">hunter2</field>",
            "<field name=\"password\">[PASSWORD]</field>",
        ),
        (
            "<param type='x' name='password' y='z'>my pass</param>",
            "<param type='x' name='password' y='z'>[PASSWORD]</param>",
        ),
        (
            "{\"xml\": \"<field name=\\\"password\\\">my pass<\\/field>\"}",
            "{\"xml\": \"<field name=\\\"password\\\">[PASSWORD]<\\/field>\"}",
        ),
    ]);
    assert_unchanged(&[
        "<field name=\"password\"/><field name=\"x\">abc</field>",
        "<field name=\"password\">\n  <group>abc</group></field>",
        "<label name=\"password\">Password</label>",
    ]);
}

#[test]
fn passwords_in_escaped_xml_are_hidden() {
    assert_redacted(&[
        (
            "&lt;password&gt;my pass&lt;/password&gt;",
            "&lt;password&gt;[PASSWORD]&lt;/password&gt;",
        ),
        (
            "&lt;ns:password type=&quot;x&quot;&gt;my pass&lt;/ns:password&gt;",
            "&lt;ns:password type=&quot;x&quot;&gt;[PASSWORD]&lt;/ns:password&gt;",
        ),
        (
            "<password>my pass<\\/password>",
            "<password>[PASSWORD]<\\/password>",
        ),
        (
            "<password>a&lt;b c</password>",
            "<password>[PASSWORD]</password>",
        ),
    ]);
    assert_unchanged(&["&lt;password/&gt;&lt;x&gt;abc&lt;/x&gt;"]);
}

#[test]
fn escaped_xml_is_read_like_plain_one() {
    assert_redacted(&[
        (
            "&lt;field name=\"password\"&gt;S3cret Qw&lt;/field&gt;",
            "&lt;field name=\"password\"&gt;[PASSWORD]&lt;/field&gt;",
        ),
        (
            "&lt;field name=&#34;password&#34;&gt;S3cret Qw&lt;/field&gt;",
            "&lt;field name=&#34;password&#34;&gt;[PASSWORD]&lt;/field&gt;",
        ),
        (
            "&lt;password&gt;&lt;![CDATA[S3cret Qw]]&gt;&lt;/password&gt;",
            "&lt;password&gt;&lt;![CDATA[[PASSWORD]]]&gt;&lt;/password&gt;",
        ),
        (
            "&lt;password = S3cretQw&gt; x",
            "&lt;password = [PASSWORD] x",
        ),
        (
            "a &lt;token = 'S3cretQw' and b &gt; 5",
            "a &lt;token = '[TOKEN]' and b &gt; 5",
        ),
        (
            "<item\tkey=\"password\">S3cret Qw</item>",
            "<item\tkey=\"password\">[PASSWORD]</item>",
        ),
    ]);
}
