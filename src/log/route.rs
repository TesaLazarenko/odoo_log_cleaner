//! Names of endpoints: addresses where the parts that change are replaced with what they are.

use std::borrow::Cow;

/// Addresses of images and attachments, which Odoo writes with the model and the field.
const RECORDS: [&str; 3] = ["/web/image", "/website/image", "/web/content"];
const FILES: [(&str, &str); 2] = [("/web/assets/", "{file}"), ("/report/barcode/", "{value}")];
const HASH_LENGTH: usize = 7;

/// Returns `/my/orders/{id}` for `/my/orders/11?access_token=x`.
pub(super) fn name(target: &str) -> String {
    let (address, call) = target.split_once('#').unwrap_or((target, ""));
    let (path, query) = address.split_once('?').unwrap_or((address, ""));
    let (folder, rest) = split(path, query);
    let mut name = known_parts(folder);
    name.push_str(&rest);
    add_call(&mut name, call);
    name
}

/// Splits a path to a record or a file into its folder and the name of the rest.
fn split<'a>(path: &'a str, query: &str) -> (&'a str, Cow<'static, str>) {
    let is_static = path.split('/').nth(2) == Some("static");
    if let Some((folder, _)) = after(path, "/static/").filter(|_| is_static) {
        return (folder, "{file}".into());
    }
    for folder in RECORDS {
        match after(path, folder) {
            Some((_, "" | "/")) => return (path, of_query(query).into()),
            Some((folder, rest)) if rest.starts_with('/') => return (folder, record(rest).into()),
            _ => {}
        }
    }
    for (folder, file) in FILES {
        if let Some((folder, _)) = after(path, folder) {
            return (folder, file.into());
        }
    }
    (path, "".into())
}

/// Splits the path after the first `folder`.
fn after<'a>(path: &'a str, folder: &str) -> Option<(&'a str, &'a str)> {
    path.split_at_checked(path.find(folder)? + folder.len())
}

/// Names `/res.partner/15/avatar_128/256x256/photo.jpg`: the name of the file may be that of
/// a person.
fn record(rest: &str) -> String {
    let parts: Vec<&str> = rest.split('/').skip(1).collect();
    let (mut name, rest) = match parts.as_slice() {
        [model, id, field, rest @ ..] if is_model(model) && is_number(id) && is_field(field) => {
            (format!("/{model}/{{id}}/{field}"), rest)
        }
        [first, rest @ ..] => (format!("/{}", attachment(first)), rest),
        [] => return String::new(),
    };
    let rest = match rest {
        [size, rest @ ..] if is_size(size) => {
            name.push_str("/{size}");
            rest
        }
        _ => rest,
    };
    if !rest.is_empty() {
        name.push_str("/{file}");
    }
    name
}

fn attachment(part: &str) -> Cow<'_, str> {
    if part.split_once('-').is_some_and(|(id, _)| is_number(id)) {
        return "{id}-{code}".into();
    }
    variable(part).unwrap_or("{xmlid}".into())
}

/// Names `?model=res.partner&id=7&field=avatar_128`.
fn of_query(query: &str) -> String {
    let value = |name: &str| {
        let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
        pairs.find(|pair| pair.0 == name).map(|pair| pair.1)
    };
    match (value("model"), value("field")) {
        (Some(model), Some(field)) if is_model(model) && is_field(field) => {
            format!("?model={model}&field={field}")
        }
        _ => String::new(),
    }
}

fn known_parts(path: &str) -> String {
    let mut name = String::with_capacity(path.len());
    let mut previous = "";
    for (index, part) in path.split('/').enumerate() {
        if index > 0 {
            name.push('/');
        }
        let is_version = index == 2 && ["xmlrpc", "json"].contains(&previous) && is_number(part);
        let variable = if is_version { None } else { variable(part) };
        name.push_str(variable.as_deref().unwrap_or(part));
        previous = part;
    }
    name
}

/// Tells what a part of a path is, if it changes from one record to another.
fn variable(part: &str) -> Option<Cow<'static, str>> {
    if let Some((_, mask)) = part.split_once('[') {
        let is_other = |sign: char| !matches!(sign, 'A'..='Z' | '0'..='9' | '_');
        let kind = mask.split(is_other).next().unwrap_or_default();
        let kind = kind.to_ascii_lowercase();
        return Some(format!("{{{kind}}}").into());
    }
    let is_hash = part.len() >= HASH_LENGTH
        && part.bytes().all(|byte| byte.is_ascii_hexdigit())
        && part.bytes().any(|byte| byte.is_ascii_digit());
    let name = match part.rsplit_once('-') {
        _ if is_number(part) => "{id}",
        _ if is_hash => "{code}",
        Some(("action", id)) if is_number(id) => "action-{id}",
        Some((_, id)) if is_number(id) => "{name}-{id}",
        _ => return None,
    };
    Some(name.into())
}

/// Adds `#model.method` of Odoo 19 and 20, unless the path ends with the same.
fn add_call(name: &mut String, call: &str) {
    let Some((model, method)) = call.rsplit_once('.') else {
        return;
    };
    let is_name = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.');
    if call.bytes().all(is_name) && !name.ends_with(&format!("/{model}/{method}")) {
        name.push('#');
        name.push_str(call);
    }
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_size(text: &str) -> bool {
    text.split_once('x')
        .is_some_and(|(width, height)| is_number(width) && is_number(height))
}

fn is_model(text: &str) -> bool {
    text.split('.').all(is_field)
}

fn is_field(text: &str) -> bool {
    let is_known = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
    text.starts_with(|first: char| first.is_ascii_lowercase() || first == '_')
        && text.bytes().all(is_known)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(names: &[(&str, &str)]) {
        for (target, expected) in names {
            assert_eq!(name(target), *expected, "{target}");
        }
    }

    #[test]
    fn variable_parts_are_named() {
        check(&[
            ("/my/orders/11?a=1", "/my/orders/{id}"),
            (
                "/web/webclient/translations/9c1f03a",
                "/web/webclient/translations/{code}",
            ),
            ("/a/deadbeef", "/a/deadbeef"),
            ("/a/9c1f03", "/a/9c1f03"),
            ("/shop/desk-lamp-42", "/shop/{name}-{id}"),
            ("/shop/desk-lamp", "/shop/desk-lamp"),
            ("/survey/start/[TOKEN]", "/survey/start/{token}"),
            ("/a/7-[EMAIL:9c1f03ab72de].pdf", "/a/{email}"),
            ("/a/[EMAIL~9c1f]/[IP***]", "/a/{email}/{ip}"),
            ("/xmlrpc/2/common", "/xmlrpc/2/common"),
            (
                "/json/2/res.partner/search_read",
                "/json/2/res.partner/search_read",
            ),
            ("/json/3a/2", "/json/3a/{id}"),
        ]);
    }

    #[test]
    fn windows_of_the_web_client_are_named() {
        check(&[
            (
                "/odoo/action-123/45/action-67/8",
                "/odoo/action-{id}/{id}/action-{id}/{id}",
            ),
            ("/odoo/12/action-123/new", "/odoo/{id}/action-{id}/new"),
            ("/odoo/action-base.open_menu", "/odoo/action-base.open_menu"),
            ("/odoo/sales/45", "/odoo/sales/{id}"),
        ]);
    }

    #[test]
    fn images_and_attachments_show_the_model_and_the_field() {
        check(&[
            (
                "/web/image/res.partner/15/avatar_128",
                "/web/image/res.partner/{id}/avatar_128",
            ),
            (
                "/web/image/res.partner/7/avatar_128/Some%20Client?unique=1",
                "/web/image/res.partner/{id}/avatar_128/{file}",
            ),
            (
                "/uk/web/image/website/1/logo/100x50/My/Company",
                "/uk/web/image/website/{id}/logo/{size}/{file}",
            ),
            ("/web/image/1792", "/web/image/{id}"),
            (
                "/web/image/1792-3f2a9b1/256x256/photo.jpg",
                "/web/image/{id}-{code}/{size}/{file}",
            ),
            (
                "/web/image/website.s_banner_default_image",
                "/web/image/{xmlid}",
            ),
            ("/web/content/1792/offer.pdf", "/web/content/{id}/{file}"),
            ("/web/content/[TOKEN]", "/web/content/{token}"),
        ]);
    }

    #[test]
    fn a_file_is_not_taken_for_a_field() {
        check(&[
            (
                "/web/image/res.partner/7/olena.png",
                "/web/image/{xmlid}/{file}",
            ),
            (
                "/web/image/res.partner/7/Olena",
                "/web/image/{xmlid}/{file}",
            ),
            (
                "/web/image/res.partner/olena/logo",
                "/web/image/{xmlid}/{file}",
            ),
        ]);
    }

    #[test]
    fn images_may_be_asked_for_by_parameters() {
        check(&[
            (
                "/web/image?field=avatar_128&id=7&model=res.partner&unique=1",
                "/web/image?model=res.partner&field=avatar_128",
            ),
            ("/web/image?model=res.partner&id=7", "/web/image"),
            ("/web/image?model=res.partner&field=[TOKEN]", "/web/image"),
            ("/web/image?model=res.partner&field=olena.png", "/web/image"),
            ("/web/image/", "/web/image/"),
            ("/web/login?model=res.partner&field=name", "/web/login"),
        ]);
    }

    #[test]
    fn names_of_files_are_hidden() {
        check(&[
            (
                "/web/assets/1/9c1f03a/web.assets_web.min.js",
                "/web/assets/{file}",
            ),
            ("/web/static/src/web/image/a.js", "/web/static/{file}"),
            (
                "/report/barcode/QR/Some%20Client",
                "/report/barcode/{value}",
            ),
        ]);
    }

    #[test]
    fn a_call_is_added_once() {
        check(&[
            (
                "/web/dataset/call_kw/res.users/create#res.users.create",
                "/web/dataset/call_kw/res.users/create",
            ),
            ("/jsonrpc?a=1#res.partner.read", "/jsonrpc#res.partner.read"),
            ("/web/login#[TOKEN].x", "/web/login"),
        ]);
    }
}
