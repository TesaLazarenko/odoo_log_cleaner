# odoo_log_cleaner

[Українською](README.md)

`olc` is a command line tool to view and clean Odoo logs.

It reads logs of Odoo 17–20 (text and JSON), shows what is in them, and replaces passwords, tokens,
sessions, cards and contacts with labels, and IP addresses with made-up ones. The original does not change.

**How to use it:** [user guide](docs/USER_GUIDE.en.md).

## Installation

The prebuilt program works on any common Linux and does not need Rust. The command chooses the version for
your processor, AMD64 (Intel, AMD) or ARM64:

```bash
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
url=https://github.com/TesaLazarenko/odoo_log_cleaner/releases/latest/download
curl -fsSL $url/olc-linux-$arch.tar.gz | tar -xz &&
  sudo install olc-linux-$arch/olc /usr/local/bin/olc
```

Check that it works:

```bash
olc --version
```

To update, run the install command again. All versions and checksums are on the
[Releases](https://github.com/TesaLazarenko/odoo_log_cleaner/releases) page, completion with Tab is
described in the [guide](docs/USER_GUIDE.en.md#installation).

**From source** (you need [rustup](https://rustup.rs) and a C compiler), in the project folder:

```bash
cargo install --path .
```

## Usage

```bash
olc inspect odoo.log                           # errors, endpoints, time of requests, restarts
olc inspect odoo.log --details --per day       # more details, with scheduled jobs and by day
olc inspect odoo.log.1 odoo.log --merge        # one report of several logs
olc inspect odoo.log --accounts                # who logged in and whose password was changed, logins are not masked
olc scan odoo.log                              # which secrets it has and where, without the values
olc clean odoo.log -o clean.log                # create a masked file
olc check clean.log                            # check it before sharing
olc check clean.log --against odoo.log         # more thorough: compare with the original
```

Without creating a file, also for a live log:

```bash
olc stream odoo.log | less                     # mask while reading
olc stream --follow --since 5m odoo.log        # a live log, rotation is followed
docker logs -f odoo 2>&1 | olc stream          # any source
```

In a stream a secret is hidden everywhere after the program has first recognised it. `--two-pass` hides
the earlier places of a file too, also together with `--follow`. To share a log with others, use `clean`.

A very big log can be opened as a masked file, without a copy on the disk:

```bash
olc mount --two-pass odoo.log ./view           # ./view/odoo.log is masked while it is read
less ./view/odoo.log
olc unmount ./view
```

This needs Linux, `/dev/fuse` and the package `fuse3`; for a container this device is allowed on the host.
Values become labels of the same length, such as `[TOKEN:9c1f03ab72de****]`.

A live log grows here too, and the secrets of new records are hidden everywhere, also after rotation. With
`--two-pass` the program reads the whole log first; without it a secret named only in old records may stay
open in other places. By default only the one who made the folder can see it. To let a program of another
user read the masked log, there is `--allow-other`
([more](docs/USER_GUIDE.en.md#give-the-log-to-another-program)).

Only the records you need (`inspect`, `scan`, `clean`, `stream`); filters can be combined:

```bash
olc clean odoo.log -o part.log --since "2026-12-22 16:00" --until "2026-12-22 17:00"
olc clean odoo.log -o november.log --since 2026-11-01 --until 2026-11-30 --tz Europe/Kyiv
olc stream --level error --db shop odoo.log    # errors of one database
olc stream --only http,payment --grep "webhook" odoo.log
```

Without `--tz` the time is in UTC, as in the log itself. For `inspect` it is also the zone of the report; the
[guide](docs/USER_GUIDE.en.md#see-the-statistics) explains its numbers.

Equal values have equal labels: `[EMAIL:9c1f03ab72de]`. To find the label of a value, keep the key. Do not
share it together with the log:

```bash
olc clean odoo.log -o clean.log --key-file key # creates the key if there is none
olc label email --key-file key                 # type the value, Enter, then Ctrl+D
```

- `--mode redact` keeps only the kind (`[EMAIL]`), `--mode padded-label` and `--mode same-length` keep
  the length of lines: the first gives labels, the second similar made-up values.
- Several logs, into an existing folder: `olc clean odoo.log odoo.log.1 -o folder`.
- `.gz` and `.zst` are read without unpacking: `olc clean odoo.log.2.gz -o clean.log.gz`.
- Prefixes of `docker compose logs`, `docker logs -t` and `journalctl`, and Docker `json-file` are
  recognised automatically.
- Your own fields, formats and exceptions are described in `olc.toml`, see the
  [guide](docs/USER_GUIDE.en.md#add-your-own-rules). Values that must be hidden, such as names of
  customers, go to `--known-values file`.
- The program speaks English by default. `--lang uk` or the variable `OLC_LANG=uk` turns on Ukrainian.
- `olc <command> --help` shows examples.
- Exit codes: `0` is success, `1` means secrets are found (`scan`, `check`), `2` is an error.

**Limits:** the program does not recognise names, addresses, company names and phone numbers without `+` in
free text. For them there are `--known-values` and your own rules. `check` uses the same rules, so look
through the file yourself before you share it.

## Development

The version of Rust is fixed in `rust-toolchain.toml`, rustup picks it by itself. The code rules are set in
`clippy.toml`, `rustfmt.toml` and `Cargo.toml`. The [plan](docs/PLAN.md) with the reasons for the decisions
is in Ukrainian.

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Test instances of Odoo 17–20 that write logs are described in [test_env/README.md](test_env/README.md)
(in Ukrainian).

### Translations

The code has only English texts: `tr!("Create a masked file")`. Every other language is one file in
`locales`, for example `locales/uk.po`. To add a language, no code is changed:

1. Create `locales/<code>.po`. The translation of the word `English` is the name of the new language:

   ```po
   msgid "English"
   msgstr "Polski"
   ```

2. Print the missing texts as ready records. Add those that stand after the name of your file, such as
   `# locales/pl.po`, to this file and translate them, in Poedit or in a text editor:

   ```bash
   cargo test --test translations -- --nocapture
   ```

3. Build the program: the language appears in `--lang`, `OLC_LANG` and the help. A text without a translation
   is shown in English. Names in braces, such as `{path}`, stay as they are.

After a change of an English text, change its `msgid` in every file; the tests name the places. The
Ukrainian translation must be complete.

### Release

Change `version` in `Cargo.toml`, run `cargo build` to update `Cargo.lock`, commit, then push a tag with
the same version: `git tag v1.2.3 && git push origin v1.2.3`.
[GitHub Actions](.github/workflows/release.yml) checks the code, runs the tests on AMD64 and ARM64, builds
static programs and creates the release. If a check fails, there is no release. The button
**Run workflow** on the Actions tab makes the same build without a release.

## License

Copyright 2026 Taras Shabaranskyi

The program is distributed under the [Apache License 2.0](LICENSE). You may use, change and distribute it,
in commercial products too, if you keep the text of the license and the file [NOTICE](NOTICE) and mark
the files that you changed.

Contributions to this repository are accepted under the same license.
