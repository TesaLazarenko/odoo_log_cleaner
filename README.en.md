# odoo_log_cleaner

[Українською](README.md)

A command line tool in Rust to work with logs of Odoo and to clean them.

It reads logs of Odoo 17–20 (text and JSON), shows what they have, and replaces passwords, tokens,
sessions, cards, contacts and IP addresses with labels. The original does not change.

**How to use it:** [user guide](docs/USER_GUIDE.en.md). The [plan](docs/PLAN.md) with the reasons for
the decisions is in Ukrainian.

## Installation

The ready program works on any common Linux and does not need Rust. `uname -m` shows your processor.

**AMD64** (Intel, AMD; `x86_64`):

```bash
curl -fsSL https://github.com/TesaLazarenko/odoo_log_cleaner/releases/latest/download/olc-linux-amd64.tar.gz | tar -xz && sudo install olc-linux-amd64/olc /usr/local/bin/olc
```

**ARM64** (`aarch64`):

```bash
curl -fsSL https://github.com/TesaLazarenko/odoo_log_cleaner/releases/latest/download/olc-linux-arm64.tar.gz | tar -xz && sudo install olc-linux-arm64/olc /usr/local/bin/olc
```

Check that it works:

```bash
olc --version
```

To update, repeat the command of the installation. `olc mount` also needs `/dev/fuse` and the package
`fuse3`. All versions and checksums are on the page [Releases](https://github.com/TesaLazarenko/odoo_log_cleaner/releases), completion with
Tab is described in the [guide](docs/USER_GUIDE.en.md#installation).

**From source** (you need [rustup](https://rustup.rs) and a C compiler), in the folder of the project:

```bash
cargo install --path .
```

## Usage

```bash
olc inspect odoo.log                           # what the log is and what happens in it
olc scan odoo.log                              # which secrets it has and where, without the values
olc clean odoo.log -o clean.log                # create a masked file
olc check clean.log --against odoo.log         # check it before sharing
```

Without creating a file, also for a live log:

```bash
olc stream odoo.log | less                     # mask while reading
olc stream --follow --since 5m odoo.log        # a live log, rotation is followed
docker logs -f odoo 2>&1 | olc stream          # any source
```

In a stream a secret is hidden everywhere after the program has first recognised it. `--two-pass` hides
the earlier places of a file too. To share a log with others, use `clean`.

A big log as a masked file, without a copy on the disk:

```bash
olc mount --two-pass odoo.log ./view           # ./view/odoo.log is masked while it is read
less ./view/odoo.log
olc unmount ./view
```

This needs Linux, `/dev/fuse` and the package `fuse3`. Values become similar made-up ones of the same
length. The original stays available, so this view is only for yourself.

Only the records you need (`inspect`, `scan`, `clean`, `stream`):

```bash
olc clean odoo.log -o november.log --since 2026-11-01 --until 2026-11-30 --tz Europe/Kyiv
olc stream --level error --db shop odoo.log
```

- `--mode redact` keeps only the kind (`[EMAIL]`), `--mode same-length` keeps the length of lines.
- `.gz` and `.zst` are read without unpacking.
- Prefixes of `docker compose logs`, `docker logs -t` and `journalctl`, and Docker `json-file` are
  recognised automatically.
- Your own fields, formats and exceptions are described in `olc.toml`; values that must be hidden go to
  `--known-values`.
- `olc completions bash` (or `zsh`, `fish`) makes a script for completion with Tab.
- The program speaks English. `--lang uk` or the variable `OLC_LANG=uk` turns on Ukrainian.
- `olc <command> --help` shows examples.
- Exit codes: `0` is clean, `1` means secrets are found (`scan`, `check`), `2` is an error.

**Limits:** the program does not recognise names, addresses and other data in free text without the name
of a field. For them there are `--known-values` and your own rules.

## Development

You need [rustup](https://rustup.rs). The version of Rust is fixed in `rust-toolchain.toml`.

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Test instances of Odoo 17–20 that write logs are described in [test_env/README.md](test_env/README.md)
(in Ukrainian).

## Release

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
