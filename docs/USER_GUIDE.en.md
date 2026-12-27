# olc user guide

[Українською](USER_GUIDE.md)

`olc` removes passwords, tokens, card numbers, contacts and other sensitive data from logs of
Odoo 17–20. After that you can give a log to a developer, a support team or a contractor. Everything
happens on your computer: the program does not use the network.

- [Installation](#installation)
- [Quick start](#quick-start)
- [Which command to choose](#which-command-to-choose)
- [See the statistics](#see-the-statistics)
- [Clean a log to share it](#clean-a-log-to-share-it)
- [Read a log without creating a file](#read-a-log-without-creating-a-file)
- [Open a big log as a file](#open-a-big-log-as-a-file)
- [Select the records you need](#select-the-records-you-need)
- [What is masked](#what-is-masked)
- [Find a person in a masked log](#find-a-person-in-a-masked-log)
- [Add your own rules](#add-your-own-rules)
- [Use in scripts](#use-in-scripts)
- [If something is wrong](#if-something-is-wrong)

## Installation

**Prebuilt program.** The [Releases](https://github.com/TesaLazarenko/odoo_log_cleaner/releases/latest) page has files for Linux on
AMD64 (Intel, AMD) and ARM64 processors. They work on any common distribution and do not need Rust.
The command itself picks the file for your processor:

```bash
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
url=https://github.com/TesaLazarenko/odoo_log_cleaner/releases/latest/download
curl -fsSL $url/olc-linux-$arch.tar.gz | tar -xz &&
  sudo install olc-linux-$arch/olc /usr/local/bin/olc
```

To update, repeat the same command. The checksums of the archives are in the file `SHA256SUMS` next to
them.

**Build from source.** You need [rustup](https://rustup.rs) and a C compiler (`gcc` or `clang`):

```bash
git clone https://github.com/TesaLazarenko/odoo_log_cleaner && cd odoo_log_cleaner
cargo install --path .
```

After that the command `olc` is available in the terminal. `olc --help` tells which command to use,
and `olc clean --help` shows examples of one command. `-h` gives a short list of options.

**Language.** The program speaks English by default. Choose Ukrainian for one command with
`--lang uk`, or for all of them with the variable `OLC_LANG` (for `zsh` the file is `~/.zshrc`).
Then open a new terminal:

```bash
echo 'export OLC_LANG=uk' >> ~/.bashrc
```

The language changes the help, messages and reports. The result with `--json` is always in English, so
that scripts work the same way. Masks and the log itself do not depend on the language.

**Completion with Tab.** Run the command for your shell once and open a new terminal:

```bash
mkdir -p ~/.local/share/bash-completion/completions &&
  olc completions bash > ~/.local/share/bash-completion/completions/olc
```

```bash
mkdir -p ~/.zfunc && olc completions zsh > ~/.zfunc/_olc
```

```bash
mkdir -p ~/.config/fish/completions &&
  olc completions fish > ~/.config/fish/completions/olc.fish
```

`bash` needs the package `bash-completion`.

For `zsh`, add the line `fpath=(~/.zfunc $fpath)` to `~/.zshrc`. Its place matters:

- with oh-my-zsh, before the line `source $ZSH/oh-my-zsh.sh`;
- without it, before `autoload -Uz compinit && compinit`; if there is no such line, add it too.

If `fpath` comes later, completion does not work and no error is shown. Repeat the command after an
update of the program.

## Quick start

```bash
olc scan odoo.log                      # 1. what the log has
olc clean odoo.log -o clean.log        # 2. create a masked file
olc check clean.log --against odoo.log # 3. check it
```

Then look through `clean.log` yourself, and only then share it. `check` uses the same rules as
`clean`, so it does not notice what the rules do not know: for example, the name of a customer in the
middle of a text.

A line before and after:

```text
… res_users: Login successful for db:odoo17 login:anna.koval@acme.example from 198.51.100.137
… res_users: Login successful for db:odoo17 login:[EMAIL:9139092c8223] from 249.67.79.63
```

`[EMAIL:9139092c8223]` is a label: the kind of the value and its code. Equal values have equal labels.

The original does not change unless you add `--in-place`.

## Which command to choose

| What you need | Command |
|---|---|
| Understand the log: period, errors, requests, logins | `olc inspect odoo.log` |
| Find what is slow and popular, compare days | `olc inspect odoo.log --details --per day` |
| See which secrets the log has and in which lines | `olc scan odoo.log --list` |
| Get a masked file | `olc clean odoo.log -o clean.log` |
| Check the finished file | `olc check clean.log` |
| Read a masked log, also a live one | `olc stream odoo.log` |
| Open a huge log without a copy on the disk | `olc mount --two-pass odoo.log ./view` |
| Give a live log to a program that collects logs | `olc mount --two-pass --allow-other odoo.log ./view` |
| Find out which label stands for a value | `olc label email --key-file key` |
| Try the rules on an example | `olc rules test` |

`inspect` and `scan` change nothing and do not show the secrets themselves. Logins and addresses are shown only
by `inspect --accounts`.

## See the statistics

`olc inspect` shows what the log is, which warnings and errors it has and what loads the server. The log
does not change, and the secrets in the report are masked. The tables of `--accounts` are the exception: they
show logins and addresses.

```bash
olc inspect odoo.log                                  # a short report
olc inspect odoo.log --details                        # a detailed one
olc inspect odoo.log --sort count                     # what is requested most often
olc inspect odoo.log --per day --tz Europe/Kyiv       # requests by day
olc inspect odoo.log.1 odoo.log --merge --per month   # months from several files
olc inspect odoo.log --level warning --top 50         # only warnings and errors
olc inspect odoo.log --accounts                       # who logged in and whose password was changed
```

A part of the report:

```text
Requests: 472
  Response codes: 200 – 304, 303 – 57, 403 – 36, 500 – 33
  time, s               total   share    mean     P50     P95     P99  longest
  SQL                   5.752      7%   0.012   0.007   0.038   0.093    0.139
  Python and other     77.887     93%   0.165   0.033   0.615   2.237    3.564
  together             83.639    100%   0.177   0.041   0.702   2.271    3.593

Endpoints by total time, time in seconds
    #  requests  % time    mean     P95  longest
    1        24     35%   1.229   2.523    3.593  GET /my/orders/{id}
    2        33     19%   0.481   0.740    0.815  POST /web/login
    …       415     46%  other endpoints: 69

Warnings: 90, types: 20
     number  first        last
         12  12-22 16:05  12-22 16:06  website.models.ir_ui_view: Could not find view object …
         78  … other types: 19
```

| In the report | What it means |
|---|---|
| `P50`, `P95`, `P99` | half of the requests, 95% and 99% of them took no longer than this. `P95` needs 20 requests and `P99` needs 100, otherwise there is `–` |
| `SQL` | the time of queries to the database, with the network and waiting for locks |
| `Python and other` | the rest of the request: the code of Odoo, but also waiting for other services and making PDF files |
| `% time` | which part of the whole time the endpoint took. It may be rare but the heaviest |
| `Endpoints that answered with errors` | a table of `--details`: how many answers had the codes 5xx (a failure of the server) and 4xx (no access, no such page and so on) |
| `KeyError in sale/models/a.py (send), raised in odoo/http.py (route)` | the error happened inside Odoo, and the module named first has led to it. Without "raised in" this is the place of the error itself |
| `{id}`, `{name}-{id}`, `{code}` in a name | a variable part of the address: the number of a record, a name with a number, a code |
| `{token}`, `{email}` and similar | a masked value that was in the address |
| `/web/image/…`, `/web/content/…` | an image or an attachment: the model and the field are shown, for example `res.partner/{id}/avatar_128`. `{size}` is the size, `{file}` is the name of the file, `{xmlid}` is the external identifier |
| `#model.method` in a name | a call of a method, as Odoo 19–20 writes it |
| `~` next to a period | the records cover only a part of this period, so do not compare it with others |
| `… without records: 3` | the log has no records for three periods in a row |

| Option | What it does |
|---|---|
| `--per` | adds tables of requests by periods: `hour`, `day`, `week`, `month` |
| `--sort` | the order of endpoints: `total` is the whole time (default), `count` is the number of requests, `p95`, `max` is the longest request |
| `--endpoint` | only the requests of one endpoint; take the name from the table: `'GET /my/orders/{id}'` |
| `--details` | also P50, P99, SQL, the slowest requests, endpoints with errors, server starts, scheduled jobs and the loggers |
| `--accounts` | also the [accounts](#who-logged-in): logins and changes of passwords; logins and addresses are not hidden. Does not go with `--endpoint` |
| `--merge` | one report of all the given files; their order does not matter |
| `--top` | how many lines to show in every table, except the periods and the server events; 10 by default |
| `--tz` | the zone of the whole report; UTC by default |

- The [filters](#select-the-records-you-need) work here too: all numbers are only about the selected records.
- **The time of a record is the end of the request.** A request belongs to the hour or the day of its end.
- **An error in a button or a form has the code 200.** It is in the table of errors, not among the codes,
  so the table of endpoints with errors does not have it either.
- **WebSocket connections** (code 101) are counted separately: their time is that of an open tab.
- With `--log-level=warn` and higher Odoo does not write the lines of requests, so they have no statistics.

**What a log cannot tell:** how long a request waited for a free process, how much time nginx and the
network to the user took, which SQL query is slow without `debug_sql`, and which user made the request.
A request that Odoo stopped by `limit_time_real` has no line of its own. Its address and time are known only
sometimes, see [below](#server-events).

**Before you share the report,** look through it. If your own module puts a name or a short password into the
path of an address, the program may not recognise it.

### Server events

If the log has starts and stops of the server, limits, killed processes or retried transactions, the report has this
table:

```text
Server events
     number  first        last           time, s
          5  12-26 19:20  12-26 19:37    766.731  server starts; time without the server
          1  12-26 19:37  12-26 19:37          –  the server stopped with no later start
          1  12-26 19:36  12-26 19:36          –  the server restarted because of limit_time_real
          1  12-26 19:21  12-26 19:21          –  a worker was killed with its request because of limit_time_real
          6  12-26 19:21  12-26 19:22          –  a cron worker was killed because of limit_time_real_cron
          1  12-26 19:20  12-26 19:20          –  a worker was stopped because of limit_time_cpu
          1  12-26 19:20  12-26 19:20          –  a worker was replaced because of limit_memory_soft
          1  12-26 19:22  12-26 19:22          –  a worker disappeared without a record: probably out of memory
         10  12-26 19:20  12-26 19:37      9.187  loading of the model registry
          2  12-26 19:37  12-26 19:37      0.290  installed or updated modules
          2  12-26 19:21  12-26 19:21      3.389  transactions retried after a conflict; waiting time
```

| Event | What happened and what to do |
|---|---|
| `server starts` | how many times the server began to accept requests. The time is the sum of the breaks known from the log |
| `the server stopped with no later start` | the log ends with a stop: the server is off or writes to another file now |
| `the server restarted because of …` | a server without `workers` went over a limit. For `limit_memory_soft` look for what takes the memory, for `limit_time_real` for a long request, for `limit_time_real_cron` for a long job. If `limit_time_real_cron` is not set, `limit_time_real` applies to jobs, but the name in the line is the same |
| `a worker was killed with its request …` | a request ran longer than `limit_time_real`, and the user got an error |
| `a cron worker was killed …` | a process of scheduled jobs went over `limit_time_real_cron` or, if it is not set, `limit_time_real` |
| `a worker was stopped because of limit_time_cpu` | a request or a scheduled job took too much processor time: this is usually heavy Python code |
| `a worker was replaced because of limit_memory_soft` | the process finished its request and gave way to a new one. A few cases are normal, many mean that the limit is too low or the code takes a lot of memory |
| `a worker disappeared without a record` | the system killed the process, most likely for lack of memory. Check it with `dmesg` or `journalctl -k`; use fewer `workers` or add memory |
| `a worker stopped because of an error` | the process itself failed, for example it lost the connection to the database. See the table of errors |
| `loading of the model registry` | how many times and how long Odoo prepared the database for work. Not only starts do it: also the WebSocket process, the commands `odoo -u` and, without `db_name`, every process |
| `installed or updated modules` | the modules and the whole time of loading them |
| `transactions retried after a conflict` | two requests changed the same records, and one waited to try again. The time is how long they waited in total |
| `requests that failed after all retries` | the conflict did not go away, and the user got an error |

With `--details` there are three more tables about the server:

- **Server starts:** when, how long there was no server and why it had stopped before. "No record" means that the log
  has no stop: the server was killed, crashed or the machine was switched off.
- **Requests over limit_time_real:** the address and the time, if Odoo wrote them. With `workers` only Odoo 20
  does it, without `workers` only Odoo 17–19.
- **Scheduled jobs:** runs, failures, how many did not finish, the total and the longest time.

Note:

- **A killed cron worker does not mean that a job is long:** it could simply be waiting. If `limit_time_real_cron` is
  less than 70 seconds, Odoo kills such processes too. In Odoo 20 they also leave a job in the column "unfinished".
- **There may be fewer events than lines about them in the table of errors:** Odoo repeats the line about the same process.
- **In Odoo 18 a "run" of a job is one pass.** One execution may have several of them in a row.
- **With `--db`, `--pid`, `--level`, `--logger`, `--only` and `--grep`** there are no events of the server and its processes:
  without the other lines they would be wrong. Selection by time (`--since`, `--until`) keeps them.
- **One log is one server.** If several servers write to one file (for example, `docker compose logs` of several Odoo
  services), the program takes them for one, and the reasons of starts are wrong. Save their logs separately.
- **With `--log-level=warn`** only workers killed because of time or stopped by an error and failures of jobs are seen.
  Starts, restarts, retries, `limit_time_cpu` and `limit_memory_soft` are not in the table.

### Who logged in

With `--accounts` the report says who logged in, when and from where, and whose password was changed:

```bash
olc inspect odoo.log --accounts --top 3
```

```text
Accounts: 4. Logins and addresses are not hidden
  successful  by API  failed  wrong code  addresses  first login  last login
           6       1       2           1          1  12-26 20:33  12-26 20:33  anna@acme.example
           2       1       0           0          1  12-26 20:33  12-26 20:33  admin
           2       0       0           1          1  12-26 20:33  12-26 20:33  kate o'neil
           1  … other accounts: 1
  Failed logins with other names: 1. They are not shown: a password may stand there instead of a login
  Attempts blocked after many failures: 3

Last logins
  when                 from
  … earlier: 8
  2026-12-26 20:33:33  127.0.0.1  anna@acme.example
  2026-12-26 20:33:40  127.0.0.1  anna@acme.example
  2026-12-26 20:33:42  127.0.0.1  kate o'neil

Passwords: changed 2, reset emails sent 1
  when                 event
  2026-12-26 20:33:21  changed      anna@acme.example
  2026-12-26 20:33:22  changed      bob@acme.example, changed by: admin
  2026-12-26 20:33:23  reset email  anna@acme.example
```

- **Logins and addresses here are real.** To share the table, make it from a cleaned log:
  `olc clean odoo.log -o clean.log` and then `olc inspect clean.log --accounts`. There will be labels instead
  of logins and made-up addresses instead of the real ones.
- **Failed logins with other names** are only counted. People sometimes type a password into the field of the login, so
  these values are not shown. A person who only made mistakes in the selected time is here too.
- **"By API"** are logins of programs through `authenticate`; they have no address. Calls that already give the ID of
  the user (`uid`) leave no login line. A program that logs in through `/web/session/authenticate` looks like a person.
- **A wrong code** means that the password was right and the second factor was not.

What the log does not tell:

- **Not every change of a password is written.** There is no line if the password was set by the link in an email or
  written straight into the field of the user. The report does not count LDAP passwords either.
- **A reset email** does not mean that the password was changed. In Odoo 17 an invitation of a new user writes the same line.
- **Logging out and the time of work** have no lines. A person can work for days without a new login.
- **A new password by the link in an email** writes two logins at once in Odoo 17–18 and none in Odoo 19–20, until the
  person logs in.
- **An address behind a proxy** is that of the proxy itself, unless `proxy_mode` is on in Odoo.
- **A line about a login can be forged.** Odoo writes the typed login into a text log as it is, with line breaks, so
  a visitor without an account can add a whole false line, for example about a login of `admin`. Compare a suspicious
  login with the log of nginx or another proxy. The JSON log of Odoo 20 does not have this weakness.
- **In a cleaned log** a failed login with a name that does not look like an email is among the "other names".
- **With `--log-level=warn`** there are no logins, only blocked attempts.
- **With `--db`** there are no logins by API of Odoo 17–19: the database field of their lines is empty (`None`).

## Clean a log to share it

```bash
olc clean odoo.log -o clean.log
```

This is the most thorough way: the log is read twice. If a token stood once in the field
`access_token`, the program hides it in all other places too.

**Several logs.** Give an existing folder. Equal values get equal labels in all files:

```bash
mkdir cleaned
olc clean odoo.log odoo.log.1 odoo.log.2.gz -o cleaned
```

**Archives.** `.gz` and `.zst` are read without unpacking. To compress the result, give it such a name:

```bash
olc clean odoo.log.2.gz -o clean.log.gz
```

**Replace the original.** It cannot be restored after that:

```bash
olc clean odoo.log.1 --in-place
```

This does not suit a log that Odoo is still writing: if the file changes during the work, the program
refuses to replace it. Rotate the log first.

If `--in-place` is given together with a [selection](#select-the-records-you-need), the other records
disappear from the original forever. So the program asks to confirm this with `--force`.

**What to replace values with** is set by `--mode`:

| Mode | Instead of `anna.koval@acme.example` | When to choose |
|---|---|---|
| `label` (default) | `[EMAIL:9139092c8223]` | you need to see which records are about the same person or token |
| `redact` | `[EMAIL]` | you need the most privacy |
| `padded-label` | `[EMAIL:9139092c8223***]` | the length of lines matters; `mount` shows a log this way |
| `same-length` | `ypgk.epfsm@olsk.ocusslh` | the length matters and the log must look real |

Check a file of the mode `same-length` only with `--against`: made-up values look like real ones, so an
ordinary `check` takes them for secrets.

## Read a log without creating a file

```bash
olc stream odoo.log | less                # a file or an archive
olc stream --follow --since 5m odoo.log   # a live log, beginning with the last 5 minutes
docker logs -f odoo 2>&1 | olc stream     # the output of another program
```

- `--follow` waits for new records and follows rotation, even if there were several of them while the
  output was paused. To stop: Ctrl+C.
- The last record appears after the next one or after 0.2 s of silence.
- A secret is hidden everywhere only after the program has first recognised it. To hide the earlier
  places too, add `--two-pass` for a file. Together with `--follow` the program first learns the whole
  existing log and then goes on learning from new records.
- If `--follow` begins with recent records (`--since 5m`), the secrets of the skipped part are known only
  with `--two-pass`.

To share a log with others, `clean` is better.

## Open a big log as a file

`mount` makes a folder where the log is already masked. Any program can open it, and it takes no space
on the disk:

```bash
olc mount --two-pass odoo.log ./view
less ./view/odoo.log
olc unmount ./view
```

- The folder must be empty. If it does not exist, the program creates it.
- Values are replaced with [labels of the same length](#labels-in-a-mounted-log), so the size of the file
  does not change.
- A live log grows together with the original, and rotation is followed. An unfinished line is not seen
  until it is complete.
- The secrets of new records are hidden everywhere, also in older records and after rotation, even if
  nobody has opened the log yet.
- `--two-pass` reads the whole log first. Without it the file opens at once, but a secret named only in the
  records made before `mount` was started may stay open in other places; the program warns about this.
- `--mode same-length` shows similar made-up values instead of labels.
- You can give several logs: `olc mount odoo.log odoo.log.1 ./view`.

**You need** Linux, the device `/dev/fuse` and the package `fuse3`. Archives do not open this way, use
`stream` for them.

**By default this view is for yourself.** Only the one who made the folder can see it; even root is refused.
The original stays where it is.

### Give the log to another program

A program that collects logs usually runs as another user. In this case add `--allow-other` and give that
program the path to the masked file:

```bash
olc mount --two-pass --allow-other --key-file key odoo.log ./view
```

- **All** users of the computer can then read the masked log, but not change it. The permissions of the
  original do not change, so close it to those who must see only the masked one.
- If `mount` is not started by root, the file `/etc/fuse.conf` must have the line `user_allow_other`. Root
  can add it.
- The program that reads the log must itself check the file from time to time: the file gives no
  notifications of changes (inotify).
- `--key-file` keeps the labels of equal values the same after a restart.
- After a restart `olc` knows only the secrets that are in the present log, and only with `--two-pass`.
- What has been read cannot be taken back. If a secret first appeared without the name of a field and was
  recognised later, the reader may have seen the first place.

The rules do not recognise everything, for example a name in the middle of a text. Look through the log
yourself before you give it to others.

### How many secrets the program remembers

`mount` and `stream` remember the secrets they find, to hide them also where there is no name of a field.
The size of the log does not matter: only different values take memory. The program remembers from half a
million to a million of the latest secrets (up to 250 MB) and forgets those that have not been in the log
for the longest time. Next to the name of a field such a secret is still hidden and is remembered again.

### Labels in a mounted log

A token of 38 characters becomes a label that also has exactly 38 characters, together with the
brackets, the name, the colon and the asterisks:

```text
Zq8Kx2Lm9Vb4Nc7Pw3Rt6Ys1Hd5Jf0Ga8Ue2Io
[TOKEN:7234fb327bc6******************]
```

- `TOKEN` is the kind of the value.
- `7234fb327bc6` is the code of the value. It is not a part of the token, and the token cannot be restored
  from it without the key. Equal values have equal codes, so you can see where else the same token is.
- `*` fills the label up to the length of the original.

The shorter the value, the less fits. The length is in bytes: a Cyrillic letter takes two.

| Value | Label |
|---|---|
| a phone, 13 characters | `[PHONE~b1308]`: only the beginning of the code |
| a phone, 10 characters | `[P~89fb4e]`: a short name |
| a session in a request line, 8 characters | `[S~9c1f]` |
| the IP `8.8.8.8` | `[IP***]`: only the kind |
| the name `Anton` | `*****` |
| a password or a card | always asterisks |

The sign `~` instead of the colon means that only the beginning of the code fits.

Short names: `P` is a phone, `S` a session, `E` an email, `L` a login, `N` a name, `A` an address, `T` a
token, `ID` a document, `C` your own value. Short codes of different values are sometimes equal, so use
`clean` for an exact analysis. The codes begin as in `clean` if you give the same `--key-file`
(except IP: `clean` puts made-up addresses instead of them).

## Select the records you need

The less data you share, the lower the risk. The selection works in `inspect`, `scan`, `clean` and
`stream`.

**A log for a period.** For example, for November in Kyiv time:

```bash
olc clean odoo.log -o november.log --since 2026-11-01 --until 2026-11-30 --tz Europe/Kyiv
```

`november.log` will have only the records of these days, all masked. Both days are included completely.
The original stays whole. The program collects secrets from the whole log: if a token was named in
October and stands without an explanation in November, it is hidden too.

**Other examples:**

```bash
olc clean odoo.log -o part.log --since "2026-12-22 16:00" --until "2026-12-22 17:00"
olc stream --level error --db shop odoo.log
olc stream --only http,payment --grep "webhook" odoo.log
```

| Option | What it keeps |
|---|---|
| `--since`, `--until` | records by time: `"2026-12-22 16:05"`, `16:05` (today), `15m`, `2h`, `3d` ago |
| `--tz` | the zone for `--since`, `--until` and the report of `inspect`: `Europe/Kyiv`, `Europe/Warsaw`; UTC by default |
| `--level` | this level and more serious ones: `debug`, `info`, `warning`, `error`, `critical` |
| `--db` | records of these databases |
| `--logger` | records of these loggers and their parts: `odoo.addons.sale` |
| `--pid` | records of these processes |
| `--only` | records on a topic: `http`, `sql`, `rpc`, `mail`, `payment` |
| `--grep` | records that match a regular expression |

- **Without `--tz` the time is in UTC**, as Odoo writes it. With `--tz` it is local time, and daylight
  saving is taken into account. To avoid typing the zone, add it to [`olc.toml`](#add-your-own-rules).
- **The time in the records stays in UTC.** So November in Kyiv begins in the log at
  `2026-10-31 22:00`.
- Several values are separated by commas. If there are several options, a record must match all of them.
- A record stays whole, together with its traceback.
- A period is also found in a log joined from several ones. For this the program looks at the time of all
  records.
- `--grep` searches the masked text, so it cannot find a password or an email. Search for the words
  nearby or for a label (with the same `--key-file`).

## What is masked

| Kind | What it is | Mask in the mode `label` |
|---|---|---|
| `password` | passwords and their hashes, PIN codes, one-time codes, SMTP authorisation, private keys | `[PASSWORD]` |
| `card` | card numbers | `[CARD]` |
| `token` | API keys, JWT, OAuth, tokens in links, webhooks, cookies, long random strings | `[TOKEN:…]` |
| `session` | session identifiers | `[SESSION:…]` |
| `iban` | bank accounts | `[IBAN:…]` |
| `identity` | documents, tax numbers and birthdays, only in fields with a known name | `[IDENTITY:…]` |
| `email` | email addresses | `[EMAIL:…]` |
| `phone` | phone numbers | `[PHONE:…]` |
| `login` | logins that do not look like an email | `[LOGIN:…]` |
| `name`, `address` | names and addresses, only in fields with a known name and in table rows from PostgreSQL errors | `[NAME:…]`, `[ADDRESS:…]` |
| `ip` | IP addresses, also of a local network; `127.0.0.1` stays | a made-up address |

**The code** after the colon is the same for equal values. It shows that several records are about one
person, but not who it is. Passwords and cards have no code: otherwise one could see that two users
have the same password.

**The program does not recognise:**

- names, addresses, companies and contract numbers in free text;
- fields of your own modules, if their name does not look like `password`, `token`, `secret` and so on;
- tokens without a known name nearby, if they are shorter than 20 characters (32 with `-` or `_`);
- passport and tax numbers without the name of a field nearby;
- phone numbers without the name of a field that are not written with `+`.

For these there are [your own rules](#add-your-own-rules).

## Find a person in a masked log

A customer reports an error, and the log has a label instead of the address. To find out which one, keep
the key while cleaning:

```bash
olc clean odoo.log -o clean.log --key-file key   # creates the file key if there is none
olc label email --key-file key                   # type the address, Enter, then Ctrl+D
grep -F '[EMAIL:9139092c8223]' clean.log         # put the label you got here
```

- Instead of `email` there can be `phone`, `login`, `name`, `address`, `token`, `session`, `iban`,
  `identity`, `ip` or your own kind.
- Capital letters in an email and spaces in a phone number do not change the label.
- With the same key the labels are equal in logs of different days too. Without `--key-file` the key is
  new every time.
- It works only for the mode `label`.

> **Do not share the key together with the log.** With it one can try, for example, all phone numbers and
> find out whose label it is.

## Add your own rules

Create a file `olc.toml` in the folder where you start the program, or give its path with `--config`.
When the program takes the file from the current folder, it says so: `Settings: olc.toml of the current
folder.`

```toml
mode = "label"                       # the default mode
tz = "Europe/Kyiv"                   # zone for --since, --until and inspect
disable = ["ip"]                     # do not mask this kind
allow = ["support@company.example"]  # do not mask these values

[[rule]]                             # a field of your module
kind = "token"
field = "x_partner_secret"

[[rule]]                             # your own format of numbers
kind = "customer"
pattern = 'CUST-\d{8}'
```

- `field` is the full name of the field, capital and small letters are the same.
- `pattern` is a regular expression. If it has brackets, only the text in the first ones is hidden.
- `kind` is a kind from the table above or your own name in small Latin letters (digits and `_` are
  allowed, but not at the beginning). It becomes the mask: `[CUSTOMER:…]`.
- One rule must have either `field` or `pattern`.

**Try the rules on an example** with made-up values:

```bash
echo "{'x_partner_secret': 'abc'} CUST-12345678" | olc rules test
```

```text
{'x_partner_secret': '[TOKEN:4a73a93b0442]'} [CUSTOMER:066d6546b55f]

token: custom/field, from byte 22, length 3
customer: custom/pattern, from byte 28, length 13
```

If the settings file is not in the current folder, the option goes before `test`:
`olc rules --config path/olc.toml test`.

**A list of values that must be hidden**, such as names of customers, is an ordinary text file, one value
per line:

```bash
olc clean odoo.log -o clean.log --known-values names.txt
```

Such values become `[CUSTOM:…]` everywhere, also in the name of the database and of the container at the
beginning of a record. Capital and small Latin letters are the same, but the rest must
match exactly: `John Smith` hides `JOHN SMITH`, but not `Smith, John`, so add the forms you need as
separate lines. The file must be in UTF-8. It has personal data, do not share
it with the log.

## Use in scripts

| Exit code | What it means |
|---|---|
| `0` | success; for `scan` and `check`, no secrets are found |
| `1` | `scan` or `check` found secrets |
| `2` | an error; for `scan` and `check` also when their output is cut off, for example by `head` |

```bash
olc clean odoo.log.1 -o clean.log --force &&
  olc check clean.log --against odoo.log.1 &&
  echo "The file is ready"
```

`inspect`, `scan` and `check` with `--json` print the result for other programs. `scan --list` and
`check --list` show every finding with its line, not only the summary.

`inspect --json` is always whole (accounts only with `--accounts`) and in English: an object for every file, or one for all with `--merge`. The
times of requests are in seconds, and a missing value is `null`. Dates are in UTC; only the start of a period
has the offset of the zone.

| Key | What it has |
|---|---|
| `requests` | the number of requests and their time: `all`, `sql`, `python` |
| `routes` | the endpoints in the order of `--sort`, up to `--top` |
| `slowest` | the slowest requests |
| `failures` | the endpoints that answered with the codes 4xx (`client_errors`) and 5xx (`server_errors`), up to `--top`; `failure_routes` tells how many there are |
| `problems` | the types of errors and of warnings, up to `--top` of each; `error_types` and `warning_types` tell how many there are |
| `by_database` | the databases; `"database": null` stands for the records without one |
| `periods` | the periods with `--per`, otherwise `null`; `is_complete` is `false` where the report has `~` |
| `events` | the server events: the number, the first, the last, the time |
| `starts`, `stops` | up to `--top` last starts with their reasons, and a stop with no later start |
| `over_time_limit` | the requests over `limit_time_real`; `over_time_limit_routes` tells how many addresses there are |
| `jobs` | the scheduled jobs, up to `--top`; `job_names` tells how many there are |
| `accounts` | logins and passwords with `--accounts`, otherwise `null` |

If the records are selected not only by time, `starts`, `stops` and `over_time_limit` are `null`; with `--endpoint` all
the keys about events and jobs are.

## If something is wrong

| What you see | What to do |
|---|---|
| `… already exists; to overwrite it, add --force` | choose another name or add `--force` |
| `--in-place with a selection will delete all other records from the original` | write the result to another file with `-o`; if you do not need the other records, add `--force` |
| `… is the key of the labels`, `… is the settings file` or `… is the list of values` | `-o` has a file that the program itself needs; choose another name |
| `… is not a regular file` | `-o` has a pipe or a device; for them there is `stream` |
| `this is an archive …` or `this is not a text in UTF-8` | the program reads only text, `.gz` and `.zst`; unpack the archive or convert the file first |
| `… must be an existing folder: there are several logs` | create a folder and give it in `-o` |
| `no records of Odoo are found, and only they can be selected` | this is not a log of Odoo or its format is unusual; try `--format text` or `--format json` |
| The selection shows nothing | check the time (without `--tz` it is in UTC) and the name of the database; `olc inspect odoo.log` shows them |
| `… changed during the work, it is not replaced` | Odoo is still writing this log; rotate it first |
| `… is already compressed, its records will not be here` | one of the logs was compressed while `stream --follow` was paused; clean it separately with `clean` |
| `there is no /dev/fuse` | for `mount` in a container this device is allowed on the host; without it there are `stream` and `clean` |
| `fusermount3 is not found` | install the package `fuse3` |
| `an ordinary user is not allowed to use --allow-other` | ask root to add the line `user_allow_other` to `/etc/fuse.conf`, or remove `--allow-other` |
| `Warning: without --two-pass less is hidden…` | the program has not learned the secrets of old records; to hide them too, mount the log again with `--two-pass` |
| `… is still in use` from `unmount` | close the programs that read the log and leave this folder in the terminal |
| `unknown time zone` | write the full name: `Europe/Kyiv`, not `Kyiv` |
| `OLC_LANG=…: unknown language; possible: …` | the variable `OLC_LANG` must be one of the languages named after `possible:` |
| `unknown field` in `olc.toml` | a mistake in the name of a setting; allowed are `mode`, `tz`, `disable`, `allow`, `rule` |
| `cannot read olc.toml` | the file in the current folder is not available; correct its permissions or link, delete it or start the program from another folder |
| `the list of values must be a text in UTF-8` | save the file for `--known-values` in UTF-8 |
| A secret is still open | add a [rule](#add-your-own-rules) for the field or the format and clean the log again |
| Too much is hidden | `olc rules test` names the reason; add the value to `allow` or turn the kind off in `disable` |
