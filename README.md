# odoo_log_cleaner

[In English](README.en.md)

Консольна утиліта на Rust для роботи з логами Odoo та їх очищення.

Читає логи Odoo 17–20 (текстові та JSON), показує, що в них є, і замінює паролі, токени, сесії,
картки, контакти та IP на мітки. Оригінал не змінюється.

> Що і чому робимо: [docs/PLAN.md](docs/PLAN.md).

**Як користуватися:** [посібник користувача](docs/USER_GUIDE.md).

## Встановлення

Готова програма працює на будь-якому поширеному Linux, Rust не потрібен. Процесор покаже `uname -m`.

**AMD64** (Intel, AMD; `x86_64`):

```bash
curl -fsSL https://github.com/TesaLazarenko/odoo_log_cleaner/releases/latest/download/olc-linux-amd64.tar.gz | tar -xz && sudo install olc-linux-amd64/olc /usr/local/bin/olc
```

**ARM64** (`aarch64`):

```bash
curl -fsSL https://github.com/TesaLazarenko/odoo_log_cleaner/releases/latest/download/olc-linux-arm64.tar.gz | tar -xz && sudo install olc-linux-arm64/olc /usr/local/bin/olc
```

Перевірити, що все працює:

```bash
olc --version
```

Для оновлення повторіть команду встановлення. Для `olc mount` потрібні ще `/dev/fuse` і пакет `fuse3`.
Усі версії та контрольні суми є на сторінці [Releases](https://github.com/TesaLazarenko/odoo_log_cleaner/releases), українська мова й доповнення
клавішею Tab описані в [посібнику](docs/USER_GUIDE.md#встановлення).

**З коду** (потрібні [rustup](https://rustup.rs) і компілятор C), у папці проєкту:

```bash
cargo install --path .
```

## Використання

```bash
olc inspect odoo.log                           # що за лог і що в ньому відбувається
olc scan odoo.log                              # які секрети є і де, без самих значень
olc clean odoo.log -o clean.log                # створити замаскований файл
olc check clean.log                            # перевірити його перед передачею
olc check clean.log --against odoo.log         # ретельніше: порівняти з оригіналом
```

Без створення файлу, зокрема для живого лога:

```bash
olc stream odoo.log | less                     # маскувати під час читання
olc stream --follow --since 5m odoo.log        # живий лог, ротація враховується
docker logs -f odoo 2>&1 | olc stream          # будь-яке джерело
```

У потоці секрет ховається всюди після того, як програма вперше впізнала його. Щоб сховати й
попередні згадки, для файлу є `--two-pass`. Файл для передачі іншим краще готувати через `clean`.

Великий лог як замаскований файл, без копії на диску. Його відкриває будь-яка програма, одразу з
потрібного місця:

```bash
olc mount odoo.log ./view                      # ./view/odoo.log маскується під час читання
less ./view/odoo.log
olc unmount ./view
```

Потрібні Linux, `/dev/fuse` і пакет `fuse3`; у контейнері цей пристрій дозволяють на хості. Розмір
файлу такий самий, як в оригіналу, живий лог росте разом з ним. Секрет, який видно лише завдяки
іншій згадці, ховає `--two-pass`. Оригінал лишається доступним, тож для передачі іншим потрібен
`clean`.

Лише потрібні записи (`inspect`, `scan`, `clean`, `stream`), фільтри можна поєднувати:

```bash
olc clean odoo.log -o part.log --since "2026-12-22 16:00" --until "2026-12-22 17:00"
olc clean odoo.log -o november.log --since 2026-11-01 --until 2026-11-30 --tz Europe/Kyiv
olc stream --level error --db shop odoo.log    # помилки однієї бази
olc stream --only http,payment --grep "webhook" odoo.log
```

Мітка однакова для однакових значень: `[EMAIL:9c1f03ab72de]`. Щоб дізнатися мітку конкретного
значення, потрібен збережений ключ. Його не можна передавати разом із логом:

```bash
olc clean odoo.log -o clean.log --key-file key
olc label email --key-file key                 # значення вводиться з клавіатури
```

- `--mode redact` лишає тільки тип (`[EMAIL]`), `--mode same-length` зберігає довжину рядків.
- Кілька логів: `olc clean odoo.log odoo.log.1 -o папка`.
- Архіви `.gz` і `.zst` читаються без розпакування: `olc clean odoo.log.2.gz -o clean.log.gz`.
- Префікси `docker compose logs`, `docker logs -t`, `journalctl` і файли Docker `json-file`
  розпізнаються автоматично.
- Власні поля, формати й винятки описуються в `olc.toml`, приклад у
  [плані](docs/PLAN.md#7-налаштування). Обов'язкові значення, наприклад імена клієнтів, –
  `--known-values файл`.
- Типово програма говорить англійською. Українську вмикає `--lang uk` або змінна `OLC_LANG=uk`.
- `olc completions bash` (або `zsh`, `fish`) створює скрипт для доповнення клавішею Tab, встановлення
  описано в [посібнику](docs/USER_GUIDE.md#встановлення).
- `olc <команда> --help` показує приклади.
- Коди завершення: `0` – чисто, `1` – знайдено секрети (`scan`, `check`), `2` – помилка.

**Обмеження:** імен, адрес та інших даних у довільному тексті без назви поля програма не впізнає.
Для них призначені `--known-values` і власні правила.

## Середовище

Потрібен [rustup](https://rustup.rs). Версія Rust (1.100.1) зафіксована в
`rust-toolchain.toml`, rustup підбере її автоматично.

## Тестові логи

Інстанси Odoo 17–20, які генерують логи для розробки, описано в
[test_env/README.md](test_env/README.md). Логи не зберігаються в git, їх створює
`./test_env/lab.sh up`.

## Перевірки

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`cargo fmt` без `--check` форматує код.

## Випуск

1. Змініть `version` у `Cargo.toml`, виконайте `cargo build`, щоб оновився `Cargo.lock`, і закомітьте.
2. Поставте тег із тією самою версією й відправте його: `git tag v1.2.3 && git push origin v1.2.3`.

[GitHub Actions](.github/workflows/release.yml) перевірить код, прогонить тести на AMD64 і ARM64, збере
статичні програми та створить випуск із контрольними сумами. Якщо щось не пройшло, випуску не буде.
Спробувати збірку без випуску можна кнопкою **Run workflow** на вкладці Actions.

Ліцензії бібліотек для архівів збирає `cargo about` за налаштуваннями в `about.toml`.

## Правила коду

| Правило | Значення | Де налаштовано |
|---|---|---|
| Довжина рядка | до 100 символів | `rustfmt.toml` |
| Довжина функції | до 100 рядків | `clippy.toml` |
| Глибина вкладення | до 4 рівнів у функції, до 3 у методі `impl` чи тесті (поріг 5 разом із тілами `fn`, `impl`, `mod`) | `clippy.toml` |
| Когнітивна складність | до 15 | `clippy.toml` |
| Аргументи функції | до 5 | `clippy.toml` |
| Імена | `snake_case`, `CamelCase`, `UPPER_SNAKE_CASE`, лише ASCII, без однолітерних (крім `i`, `j`, `x`, `y`, `z`, `w`, `n`) | `Cargo.toml` |
| Лапки | `"рядок"`, `'c'` для символу, без зайвих `r#""#` | `Cargo.toml` |
| Помилки | без `unwrap`, `expect`, `panic!` поза тестами | `Cargo.toml` |
| `unsafe` | заборонено | `Cargo.toml` |

Виняток із правила потребує пояснення: `#[expect(clippy::..., reason = "...")]`.

## Ліцензія

Copyright 2026 Taras Shabaranskyi

Програму поширено за ліцензією [Apache License 2.0](LICENSE). Її можна вільно використовувати, змінювати
й поширювати, зокрема в комерційних продуктах, якщо зберегти текст ліцензії та файл [NOTICE](NOTICE) і
позначити змінені файли.

Зміни, надіслані до цього репозиторію, приймаються за тією самою ліцензією.
