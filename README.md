# odoo_log_cleaner

Консольна утиліта на Rust для роботи з логами Odoo та їх очищення.

> Статус: підготовлено середовище, логіку ще не реалізовано.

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
