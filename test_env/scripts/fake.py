"""Random values shaped like real secrets. Nothing here is a working credential."""

import random
import secrets
import string

ALNUM = string.ascii_letters + string.digits
PEOPLE = [
    ("Olena", "Kovalenko"), ("Andrii", "Shevchuk"), ("Marta", "Lysenko"), ("Ihor", "Bondar"),
    ("Sofie", "Lindqvist"), ("James", "Whitaker"), ("Camille", "Durand"), ("Jonas", "Keller"),
]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
]


def token(length=32, alphabet=ALNUM):
    return "".join(secrets.choice(alphabet) for _ in range(length))


def password():
    return f"{random.choice(['Winter', 'Kyiv', 'Sales', 'Qwerty', 'Admin'])}{token(5)}!{random.randint(10, 9999)}"


def phone():
    return f"+38067{random.randint(1000000, 9999999)}"


def client_ip():
    """Documentation ranges (RFC 5737, RFC 3849) and private networks only."""
    return random.choice([
        f"203.0.113.{random.randint(1, 254)}",
        f"198.51.100.{random.randint(1, 254)}",
        f"10.{random.randint(0, 9)}.{random.randint(0, 254)}.{random.randint(1, 254)}",
        f"2001:db8:{random.randint(1, 9999)}::{random.randint(1, 9999)}",
    ])


def card():
    """A Luhn-valid card number in the public Visa test prefix."""
    digits = [4, 1, 1, 1, 1, 1] + [random.randint(0, 9) for _ in range(9)]
    total = sum(sum(divmod(d * 2, 10)) if i % 2 == 0 else d for i, d in enumerate(digits))
    return "".join(map(str, digits)) + str(-total % 10)


def iban():
    """A German IBAN with a valid checksum and a random account."""
    account = "".join(str(random.randint(0, 9)) for _ in range(18))
    check = 98 - int(account + "131400") % 97
    return f"DE{check:02d}{account}"


def jwt():
    return f"eyJhbGciOiJIUzI1NiJ9.eyJzdWIi{token(40)}.{token(43)}"
