"""Comparacion de dominios: dominio registrable, homoglifos y distancia."""

from __future__ import annotations

from typing import Final

_MULTI_LABEL_SUFFIXES: Final[frozenset[str]] = frozenset(
    {
        "ac.uk",
        "co.in",
        "co.jp",
        "co.nz",
        "co.uk",
        "co.za",
        "com.ar",
        "com.au",
        "com.br",
        "com.co",
        "com.hk",
        "com.mx",
        "com.sg",
        "com.tr",
        "gov.uk",
        "org.uk",
    }
)

_HOMOGLYPHS: Final[dict[str, str]] = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "9": "g",
    # Letras cirilicas y griegas que se parecen a las latinas.
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "у": "y",
    "х": "x",
    "і": "i",
    "ј": "j",
    "ѕ": "s",
    "ԁ": "d",
    "ӏ": "l",
    "ɡ": "g",
    "α": "a",
    "ε": "e",
    "ο": "o",
    "ρ": "p",
}

_MIN_TYPOSQUAT_LENGTH: Final = 6
_MAX_TYPOSQUAT_DISTANCE: Final = 2


def base_domain(value: str) -> str:
    """Dominio registrable aproximado, en minusculas.

    No usa la lista publica de sufijos: conoce unos pocos sufijos de dos
    etiquetas y para el resto toma las dos ultimas.
    """
    text = value.strip().lower().strip("[]<>").rstrip(".")
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    labels = [label for label in text.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def host_of_address(address: str) -> str:
    """Dominio de una direccion de correo, sin el usuario."""
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower().rstrip(".")


def homoglyphs(value: str) -> str:
    """Cambia digitos y letras parecidas por su equivalente latino."""
    text = value.strip().lower().replace("rn", "m").replace("vv", "w")
    return "".join(_HOMOGLYPHS.get(char, char) for char in text)


def levenshtein(left: str, right: str) -> int:
    """Distancia de edicion clasica entre dos cadenas."""
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i]
        for j, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + cost,
                )
            )
        previous = current
    return previous[-1]


def looks_like_typosquat(candidate: str, official: str) -> bool:
    """Distancia de edicion pequena entre dos dominios registrables."""
    if len(official) < _MIN_TYPOSQUAT_LENGTH or len(candidate) < _MIN_TYPOSQUAT_LENGTH:
        return False
    if candidate == official:
        return False
    return levenshtein(candidate, official) <= _MAX_TYPOSQUAT_DISTANCE


def looks_like_homoglyph(candidate: str, official: str) -> bool:
    """El dominio imita al oficial con digitos, cirilicas o punycode."""
    if candidate == official:
        return False
    if candidate.startswith("xn--"):
        return True
    return homoglyphs(candidate) == homoglyphs(official)


def same_domain(left: str, right: str) -> bool:
    """Compara dominios registrables, ignorando subdominios y mayusculas."""
    if not left or not right:
        return False
    return base_domain(left) == base_domain(right)
