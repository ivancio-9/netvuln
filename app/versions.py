"""Comparación tolerante de versiones de firmware.

Los fabricantes usan formatos muy distintos: 7.2.5, 16.12.04, 15.2(4)M3, 21.2R3-S2,
V5.0.2 build 220110, 6.49.10... Se trocean en números y palabras y se comparan pieza a pieza.
"""
import re

_TOKEN = re.compile(r"\d+|[a-z]+")
_PRERELEASE = {"alpha": -4, "a": -4, "beta": -3, "b": -3, "pre": -2, "rc": -2, "dev": -5}
_NOISE = {"v", "ver", "version", "firmware", "fw", "build", "release", "r"}


def tokens(version):
    if version is None:
        return []
    s = str(version).lower().replace("\\", "")
    toks = []
    for t in _TOKEN.findall(s):
        toks.append(int(t) if t.isdigit() else t)
    # Quita prefijos tipo "v", "version", "firmware" al principio
    while toks and isinstance(toks[0], str) and toks[0] in _NOISE:
        toks.pop(0)
    # "build" en medio no aporta: "5.0.2 build 220110" -> 5.0.2.220110
    toks = [t for t in toks if t != "build"]
    return toks


def _cmp_tok(a, b):
    if a == b:
        return 0
    if isinstance(a, int) and isinstance(b, int):
        return -1 if a < b else 1
    if isinstance(a, str) and isinstance(b, str):
        pa, pb = _PRERELEASE.get(a), _PRERELEASE.get(b)
        if pa is not None and pb is not None:
            return -1 if pa < pb else 1
        return -1 if a < b else 1
    # número frente a palabra: el número se considera mayor (1.0.1 > 1.0a)
    return 1 if isinstance(a, int) else -1


def compare(v1, v2):
    """Devuelve -1, 0 o 1."""
    t1, t2 = tokens(v1), tokens(v2)
    for a, b in zip(t1, t2):
        c = _cmp_tok(a, b)
        if c:
            return c
    if len(t1) == len(t2):
        return 0
    longer, sign = (t1, 1) if len(t1) > len(t2) else (t2, -1)
    nxt = longer[min(len(t1), len(t2))]
    # 7.2.0 == 7.2 ; 7.2rc1 < 7.2 ; 7.2.1 > 7.2
    rest = longer[min(len(t1), len(t2)):]
    if all(t == 0 for t in rest):
        return 0
    if isinstance(nxt, str) and nxt in _PRERELEASE:
        return -sign
    return sign


def equal(v1, v2):
    return compare(v1, v2) == 0


def in_range(version, start_incl=None, start_excl=None, end_incl=None, end_excl=None):
    if start_incl and compare(version, start_incl) < 0:
        return False
    if start_excl and compare(version, start_excl) <= 0:
        return False
    if end_incl and compare(version, end_incl) > 0:
        return False
    if end_excl and compare(version, end_excl) >= 0:
        return False
    return True
