"""Datos simulados con la misma estructura que devuelve la API 2.0 del NVD."""


def cm(criteria, vulnerable=True, **rng):
    d = {"vulnerable": vulnerable, "criteria": criteria, "matchCriteriaId": "x"}
    d.update(rng)
    return d


def cve(cid, score, sev, desc, configurations, published="2024-02-09T09:15:08.000"):
    return {"cve": {
        "id": cid, "published": published, "lastModified": "2024-11-20T00:00:00.000", "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": score, "baseSeverity": sev, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
        "configurations": configurations,
        "references": [{"url": f"https://example.org/{cid}"}],
    }}


FORTIOS = [
    cve("CVE-2024-21762", 9.8, "CRITICAL",
        "An out-of-bounds write in Fortinet FortiOS SSL-VPN may allow a remote unauthenticated attacker to execute arbitrary code via specially crafted HTTP requests.",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            cm("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", versionStartIncluding="7.2.0", versionEndExcluding="7.2.7"),
            cm("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", versionStartIncluding="7.4.0", versionEndExcluding="7.4.3"),
            cm("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", versionStartIncluding="6.4.0", versionEndExcluding="6.4.15"),
        ]}]}]),
    cve("CVE-2023-27997", 9.8, "CRITICAL",
        "A heap-based buffer overflow in FortiOS SSL-VPN allows a remote attacker to execute arbitrary code via crafted requests.",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            cm("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", versionStartIncluding="7.2.0", versionEndIncluding="7.2.4"),
        ]}]}], published="2023-06-13T09:15:00.000"),
    cve("CVE-2024-23113", 9.8, "CRITICAL",
        "A use of externally-controlled format string in the FortiOS fgfmd daemon may allow a remote unauthenticated attacker to execute arbitrary code.",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            cm("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", versionStartIncluding="7.2.0", versionEndExcluding="7.2.7"),
            cm("cpe:2.3:o:fortinet:fortios:7.0.0:*:*:*:*:*:*:*"),
        ]}]}]),
    cve("CVE-2024-26010", 6.5, "MEDIUM",
        "A stack-based overflow in FortiOS may allow an attacker to execute code via specially crafted packets.",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            cm("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", versionStartIncluding="7.2.0", versionEndIncluding="7.2.8"),
        ]}]}]),
]

ROUTEROS = [
    cve("CVE-2023-30799", 9.1, "CRITICAL",
        "MikroTik RouterOS stable before 6.49.7 and long-term through 6.48.6 are vulnerable to a privilege escalation issue.",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            cm("cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*", versionEndExcluding="6.49.7"),
        ]}]}]),
    cve("CVE-2024-54772", 5.4, "MEDIUM",
        "An issue in the Winbox service of MikroTik RouterOS allows attackers to perform username enumeration.",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            cm("cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*", versionStartIncluding="6.43", versionEndIncluding="6.49.17"),
        ]}]}]),
]

IOSXE = [
    cve("CVE-2023-20198", 10.0, "CRITICAL",
        "Cisco is aware of active exploitation of a previously unknown vulnerability in the web UI feature of Cisco IOS XE Software.",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            cm("cpe:2.3:o:cisco:ios_xe:17.9.3:*:*:*:*:*:*:*"),
            cm("cpe:2.3:o:cisco:ios_xe:17.9.4:*:*:*:*:*:*:*"),
            cm("cpe:2.3:o:cisco:ios_xe:16.12.4:*:*:*:*:*:*:*"),
        ]}]}]),
]

HIKVISION = [
    cve("CVE-2021-36260", 9.8, "CRITICAL",
        "A command injection vulnerability in the web server of some Hikvision product allows an attacker to launch a command injection attack.",
        [{"operator": "AND", "nodes": [
            {"operator": "OR", "negate": False, "cpeMatch": [
                cm("cpe:2.3:o:hikvision:ds-2cd2x43g0_firmware:*:*:*:*:*:*:*:*", versionEndExcluding="5.5.800")]},
            {"operator": "OR", "negate": False, "cpeMatch": [
                cm("cpe:2.3:h:hikvision:ds-2cd2143g0-i:-:*:*:*:*:*:*:*", vulnerable=False)]},
        ]}]),
]

JUNOS = [
    cve("CVE-2023-36844", 5.3, "MEDIUM",
        "A PHP External Variable Modification vulnerability in J-Web of Juniper Networks Junos OS on EX Series allows modification of PHP environment variables.",
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            cm("cpe:2.3:o:juniper:junos:21.2:r3-s2:*:*:*:*:*:*"),
            cm("cpe:2.3:o:juniper:junos:21.2:r3-s4:*:*:*:*:*:*"),
        ]}]}]),
]

BY_PRODUCT = {
    "fortinet:fortios": FORTIOS, "mikrotik:routeros": ROUTEROS, "cisco:ios_xe": IOSXE,
    "hikvision:ds-2cd2x43g0_firmware": HIKVISION, "juniper:junos": JUNOS,
}
KEV = {"CVE-2024-21762", "CVE-2023-27997", "CVE-2023-20198", "CVE-2021-36260", "CVE-2023-36844"}


FILLER = [cve(f"CVE-2020-{10000 + i}", 5.0, "MEDIUM", "Otra CVE sin relacion.",
              [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
                  cm(f"cpe:2.3:a:otro:producto{i % 7}:*:*:*:*:*:*:*:*", versionEndExcluding="2.0")]}]}])
          for i in range(20)]
INCREMENTAL = []        # CVEs "publicadas" después de la descarga inicial
FAIL_AFTER = [None]     # simula un corte de la descarga tras N peticiones
CALLS = []


def fake_nvd_get(url, params):
    CALLS.append(dict(params))
    if FAIL_AFTER[0] is not None:
        FAIL_AFTER[0] -= 1
        if FAIL_AFTER[0] < 0:
            FAIL_AFTER[0] = None
            raise RuntimeError("corte de red simulado")
    if "cveId" in params:
        items = [c for lst in BY_PRODUCT.values() for c in lst] + FILLER + INCREMENTAL
        items = [c for c in items if c["cve"]["id"] == params["cveId"]][-1:]
    elif "virtualMatchString" in params:
        key = ":".join(params["virtualMatchString"].split(":")[3:5])
        items = BY_PRODUCT.get(key, []) + [c for c in INCREMENTAL
                                           if key in str(c["cve"]["configurations"])]
    elif "lastModStartDate" in params:
        items = list(INCREMENTAL)
    else:
        items = [c for lst in BY_PRODUCT.values() for c in lst] + FILLER
    start, n = params.get("startIndex", 0), params.get("resultsPerPage", 2000)
    return {"totalResults": len(items), "vulnerabilities": items[start:start + n]}


def fake_sync_kev():
    from app.db import get_db
    db = get_db()
    db.execute("DELETE FROM kev")
    for c in KEV:
        db.execute("INSERT INTO kev VALUES(?,?,?,?,?)", (c, "2024-02-09", "2024-02-16", "Known", "x"))
    db.commit()
    return len(KEV)
