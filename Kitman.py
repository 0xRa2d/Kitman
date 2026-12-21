#!/usr/bin/env python3
"""
Kitman - offline masker for sensitive data.

Hide IPs, hostnames, users, domains, IDs and names before you share text with
anyone outside (an AI tool, a vendor, a support ticket...), then restore them later.

  real  ->  placeholder   (Mask)    : corp.local -> DOM1 , 10.20.30.15 -> A.A.A.A
  placeholder -> real     (Unmask)  : puts the real values back into the reply

Runs 100% locally. All network functions are disabled inside the process.
Optional: Pillow + pytesseract (+ Tesseract installed) for image -> text (OCR).
Optional: cryptography  for saving the mapping table encrypted.
"""

# ---- offline guard: nothing in this process gets to touch the network ----
import socket as _socket


def _no_network(*_a, **_k):
    raise OSError("Network access is disabled inside Kitman (offline tool).")


_REAL_CONNECT = _socket.socket.connect          # used only by the manual "Test the lock" button

for _n in ("connect", "connect_ex", "sendto", "sendmsg"):
    if hasattr(_socket.socket, _n):
        setattr(_socket.socket, _n, _no_network)
for _n in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex",
           "gethostbyaddr", "getnameinfo"):
    setattr(_socket, _n, _no_network)

# --------------------------------------------------------------------------
import base64
import bisect
import contextlib
import copy
import difflib
import hashlib
import ipaddress
import json
import os
import re
import secrets
import sys
from pathlib import Path

try:
    import kitman_bidi as bidi                   # right-to-left display of Arabic lines
except ImportError:
    class bidi:                                  # noqa: N801 - stand-in with the same calls
        show = staticmethod(lambda t, s: s)
        real = staticmethod(lambda t, s: s)
        tag_rtl = staticmethod(lambda t: None)
        resize = staticmethod(lambda size: None)
        wire = staticmethod(lambda t, after_change=None: None)

        @staticmethod
        def selected(t):
            return t.get("sel.first", "sel.last") if t.tag_ranges("sel") else None

        @staticmethod
        def tag_spans(t, text, spans):
            starts, off = [], 0
            for ln in text.split("\n"):
                starts.append(off)
                off += len(ln) + 1
            for sp, ep, tag in spans:
                i = bisect.bisect_right(starts, sp) - 1
                j = bisect.bisect_right(starts, ep) - 1
                t.tag_add(tag, f"{i + 1}.{sp - starts[i]}", f"{j + 1}.{ep - starts[j]}")
try:
    from kitman_lang import _, set_lang, resolve as resolve_lang, current as current_lang
except ImportError:                              # translations missing: English only
    def _(text):
        return text

    def set_lang(lang):
        pass

    def resolve_lang(cfg):
        return "en"

    def current_lang():
        return "en"

APP_VERSION = "1.0.0"
APP_NAME = f"Kitman {APP_VERSION} - Offline Masker"
def app_dir():
    """Folder of the .exe when packaged (PyInstaller), otherwise folder of this script."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


CONFIG_PATH = app_dir() / "kitman_config.json"
_OLD_CONFIG_PATH = app_dir() / "safeprompt_config.json"   # name used by early builds

DEFAULT_CONFIG = {
    "domain_keywords": [],              # any domain / host / word containing these is hidden completely
    "internal_domains": [],              # extra owned domains without the keyword, e.g. other-brand.com
    "internal_cidrs": [],                # public ranges owned by the org, e.g. 203.0.113.0/24
    "keywords": [],                      # project names, systems, etc.
    "identity_terms": [],                # your org name, city, branches... (Arabic or English)
    "ai_check": True,                    # local AI (NER) double-checks the masked text
    "link_names": True,                  # different writings of one person share one placeholder
    "ai_scope": "related",               # related = orgs/places only if they point to your org | all
    "ai_ignore": [],                     # (old name of never_hide - still read)
    "never_hide": [],                    # values you said must never be hidden
    "strict_lock": False,                # .exe on Windows: refuse to run unless the firewall lock is in place
                                         # (needs admin once - turn on for managed / high-security machines)
    "person_names": [],                  # employee names (one per line) - Arabic or English
    "host_names": [],                    # device / server names the rules don't catch on their own
    "user_names": [],                    # usernames / accounts to hide anywhere they appear
    "id_values": [],                     # ID, account or phone numbers to hide anywhere
    "match_name_parts": True,            # also hide first / last name alone
    "detect_names": True,                # auto-detect names (titles, "Name:", "بن", log fields)
    "ip_mode": "subnet",                 # subnet = A.A.A.A, A.A.A.B (same /24 shares prefix) | single = every IP own prefix
    "mask_private_ipv4": True,
    "mask_all_ipv4": False,
    "mask_ipv6": True,
    "mask_mac": True,
    "mask_hosts": True,                   # device / host names in logs (DC01, SW-CORE-01, FW-EDGE-01 ...)
    "mask_emails": True,
    "mask_usernames": True,
    "redact_secrets": True,
    "mask_pii": True,                    # national ID / Iqama, IBAN, phone, card numbers (documents)
    "ocr_lang": "eng+ara",
    "tesseract_cmd": "",
    "sync_scroll": True,                 # left / right panes scroll together
    "live_mask": True,                   # update the safe text while typing / pasting
    "remember_mapping": True,            # share the mapping with the clipboard helper and keep it between
                                         # runs - sealed for this Windows user (DPAPI), never plain text
}

INTERNAL_TLDS = ["home.arpa", "local", "lan", "corp", "internal", "intranet",
                 "intra", "localdomain", "priv", "private"]

PRIVATE_V4 = [ipaddress.ip_network(n) for n in
              ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
               "100.64.0.0/10", "169.254.0.0/16")]
SKIP_V4 = [ipaddress.ip_network(n) for n in
           ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3")]   # placeholders, loopback, masks/multicast
PRIVATE_V6 = [ipaddress.ip_network(n) for n in ("fc00::/7", "fe80::/10")]

_LBL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_FQDN = rf"(?:{_LBL}\.)+[a-z][a-z0-9-]{{0,62}}"
DOMAIN_RE = re.compile(rf"(?<![\w.@-])({_FQDN})(?![\w-])", re.I)
EMAIL_RE = re.compile(rf"(?<![\w.+-])([\w.+-]+)@({_FQDN})(?![\w-])", re.I)
_OCT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV4_RE = re.compile(rf"(?<![\d.])({_OCT}(?:\.{_OCT}){{3}})(/\d{{1,2}})?(?!\.?\d)")
PLACE_V4_RE = re.compile(r"(?<![\w.])([A-Z]{1,3})\.([A-Z]{1,3})\.([A-Z]{1,3})\.([A-Z]{1,4}|\d{1,3}|x|\*)(?!\w)(?!\.\w)")
IPV6_RE = re.compile(r"(?<![\w:.])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(?![\w:])", re.I)
MAC_RE = re.compile(r"(?<![\w:-])((?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})(?![\w:-])", re.I)
CISCO_MAC_RE = re.compile(r"(?<![\w.])([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})(?![\w.])", re.I)

# ---- infrastructure host / device names (DC01, SW-CORE-01, SRV-DB-02, FW-EDGE-01, AP-FLOOR3) ----
# Caught only when (a) a hostname-like word follows a field word (on / workstation / host ...), or
# (b) it has the distinctive dashed-uppercase shape. Protocol / crypto / standards tokens are skipped,
# and a plain word is never touched - sensitivity comes from the shape, not from any number.
HOST_STOPWORDS = {"sha", "sha1", "sha2", "sha3", "sha256", "sha384", "sha512", "aes", "des", "rc4",
                  "md", "md5", "rsa", "dsa", "ecdsa", "hmac", "pbkdf", "crc", "base", "base64",
                  "tls", "ssl", "ssh", "http", "https", "ftp", "smtp", "imap", "pop", "ldap", "kerberos",
                  "tcp", "udp", "icmp", "igmp", "arp", "dns", "dhcp", "ntp", "snmp", "bgp", "ospf",
                  "ipv", "ip", "ipsec", "vlan", "mtu", "gmt", "utc", "windows", "x", "iso", "rfc",
                  "cve", "cwe", "cpe", "cvss", "gb", "mb", "kb", "tb", "ghz", "mhz", "fips", "nist", "pci",
                  # document / reference / error codes - not infrastructure, must not be masked
                  "err", "error", "warn", "warning", "fail", "failure", "code", "ref", "reference",
                  "inv", "invoice", "po", "ord", "order", "ticket", "tkt", "case", "req", "request",
                  "rev", "ver", "build", "bug", "issue", "task", "item", "line", "row", "col", "page",
                  "fig", "figure", "table", "sec", "section", "part", "vol", "chapter", "ch", "step",
                  "phase", "note", "doc", "rpt", "report", "cr", "sr", "inc", "chg", "rma", "sku", "covid",
                  # GRC / governance reference codes - not infrastructure
                  "grc", "ctrl", "pol", "policy", "std", "risk", "audit", "finding", "kpi", "kri",
                  "sla", "ola", "obs", "gap", "cap",
                  # appliance MODEL numbers / network OS names (a model or OS is not a hostname)
                  "pa", "palo", "pan", "panos", "fgt", "fg", "fpr", "ftd", "asa", "srx", "tz", "nsa",
                  "nx", "nxos", "ios", "iosxe", "junos", "fortios", "os", "xe",
                  # firewall actions / alert verdicts / severities - words, not hosts
                  "allow", "deny", "drop", "permit", "accept", "reject", "pass", "benign", "malicious",
                  "suspicious", "true", "false", "high", "low", "medium", "critical", "info",
                  "informational", "unknown"}
# field words that explicitly label the next token a host (so a lowercase name like srvdc01 is caught too)
_HOST_STRONG = {"host", "hostname", "hosts", "computer", "computername", "device", "devicename", "machine",
                "node", "endpoint", "workstation", "workstations", "asset", "dvc", "dvchost", "comp",
                "comphost", "dsthost", "srchost", "desthost", "shost", "dhost", "devname",
                "server", "servers", "src", "dst", "dest", "source", "destination", "peer"}
_HOST_ANCHORS = (r"computer[ _]?name|host[ _]?name|device[ _]?name|"
                 r"dsthost|srchost|desthost|comphost|dvchost|devname|shost|dhost|"
                 r"hostname|hosts|host|computername|computer|devicename|device|machine|node|endpoint|"
                 r"workstations|workstation|asset|dvc|comp|servers|server|src|dst|dest|source|"
                 r"destination|peer|on|to|from")
# trailing guard: allow a sentence-ending dot but block a real FQDN (DC01.corp.local -> domain rule handles it)
_HOST_END = r"(?!\.[A-Za-z0-9])(?![\w-])"
# a RUN of one or more anchor words is captured (group 1) - so "on host X" still anchors on 'host',
# not just 'on'. separator may be space, '=' or ':' (SIEM host=DC02). '%' excluded so Cisco syslog
# codes like %ASA-4-106023 are left alone. group 2 = the candidate host name.
HOST_ANCHOR_RE = re.compile(r"(?i)(?<![\w.$@/%\\-])((?:(?:" + _HOST_ANCHORS +
                            r")(?:[ \t]+|[ \t]*[=:][ \t]*))+)([A-Za-z][A-Za-z0-9-]{2,30})" + _HOST_END)
HOST_PAT_RE = re.compile(r"(?<![\w.$@/%\\-])([A-Z]{2,}(?:-[A-Z0-9]+)+)" + _HOST_END)
# lowercase/mixed dashed host, standalone - needs 2+ dash segments so prose (covid-19, end-to-end) is safe
HOST_PAT_LC_RE = re.compile(r"(?<![\w.$@/%\\-])([A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+){2,})" + _HOST_END)


def _host_strong(anchor_run):
    """True if the anchor run contains any explicit host field word (so a lowercase name is accepted)."""
    run = re.sub(r"[ _]", "", anchor_run.lower())
    return any(s in run for s in _HOST_STRONG)


def _host_ok(masker, w, strong=False):
    """True if w is a plausible infrastructure host name (and not already masked / a known safe token).
    strong = it followed an explicit host field word, so a lowercase name (srvdc01) is accepted too."""
    if masker._is_token(w) or WORD_TOKEN_RE.fullmatch(w):
        return False
    if w.split("-")[0].lower() in HOST_STOPWORDS:
        return False
    letters = [ch for ch in w if ch.isalpha()]
    all_caps = bool(letters) and all(ch.isupper() for ch in letters)
    has_digit = any(ch.isdigit() for ch in w)
    has_dash = "-" in w
    if not has_digit:
        # no digit (FW-A) only when an explicit host field says so - else NON-SENSITIVE / READ-only leak in
        return has_dash and all_caps and strong
    return has_dash or all_caps or strong    # DC01/FW-EDGE-01 anywhere; srvdc01 only after a host field
TOKEN_PREFIXES = ("PERSON", "DOM", "HOST", "USER", "KW", "ORG", "LOC", "ID", "PHONE", "ACCT", "CARD")
WORD_TOKEN_RE = re.compile(r"(?<!\w)(PERSON|DOM|HOST|USER|KW|ORG|LOC|PHONE|ACCT|CARD|ID)(\d+)(?!\w)", re.I)

# DOMAIN\user  (only when DOMAIN is sensitive)
NETBIOS_USER_RE = re.compile(r"(?<![\w\\])([A-Za-z0-9][\w.-]{0,14})\\([A-Za-z0-9][\w.$-]{0,63})(?![\w.$-])")
# Username fields in logs (Windows events, Linux auth, apps)
# "User: ahmed" / "Account Name:  m.saleh"  -> needs ':' or '=' and stays on the same line
USER_FIELD_RE = re.compile(
    r"(?im)(\b(?:Account Name|User ?Name|Username|User|Login|SamAccountName|TargetUserName|"
    r"SubjectUserName|uid)|اسم المستخدم|المستخدم)"
    r"([ \t]*[:=][ \t]*)([\"']?)([A-Za-z0-9][\w.$@-]{1,63})\3")
# Linux auth logs: "Failed password for khalid" / "Invalid user bob"  -> same line only
USER_PHRASE_RE = re.compile(
    r"(?i)(\b(?:for user|for invalid user|Invalid user|Accepted password for|Failed password for|"
    r"Accepted publickey for|session opened for user|session closed for user))"
    r"([ \t]+)([\"']?)([A-Za-z0-9][\w.$@-]{1,63})\3")
# "Failed login for j.doe" / "logon failure for s.ali" / "authentication failure for bob"
# The word after "for" here is often plain English ("login for the portal"), so the value
# also has to look like a username - see _username_like().
USER_LOGIN_RE = re.compile(
    r"(?i)(\b(?:log[io]n|sign[- ]?in|authentication|auth)"
    r"(?:\s+(?:failed|failure|succeeded|success|attempts?|error|denied))?\s+for)"
    r"([ \t]+)([\"']?)([A-Za-z0-9][\w.$@-]{1,63})\3")
_NOT_USERNAMES = {"the", "a", "an", "this", "that", "these", "those", "user", "users", "all", "each", "every",
                  "any", "your", "my", "his", "her", "our", "their", "more", "account", "accounts", "service",
                  "services", "domain", "unknown", "none", "null", "system", "app", "application", "portal",
                  "web", "site", "server", "device", "host", "remote", "local", "network", "vpn", "email", "mail"}


def _username_like(val):
    if val.isdigit():
        return len(val) >= 6                    # employee / student numbers, not "30 minutes"
    if re.search(r"[._@$\d-]", val):
        return True
    return val.islower() and val not in _NOT_USERNAMES


# "jsmith logged in" / "_jsmith accessed network share" / "bob authenticated"
USER_ACTION_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9.$@\\-])([a-z][a-z0-9._-]{2,63})(\s+)"
    r"(?=(?:logged\s+(?:in|on|into)|logs?\s+in|signed\s+in|authenticat|accessed|connected\s+from|"
    r"opened\s+a\s+session)\b)")
# "user 5447006540" / "account 10234" / "uid 1001" / "source_user_entity_id U1234567@corp"
USER_LABEL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"((?:[a-z0-9]+_)*(?:user|uid|usr|sid|account|logon)(?:_[a-z0-9]+)*(?:[ \t]*(?:id|name))?|"
    r"employee[ \t]*id|member[ \t]*id)"
    r"([ \t:=_]+)([\"']?)([A-Za-z0-9][\w.$@-]{2,63})\3")
_DIGIT_RUN = re.compile(r"\d{5,}")                         # a long numeric core, e.g. a user ID
BUILTIN_ACCOUNTS = {"system", "local", "network", "service", "anonymous", "guest", "n/a", "none", "null",
                    "root", "administrator", "admin", "true", "false", "name", "id", "is", "was", "account",
                    "the", "a", "an", "from", "to", "with", "and", "or", "logon", "login", "user", "users",
                    "computer", "device", "host", "machine", "session", "client", "server", "process",
                    "who", "someone", "nobody", "everyone", "they", "it", "he", "she", "successfully", "then",
                    "also", "just", "already", "recently", "today", "yesterday", "remotely", "locally"}

_AR = r"[\u0621-\u064A\u0671-\u06D3]+"
# a capitalised word, incl. hyphenated surnames as ONE token (Al-Ghamdi, Al-Otaibi, Smith-Jones)
_EN = r"[A-Z][a-z']+(?:-[A-Z][a-z']+)*"
_H = r"[^\S\n]"                                           # whitespace but not a newline (names never cross lines)
NAME_PATTERNS = [
    # English titles: Mr. Ahmed Ali / Dr John Smith
    re.compile(rf"(\b(?:Mr|Mrs|Ms|Miss|Dr|Eng|Prof|Sir)\.?{_H}+)({_EN}(?:{_H}+{_EN}){{0,2}})"),
    # Labels: Name: John Smith / Reported by: ...
    re.compile(rf"((?i:\b(?:name|full name|employee|contact|owner|reported by|assigned to|requested by|"
               rf"approved by|from|to|cc|analyst|by)){_H}*:{_H}*)({_EN}(?:{_H}+{_EN}){{1,3}})"),
    # "<action> by  John Smith"  (no colon) - common in logs/notes
    re.compile(rf"((?i:\b(?:reviewed|handled|approved|prepared|escalated|investigated|reported|signed|"
               rf"closed|assigned|owned|created|modified|updated|authored|verified|checked|triaged|"
               rf"submitted|acknowledged|resolved|edited|opened|contacted){_H}+by){_H}+)"
               rf"({_EN}(?:{_H}+{_EN}){{0,2}})"),
    # Arabic titles: الدكتور أحمد الغامدي / للمهندس خالد / م. خالد / المحلل الأمني فهد العتيبي
    re.compile(rf"((?<!\w)(?:أ\.|د\.|م\.|(?:ال|لل|بال|وال|فال|ل|و)?(?:أستاذ|استاذ|دكتور|مهندس|سيد|أخ|اخ|أخت|اخت|"
               rf"طالب|موظف|زميل|محلل|مدير|مشرف|رئيس|ضابط|باحث|مسؤول|قائد|مدقق)ة?){_H}+"
               rf"(?:(?:ال)?(?:أمني|امني|سيبراني|رقمي|تقني|أول|اول|ثاني|مناوب|مختص|رئيسي|عام|مساعد|أقدم|اقدم){_H}+)?)"
               rf"({_AR}(?:{_H}+(?:بن|بنت|ابن|آل){_H}+{_AR})*(?:{_H}+{_AR})?)"),
    # Arabic labels: الاسم: ...
    re.compile(rf"((?<!\w)(?:الاسم|اسم الموظف|اسم الموظفة|المبلغ|مقدم الطلب){_H}*:{_H}*)({_AR}(?:{_H}+{_AR}){{0,3}})"),
    # Arabic lineage: محمد بن سعيد الغامدي / عبدالله بن عبدالعزيز آل سعود
    re.compile(rf"()((?<!\w){_AR}(?:{_H}+(?:بن|بنت|ابن|آل){_H}+{_AR})+(?:{_H}+{_AR})?)"),
]
NAME_STOPWORDS = {"bin", "bint", "ibn", "al", "el", "abu", "abdul", "abd", "بن", "بنت", "ابن", "عبد", "ابو", "أبو", "آل"}
# Arabic common NOUNS that are not person names - skip them even after a role/title ("المدير العام للنظام")
_AR_NONNAME = {"نظام", "شبكة", "جهاز", "مستخدم", "قسم", "ادارة", "إدارة", "فريق", "موقع", "حساب", "خدمة",
               "ملف", "حادثة", "تقرير", "مشروع", "نطاق", "خادم", "سيرفر", "بيانات", "معلومات", "جهة",
               "عام", "كل", "جميع", "احد", "أحد", "شركة", "مؤسسة", "وحدة", "مركز", "برنامج", "تطبيق"}


def _ar_nonname(name):
    """True if the (first word of the) captured Arabic name is really a common noun, not a person."""
    w = name.split()[0] if name.split() else name
    for p in ("لل", "بال", "وال", "فال", "كال", "ال", "و", "ف", "ب", "ك", "ل"):   # strip a leading particle
        if w.startswith(p) and len(w) > len(p) + 1:
            w = w[len(p):]
            break
    return w in _AR_NONNAME


# English words that are not people - skip them after "<action> by" (e.g. "handled by System")
_EN_NONNAME = {"system", "automation", "siem", "soar", "edr", "ndr", "firewall", "server", "script",
               "cron", "scheduler", "admin", "administrator", "root", "unknown", "none", "team",
               "service", "bot", "agent", "tool", "scanner", "sensor", "gateway", "proxy", "device",
               "host", "user", "account", "nobody", "anyone", "someone", "staff", "vendor", "support"}


def _en_nonname(name):
    first = name.split()[0].lower() if name.split() else ""
    return first in _EN_NONNAME


# Document PII - only high-confidence patterns are masked blindly; ambiguous numbers are left alone
# (they can still be hidden by a label below, by the AI, or by right-click).
IBAN_RE = re.compile(r"\b(SA\d{2}(?:[ ]?\d{4}){5})\b")                          # Saudi IBAN: SA + 22 digits
SID_RE = re.compile(r"\b(S-1-5-21(?:-\d+){3,4})\b")                             # Windows AD SID (domain fingerprint)
GUID_RE = re.compile(r"\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b", re.I)
CARD_GROUPED_RE = re.compile(r"\b(\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{3,4})\b")       # card written in 4-groups
SAUDI_PHONE_RE = re.compile(
    r"(?<![\d])((?:\+?966|00966)[ -]?5(?:[ -]?\d){8}|05(?:[ -]?\d){8})(?![\d])")   # tolerate spaces/dashes
# a number only when it sits right after an explicit label -> that is what makes it sensitive, not its shape
LABELED_NUM_RE = re.compile(
    r"(?i)(\b(?:account(?:\s*(?:no|number|#))?|acct(?:\s*no)?|iban|national\s*id|civil\s*id|iqama(?:\s*no)?|"
    r"id\s*(?:no|number)|passport(?:\s*no)?|cr\s*(?:no|number)|crn|membership\s*(?:no|id)|"
    r"ref(?:erence)?\s*(?:no|#))|"
    r"(?:رقم\s*)?الحساب|(?:رقم\s*)?(?:ال)?آيبان|"
    r"(?:رقم\s*)?(?:ال)?هوية(?:\s*(?:ال)?وطنية)?|(?:رقم\s*)?(?:ال)?(?:اقامة|إقامة)|"
    r"(?:رقم\s*)?(?:ال)?جوال|(?:رقم\s*)?(?:ال)?جواز(?:\s*سفر)?|"
    r"السجل\s*التجاري|(?:رقم\s*)?(?:ال)?عضوية|رقم\s*المرجع)"
    r"([ \t]*[:#=.\-]?[ \t]*)((?:[A-Za-z]{2})?\d[\d \-]{3,30}\d)")


def _luhn(num):
    d = [int(c) for c in num if c.isdigit()]
    if not 13 <= len(d) <= 19:
        return False
    s, alt = 0, False
    for x in reversed(d):
        if alt:
            x *= 2
            if x > 9:
                x -= 9
        s += x
        alt = not alt
    return s % 10 == 0


SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(password|passwd|pwd|pass|secret|token|api[_-]?key|apikey|"
               r"client[_-]?secret|access[_-]?key|private[_-]?key)(\s*[:=]\s*)([\"']?)([^\s\"']{3,})\3"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[\w-]{5,}\.eyJ[\w-]{5,}\.[\w-]{5,}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*"),
    re.compile(r"\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b"),     # LM:NT hashes
]
REDACTED = "[REDACTED]"
_rng = secrets.SystemRandom()


_AR_DIAC = re.compile(r"[\u064B-\u0652\u0640]")          # harakat + tatweel
_COMPOUND_RE = re.compile(r"(?<![\w-])[A-Za-z0-9\u0600-\u06FF]+(?:[-_][A-Za-z0-9\u0600-\u06FF]+)+(?![\w-])")


def _ar_norm(s):
    """Normalize Arabic spelling variants: أ/إ/آ->ا, ة->ه, ى->ي, no harakat; lower-case Latin."""
    s = _AR_DIAC.sub("", s or "")
    s = re.sub("[أإآ]", "ا", s).replace("ة", "ه").replace("ى", "ي")
    return re.sub(r"\s+", " ", s).strip().lower()


def _ar_term_re(term):
    """Regex for a term that also matches Arabic spelling variants and attached prefixes (ب ل و ف ك، بال، لل)."""
    t = _AR_DIAC.sub("", term.strip())
    if not re.search(r"[\u0600-\u06FF]", t):
        parts = [re.escape(x) for x in re.split(r"[\s_\-]+", t) if x]
        return r"(?<![A-Za-z0-9])" + r"[\s_\-]*".join(parts) + r"(?![A-Za-z0-9])"
    def cls(ch):
        return {"ا": "[اأإآ]", "أ": "[اأإآ]", "إ": "[اأإآ]", "آ": "[اأإآ]", "ة": "[ةه]", "ه": "[ةه]",
                "ى": "[ىي]", "ي": "[ىي]", " ": r"\s+"}.get(ch, re.escape(ch))
    body = "".join(cls(ch) for ch in t)
    alts = [body]
    if t.startswith("ال"):                                   # e.g. "the X" + li- prefix: the two lams merge
        rest = t[2:]                                          # (three lams become two)
        alts.append(("ل" if rest.startswith("ل") else "لل") + "".join(cls(ch) for ch in rest))
    return r"(?<![\w])(?:[وف]?[بلك]?)(?:" + "|".join(alts) + r")(?![\w])"


def _bnd(s):
    """Match a known sensitive value. A value of 4+ characters is masked ANYWHERE it appears,
    even glued to other letters (security-first: a sensitive word is hidden in full no matter
    what is before or after it). Very short values (<=3 chars) keep word boundaries, otherwise
    they would hide those letters inside ordinary words."""
    if len(s.strip()) >= 4:
        return re.escape(s)
    return r"(?<![^\W_])" + re.escape(s) + r"(?![^\W_])"


# ========================= masking engine =========================
class Masker:
    CATS = ("dom", "host", "user", "person", "kw", "org", "loc", "id", "phone", "acct", "card",
            "ip", "ip6", "mac", "net")
    PREFIX = {"dom": "DOM", "host": "HOST", "user": "USER", "person": "PERSON", "kw": "KW", "org": "ORG",
              "loc": "LOC", "id": "ID", "phone": "PHONE", "acct": "ACCT", "card": "CARD"}

    def __init__(self, config=None):
        self.cfg = dict(DEFAULT_CONFIG)
        self.cfg.update(config or {})
        self.cfg["ip_mode"] = {"random": "single", "scramble": "subnet"}.get(self.cfg["ip_mode"], self.cfg["ip_mode"])
        self.config_errors = []
        self.reset()
        self.compile()

    # ---- state ---------------------------------------------------------
    def reset(self):
        self.fwd = {c: {} for c in self.CATS}   # cat -> {real.lower(): token}
        self.rev = {}                           # token.lower() -> real
        self.nets = {}                          # fake prefix "A.A.B" -> {"real": "10.20.30", "hosts": {"15": "A"}}
        self.counters = {c: 0 for c in self.CATS}
        self.secrets_seen = set()                # removed secret values (for file export)
        self.ai_terms = {}                       # value found by the local AI -> cat (person / org / loc)
        self.session_terms = {}                  # "Hide -> Only this time" -> cat
        self.session_keep = set()                # "Do not hide -> Only this time"
        self.session_nets = []                   # IPs from "Hide -> Only this time"

    @staticmethod
    def _lines(v):
        return [x.strip() for x in v if x and x.strip()]

    def compile(self):
        c = self.cfg
        self.config_errors = []
        self.dkw = sorted({k.lower() for k in self._lines(c["domain_keywords"])}, key=len, reverse=True)
        self.domains = sorted({d.lower().strip(".") for d in self._lines(c["internal_domains"])},
                              key=len, reverse=True)
        self.fixed_terms = {}                    # values from the host / user / ID lists -> cat
        for key, cat in (("host_names", "host"), ("user_names", "user"), ("id_values", "id")):
            for v in self._lines(c.get(key, [])):
                self.fixed_terms[v] = cat
        self.cidrs = []
        for x in self._lines(c["internal_cidrs"]):
            try:
                self.cidrs.append(ipaddress.ip_network(x, strict=False))
            except ValueError:
                self.config_errors.append(f"Invalid CIDR: {x}")
        idt = sorted(set(self._lines(c.get("identity_terms", []))), key=len, reverse=True)
        self.identity_norm = [_ar_norm(t) for t in idt if len(_ar_norm(t)) >= 3]
        self.identity_re = re.compile("|".join(_ar_term_re(t) for t in idt), re.I) if idt else None
        self.never_vals = sorted(set(self._lines(c.get("never_hide", [])) + self._lines(c.get("ai_ignore", []))),
                                 key=len, reverse=True)
        self.ai_ignore = {_ar_norm(x) for x in self.never_vals}
        kws = sorted(set(self._lines(c["keywords"])), key=len, reverse=True)
        self.kw_re = re.compile("|".join(_bnd(k) for k in kws), re.I) if kws else None
        self.dkw_word_re = (re.compile(r"(?<![\w-])([\w-]*(?:" + "|".join(map(re.escape, self.dkw)) +
                                       r")[\w-]*)(?![\w-])", re.I) if self.dkw else None)
        self.dkw_any_re = re.compile("|".join(map(re.escape, self.dkw)), re.I) if self.dkw else None

        names = sorted(set(self._lines(c["person_names"])), key=len, reverse=True)
        full = set(names)
        parts = set()
        if c["match_name_parts"]:
            for n in names:
                toks = re.split(r"\s+", n.strip())
                for pt in toks:
                    if len(pt) >= 3 and pt.lower() not in NAME_STOPWORDS:
                        parts.add(pt)
                if len(toks) >= 3:                        # shorter writings of the same person, kept as units
                    full.add(" ".join(toks[:2]))          # First + middle/initial  (Ibrahim K.)
                    full.add(f"{toks[0]} {toks[-1]}")     # First + last            (Ibrahim Alhasani)
        self.name_full_re = (re.compile("|".join(_bnd(n) for n in sorted(full, key=len, reverse=True)), re.I)
                             if full else None)
        parts -= full
        self.name_part_re = (re.compile("|".join(_bnd(p) for p in sorted(parts, key=len, reverse=True)), re.I)
                             if parts else None)

    @staticmethod
    def _name_words(name):
        return set(re.findall(r"[^\W_]+", name.lower())) - NAME_STOPWORDS

    def _link_person(self, real):
        """Different writings of one person share one placeholder (Ibrahim K. Alhasani = Ibrahim K. = Ibrahim).
        The placeholder restores to the FULLEST form seen."""
        if not self.cfg.get("link_names", True):
            return None
        w = self._name_words(real)
        if not w:
            return None
        containing = []
        for ek, tok in self.fwd["person"].items():
            ew = self._name_words(ek)
            if not ew:
                continue
            if w <= ew or ew <= w:                       # one writing contains the other
                shared = w & ew
                multi = (len(w) >= 2 and w <= ew) or (len(ew) >= 2 and ew <= w)
                if len(shared) >= 2 or multi:
                    containing.append(tok)
        if not containing and len(w) == 1:               # a lone first/last name: link only if unambiguous
            cand = {tok for ek, tok in self.fwd["person"].items() if w <= self._name_words(ek)}
            if len(cand) == 1:
                containing = list(cand)
        toks = set(containing)
        if len(toks) != 1:                               # none, or ambiguous (matches two people) -> don't link
            return None
        tok = toks.pop()
        self.fwd["person"][real.lower()] = tok
        if len(real) > len(self.rev.get(tok.lower(), "")):   # keep the fullest writing for un-masking
            self.rev[tok.lower()] = real
        return tok

    def unify_person_variants(self):
        """Global pass: cluster every person writing the AI (and rules) found, and give each
        cluster ONE placeholder, restoring to the fullest writing. Uses all detections across the
        whole text together, not line by line."""
        if not self.cfg.get("link_names", True):
            return 0
        names = [n for n in self.fwd["person"] if self._name_words(n)]
        wl = {n: self._name_words(n) for n in names}
        parent = {n: n for n in names}

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        for i, a in enumerate(names):
            for b in names[i + 1:]:
                wa, wb = wl[a], wl[b]
                if wa <= wb or wb <= wa:                   # one writing contains the other
                    if len(wa & wb) >= 2 or (len(wa) >= 2 and wa <= wb) or (len(wb) >= 2 and wb <= wa):
                        parent[find(a)] = find(b)
        # lone single-word names join a cluster only when exactly one cluster contains that word
        for n in names:
            if len(wl[n]) == 1:
                hosts = {find(m) for m in names if m != n and wl[n] <= wl[m]}
                if len(hosts) == 1:
                    parent[find(n)] = hosts.pop()
        clusters = {}
        for n in names:
            clusters.setdefault(find(n), []).append(n)
        merged = 0
        for members in clusters.values():
            if len(members) < 2:
                continue
            reals = {m: self.rev.get(self.fwd["person"][m].lower(), m) for m in members}   # original casing
            fullest = max(members, key=lambda m: len(reals[m]))
            tok = self.fwd["person"][fullest]
            for m in members:
                if self.fwd["person"][m] != tok:
                    self.fwd["person"][m] = tok
                    merged += 1
            self.rev[tok.lower()] = reals[fullest]        # restore to the fullest writing, as written
        return merged

    def _token(self, cat, real, make=None):
        key = real if cat == "kw" else real.lower()
        tok = self.fwd[cat].get(key)
        if tok is None and cat == "person":
            tok = self._link_person(real)
        if tok is None:
            if make is None:
                self.counters[cat] += 1
                tok = f"{self.PREFIX[cat]}{self.counters[cat]}"
            else:
                tok = make()
            self.fwd[cat][key] = tok
            self.rev[tok.lower()] = real
        return tok

    def _is_token(self, s):
        return s.lower() in self.rev or s.lower() in self.nets

    def clone(self):
        """Independent copy (used for live preview so typing doesn't pollute the real mapping)."""
        c = Masker.__new__(Masker)
        c.__dict__.update(self.__dict__)
        for k in ("cfg", "fwd", "rev", "nets", "counters", "secrets_seen", "ai_terms", "session_terms",
                  "session_keep", "session_nets"):
            setattr(c, k, copy.deepcopy(getattr(self, k)))
        return c

    def replacement_pairs(self):
        """[(real, fake)] for every value masked so far - longest first (used for PDF export)."""
        pairs = {}
        for cat in ("dom", "host", "user", "person", "kw", "org", "loc", "ip", "ip6", "mac"):
            for tok in self.fwd[cat].values():
                pairs[self.rev[tok.lower()]] = tok
        for fake, info in self.nets.items():
            for real_h, fh in info["hosts"].items():
                pairs[f"{info['real']}.{real_h}"] = f"{fake}.{fh}"
            for edge in ("0", "255"):
                pairs.setdefault(f"{info['real']}.{edge}", f"{fake}.{edge}")
        for sec in self.secrets_seen:
            pairs[sec] = REDACTED
        return sorted(pairs.items(), key=lambda kv: len(kv[0]), reverse=True)

    def is_org_related(self, text):
        """Does this organization / place point to OUR organization? (identity list, keywords, domain keywords)"""
        n = _ar_norm(text)
        if not n:
            return False
        if any(k in n for k in self.dkw):
            return True
        if self.identity_re and self.identity_re.search(text):
            return True
        for t in self.identity_norm:
            if t in n or (len(n) >= 4 and n in t):
                return True
            if difflib.SequenceMatcher(None, n, t).ratio() >= 0.85:
                return True
        return bool(self.kw_re and self.kw_re.search(text))

    def add_ai_entities(self, ents):
        """Store what the local AI found. ents = [(type, text)]  type = PER / ORG / LOC. Returns new count."""
        scope_all = self.cfg.get("ai_scope", "related") == "all"
        new = 0
        for typ, txt in ents:
            txt = txt.strip(" \t.,:;!?\"'()[]{}<>«»،؛")
            if len(txt) < 2 or txt.isdigit() or WORD_TOKEN_RE.fullmatch(txt) or _ar_norm(txt) in self.ai_ignore:
                continue
            if typ == "PER":
                cat = "person"
            elif typ in ("ORG", "LOC") and (scope_all or self.is_org_related(txt)):
                if not scope_all and (
                        (self.identity_re and self.identity_re.search(txt.replace("_", " ").replace("-", " ")))
                        or any(k in txt.lower() for k in self.dkw)):
                    continue                                 # the rules already hide this - stay consistent
                cat = "org" if typ == "ORG" else "loc"
            else:
                continue
            variants = [txt]
            m = re.fullmatch(r"(?:[وف]?[بلك])([\u0621-\u064A]{3,}.*)", txt)   # prefixed form (bi-/li-/ka-) -> also the bare word
            if m and typ != "PER":
                variants.append(m.group(1))
            for v in variants:
                if v not in self.ai_terms and not any(v.lower() == k.lower() for k in self.ai_terms):
                    self.ai_terms[v] = cat
                    new += 1
        return new

    def keep_values(self):
        """Values that must stay visible (never hidden)."""
        return sorted(set(self.never_vals) | self.session_keep, key=len, reverse=True)

    def protected_re(self):
        vals = [v for v in self.keep_values() if v.strip()]
        return re.compile("|".join(_bnd(v) for v in vals), re.I) if vals else None

    def keep_value(self, value, always):
        """'Do not hide' - always (saved in settings) or only this session."""
        n = _ar_norm(value)
        self.ai_terms = {k: v for k, v in self.ai_terms.items() if _ar_norm(k) != n}
        self.session_terms = {k: v for k, v in self.session_terms.items() if _ar_norm(k) != n}
        self.session_nets = [x for x in self.session_nets if str(x.network_address) != value.strip()]
        if always:
            for key in ("person_names", "keywords", "identity_terms", "domain_keywords", "internal_domains",
                        "host_names", "user_names", "id_values"):
                self.cfg[key] = [x for x in self.cfg.get(key, []) if _ar_norm(x) != n]
            if value not in self.cfg.setdefault("never_hide", []):
                self.cfg["never_hide"].append(value)
            self.compile()
        else:
            self.session_keep.add(value)
        self.ai_ignore.add(n)

    def hide_once(self, value, cat):
        """'Hide -> Only this time' (until Clear session / closing the app)."""
        n = _ar_norm(value)
        self.session_keep = {v for v in self.session_keep if _ar_norm(v) != n}
        self.ai_ignore = {x for x in self.ai_ignore if x != n} if value not in self.never_vals else self.ai_ignore
        if cat == "ip":
            try:
                net = ipaddress.ip_network(value.strip(), strict=False)
            except ValueError:
                return
            if net not in self.session_nets:
                self.session_nets.append(net)
            return
        self.session_terms[value] = cat

    def ai_ignore_value(self, value):
        self.keep_value(value, always=True)

    def mapping_rows(self):
        names = {"dom": "Domain", "host": "Host", "user": "User", "person": "Person", "kw": "Keyword",
                 "org": "Organization", "loc": "Place", "id": "ID number", "phone": "Phone",
                 "acct": "Account / IBAN / ID", "card": "Card",
                 "ip": "IPv4", "ip6": "IPv6", "mac": "MAC"}
        rows = []
        for cat in self.CATS:
            if cat == "net":
                for fake, info in self.nets.items():
                    for real_h, fh in info["hosts"].items():
                        rows.append((f"{fake}.{fh}", f"{info['real']}.{real_h}", "IPv4"))
                continue
            for tok in self.fwd[cat].values():
                rows.append((tok, self.rev[tok.lower()], names.get(cat, cat)))
        return rows

    # ---- classification -------------------------------------------------
    def _domain_sensitive(self, fqdn):
        low = fqdn.lower()
        if any(k in low for k in self.dkw):
            return True
        if any(low == d or low.endswith("." + d) for d in self.domains):
            return True
        labels = low.split(".")
        for tld in INTERNAL_TLDS:
            tl = tld.split(".")
            if len(labels) > len(tl) and labels[-len(tl):] == tl:
                return True
        return False

    def _ipv4_internal(self, ip):
        if any(ip in n for n in SKIP_V4):
            return False
        if any(n.version == 4 and ip in n for n in self.cidrs + self.session_nets):
            return True
        if self.cfg["mask_all_ipv4"]:
            return True
        return self.cfg["mask_private_ipv4"] and any(ip in n for n in PRIVATE_V4)

    # ---- IPv4 fakes:  10.20.30.15 -> A.A.A.A ,  10.20.30.22 -> A.A.A.B ,  10.20.31.5 -> A.A.B.A
    @staticmethod
    def _letters(n):
        """1 -> A, 26 -> Z, 27 -> AA ..."""
        out = ""
        while n > 0:
            n, r = divmod(n - 1, 26)
            out = chr(65 + r) + out
        return out

    def _next_prefix(self):
        n = self.counters["net"]
        self.counters["net"] += 1
        return f"{self._letters(n // 676 + 1)}.{chr(65 + (n // 26) % 26)}.{chr(65 + n % 26)}"

    def _fake_ipv4(self, real):
        o = real.split(".")
        if self.cfg["ip_mode"] == "single":          # every IP gets its own prefix, no subnet relation
            return self._token("ip", real, lambda: self._next_prefix() + ".A")
        rp = ".".join(o[:3])
        fake = self.fwd["net"].get(rp)
        if fake is None:
            fake = self._next_prefix()
            self.fwd["net"][rp] = fake
            self.nets[fake] = {"real": rp, "hosts": {}}
        h = o[3]
        if h in ("0", "255"):                          # keep network / broadcast readable: A.A.A.0/24
            return f"{fake}.{h}"
        hosts = self.nets[fake]["hosts"]
        if h not in hosts:
            hosts[h] = self._letters(len(hosts) + 1)
        return f"{fake}.{hosts[h]}"

    def _real_ipv4(self, a, b, c, h):
        full = f"{a}.{b}.{c}.{h}"
        if full.lower() in self.rev:
            return self.rev[full.lower()]
        info = self.nets.get(f"{a}.{b}.{c}")
        if info is None:
            return None
        if h.isdigit() or h in ("x", "*"):
            return f"{info['real']}.{h}"
        for real_h, fh in info["hosts"].items():
            if fh == h:
                return f"{info['real']}.{real_h}"
        return None

    # ---- masking --------------------------------------------------------
    def mask(self, text):
        # t0 = time.perf_counter()  # was timing this on big log files
        st = {k: 0 for k in ("secrets", "emails", "users", "domains", "hosts", "ipv4", "ipv6",
                             "mac", "persons", "keywords", "leaks_fixed", "pii")}
        c = self.cfg
        kept = []
        prot = self.protected_re()
        if prot:                                     # "Do not hide" values are parked and put back at the end
            def _park(m):
                kept.append(m.group(0))
                return f"\ue000{len(kept) - 1}\ue001"
            text = prot.sub(_park, text)

        # 1. secrets (irreversible)
        if c["redact_secrets"]:
            def _sec(m):
                st["secrets"] += 1
                if m.re.groups >= 4:
                    self.secrets_seen.add(m.group(4))
                    return f"{m.group(1)}{m.group(2)}{REDACTED}"
                self.secrets_seen.add(m.group(0))
                return REDACTED
            for pat in SECRET_PATTERNS:
                text = pat.sub(_sec, text)

        # 1b. document PII: only high-confidence patterns (IBAN, Saudi phone, grouped card, labelled numbers).
        # Bare / random numbers are not touched - sensitivity comes from a clear pattern or an explicit label.
        if c.get("mask_pii", True):
            def _pii(cat):
                def f(m):
                    st["pii"] = st.get("pii", 0) + 1
                    return self._token(cat, m.group(1))     # keep original formatting -> exact round-trip
                return f
            text = IBAN_RE.sub(_pii("acct"), text)

            def _card(m):
                if not _luhn(m.group(1)):
                    return m.group(0)                        # fails checksum -> not a card, leave it
                st["pii"] = st.get("pii", 0) + 1
                return self._token("card", m.group(1))
            text = CARD_GROUPED_RE.sub(_card, text)
            text = SAUDI_PHONE_RE.sub(_pii("phone"), text)

            def _lbl(m):
                val = m.group(3)
                if self._is_token(val) or len(re.sub(r"\D", "", val)) < 4:
                    return m.group(0)
                st["pii"] = st.get("pii", 0) + 1
                cat = "phone" if re.search(r"جوال|phone|mobile", m.group(1), re.I) else \
                      ("id" if re.search(r"هوية|اقامة|إقامة|iqama|national|civil|passport|جواز", m.group(1), re.I)
                       else "acct")
                return f"{m.group(1)}{m.group(2)}{self._token(cat, val)}"
            text = LABELED_NUM_RE.sub(_lbl, text)

            def _sid(m):
                st["pii"] = st.get("pii", 0) + 1
                return self._token("acct", m.group(1))
            text = SID_RE.sub(_sid, text)
            text = GUID_RE.sub(_sid, text)

        # 2. emails
        if c["mask_emails"]:
            def _email(m):
                local, dom = m.group(1), m.group(2)
                dom_s = self._domain_sensitive(dom)
                loc_s = bool(self.dkw_any_re and self.dkw_any_re.search(local))
                if not (dom_s or loc_s):
                    return m.group(0)
                st["emails"] += 1
                d = self._token("dom", dom) if dom_s else dom
                return f"{self._token('user', local)}@{d}"
            text = EMAIL_RE.sub(_email, text)

        # 3. DOMAIN\user  and username fields
        if c["mask_usernames"]:
            def _nb(m):
                dom, user = m.group(1), m.group(2)
                sens = (self.dkw_any_re and self.dkw_any_re.search(dom)) or \
                       (self.kw_re and self.kw_re.fullmatch(dom))
                if not sens:
                    return m.group(0)
                st["users"] += 1
                return f"{self._token('kw', dom)}\\{self._token('user', user)}"
            text = NETBIOS_USER_RE.sub(_nb, text)

            def _uf(m):
                val = m.group(4)
                if val.lower() in BUILTIN_ACCOUNTS or self._is_token(val) or "@" in val:
                    return m.group(0)
                try:                                     # an IP is never a username - leave it to the IP rules
                    ipaddress.ip_address(val)
                    return m.group(0)
                except ValueError:
                    pass
                st["users"] += 1
                cat = "host" if val.endswith("$") else "user"
                return f"{m.group(1)}{m.group(2)}{m.group(3)}{self._token(cat, val)}{m.group(3)}"
            text = USER_FIELD_RE.sub(_uf, text)
            text = USER_PHRASE_RE.sub(_uf, text)
            text = USER_LOGIN_RE.sub(lambda m: _uf(m) if _username_like(m.group(4)) else m.group(0), text)

            def _ua(m):
                val = m.group(1)
                if val.lower() in BUILTIN_ACCOUNTS or self._is_token(val) or "." not in val and len(val) < 4:
                    return m.group(0)
                try:
                    ipaddress.ip_address(val)
                    return m.group(0)
                except ValueError:
                    pass
                st["users"] += 1
                return self._token("user", val) + m.group(2)
            text = USER_ACTION_RE.sub(_ua, text)

            def _ul(m):
                pre, sep, q, val = m.group(1), m.group(2), m.group(3), m.group(4)
                local = val.split("@")[0] if "@" in val else val   # keep @domain for the domain rules
                if local.lower() in BUILTIN_ACCOUNTS or self._is_token(local):
                    return m.group(0)
                try:
                    ipaddress.ip_address(local)
                    return m.group(0)
                except ValueError:
                    pass
                looks_id = (local.isdigit() and len(local) >= 4) or ("." in local and len(local) >= 4) or \
                           (len(local) >= 4 and any(c.isdigit() for c in local) and any(c.isalpha() for c in local))
                if not looks_id:                         # plain word after "user" (prose) -> leave it
                    return m.group(0)
                st["users"] += 1
                tok = self._token("user", local)
                for run in _DIGIT_RUN.findall(local):     # the ID number itself -> hide it anywhere it appears
                    self._token("user", run)
                return f"{pre}{sep}{q}{tok}{val[len(local):]}{q}"
            text = USER_LABEL_RE.sub(_ul, text)

            # any value we already know is a username / ID -> hide every other occurrence too (consistency)
            uvals = {self.rev[t.lower()] for t in self.fwd["user"].values()}
            uvals = [v for v in uvals if len(v) >= 4 and not self._is_token(v)]
            if uvals:
                def _uv(m):
                    v = m.group(0)
                    if self._is_token(v):
                        return v
                    st["users"] += 1
                    return self._token("user", v)
                text = re.compile("|".join(_bnd(v) for v in sorted(uvals, key=len, reverse=True)),
                                  re.I).sub(_uv, text)

        # 4. domains -> replaced completely
        def _dom(m):
            fq = m.group(1)
            if self._is_token(fq) or not self._domain_sensitive(fq):
                return fq
            st["domains"] += 1
            return self._token("dom", fq)
        text = DOMAIN_RE.sub(_dom, text)

        # 5. any other word containing a domain keyword (ACME-DC01, myacme...)
        if self.dkw_word_re:
            def _w(m):
                w = m.group(1)
                if self._is_token(w):
                    return w
                if w.lower() in self.dkw:
                    st["keywords"] += 1
                    return self._token("kw", w)
                st["hosts"] += 1
                return self._token("host", w)
            text = self.dkw_word_re.sub(_w, text)

        # 6. IPv4
        def _v4(m):
            try:
                ip = ipaddress.IPv4Address(m.group(1))
            except ValueError:
                return m.group(0)
            if not self._ipv4_internal(ip):
                return m.group(0)
            st["ipv4"] += 1
            return self._fake_ipv4(m.group(1)) + (m.group(2) or "")
        text = IPV4_RE.sub(_v4, text)

        # 7. IPv6
        if c["mask_ipv6"]:
            def _v6(m):
                s = m.group(1)
                if self._is_token(s):
                    return s
                try:
                    ip = ipaddress.IPv6Address(s)
                except ValueError:
                    return s
                if not (any(ip in n for n in PRIVATE_V6) or any(n.version == 6 and ip in n for n in self.cidrs + self.session_nets)):
                    return s
                st["ipv6"] += 1
                return self._token("ip6", s, lambda: "100::" + "%x" % _rng.randint(1, 0xFFFFFFFF))
            text = IPV6_RE.sub(_v6, text)

        # 8. MAC
        if c["mask_mac"]:
            def _mac(m):
                s = m.group(1)
                if self._is_token(s):
                    return s
                st["mac"] += 1
                return self._token("mac", s, lambda: "02:" + ":".join("%02x" % _rng.randint(0, 255) for _unused in range(5)))
            text = MAC_RE.sub(_mac, text)

            def _cmac(m):
                s = m.group(1)
                if self._is_token(s):
                    return s
                st["mac"] += 1
                return self._token("mac", s,
                                   lambda: "0200.%04x.%04x" % (_rng.randint(0, 0xffff), _rng.randint(0, 0xffff)))
            text = CISCO_MAC_RE.sub(_cmac, text)

        # 8b. infrastructure host / device names (runs after MAC so dashed MACs are not mistaken for hosts)
        if c.get("mask_hosts", True):
            def _host_ctx(m):
                w = m.group(2)
                if not _host_ok(self, w, _host_strong(m.group(1))):
                    return m.group(0)
                st["hosts"] += 1
                return m.group(0)[:-len(w)] + self._token("host", w)   # keep the anchor word, mask the name
            text = HOST_ANCHOR_RE.sub(_host_ctx, text)

            def _host_pat(m):
                w = m.group(1)
                if not _host_ok(self, w):
                    return m.group(0)
                st["hosts"] += 1
                return self._token("host", w)
            text = HOST_PAT_RE.sub(_host_pat, text)
            text = HOST_PAT_LC_RE.sub(_host_pat, text)   # lowercase dashed (fw-node-1, srv-web-prod-03)

            # any host we now know -> hide every other occurrence too (even without an anchor)
            hvals = {self.rev[t.lower()] for t in self.fwd["host"].values()}
            hvals = [v for v in hvals if len(v) >= 3 and "." not in v and not self._is_token(v)
                     and (any(ch.isdigit() for ch in v) or "-" in v)]
            if hvals:
                def _hv(m):
                    v = m.group(0)
                    if self._is_token(v):
                        return v
                    st["hosts"] += 1
                    return self._token("host", v)
                # whole-token match only (never a substring of a word or of an external FQDN)
                hpat = "|".join(re.escape(v) for v in sorted(hvals, key=len, reverse=True))
                text = re.compile(r"(?<![\w-])(?:" + hpat + r")" + _HOST_END, re.I).sub(_hv, text)

        # 9. person names
        def _pn(m):
            st["persons"] += 1
            return self._token("person", m.group(0))
        if self.name_full_re:
            text = self.name_full_re.sub(_pn, text)
        if c["detect_names"]:
            def _np(m):
                name = m.group(2).strip()
                if (not name or self._is_token(name) or WORD_TOKEN_RE.search(name)
                        or _ar_nonname(name) or _en_nonname(name)):
                    return m.group(0)
                st["persons"] += 1
                return m.group(1) + self._token("person", name)
            for pat in NAME_PATTERNS:
                text = pat.sub(_np, text)
        # learned names (and list parts) everywhere else in the text
        learned = [r for t, r in self.rev.items() if t.startswith("person") and len(r) >= 3
                   and _ar_norm(r) not in self.ai_ignore]
        if learned:
            lr = re.compile("|".join(_bnd(n) for n in sorted(learned, key=len, reverse=True)), re.I)
            text = lr.sub(_pn, text)
        if self.name_part_re:
            text = self.name_part_re.sub(_pn, text)

        # 9a. technical names that contain an identity term (Branch-Admin, Br_Grl_Pre) -> hidden as one host
        if self.identity_re:
            def _cmp(m):
                w = m.group(0)
                if self._is_token(w) or WORD_TOKEN_RE.fullmatch(w) or not self.identity_re.search(w.replace("_", " ")):
                    return w
                st["hosts"] += 1
                return self._token("host", w)
            text = _COMPOUND_RE.sub(_cmp, text)

        # 9b. values found by the local AI (persons / organizations / places)
        terms = {v: c_ for v, c_ in self.ai_terms.items() if _ar_norm(v) not in self.ai_ignore}
        terms.update(self.fixed_terms)
        terms.update(self.session_terms)
        ai_vals = list(terms)
        if ai_vals:
            def _ai(m):
                val = m.group(0)
                cat = terms.get(val) or next((c_ for v, c_ in terms.items() if v.lower() == val.lower()), "person")
                st["ai"] = st.get("ai", 0) + 1
                return self._token(cat, val)
            text = re.compile("|".join(_bnd(v) for v in sorted(ai_vals, key=len, reverse=True)), re.I).sub(_ai, text)

        # 9c. organization identity (names, branches, cities that point to your org)
        if self.identity_re:
            def _idt(m):
                st["identity"] = st.get("identity", 0) + 1
                return self._token("org", m.group(0))
            text = self.identity_re.sub(_idt, text)

        # 10. custom keywords
        if self.kw_re:
            def _kw(m):
                st["keywords"] += 1
                return self._token("kw", m.group(0))
            text = self.kw_re.sub(_kw, text)

        # 11. leak check: domain keyword still present anywhere (URL paths, file names...)
        if self.dkw_any_re:
            def _leak(m):
                st["leaks_fixed"] += 1
                return self._token("kw", m.group(0))
            text = self.dkw_any_re.sub(_leak, text)

        if kept:
            text = re.sub("\ue000(\\d+)\ue001", lambda m: kept[int(m.group(1))], text)
        return text, st

    # ---- unmasking ------------------------------------------------------
    def unmask(self, text):
        warnings, restored = [], 0

        unknown = {m.group(0) for m in WORD_TOKEN_RE.finditer(text) if m.group(0).lower() not in self.rev}
        unknown |= {m.group(0) for m in PLACE_V4_RE.finditer(text)
                    if self._real_ipv4(*m.groups()) is None}
        if unknown:
            warnings.append("Placeholders with no real value (AI may have invented them): "
                            + ", ".join(sorted(unknown)))
        if REDACTED in text:
            warnings.append(f"{REDACTED} values were deleted on purpose and cannot be restored.")

        def _rep(m):
            nonlocal restored
            restored += 1
            return self.rev[m.group(0).lower()]

        word_toks = sorted((t for t in self.rev if re.fullmatch(r"[a-z]+\d+", t)), key=len, reverse=True)
        if word_toks:
            text = re.sub(r"(?<!\w)(" + "|".join(map(re.escape, word_toks)) + r")(?!\w)", _rep, text, flags=re.I)
        sym_toks = sorted((t for t in self.rev if ":" in t), key=len, reverse=True)
        if sym_toks:
            text = re.sub(r"(?<![\w:])(" + "|".join(map(re.escape, sym_toks)) + r")(?![\w:])", _rep, text, flags=re.I)
        dot_toks = sorted((t for t in self.rev if "." in t and ":" not in t), key=len, reverse=True)
        if dot_toks:                                        # Cisco-style fake MACs (0200.xxxx.xxxx)
            text = re.sub(r"(?<![\w.])(" + "|".join(map(re.escape, dot_toks)) + r")(?![\w.])", _rep, text, flags=re.I)

        def _p4(m):
            nonlocal restored
            real = self._real_ipv4(*m.groups())
            if real is None:
                return m.group(0)
            restored += 1
            return real
        text = PLACE_V4_RE.sub(_p4, text)
        return text, restored, warnings

    # ---- persistence ----------------------------------------------------
    def to_json(self):
        return json.dumps({"version": 2, "fwd": self.fwd, "rev": self.rev, "nets": self.nets,
                           "counters": self.counters, "ai_terms": self.ai_terms}, ensure_ascii=False)

    def reset_mapping(self):
        """Forget placeholders only (keeps one-off choices like 'hide only this time')."""
        self.fwd = {c: {} for c in self.CATS}
        self.rev = {}
        self.nets = {}
        self.counters = {c: 0 for c in self.CATS}

    def merge_state(self, d):
        """Add another process's mapping to ours. Existing entries win, counters only grow."""
        for c in self.CATS:
            for k, v in d.get("fwd", {}).get(c, {}).items():
                self.fwd[c].setdefault(k, v)
            self.counters[c] = max(self.counters[c], d.get("counters", {}).get(c, 0))
        for k, v in d.get("rev", {}).items():
            self.rev.setdefault(k, v)
        for k, v in d.get("nets", {}).items():
            if "hosts" not in v:
                continue
            mine = self.nets.setdefault(k, {"real": v["real"], "hosts": {}})
            for h, f in v["hosts"].items():
                mine["hosts"].setdefault(h, f)
        for k, v in d.get("ai_terms", {}).items():
            self.ai_terms.setdefault(k, v)

    def load_json(self, s):
        d = json.loads(s)
        self.reset()
        for c in self.CATS:
            self.fwd[c].update(d["fwd"].get(c, {}))
            self.counters[c] = d["counters"].get(c, 0)
        self.rev.update(d["rev"])
        self.ai_terms.update(d.get("ai_terms", {}))
        nets = d.get("nets", {})
        if any("hosts" not in v for v in nets.values()):      # map saved by an older version
            nets, self.fwd["net"], self.counters["net"] = {}, {}, 0
        self.nets.update(nets)


MAGIC = b"SPM1"


def _derive_key(password, salt):
    raw = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 15, r=8, p=1,
                         dklen=32, maxmem=128 * 1024 * 1024)
    return base64.urlsafe_b64encode(raw)


def encrypt_blob(plaintext: str, password: str) -> bytes:
    from cryptography.fernet import Fernet
    salt = os.urandom(16)
    return MAGIC + salt + Fernet(_derive_key(password, salt)).encrypt(plaintext.encode("utf-8"))


def decrypt_blob(blob: bytes, password: str) -> str:
    from cryptography.fernet import Fernet
    if not blob.startswith(MAGIC):
        raise ValueError("Not a Kitman mapping file.")
    salt, tok = blob[4:20], blob[20:]
    return Fernet(_derive_key(password, salt)).decrypt(tok).decode("utf-8")


# ---- list files (Settings -> Import / Export) -----------------------------
LIST_KEYS = ("domain_keywords", "internal_domains", "internal_cidrs", "person_names", "keywords", "identity_terms",
             "host_names", "user_names", "id_values", "never_hide")
_SECTION_ALIASES = {
    "domain_keywords": ("domain_keywords", "domain keywords", "dkw", "كلمات الدومين"),
    "internal_domains": ("internal_domains", "internal domains", "other internal domains", "domains", "domain",
                         "دومينات", "الدومينات", "نطاقات"),
    "internal_cidrs": ("internal_cidrs", "cidrs", "cidr", "ips", "ip", "ranges", "ip ranges", "ips / ranges",
                       "org public ip ranges", "ايبيهات", "الايبيهات", "عناوين"),
    "person_names": ("person_names", "names", "person names", "persons", "people", "اسماء", "الأسماء",
                     "الاسماء", "أسماء"),
    "keywords": ("keywords", "other keywords", "words", "secret words", "كلمات", "الكلمات", "كلمات سرية"),
    "identity_terms": ("identity_terms", "identity", "organization identity", "organization", "org",
                       "هوية", "هوية المنشأة", "المنشأة", "الجهة"),
    "host_names": ("host_names", "hosts", "host names", "devices", "servers", "اجهزة", "الأجهزة", "سيرفرات"),
    "user_names": ("user_names", "users", "usernames", "accounts", "يوزرات", "مستخدمين", "حسابات"),
    "id_values": ("id_values", "ids", "id numbers", "numbers", "phones", "ارقام", "أرقام", "هويات"),
    "never_hide": ("never_hide", "never hide", "do not hide", "keep", "لا تخفي", "لا تخف", "استثناءات"),
}
_AR_LETTERS = re.compile(r"[\u0621-\u064A]")


def classify_value(v):
    """Guess which Settings list a single value belongs to."""
    try:
        ipaddress.ip_network(v, strict=False)
        return "internal_cidrs"
    except ValueError:
        pass
    if re.fullmatch(_FQDN, v, re.I) and not re.fullmatch(r"[\d.]+", v):
        return "internal_domains"
    words = v.split()
    if 2 <= len(words) <= 5 and (_AR_LETTERS.search(v) or all(w[:1].isupper() for w in words)):
        return "person_names"
    return "keywords"


_FILE_EXT_TLDS = {"txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "exe", "dll", "py", "log", "png",
                  "jpg", "jpeg", "gif", "csv", "json", "html", "htm", "js", "css", "zip", "rar", "msi", "bat",
                  "ps1", "sh", "xml", "ini", "cfg", "conf", "md", "eg", "ie", "etc"}


def _harvest(line):
    """Pull IPs / CIDRs / domains out of a long sentence (used for Word / PDF imports)."""
    found = []
    for m in re.finditer(rf"(?<![\d.])({_OCT}(?:\.{_OCT}){{3}}(?:/\d{{1,2}})?)(?![\d.])", line):
        found.append(m.group(1))
    for m in DOMAIN_RE.finditer(line):
        d = m.group(1)
        if d.rsplit(".", 1)[-1].lower() not in _FILE_EXT_TLDS and not re.fullmatch(r"[\d.]+", d):
            found.append(d)
    return found


def parse_list_file(text, loose=False):
    """Lines (or CSV / tab cells). Optional [section] headers; values without a section are auto-sorted.
    Lines starting with # are comments. loose=True (documents): long sentences are mined for IPs / domains."""
    out = {k: [] for k in LIST_KEYS}
    section = None
    for raw in text.splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"\[(.*?)\]", line)
        if m:
            name = m.group(1).strip().lower()
            if name in ("", "auto", "mixed", "*", "any"):
                section = None
            else:
                section = next((k for k, al in _SECTION_ALIASES.items() if name in al), None)
            continue
        if "\t" in line or "," in line:
            cells = [c.strip().strip('"').strip() for c in re.split(r"[\t,]", line)]
        else:
            cells = [line]
        if loose and section is None:
            mined = []
            for c in cells:
                got = _harvest(c)
                if got:                                      # sentence with IPs / domains -> keep only those
                    mined += got
                elif len(c) <= 40 and len(c.split()) <= 4 and not re.search(r"[:=!?;()\[\]{}<>|]", c):
                    mined.append(c)                          # short item (name / keyword)
            cells = mined
        for v in cells:
            if not v:
                continue
            key = section or classify_value(v)
            if key == "internal_cidrs":
                try:
                    v = str(ipaddress.ip_network(v, strict=False))
                except ValueError:
                    continue
            if v.lower() not in (x.lower() for x in out[key]):
                out[key].append(v)
    return out


def export_list_file(cfg):
    titles = {"domain_keywords": "domain_keywords", "internal_domains": "domains", "internal_cidrs": "ips",
              "person_names": "names", "keywords": "keywords", "identity_terms": "identity", "host_names": "hosts",
              "user_names": "users", "id_values": "ids", "never_hide": "never_hide"}
    lines = ["# Kitman lists - one value per line. Sections are optional when importing."]
    for k in LIST_KEYS:
        lines += ["", f"[{titles[k]}]"] + list(cfg.get(k, []))
    return "\n".join(lines) + "\n"


LIST_COLORS = {"domain_keywords": "FFD54F", "internal_domains": "C792EA", "internal_cidrs": "4FC3F7",
               "person_names": "F48FB1", "keywords": "FFAB76", "identity_terms": "4DD0B8",
               "host_names": "FFD54F", "user_names": "81C784", "id_values": "F0A030",
               "never_hide": "9AA0A6"}  # same colors as the app
LIST_HEADERS = {"domain_keywords": "Domain keywords", "internal_domains": "Domains", "internal_cidrs": "IPs / ranges",
                "person_names": "Names", "keywords": "Keywords", "identity_terms": "Organization identity",
                "host_names": "Hosts", "user_names": "Usernames", "id_values": "ID numbers",
                "never_hide": "Never hide"}
LIST_IMPORT_EXTS = (".txt", ".csv", ".list", ".json", ".xlsx", ".docx", ".pdf", ".pptx")


def read_list_source(path):
    """Return (text, loose) ready for parse_list_file, from txt/csv/xlsx/docx/pdf/pptx."""
    ext = Path(path).suffix.lower()
    if ext == ".xlsx":
        import openpyxl
        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        parts = []
        for ws in wb.worksheets:
            rows = [r for r in ws.iter_rows(values_only=True)]
            if not rows:
                continue
            header = [str(c).strip().lower() if c is not None else "" for c in rows[0]]
            cols = {i: next((k for k, al in _SECTION_ALIASES.items() if h in al), None) for i, h in enumerate(header)}
            if any(cols.values()):                           # our own export (or any file with list headers)
                for i, key in cols.items():
                    if key:
                        vals = [str(r[i]).strip() for r in rows[1:] if i < len(r) and r[i] not in (None, "")]
                        parts.append(f"[{key}]\n" + "\n".join(vals))
            else:
                parts.append("[]\n" + "\n".join(str(c).strip() for r in rows for c in r if c not in (None, "")))
        wb.close()
        return "\n".join(parts), False
    if ext == ".json":
        data = json.loads(read_text_file(path)[0])
        parts = []

        def walk(obj, section=None):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    key = next((lk for lk, al in _SECTION_ALIASES.items() if str(k).strip().lower() in al), section)
                    walk(v, key)
            elif isinstance(obj, (list, tuple)):
                for v in obj:
                    walk(v, section)
            else:
                val = str(obj).strip()
                if val:
                    parts.append((f"[{section}]\n" if section else "[auto]\n") + val)
        walk(data)
        return "\n".join(parts), True
    if ext in (".docx", ".pdf", ".pptx"):
        text = extract_text(path)
        return "\n".join(l for l in text.splitlines() if not l.startswith("## ")), True
    return read_text_file(path)[0], False


def export_lists_xlsx(cfg, path):
    """Lists -> Excel, styled like the app (dark gray, each list in its own color)."""
    import openpyxl
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Kitman lists"
    ws.sheet_view.showGridLines = False
    head_fill, row_fill, alt_fill = PatternFill("solid", fgColor="2B2D31"), PatternFill("solid", fgColor="141518"), \
        PatternFill("solid", fgColor="1A1B1F")
    edge = Border(bottom=Side(style="medium", color="FF7A1A"))
    rows = max([len(cfg.get(k, [])) for k in LIST_KEYS] + [25])
    ws.cell(row=1, column=1, value="#")
    ws["A1"].font = Font(bold=True, color="FF7A1A", size=11)
    for col, key in enumerate(LIST_KEYS, start=2):
        c = ws.cell(row=1, column=col, value=LIST_HEADERS[key])
        c.font = Font(bold=True, color=LIST_COLORS[key], size=12)
        ws.column_dimensions[c.column_letter].width = 34
    for col in range(1, len(LIST_KEYS) + 2):
        c = ws.cell(row=1, column=col)
        c.fill, c.border = head_fill, edge
        c.alignment = Alignment(vertical="center", horizontal="center" if col == 1 else "left", indent=0 if col == 1 else 1)
    ws.row_dimensions[1].height = 26
    ws.column_dimensions["A"].width = 6
    for r in range(2, rows + 2):
        fill = alt_fill if r % 2 else row_fill
        n = ws.cell(row=r, column=1, value=r - 1 if any(r - 2 < len(cfg.get(k, [])) for k in LIST_KEYS) else None)
        n.font, n.fill = Font(color="9AA0A6", size=10), fill
        n.alignment = Alignment(horizontal="center")
        for col, key in enumerate(LIST_KEYS, start=2):
            vals = cfg.get(key, [])
            c = ws.cell(row=r, column=col, value=vals[r - 2] if r - 2 < len(vals) else None)
            c.font, c.fill = Font(color=LIST_COLORS[key], size=11, name="Consolas"), fill
            c.alignment = Alignment(indent=1, vertical="center")
        ws.row_dimensions[r].height = 20
    ws.freeze_panes = "A2"
    wb.save(path)


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    path = CONFIG_PATH if CONFIG_PATH.exists() else _OLD_CONFIG_PATH
    if path.exists():
        try:
            cfg.update(json.loads(path.read_text(encoding="utf-8")))
        except Exception:
            pass
    return cfg


def save_config(cfg):
    CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")


def config_stamp():
    """Changes whenever the settings file is saved (lets the clipboard helper reload it)."""
    for path in (CONFIG_PATH, _OLD_CONFIG_PATH):
        try:
            st = path.stat()
            return (str(path), st.st_mtime_ns, st.st_size)
        except OSError:
            pass
    return None


# Shared mapping: the main app and the clipboard helper work on one mapping,
# and it survives a restart. On Windows the file is sealed with DPAPI, so only
# the same Windows user on the same PC can open it. Elsewhere: memory only.
def _session_dir():
    base = os.environ.get("LOCALAPPDATA")
    return Path(base) / "Kitman" if base else app_dir()


SESSION_PATH = _session_dir() / "session.dat"
_DPAPI_ENTROPY = b"Kitman shared mapping v1"


def _dpapi(data, protect):
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def blob(b):
        buf = ctypes.create_string_buffer(b, len(b))
        return BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    fn.argtypes = [ctypes.POINTER(BLOB), ctypes.c_void_p, ctypes.POINTER(BLOB), ctypes.c_void_p,
                   ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(BLOB)]
    fn.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    src, _keep1 = blob(data)
    ent, _keep2 = blob(_DPAPI_ENTROPY)
    out = BLOB()
    if not fn(ctypes.byref(src), None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out)):  # UI_FORBIDDEN
        raise OSError("DPAPI could not " + ("seal" if protect else "open") + " the mapping")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


class SharedMapping:
    """Call pull() before masking / unmasking and push() after.
    A 'gen' id marks each fresh mapping, so 'Clear session' in one process
    clears the other one too instead of being merged back."""

    def __init__(self, masker, path=SESSION_PATH, seal=None, unseal=None):
        self.m = masker
        self.path = Path(path)
        self.can_seal = seal is not None or sys.platform.startswith("win")   # no sealing = no file
        self.seal = seal or (lambda b: _dpapi(b, True))
        self.unseal = unseal or (lambda b: _dpapi(b, False))
        self.sig = None
        self.gen = None
        self.error = ""

    def enabled(self):
        return self.can_seal and bool(self.m.cfg.get("remember_mapping", True))

    @contextlib.contextmanager
    def locked(self, timeout_ms=3000):
        """One read-mask-save step at a time across processes, so two programs
        never hand out the same placeholder for different values."""
        k = h = None
        if sys.platform.startswith("win"):
            import ctypes
            k = ctypes.windll.kernel32
            k.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
            k.CreateMutexW.restype = ctypes.c_void_p
            k.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            k.ReleaseMutex.argtypes = [ctypes.c_void_p]
            k.CloseHandle.argtypes = [ctypes.c_void_p]
            h = k.CreateMutexW(None, False, "Kitman_SharedMapping_Lock")
            if h:
                k.WaitForSingleObject(h, timeout_ms)    # on timeout we carry on rather than hang
        try:
            yield
        finally:
            if h:
                k.ReleaseMutex(h)
                k.CloseHandle(h)

    def _stat(self):
        try:
            st = self.path.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def pull(self):
        if not self.enabled():
            return False
        sig = self._stat()
        if sig == self.sig:
            return False
        if sig is None:                          # file removed elsewhere = cleared
            if self.gen is not None:
                self.m.reset_mapping()
                self.gen = None
            self.sig = None
            return True
        try:
            d = json.loads(self.unseal(self.path.read_bytes()).decode("utf-8"))
        except Exception as e:                   # other user's file, damaged, ...: start fresh, don't crash
            self.error = str(e)
            self.sig = sig
            return False
        if self.gen is not None and d.get("gen") != self.gen:
            self.m.reset_mapping()               # cleared in the other process
        self.m.merge_state(d.get("map", {}))
        self.gen = d.get("gen")
        self.sig = sig
        self.error = ""
        return True

    def push(self, fresh=False):
        if not self.enabled():
            return
        if not fresh:
            self.pull()                          # pick up anything the other process added meanwhile
        if self.gen is None:
            self.gen = secrets.token_hex(8)
        data = json.dumps({"gen": self.gen, "map": json.loads(self.m.to_json())}, ensure_ascii=False)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_bytes(self.seal(data.encode("utf-8")))
            os.replace(tmp, self.path)           # atomic: a reader never sees half a file
            self.sig = self._stat()
            self.error = ""
        except Exception as e:
            self.error = str(e)

    def clear(self):
        """Empty the mapping here and in every other running Kitman window."""
        self.m.reset_mapping()
        self.replaced()

    def replaced(self):
        """The mapping was swapped wholesale (cleared / loaded from a file): start a new generation."""
        self.gen = secrets.token_hex(8)
        if self.enabled():
            self.push(fresh=True)
        else:
            self.forget()

    def forget(self):
        """Remove the stored file (used when the option is switched off)."""
        try:
            self.path.unlink()
        except OSError:
            pass
        self.sig = None

# --- OCR (image -> text), local tesseract only ---
def ocr_image(img, lang="eng+ara", tesseract_cmd=""):
    import pytesseract
    from PIL import ImageOps
    exe = "tesseract.exe" if sys.platform.startswith("win") else "tesseract"
    candidates = [Path(tesseract_cmd)] if tesseract_cmd else []
    candidates.append(app_dir() / "Tesseract-OCR" / exe)            # portable copy next to the app
    if sys.platform.startswith("win"):
        candidates.append(Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe"))
        candidates.append(Path.home() / "AppData" / "Local" / "Programs" / "Tesseract-OCR" / "tesseract.exe")
    for c in candidates:
        if c.is_file():
            pytesseract.pytesseract.tesseract_cmd = str(c)
            break
    g = ImageOps.grayscale(img)
    if g.width < 1800:                      # upscale small screenshots -> better IP/domain accuracy
        g = g.resize((g.width * 2, g.height * 2))
    try:
        return pytesseract.image_to_string(g, lang=lang, config="--psm 6")
    except pytesseract.TesseractError:
        return pytesseract.image_to_string(g, lang="eng", config="--psm 6")


## files: open anything we support and save a masked copy in the same format
TEXT_EXTS = {".txt", ".log", ".csv", ".tsv", ".json", ".xml", ".md", ".ini", ".conf", ".cfg", ".yaml",
             ".yml", ".html", ".htm", ".sql", ".ps1", ".sh", ".bat", ".py", ".eml"}
OFFICE_EXTS = {".docx", ".xlsx", ".pptx", ".pdf"}
SUPPORTED_EXTS = TEXT_EXTS | OFFICE_EXTS
FILE_TYPES = [("Supported files", " ".join("*" + e for e in sorted(SUPPORTED_EXTS))),
              ("Word", "*.docx"), ("Excel", "*.xlsx"), ("PowerPoint", "*.pptx"), ("PDF", "*.pdf"),
              ("Text / logs", " ".join("*" + e for e in sorted(TEXT_EXTS))), ("All files", "*.*")]


def read_text_file(path):
    raw = Path(path).read_bytes()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16"), "utf-16"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace"), "utf-8-sig"
    for enc in ("utf-8", "cp1256"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1"), "latin-1"


def _remap_runs(texts, new_full):
    """Spread a changed paragraph text back over its formatting runs (keeps bold/colors/fonts)."""
    old = "".join(texts)
    starts, pos = [], 0
    for t in texts:
        starts.append(pos)
        pos += len(t)

    def owner(i):
        k = 0
        for idx, s in enumerate(starts):
            if s <= i and (len(texts[idx]) > 0 or s == i):
                k = idx
        return k
    out = [[] for _unused in texts]
    sm = difflib.SequenceMatcher(None, old, new_full, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for i in range(i1, i2):
                out[owner(i)].append(old[i])
        elif tag in ("replace", "insert"):
            out[owner(min(i1, max(len(old) - 1, 0)))].append(new_full[j1:j2])
    return ["".join(o) for o in out]


def _mask_runs(runs, masker):
    texts = [r.text for r in runs]
    full = "".join(texts)
    if not full.strip():
        return 0
    new, _unused = masker.mask(full)
    if new == full:
        return 0
    for r, t in zip(runs, _remap_runs(texts, new)):
        if r.text != t:
            r.text = t
    return 1


def _docx_parts(doc):
    parts = [doc.part]
    for rel in doc.part.rels.values():
        if not rel.is_external and rel.target_part not in parts:
            parts.append(rel.target_part)
    return [p for p in parts if getattr(p, "element", None) is not None or getattr(p, "_element", None) is not None]


def _part_el(p):
    el = getattr(p, "element", None)
    return el if el is not None else getattr(p, "_element", None)


def extract_text(path):
    """Plain text of a file (for preview and leak checking)."""
    ext = Path(path).suffix.lower()
    if ext == ".docx":
        import docx
        from docx.oxml.ns import qn
        doc = docx.Document(path)
        lines = []
        for part in _docx_parts(doc):
            for p in _part_el(part).iter(qn("w:p")):
                lines.append("".join(t.text or "" for t in p.iter(qn("w:t"))))
        return "\n".join(lines)
    if ext == ".xlsx":
        import openpyxl
        wb = openpyxl.load_workbook(path)
        lines = []
        for ws in wb.worksheets:
            lines.append(f"## {ws.title}")
            for row in ws.iter_rows(values_only=True):
                cells = ["" if v is None else str(v) for v in row]
                if any(cells):
                    lines.append("\t".join(cells).rstrip())
        return "\n".join(lines)
    if ext == ".pptx":
        import pptx
        from pptx.oxml.ns import qn
        prs = pptx.Presentation(path)
        lines = []
        for n, slide in enumerate(prs.slides, 1):
            lines.append(f"## Slide {n}")
            parts = [slide.part] + ([slide.notes_slide.part] if slide.has_notes_slide else [])
            for part in parts:
                for p in part._element.iter(qn("a:p")):
                    txt = "".join(t.text or "" for t in p.iter(qn("a:t")))
                    if txt.strip():
                        lines.append(txt)
        return "\n".join(lines)
    if ext == ".pdf":
        import pymupdf
        with pymupdf.open(path) as doc:
            return "\n".join(f"## Page {i}\n{page.get_text()}" for i, page in enumerate(doc, 1))
    return read_text_file(path)[0]


def _is_rtl(t):
    return any("\u0590" <= ch <= "\u08FF" for ch in t)


def _pdf_mask_page(page, masker):
    """Rewrite only the text pieces (spans) that change; everything else on the page stays untouched."""
    import html
    import pymupdf
    edits = []
    for b in page.get_text("rawdict")["blocks"]:
        if b.get("type") != 0:
            continue
        for line in b["lines"]:
            spans = line["spans"]
            texts = ["".join(c["c"] for c in sp["chars"]) for sp in spans]
            full = "".join(texts)
            if not full.strip():
                continue
            new, _unused = masker.mask(full)
            if new == full:
                continue
            for sp, old, nt in zip(spans, texts, _remap_runs(texts, new)):
                if nt != old:
                    edits.append((sp, nt))
    if not edits:
        return 0
    for sp, _nt in edits:                                    # really remove the old text
        r = pymupdf.Rect(sp["bbox"])
        h = r.height
        page.add_redact_annot(pymupdf.Rect(r.x0 + 0.2, r.y0 + h * 0.25, r.x1 - 0.2, r.y1 - h * 0.25))
    page.apply_redactions(images=pymupdf.PDF_REDACT_IMAGE_NONE, graphics=pymupdf.PDF_REDACT_LINE_ART_NONE)
    for sp, nt in edits:                                     # write the masked text in the same place/style
        if not nt.strip():
            continue
        r = pymupdf.Rect(sp["bbox"])
        size, h, c = sp["size"], r.height, sp["color"]
        font = sp["font"].lower()
        bold = bool(sp["flags"] & 16 or "bold" in font)
        ital = bool(sp["flags"] & 2 or "italic" in font or "oblique" in font)
        serif = bool(sp["flags"] & 4 or any(k in font for k in ("serif", "times", "roman", "georgia", "cambria")))
        if not _is_rtl(nt):
            base = "ti" if serif else "he"
            fn = {(0, 0): "tiro" if serif else "helv", (1, 0): base + "bo",
                  (0, 1): base + "it", (1, 1): base + "bi"}[(int(bold), int(ital))]
            fs = size
            w = pymupdf.get_text_length(nt, fontname=fn, fontsize=fs)
            room = max(r.width * 1.6, 20)
            if w > room:
                fs = size * room / w
            rgb = (((c >> 16) & 255) / 255, ((c >> 8) & 255) / 255, (c & 255) / 255)
            page.insert_text(sp["origin"], nt, fontname=fn, fontsize=fs, color=rgb)
        else:
            need = pymupdf.get_text_length(nt, fontname="helv", fontsize=size) * 1.15
            box = pymupdf.Rect(min(r.x0, r.x1 - need), r.y0 - h * 0.3, r.x1, r.y1 + h * 0.8)
            css = (f"*{{font-family:sans-serif;font-size:{size:.2f}px;color:#{c:06x};margin:0;padding:0;"
                   f"line-height:1.15;{'font-weight:bold;' if bold else ''}}}")
            page.insert_htmlbox(box, f'<div dir="rtl" style="text-align:right">{html.escape(nt)}</div>',
                                css=css, scale_low=0.5)
    return len(edits)


def export_masked(masker, src, dst):
    """Write a masked copy of src to dst in the same format. Returns a report dict."""
    ext = Path(src).suffix.lower()
    rep = {"changed": 0, "warnings": [], "leaks": []}

    if ext in TEXT_EXTS or ext not in OFFICE_EXTS:
        text, enc = read_text_file(src)
        new, _unused = masker.mask(text)
        Path(dst).write_bytes(new.encode(enc, errors="replace"))
        rep["changed"] = int(new != text)

    elif ext == ".docx":
        import docx
        from docx.oxml.ns import qn
        from docx.text.run import Run
        from docx.opc.constants import RELATIONSHIP_TYPE as RT
        doc = docx.Document(src)
        masker.mask(extract_text(src))                       # learn all names first (consistent tokens)
        for part in _docx_parts(doc):
            for p in _part_el(part).iter(qn("w:p")):
                runs = [Run(r, None) for r in p.iter(qn("w:r")) if r.find(qn("w:t")) is not None]
                rep["changed"] += _mask_runs(runs, masker)
            for rel in part.rels.values():                   # hyperlink targets
                if rel.reltype == RT.HYPERLINK and rel.is_external:
                    rel._target = masker.mask(rel._target)[0]
        cp = doc.core_properties
        for attr in ("author", "last_modified_by", "title", "subject", "keywords", "comments", "category"):
            v = getattr(cp, attr, None)
            if v:
                setattr(cp, attr, masker.mask(v)[0])
        if doc.inline_shapes:
            rep["warnings"].append(f"{len(doc.inline_shapes)} picture(s) inside the document were NOT checked "
                                   "(text inside images can't be masked).")
        doc.save(dst)

    elif ext == ".xlsx":
        import openpyxl
        wb = openpyxl.load_workbook(src)
        masker.mask(extract_text(src))
        for ws in wb.worksheets:
            new_title = masker.mask(ws.title)[0][:31]
            if new_title != ws.title:
                ws.title = new_title
            for row in ws.iter_rows():
                for c in row:
                    if isinstance(c.value, str) and not c.value.startswith("="):
                        nv = masker.mask(c.value)[0]
                        if nv != c.value:
                            c.value = nv
                            rep["changed"] += 1
                    if c.comment is not None and c.comment.text:
                        c.comment.text = masker.mask(c.comment.text)[0]
                    if c.hyperlink is not None and c.hyperlink.target:
                        c.hyperlink.target = masker.mask(c.hyperlink.target)[0]
        rep["warnings"].append("Excel: charts and pictures may be dropped by the export - check the file.")
        wb.save(dst)

    elif ext == ".pptx":
        import pptx
        from pptx.oxml.ns import qn
        from pptx.text.text import _Run
        prs = pptx.Presentation(src)
        masker.mask(extract_text(src))
        pics = 0
        for slide in prs.slides:
            parts = [slide.part] + ([slide.notes_slide.part] if slide.has_notes_slide else [])
            for part in parts:
                for p in part._element.iter(qn("a:p")):
                    runs = [_Run(r, None) for r in p.iter(qn("a:r"))]
                    rep["changed"] += _mask_runs(runs, masker)
                for rel in part.rels.values():
                    if rel.is_external and "hyperlink" in rel.reltype:
                        rel._target = masker.mask(rel._target)[0]
            pics += sum(1 for s in slide.shapes if s.shape_type == 13)
        if pics:
            rep["warnings"].append(f"{pics} picture(s) on slides were NOT checked.")
        prs.save(dst)

    elif ext == ".pdf":
        import pymupdf
        doc = pymupdf.open(src)
        for page in doc:                                     # pass 1: learn every value (consistent tokens)
            masker.mask(page.get_text())
        scanned = 0
        for page in doc:
            if not page.get_text().strip() and page.get_images():
                scanned += 1
                continue
            rep["changed"] += _pdf_mask_page(page, masker)
        md = doc.metadata or {}
        try:
            doc.set_metadata({k: (masker.mask(v)[0] if isinstance(v, str) else v) for k, v in md.items()
                              if k in ("author", "title", "subject", "keywords", "creator", "producer")})
        except Exception:
            pass
        if scanned:
            rep["warnings"].append(f"{scanned} scanned page(s) (images only) were NOT masked. "
                                   "Use 'Image file → Text' for those.")
        doc.save(dst, garbage=3, deflate=True)
        doc.close()

    rep["leaks"] = leak_check(masker, dst)
    return rep


def leak_check(masker, path):
    """Re-read the exported file and list anything that still looks sensitive."""
    try:
        text = extract_text(path)
    except Exception as e:
        return [f"(could not re-read the exported file: {e})"]
    found = []
    for s, e, tag in highlight_spans(masker, text, "raw"):
        if tag != "ip_public":
            found.append(text[s:e])
    low = text.lower()
    for real, _fake in masker.replacement_pairs():
        if len(real) >= 4 and real.lower() in low and real not in found:
            found.append(real)
    seen, out = set(), []
    for f in found:
        if f.lower() not in seen:
            seen.add(f.lower())
            out.append(f)
    return out


# --- network lockdown (windows): firewall rule + a live connection check ---
FW_RULE = "Kitman - block all network"


def _run_quiet(args, timeout=15):
    import subprocess
    flags = 0x08000000 if sys.platform.startswith("win") else 0          # CREATE_NO_WINDOW
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=flags)
        out = r.stdout or b""
        for enc in ("utf-8", "cp1256", "cp437", "latin-1"):
            try:
                return out.decode(enc)
            except UnicodeDecodeError:
                continue
        return ""
    except Exception:
        return ""


def fw_targets():
    """Programs the firewall rule must cover: the app itself and Tesseract (OCR)."""
    exe = Path(sys.executable).resolve()
    targets = []
    if getattr(sys, "frozen", False):
        targets.append(exe)
    else:                                   # dev mode: the real interpreter behind the venv launcher
        base = Path(getattr(sys, "_base_executable", sys.executable)).resolve()
        for name in ("python.exe", "pythonw.exe"):
            if (base.parent / name).exists():
                targets.append(base.parent / name)
    for t in (app_dir() / "Tesseract-OCR" / "tesseract.exe",):
        if t.exists():
            targets.append(t.resolve())
    return list(dict.fromkeys(targets))


def fw_rule_programs():
    """Programs currently blocked by our firewall rule (empty if the rule doesn't exist)."""
    if not sys.platform.startswith("win"):
        return set()
    out = _run_quiet(["netsh", "advfirewall", "firewall", "show", "rule", f"name={FW_RULE}", "verbose"])
    progs = set()
    for line in out.splitlines():
        m = re.match(r"\s*\S[^:]*:\s+([A-Za-z]:\\.+\.exe)\s*$", line)
        if m:
            progs.add(str(Path(m.group(1).strip())).lower())
    return progs


def fw_missing():
    """Targets NOT yet covered by the firewall rule."""
    have = fw_rule_programs()
    return [t for t in fw_targets() if str(t).lower() not in have]


def fw_lock():
    """Create the block rules (asks Windows for admin approval - one UAC prompt)."""
    import ctypes
    cmds = [f'netsh advfirewall firewall delete rule name="{FW_RULE}"']
    for t in fw_targets():
        for d in ("out", "in"):
            cmds.append(f'netsh advfirewall firewall add rule name="{FW_RULE}" dir={d} action=block '
                        f'program="{t}" enable=yes profile=any')
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", "cmd.exe", "/c " + " & ".join(cmds), None, 0)
    return rc > 32


# 192.0.2.1 is TEST-NET-1 (RFC 5737): reserved for documentation, never routed on the
# internet. The lock test aims there, so even an unlocked PC doesn't reach any real host.
FW_TEST_ADDR = ("192.0.2.1", 443)


def fw_test():
    """Try ONE connection with the real socket (bypassing the in-app guard).
    Windows Firewall refuses a blocked app at once with WSAEACCES (10013);
    anything else (timeout, unreachable) means the firewall let it try."""
    s_ = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    s_.settimeout(3)
    try:
        _REAL_CONNECT(s_, FW_TEST_ADDR)
        return False                         # connected -> definitely not blocked
    except PermissionError:
        return True
    except OSError as e:
        return getattr(e, "winerror", None) == 10013 or e.errno in (13, 10013)
    finally:
        try:
            s_.close()
        except Exception:
            pass


def own_connections():
    """Any network connection opened by this app or a program it started (e.g. Tesseract)."""
    import psutil
    me = psutil.Process()
    found = []
    for pr in [me] + me.children(recursive=True):
        try:
            conns = pr.net_connections(kind="inet") if hasattr(pr, "net_connections") else pr.connections("inet")
        except Exception:
            continue
        for c in conns:
            if c.raddr:
                found.append(f"{pr.name()} → {c.raddr.ip}:{c.raddr.port}")
    return found


# TODO: a small arabic/english names model would catch names the rules miss
# Local NER (person / org / place names). Optional: only kicks in if a model is
# dropped into models/ner, 1.0 doesn't ship one. Runs on CPU via ONNX, offline.
NER_DIR = app_dir() / "models" / "ner"
NER_MAX_TOKENS = 256


class LocalNER:
    def __init__(self, model_dir=None):
        model_dir = Path(model_dir or NER_DIR)
        onnx_file = next((p for p in (model_dir / "model_quantized.onnx", model_dir / "onnx" / "model_quantized.onnx")
                          if p.exists()), None)
        if onnx_file is None:                   # check the model first: no model = AI simply off
            raise FileNotFoundError(f"AI model not found in {model_dir}")
        import onnxruntime as ort
        from tokenizers import Tokenizer
        cfg = json.loads((model_dir / "config.json").read_text(encoding="utf-8"))
        self.id2label = {int(k): v for k, v in cfg["id2label"].items()}
        self.tok = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
        self.tok.no_padding()
        self.tok.no_truncation()
        so = ort.SessionOptions()
        so.intra_op_num_threads = max(1, min(4, (os.cpu_count() or 2) - 1))   # always leave a core free
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.sess = ort.InferenceSession(str(onnx_file), so, providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.sess.get_inputs()}

    def _run(self, ids, type_ids):
        import numpy as np
        feed = {"input_ids": np.array([ids], dtype=np.int64),
                "attention_mask": np.ones((1, len(ids)), dtype=np.int64)}
        if "token_type_ids" in self.inputs:
            feed["token_type_ids"] = np.array([type_ids], dtype=np.int64)
        logits = self.sess.run(None, feed)[0][0]
        e = np.exp(logits - logits.max(axis=-1, keepdims=True))
        probs = e / e.sum(axis=-1, keepdims=True)
        return probs.argmax(-1), probs.max(-1)

    def line_entities(self, line, min_score=0.6):
        """[(type, text)] for one line of text."""
        if not line.strip():
            return []
        clean = line.translate(str.maketrans("\\_<>|", "     "))   # neutralise glue, keep length & offsets
        enc = self.tok.encode(clean)
        ids, offs, types = enc.ids, enc.offsets, enc.type_ids
        results = []
        body = list(range(1, len(ids) - 1))
        for w in range(0, max(1, len(body)), NER_MAX_TOKENS - 2):
            idx = body[w:w + NER_MAX_TOKENS - 2]
            if not idx:
                break
            win = [0] + idx + [len(ids) - 1]
            labels, scores = self._run([ids[i] for i in win], [types[i] for i in win])
            cur = None
            for k, i in enumerate(win[1:-1], start=1):
                s, e = offs[i]
                if s == e:
                    continue
                lab = self.id2label[int(labels[k])]
                sc = float(scores[k])
                is_sub = cur is not None and s == cur["end"]
                if lab == "O" and not is_sub:
                    if cur:
                        results.append(cur)
                    cur = None
                    continue
                typ = lab.split("-")[-1] if lab != "O" else cur["type"]
                if is_sub:
                    cur["end"] = e
                    cur["scores"].append(sc)
                elif cur is None or lab.startswith("B-") or typ != cur["type"]:
                    if cur:
                        results.append(cur)
                    cur = {"type": typ, "start": s, "end": e, "scores": [sc]}
                else:
                    cur["end"] = e
                    cur["scores"].append(sc)
            if cur:
                results.append(cur)
        out = []
        for r in results:
            if sum(r["scores"]) / len(r["scores"]) >= min_score:
                txt = line[r["start"]:r["end"]].strip()
                if len(txt) >= 2:
                    out.append((r["type"], txt))
        return out


# highlighting colours (IPs, domains, names...), used by the GUI
_TAG_FOR_PREFIX = {"dom": "domain", "host": "host", "user": "user", "person": "person", "kw": "kw",
                   "org": "org", "loc": "org", "id": "pii", "phone": "pii", "acct": "pii", "card": "pii"}
_FAKE_V6_RE = re.compile(r"(?<![\w:])100::[0-9a-f]{1,8}(?![\w:])", re.I)
_FAKE_MAC_RE = re.compile(r"(?<![\w:.])(?:02(?::[0-9a-f]{2}){5}|0200(?:\.[0-9a-f]{4}){2})(?![\w:.])", re.I)


def highlight_spans(masker, text, mode):
    """Return [(start, end, tag)] for coloring. mode = 'raw' (real data) or 'masked' (placeholders)."""
    spans = []

    def add(m, tag, g=0):
        spans.append((m.start(g), m.end(g), tag))

    if mode == "masked":
        ai_reals = {_ar_norm(v) for v in masker.ai_terms}
        for m in WORD_TOKEN_RE.finditer(text):
            add(m, _TAG_FOR_PREFIX[m.group(1).lower()])
            real = masker.rev.get(m.group(0).lower())
            if real is not None and _ar_norm(real) in ai_reals:
                add(m, "ai")
        for rx in (PLACE_V4_RE, _FAKE_V6_RE, _FAKE_MAC_RE):
            for m in rx.finditer(text):
                add(m, "ip")
        for m in re.finditer(re.escape(REDACTED), text):
            add(m, "secret")
        return spans

    for pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            if REDACTED not in m.group(0):
                add(m, "secret")
    for m in EMAIL_RE.finditer(text):
        if masker._domain_sensitive(m.group(2)) or (masker.dkw_any_re and masker.dkw_any_re.search(m.group(1))):
            add(m, "user")
    for m in DOMAIN_RE.finditer(text):
        if masker._domain_sensitive(m.group(1)):
            add(m, "domain", 1)
    for m in IPV4_RE.finditer(text):
        try:
            ip = ipaddress.IPv4Address(m.group(1))
        except ValueError:
            continue
        add(m, "ip" if masker._ipv4_internal(ip) else "ip_public")
    for m in IPV6_RE.finditer(text):
        try:
            ip = ipaddress.IPv6Address(m.group(1))
        except ValueError:
            continue
        if any(ip in n for n in PRIVATE_V6) or any(n.version == 6 and ip in n for n in masker.cidrs):
            add(m, "ip", 1)
    if masker.cfg["mask_mac"]:
        for m in MAC_RE.finditer(text):
            add(m, "ip", 1)
        for m in CISCO_MAC_RE.finditer(text):
            add(m, "ip", 1)
    if masker.cfg.get("mask_pii", True):
        for m in IBAN_RE.finditer(text):
            add(m, "pii", 1)
        for m in CARD_GROUPED_RE.finditer(text):
            if _luhn(m.group(1)):
                add(m, "pii", 1)
        for m in SAUDI_PHONE_RE.finditer(text):
            add(m, "pii", 1)
        for m in LABELED_NUM_RE.finditer(text):
            add(m, "pii", 3)
        for m in SID_RE.finditer(text):
            add(m, "pii", 1)
        for m in GUID_RE.finditer(text):
            add(m, "pii", 1)
    if masker.dkw_word_re:
        for m in masker.dkw_word_re.finditer(text):
            add(m, "host", 1)
    if masker.cfg.get("mask_hosts", True):
        for m in HOST_ANCHOR_RE.finditer(text):
            if _host_ok(masker, m.group(2), _host_strong(m.group(1))):
                add(m, "host", 2)
        for m in HOST_PAT_RE.finditer(text):
            if _host_ok(masker, m.group(1)):
                add(m, "host", 1)
        for m in HOST_PAT_LC_RE.finditer(text):
            if _host_ok(masker, m.group(1)):
                add(m, "host", 1)
    if masker.identity_re:
        for m in masker.identity_re.finditer(text):
            add(m, "org")
    for v, cat in masker.ai_terms.items():
        if _ar_norm(v) in masker.ai_ignore:
            continue
        for m in re.finditer(_bnd(v), text, re.I):
            add(m, _TAG_FOR_PREFIX.get(cat, "person"))
            add(m, "ai")
    for v, cat in list(masker.fixed_terms.items()) + list(masker.session_terms.items()):
        for m in re.finditer(_bnd(v), text, re.I):
            add(m, _TAG_FOR_PREFIX.get(cat, "kw"))
    for cat in ("person", "user", "host", "kw", "org", "loc", "dom", "id", "phone", "acct", "card"):
        tag_ = _TAG_FOR_PREFIX[cat]
        reals = sorted({masker.rev[t.lower()] for t in masker.fwd[cat].values()
                        if len(masker.rev.get(t.lower(), "")) >= 2}, key=len, reverse=True)
        if reals:
            for m in re.finditer("|".join(_bnd(r) for r in reals), text, re.I):
                add(m, tag_)
    if masker.name_full_re:
        for m in masker.name_full_re.finditer(text):
            add(m, "person")
    if masker.name_part_re:
        for m in masker.name_part_re.finditer(text):
            add(m, "person")
    if masker.kw_re:
        for m in masker.kw_re.finditer(text):
            add(m, "kw")
    prot = masker.protected_re()
    if prot:                                                 # "Do not hide" values are not colored
        keep = [(m.start(), m.end()) for m in prot.finditer(text)]
        spans = [sp for sp in spans if not any(a < sp[1] and sp[0] < b for a, b in keep)]
    return spans


# ============================== GUI ==============================
# plain tkinter so there's nothing extra to install. dark grey + orange.
BG = "#1E1F22"
PANEL = "#2B2D31"
FIELD = "#141518"
BORDER = "#3A3C42"
FG = "#E8E8E8"
MUTED = "#9AA0A6"
ACCENT = "#FF7A1A"
ACCENT_HOVER = "#FF9440"
ACCENT_DARK = "#CC5F0F"
ON_ACCENT = "#17181A"

HL = {   # tag: (label, color)  - lowest priority first
    "ip_public": ("Public IP (kept)", "#7D8590"),
    "kw": ("Keyword", "#FFAB76"),
    "host": ("Host", "#FFD54F"),
    "user": ("User / Email", "#81C784"),
    "person": ("Person", "#F48FB1"),
    "domain": ("Domain", "#C792EA"),
    "ip": ("IP / MAC", "#4FC3F7"),
    "org": ("Organization", "#4DD0B8"),
    "pii": ("ID / account / phone", "#F0A030"),
    "secret": ("Secret (deleted)", "#FF5370"),
}

# Windows virtual-key codes -> work with any keyboard language (Arabic included)
_VK_ACTIONS = {65: "selectall", 67: "copy", 86: "paste", 88: "cut", 90: "undo", 89: "redo"}
_KS_ACTIONS = {"a": "selectall", "c": "copy", "v": "paste", "x": "cut", "z": "undo", "y": "redo"}
# text zoom: +1 bigger, -1 smaller, 0 back to normal. Windows virtual-key codes, so any layout works.
_VK_ZOOM = {187: 1, 107: 1, 189: -1, 109: -1, 48: 0, 96: 0}          # = / num+ / - / num- / 0 / num0
_KS_ZOOM = {"plus": 1, "equal": 1, "kp_add": 1, "minus": -1, "kp_subtract": -1, "0": 0, "kp_0": 0}
TEXT_SIZE = 11
TEXT_SIZE_RANGE = (7, 32)


def _dark_titlebar(win):
    """Windows 10/11: dark title bar; Windows 11: caption painted in the app's gray."""
    try:
        from ctypes import windll, byref, sizeof, c_int
        win.update_idletasks()
        hwnd = windll.user32.GetParent(win.winfo_id())

        def colorref(h):
            h = h.lstrip("#")
            return int(h[4:6] + h[2:4] + h[0:2], 16)
        for attr, value in ((20, 1), (19, 1), (35, colorref(BG)), (36, colorref(FG)), (34, colorref(BG))):
            v = c_int(value)
            windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, byref(v), sizeof(v))
        win.wm_attributes("-alpha", 0.99)     # force repaint of the caption
        win.wm_attributes("-alpha", 1.0)
    except Exception:
        pass


def asset(name):
    """Path of a file in assets/ (next to the script, or inside the built app), or None."""
    from pathlib import Path
    for base in (getattr(sys, "_MEIPASS", None), Path(sys.executable).parent, Path(__file__).resolve().parent):
        if base and (Path(base) / "assets" / name).is_file():
            return str(Path(base) / "assets" / name)
    return None


def _set_icon(win):
    """Kitman's logo as the window icon (a plain orange square if the file is missing)."""
    import tkinter as tk
    big, small = asset("kitman.png"), asset("kitman-small.png")
    if big and small:
        try:
            imgs = (tk.PhotoImage(file=big), tk.PhotoImage(file=small))
            win.iconphoto(True, *imgs)
            win._icon_ref = imgs
            return
        except tk.TclError:
            pass
    try:
        size = 32
        img = tk.PhotoImage(width=size, height=size)
        rows = []
        for y in range(size):
            row = []
            for x in range(size):
                corner = min(x, size - 1 - x) + min(y, size - 1 - y)
                if corner < 3:
                    c = BG
                elif 12 <= y <= 19 and 6 <= x <= 25:
                    c = "#2B2D31"
                else:
                    c = ACCENT
                row.append(c)
            rows.append("{" + " ".join(row) + "}")
        img.put(" ".join(rows))
        win.iconphoto(True, img)
        win._icon_ref = img
    except Exception:
        pass


def run_gui(start_hidden=False, clip_mod=None):
    """start_hidden: open straight to the tray icon (used when Windows starts)."""
    start_hidden = start_hidden or "--tray" in sys.argv
    if sys.platform.startswith("win") and clip_mod is None:
        try:
            import kitman_shortcut as clip_mod              # clipboard button + tray icon, same process
        except BaseException as e:                       # never block the main window over it
            print("clipboard helper unavailable:", e)
            clip_mod = None
    if clip_mod is not None and not clip_mod.claim_instance():
        return                                           # already running - its window was brought up
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, simpledialog

    is_win = sys.platform.startswith("win")
    if is_win:
        try:
            from ctypes import windll
            windll.shcore.SetProcessDpiAwareness(1)   # sharp text on high-DPI screens
        except Exception:
            pass
    masker = Masker(load_config())
    set_lang(resolve_lang(masker.cfg))
    shared = SharedMapping(masker)
    shared.pull()                                    # pick up what the clipboard helper masked
    root = tk.Tk()
    strict = (sys.platform.startswith("win") and getattr(sys, "frozen", False)
              and bool(masker.cfg.get("strict_lock", False)))
    if strict:
        root.withdraw()                      # nothing is shown until the network lock is confirmed
    root.title(APP_NAME)
    root.geometry("1280x800")
    root.minsize(980, 640)
    root.configure(bg=BG)

    ui_font = ("Segoe UI", 10) if is_win else ("DejaVu Sans", 10)
    ui_bold = (ui_font[0], 10, "bold")
    # one shared font for every text box (main window and clipboard window): zooming
    # changes its size and every box follows
    from tkinter import font as tkfont
    _mono_family = "Consolas" if is_win else "DejaVu Sans Mono"
    try:
        _size = int(masker.cfg.get("text_size", TEXT_SIZE))
    except (TypeError, ValueError):
        _size = TEXT_SIZE
    _size = max(TEXT_SIZE_RANGE[0], min(TEXT_SIZE_RANGE[1], _size))
    mono = tkfont.Font(root=root, family=_mono_family, size=_size)
    mono_bold = tkfont.Font(root=root, family=_mono_family, size=_size, weight="bold")

    # ---- theme -----------------------------------------------------------
    st = ttk.Style(root)
    st.theme_use("clam")
    st.configure(".", background=BG, foreground=FG, fieldbackground=FIELD, bordercolor=BORDER,
                 lightcolor=BG, darkcolor=BG, troughcolor=FIELD, focuscolor=ACCENT, font=ui_font)
    st.configure("TFrame", background=BG)
    st.configure("Panel.TFrame", background=PANEL)
    st.configure("TLabel", background=BG, foreground=FG)
    st.configure("Muted.TLabel", background=BG, foreground=MUTED)
    st.configure("PanelTitle.TLabel", background=PANEL, foreground=FG, font=ui_bold)
    st.configure("Brand.TLabel", background=BG, foreground=ACCENT, font=(ui_font[0], 17, "bold"))
    st.configure("BrandSep.TLabel", background=BG, foreground=MUTED, font=(ui_font[0], 15))
    st.configure("Status.TLabel", background=PANEL, foreground=MUTED, padding=(12, 6))
    st.configure("Warn.TLabel", background=BG, foreground="#FF6B6B", font=ui_bold)

    st.configure("TButton", background="#3A3C42", foreground=FG, borderwidth=0, padding=(14, 8),
                 font=ui_bold, focusthickness=0)
    st.map("TButton", background=[("pressed", "#2F3136"), ("active", "#4A4D55")],
           foreground=[("disabled", "#5F636A")])
    st.configure("Small.TButton", padding=(10, 4), font=ui_font)
    st.configure("Accent.TButton", background=ACCENT, foreground=ON_ACCENT, padding=(24, 9),
                 font=(ui_font[0], 11, "bold"))
    st.map("Accent.TButton", background=[("pressed", ACCENT_DARK), ("active", ACCENT_HOVER)],
           foreground=[("active", ON_ACCENT)])
    st.configure("AccentSmall.TButton", background=ACCENT, foreground=ON_ACCENT, padding=(12, 4), font=ui_bold)
    st.map("AccentSmall.TButton", background=[("pressed", ACCENT_DARK), ("active", ACCENT_HOVER)])

    st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(10, 6, 10, 0))
    st.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(20, 9), borderwidth=0,
                 font=ui_bold)
    st.map("TNotebook.Tab", background=[("selected", ACCENT), ("active", "#3A3C42")],
           foreground=[("selected", ON_ACCENT), ("active", FG)])

    st.configure("Treeview", background=FIELD, fieldbackground=FIELD, foreground=FG,
                 rowheight=mono.metrics("linespace") + 10,     # follows the text size (and high-DPI screens)
                 borderwidth=0, font=mono)
    st.map("Treeview", background=[("selected", ACCENT)], foreground=[("selected", ON_ACCENT)])
    st.configure("List.Treeview", background=FIELD, fieldbackground=FIELD, foreground=FG,
                 rowheight=mono.metrics("linespace") + 6,
                 borderwidth=0, font=mono)
    st.map("List.Treeview", background=[("selected", ACCENT)], foreground=[("selected", ON_ACCENT)])
    st.configure("Treeview.Heading", background=PANEL, foreground=ACCENT, font=ui_bold, relief="flat",
                 padding=(8, 6))
    st.map("Treeview.Heading", background=[("active", "#3A3C42")])
    st.configure("Vertical.TScrollbar", background="#3A3C42", troughcolor=FIELD, bordercolor=FIELD,
                 arrowcolor=MUTED, lightcolor="#3A3C42", darkcolor="#3A3C42")
    st.map("Vertical.TScrollbar", background=[("active", ACCENT)])
    for w in ("TCheckbutton", "TRadiobutton"):
        st.configure(w, background=BG, foreground=FG, indicatorbackground=FIELD,
                     indicatorforeground=ON_ACCENT, focusthickness=0)
        st.map(w, background=[("active", BG)], foreground=[("active", ACCENT_HOVER)],
               indicatorbackground=[("selected", ACCENT), ("active", "#3A3C42")])
    st.configure("TEntry", fieldbackground=FIELD, foreground=FG, insertcolor=ACCENT, bordercolor=BORDER,
                 padding=6)
    st.map("TEntry", bordercolor=[("focus", ACCENT)])
    st.configure("Search.TEntry", fieldbackground=FIELD, foreground=FG, insertcolor=ACCENT, bordercolor="#3A3C42",
                 lightcolor=PANEL, darkcolor=PANEL, padding=(6, 1))
    st.map("Search.TEntry", bordercolor=[("focus", ACCENT)])
    st.configure("TPanedwindow", background=BG)
    st.configure("Sash", sashthickness=8, background=BG)

    # ---- clipboard / keyboard helpers --------------------------------------
    def _select_all(w):
        if isinstance(w, tk.Text):
            w.tag_add("sel", "1.0", "end-1c")
            w.mark_set("insert", "end-1c")
        else:
            w.select_range(0, "end")
            w.icursor("end")

    def do_action(w, act):
        if act == "selectall":
            _select_all(w)
        elif act == "clear":
            if isinstance(w, tk.Text):
                w.delete("1.0", "end")
            else:
                w.delete(0, "end")
        elif act == "redo":
            w.event_generate("<<Redo>>")
        else:
            w.event_generate(f"<<{act.capitalize()}>>")
        return "break"

    zoom_save = {"job": None}

    def zoom(step):
        """step: +1 / -1, or 0 for the normal size. Remembered for next time."""
        lo, hi = TEXT_SIZE_RANGE
        size = TEXT_SIZE if step == 0 else max(lo, min(hi, int(mono.cget("size")) + step))
        mono.configure(size=size)
        mono_bold.configure(size=size)
        bidi.resize(size)
        st = ttk.Style()
        st.configure("Treeview", rowheight=mono.metrics("linespace") + 10)
        st.configure("List.Treeview", rowheight=mono.metrics("linespace") + 6)
        status.set(_("Text size: {n}").format(n=size))
        masker.cfg["text_size"] = size
        if zoom_save["job"]:
            root.after_cancel(zoom_save["job"])
        zoom_save["job"] = root.after(800, lambda: save_config(masker.cfg))
        return "break"

    def zoom_key_step(e):
        return _VK_ZOOM.get(e.keycode) if is_win else _KS_ZOOM.get(e.keysym.lower())

    def on_ctrl_wheel(e):
        """Ctrl + mouse wheel. A touchpad pinch reaches Windows apps as this too."""
        up = e.delta > 0 if is_win else e.num == 4
        return zoom(1 if up else -1)

    def on_ctrl_key(e):
        act = _VK_ACTIONS.get(e.keycode) if is_win else _KS_ACTIONS.get(e.keysym.lower())
        if act:
            return do_action(e.widget, act)
        step = zoom_key_step(e)
        if step is not None:
            return zoom(step)
        return None

    menu = tk.Menu(root, tearoff=0, bg=PANEL, fg=FG, activebackground=ACCENT, activeforeground=ON_ACCENT,
                   bd=0, font=ui_font)
    menu_target = {}
    for label, act, acc in (("Cut", "cut", "Ctrl+X"), ("Copy", "copy", "Ctrl+C"), ("Paste", "paste", "Ctrl+V"),
                            (None, None, None), ("Select all", "selectall", "Ctrl+A"),
                            ("Undo", "undo", "Ctrl+Z"), (None, None, None), ("Clear", "clear", "")):
        if label is None:
            menu.add_separator()
        else:
            menu.add_command(label=_(label), accelerator=acc,
                             command=lambda a=act: do_action(menu_target["w"], a))

    menu_static = menu.index("end") + 1
    teach_targets = set()

    def teach(key, value):
        """Hide -> Always: add the value to a Settings list (this is how you 'teach' the tool)."""
        n = _ar_norm(value)
        for k in ("never_hide", "ai_ignore"):
            masker.cfg[k] = [x for x in masker.cfg.get(k, []) if _ar_norm(x) != n]
        masker.session_keep = {x for x in masker.session_keep if _ar_norm(x) != n}
        if value.lower() not in (x.lower() for x in masker.cfg[key]):
            masker.cfg[key] = masker.cfg[key] + [value]
        masker.compile()
        save_config(masker.cfg)
        redraw = list_editors_ref.get(key)
        if redraw:
            redraw()
        for t_ in (in1, in2):
            t_._refresh()
        do_mask()
        status.set(_("🔒 “{value}” will always be hidden (added to Settings).").format(value=value))
    list_editors_ref = {}

    def hide_once(value, cat):
        masker.hide_once(value, cat)
        do_mask()
        status.set(_("🔒 “{value}” hidden for this session only.").format(value=value))

    def keep(value, always):
        masker.keep_value(value, always)
        if always:
            save_config(masker.cfg)
            for redraw in list_editors_ref.values():
                redraw()
        do_mask()
        status.set((_("👁 “{value}” will never be hidden (saved in Settings).") if always
                    else _("👁 “{value}” will stay visible this session.")).format(value=value))

    _HL_TAGS = ("ip", "domain", "host", "user", "person", "org", "pii", "kw", "secret", "ip_public")
    sub_menus = []

    def _value_at(w, x, y):
        """The real value the user points at: the selection, or the colored item / placeholder under the mouse."""
        if not isinstance(w, tk.Text):
            return None
        masked = w in (out1,)
        if w.tag_ranges("sel"):
            v = w.get("sel.first", "sel.last").strip()
            if v and "\n" not in v and len(v) <= 80:
                return _real_of(v) if masked else v
            return None
        idx = w.index(f"@{x},{y}")
        if masked:
            line, col = (int(n) for n in idx.split("."))
            text = w.get(f"{line}.0", f"{line}.end")
            for rx in (WORD_TOKEN_RE, PLACE_V4_RE):
                for m in rx.finditer(text):
                    if m.start() <= col <= m.end():
                        return _real_of(m.group(0))
            return None
        for tag in _HL_TAGS:
            if tag in w.tag_names(idx):
                r = w.tag_prevrange(tag, f"{idx}+1c")
                if r:
                    return w.get(*r).strip() or None
        return None

    def _as_ip(v):
        """'10.1.2.3' -> '10.1.2.3/32' (same for IPv6), anything else -> None."""
        try:
            ip = ipaddress.ip_address(v.strip())
        except ValueError:
            return None
        return f"{ip}/{ip.max_prefixlen}"

    def _real_of(v):
        if v.lower() in masker.rev:
            return masker.rev[v.lower()]
        m = PLACE_V4_RE.fullmatch(v)
        if m:
            return masker._real_ipv4(*m.groups()) or v
        return v

    def _resolve_text(s):
        """Replace every placeholder inside a selection with its real value (so a half-masked
        name like 'PERSON2 معطي عياشه' becomes the full real name)."""
        s = WORD_TOKEN_RE.sub(lambda m: masker.rev.get(m.group(0).lower(), m.group(0)), s)
        s = PLACE_V4_RE.sub(lambda m: masker._real_ipv4(*m.groups()) or m.group(0), s)
        return re.sub(r"\s+", " ", s).strip()

    def _selected_text(w):
        if isinstance(w, tk.Text) and w.tag_ranges("sel"):
            sel = bidi.selected(w)
            if sel.strip() and "\n" not in sel and len(sel) <= 120:
                return sel.strip()
        return None

    def teach_full_name(w):
        """'Teach as full name': take the selection (even if partly masked), store the whole real
        name as one Person, and re-mask so all its pieces share one placeholder."""
        sel = _selected_text(w)
        if not sel:
            status.set(_("Select the full name first (drag over it), then choose this."))
            return
        name = _resolve_text(sel).strip(" \t.,:;!?\"'()[]{}<>«»،؛")
        if len(name) < 2:
            return
        teach("person_names", name)
        masker.unify_person_variants()
        do_mask()
        status.set(_("🧑 Learned full name: “{name}” (will hide as one person everywhere).").format(name=name))

    def on_right_click(e):
        menu_target["w"] = e.widget
        e.widget.focus_set()
        if menu.index("end") >= menu_static:
            menu.delete(menu_static, "end")
        while sub_menus:
            sub_menus.pop().destroy()
        w = e.widget
        sel_txt = _selected_text(w) if w in teach_targets else None
        if sel_txt and re.search(r"[^\W\d_]", sel_txt) and not _as_ip(sel_txt):     # names only, not IPs / numbers
            disp = _resolve_text(sel_txt)
            disp = (disp if len(disp) <= 30 else disp[:28] + "…")
            menu.add_separator()
            menu.add_command(label=_("🧑  Teach as full name:  “{name}”").format(name=disp),
                             command=lambda: teach_full_name(w))
        val = _value_at(w, e.x, e.y) if w in teach_targets else None
        if val:
            short = val if len(val) <= 28 else val[:26] + "…"

            def sub():
                m_ = tk.Menu(menu, tearoff=0, bg=PANEL, fg=FG, activebackground=ACCENT,
                             activeforeground=ON_ACCENT, bd=0, font=ui_font)
                sub_menus.append(m_)
                return m_
            hide_m, hide_always, hide_once_m, keep_m = sub(), sub(), sub(), sub()
            ip_val = _as_ip(val)
            always_items = [("Person", "person_names"), ("Organization identity", "identity_terms"),
                            ("Host / device", "host_names"), ("User / account", "user_names"),
                            ("ID / account / phone", "id_values"), ("Keyword", "keywords"),
                            ("Domain keyword (hide anything containing it)", "domain_keywords")]
            once_items = [("Person", "person"), ("Organization", "org"), ("Place", "loc"),
                          ("Host / device", "host"), ("User / account", "user"), ("Domain", "dom"),
                          ("ID / account / phone", "id"), ("Keyword", "kw")]
            if "." in val and " " not in val and not ip_val:
                always_items.insert(-1, ("Internal domain", "internal_domains"))
            if ip_val:
                always_items = [("IP address", "internal_cidrs")]
                once_items = [("IP address", "ip")]
            for label, key in always_items:
                v_ = ip_val if key == "internal_cidrs" else val
                hide_always.add_command(label=_(label), command=lambda k=key, v=v_: teach(k, v))
            for label, cat in once_items:
                v_ = ip_val if cat == "ip" else val
                hide_once_m.add_command(label=_(label), command=lambda c_=cat, v=v_: hide_once(v, c_))
            hide_m.add_cascade(label=_("Always  (saved in Settings)"), menu=hide_always)
            hide_m.add_cascade(label=_("Only this time"), menu=hide_once_m)
            keep_m.add_command(label=_("Always  (saved in Settings)"), command=lambda v=val: keep(v, True))
            keep_m.add_command(label=_("Only this time"), command=lambda v=val: keep(v, False))
            menu.add_separator()
            menu.add_cascade(label=_("🔒  Hide  “{value}”").format(value=short), menu=hide_m)
            menu.add_cascade(label=_("👁  Do not hide  “{value}”").format(value=short), menu=keep_m)
        menu.tk_popup(e.x_root, e.y_root)
        return "break"

    def wire_editing(w):
        w.bind("<Control-KeyPress>", on_ctrl_key)
        if is_win:
            w.bind("<Control-MouseWheel>", on_ctrl_wheel)      # beats the box's own scroll-on-wheel
        else:
            w.bind("<Control-Button-4>", on_ctrl_wheel)
            w.bind("<Control-Button-5>", on_ctrl_wheel)
        w.bind("<Button-3>", on_right_click)
        if sys.platform == "darwin":
            w.bind("<Button-2>", on_right_click)

    # ---- layout pieces ---------------------------------------------------
    def get(t):
        return bidi.real(t, t.get("1.0", "end-1c"))

    def smart_put(t, s):
        """Replace the text but touch only the changed lines, and keep the scroll position (no jumping)."""
        old = get(t)
        if old == s:
            return
        top = t.yview()[0]
        a, b = old.splitlines(keepends=True), s.splitlines(keepends=True)
        ops = [op for op in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if op[0] != "equal"]
        _sync_busy["on"] = True
        try:
            if len(ops) > 300:
                put(t, s)
            else:
                for _tag, i1, i2, j1, j2 in reversed(ops):
                    t.delete(f"{i1 + 1}.0", f"{i2 + 1}.0")
                    if j2 > j1:
                        t.insert(f"{i1 + 1}.0", bidi.show(t, "".join(b[j1:j2])))
                bidi.tag_rtl(t)
            t.yview_moveto(top)
        finally:
            root.after_idle(lambda: _sync_busy.update(on=False))

    def put(t, s):
        t.delete("1.0", "end")
        t.insert("1.0", bidi.show(t, s))
        bidi.tag_rtl(t)

    def editor(parent, title, mode, buttons=()):
        """Panel with title bar, buttons and a colored text box. mode: raw | masked"""
        outer = ttk.Frame(parent, style="Panel.TFrame", padding=(1, 1))
        head = ttk.Frame(outer, style="Panel.TFrame", padding=(10, 6))
        head.pack(fill="x")
        ttk.Label(head, text=title, style="PanelTitle.TLabel").pack(side="left")
        count = ttk.Label(head, text="", style="Status.TLabel", padding=(8, 0))
        count.pack(side="left")
        body = tk.Frame(outer, bg=FIELD)
        body.pack(fill="both", expand=True)
        t = tk.Text(body, wrap="word", undo=True, maxundo=-1, bg=FIELD, fg=FG, insertbackground=ACCENT,
                    selectbackground="#6B3A12", selectforeground="#FFFFFF", inactiveselectbackground="#6B3A12",
                    relief="flat", borderwidth=0,
                    highlightthickness=0, padx=12, pady=10, font=mono, spacing1=2, spacing3=2)
        sb = ttk.Scrollbar(body, orient="vertical", command=t.yview)

        def _yscroll(first, last, _sb=sb):
            _sb.set(first, last)
            cb = getattr(t, "_on_scroll", None)
            if cb:
                cb()
        t.configure(yscrollcommand=_yscroll)
        sb.pack(side="right", fill="y")
        t.pack(side="left", fill="both", expand=True)
        for tag, (_lbl, color) in HL.items():   # dict order = priority (later = on top)
            opts = {"foreground": color}
            if mode == "masked" and tag not in ("secret", "ip_public"):
                opts["font"] = mono_bold
            if tag == "secret":
                opts.update(background="#3A1E22", font=mono_bold)
            t.tag_configure(tag, **opts)
        t.tag_configure("ai", underline=True)                 # found by the local AI
        t.tag_configure("linked", background="#6B3A12", foreground="#FFFFFF")
        t.tag_raise("linked")
        t.tag_raise("sel")
        t.configure(exportselection=False)
        wire_editing(t)
        for b in buttons:
            text, cmd, style_name = b
            ttk.Button(head, text=_(text), command=lambda c=cmd: c(t), style=style_name).pack(side="right", padx=(6, 0))
        add_search(head, t)

        job = {"id": None}

        def run():
            job["id"] = None
            apply_highlight(t, mode, count)
            sr = getattr(t, "_search_refresh", None)
            if sr:
                sr()
            cb = getattr(t, "_after_change", None)
            if cb:
                cb()

        def on_mod(_e=None):
            if t.edit_modified():
                t.edit_modified(False)
                if job["id"]:
                    root.after_cancel(job["id"])
                chars = len(get(t))
                delay = 250 if chars < 40_000 else (700 if chars < 150_000 else 1500)
                job["id"] = root.after(delay, run)
        t.bind("<<Modified>>", on_mod)
        bidi.wire(t)                                     # Arabic lines read right to left on screen
        t._refresh = run
        return outer, t

    def add_search(head, t):
        """Thin search box: type to highlight, Enter = next, Shift+Enter = previous, Esc = clear."""
        t.tag_configure("search", background="#4A4220")
        t.tag_configure("search_cur", background="#C9A227", foreground="#111111")
        hits = {"list": [], "i": -1}
        q = tk.StringVar()
        info = tk.Label(head, text="", bg=PANEL, fg=MUTED, font=(ui_font[0], 9), width=7, anchor="w")
        e = ttk.Entry(head, textvariable=q, style="Search.TEntry", width=14, font=(ui_font[0], 9))
        info.pack(side="right", padx=(0, 10))
        e.pack(side="right", padx=(12, 4))
        wire_editing(e)
        PH = _("🔍  Search…")

        def placeholder(on):
            if on and not q.get():
                e.configure(foreground="#6B7078")
                q.set(PH)
            elif not on and q.get() == PH:
                q.set("")
                e.configure(foreground=FG)
        placeholder(True)
        e.bind("<FocusIn>", lambda _e: placeholder(False))
        e.bind("<FocusOut>", lambda _e: placeholder(True))

        def show(i):
            t.tag_remove("search_cur", "1.0", "end")
            if not hits["list"]:
                info.configure(text="0/0" if q.get() not in ("", PH) else "")
                return
            hits["i"] = i % len(hits["list"])
            a, b = hits["list"][hits["i"]]
            t.tag_add("search_cur", a, b)
            t.see(a)
            info.configure(text=f"{hits['i'] + 1}/{len(hits['list'])}")

        def run_search(*_):
            t.tag_remove("search", "1.0", "end")
            hits["list"], hits["i"] = [], -1
            word = q.get()
            if word in ("", PH):
                show(0)
                return
            pos, cnt = "1.0", tk.IntVar()
            while len(hits["list"]) < 5000:
                pos = t.search(word, pos, stopindex="end", nocase=True, count=cnt)
                if not pos or cnt.get() == 0:
                    break
                end = f"{pos}+{cnt.get()}c"
                hits["list"].append((pos, end))
                t.tag_add("search", pos, end)
                pos = end
            t.tag_raise("search")
            t.tag_raise("search_cur")
            t.tag_raise("sel")
            show(0)

        job = {"id": None}

        def on_type(_e=None):
            if job["id"]:
                root.after_cancel(job["id"])
            job["id"] = root.after(200, run_search)
        e.bind("<KeyRelease>", lambda ev: None if ev.keysym in ("Return", "KP_Enter", "Escape") else on_type())
        e.bind("<Return>", lambda ev: (show(hits["i"] + (-1 if ev.state & 1 else 1)), "break")[1])
        e.bind("<Escape>", lambda _e: (q.set(""), run_search(), t.focus_set(), "break")[3])
        t._search_refresh = lambda: run_search() if q.get() not in ("", PH) else None

    HILITE_LIMIT = 200_000                                 # above this, skip coloring to keep the UI fast

    def apply_highlight(t, mode, count_label=None):
        for tag in list(HL) + ["ai"]:
            t.tag_remove(tag, "1.0", "end")
        text = get(t)
        if not text:
            if count_label:
                count_label.configure(text="")
            return
        lines_n = text.count("\n") + 1
        if len(text) > HILITE_LIMIT:                        # too big to color without freezing
            if count_label:
                count_label.configure(text=_("{lines} lines  •  coloring off (large text)").format(lines=lines_n))
            return
        spans = highlight_spans(masker, text, mode)
        if len(spans) > 6000:                              # too many items to color smoothly
            if count_label:
                count_label.configure(text=_("{lines} lines  •  {items} items (coloring off)").format(
                    lines=lines_n, items=len(spans)))
            return
        bidi.tag_spans(t, text, spans)       # also follows Arabic lines shown right to left
        if count_label:
            n = len([1 for _s, _e, tg in spans if tg not in ("ip_public", "ai")])
            count_label.configure(text=_("{lines} lines  •  {n} highlighted").format(lines=lines_n, n=n))

    def legend(parent):
        """Colour key. It lives in a read-only Text so the items wrap to a second
        line on narrow windows instead of pushing the controls beside it away."""
        f = tk.Text(parent, height=1, width=1, wrap="word", bg=BG, bd=0, highlightthickness=0,
                    cursor="arrow", padx=0, pady=0, spacing1=1, spacing3=1)

        def item(*parts):
            box = tk.Frame(f, bg=BG)
            for text, fg, font, padx in parts:
                tk.Label(box, text=text, fg=fg, bg=BG, font=font).pack(side="left", padx=padx)
            f.window_create("end", window=box, padx=0)
            f.insert("end", " ")
        item((_("Colors:"), MUTED, ui_font, (0, 6)))
        for tag in ("ip", "domain", "host", "user", "person", "org", "pii", "kw", "secret", "ip_public"):
            lbl, color = HL[tag]
            item(("●", color, (ui_font[0], 12), 0), (_(lbl), MUTED, ui_font, (2, 8)))
        item((_("AI"), FG, (ui_font[0], 10, "underline"), 0), (_("= found by AI"), MUTED, ui_font, (2, 0)))
        f.configure(state="disabled")

        from tkinter import font as tkfont
        line_px = max(1, tkfont.Font(root=f, font=f.cget("font")).metrics("linespace"))

        def fit(_e=None):
            # measure real pixels: the coloured dots are taller than a text line
            try:
                px = int(f.tk.call(f._w, "count", "-update", "-ypixels", "1.0", "end"))
            except Exception:
                px = line_px
            want = max(1, -(-px // line_px))
            if int(f.cget("height")) != want:
                f.configure(height=want)
        f.bind("<Configure>", lambda e: f.after_idle(fit))
        return f

    def paste_clip(t):
        try:
            data = root.clipboard_get()
        except tk.TclError:
            status.set(_("Clipboard has no text."))
            return
        cur = get(t)
        if cur.strip():                                  # append below existing text, separated by a blank line
            t.insert("end", ("" if cur.endswith("\n") else "\n") + "\n" + bidi.show(t, data))
            bidi.tag_rtl(t)
            t.see("end")
            status.set(_("✔ Pasted below the existing text."))
        else:
            put(t, data)

    def copy_all(t):
        root.clipboard_clear()
        root.clipboard_append(get(t))
        status.set(_("✔ Copied to clipboard."))

    def clear(t):
        t.delete("1.0", "end")

    # ---- synced scrolling between left / right panes ----------------------
    sync_var = tk.BooleanVar(value=masker.cfg.get("sync_scroll", True))
    _sync_busy = {"on": False}

    def link_scroll(a, b):
        def follow(src, dst):
            def cb():
                if not sync_var.get() or _sync_busy["on"]:
                    return
                _sync_busy["on"] = True
                try:
                    top = src.index("@0,0")                 # first visible line in the source pane
                    line = int(top.split(".")[0])
                    if src.yview()[0] <= 0.0:
                        dst.yview_moveto(0.0)
                    elif src.yview()[1] >= 1.0:
                        dst.yview_moveto(1.0)
                    else:
                        dst.yview(f"{line}.0")
                finally:
                    root.after_idle(lambda: _sync_busy.update(on=False))
            return cb
        a._on_scroll = follow(a, b)
        b._on_scroll = follow(b, a)

    def _map_col(src_line, dst_line, col, end):
        """Position in one pane's line -> matching position in the other pane's line."""
        if col >= len(src_line):
            return len(dst_line)
        for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, src_line, dst_line, autojunk=False).get_opcodes():
            if (i1 <= col < i2) if not end else (i1 < col <= i2):
                if tag == "equal":
                    return j1 + (col - i1)
                return j2 if end else j1
        return len(dst_line)

    _DELIM = set(" \t\r\n,;:'\"()[]{}<>=|\\/")

    def _at_edge(line, pos):
        return pos <= 0 or pos >= len(line) or line[pos - 1] in _DELIM or line[pos] in _DELIM

    def _grow(line, pos, left):
        """Move pos to the edge of the token it's inside (so 'DOM1' <-> 'dc01.corp.local' as a whole)."""
        if left:
            while pos > 0 and line[pos - 1] not in _DELIM:
                pos -= 1
        else:
            while pos < len(line) and line[pos] not in _DELIM:
                pos += 1
        return pos

    def link_selection(a, b):
        """Select text on one side -> the same text is selected on the other side.
        The copy stays until the selection on the first side is cleared."""
        owner = {"w": None}

        def follow(src, dst):
            def on_sel(_e=None):
                try:
                    s0, s1 = src.index("sel.first"), src.index("sel.last")
                except tk.TclError:                        # selection cleared
                    if owner["w"] is src:
                        dst.tag_remove("linked", "1.0", "end")
                        owner["w"] = None
                    return
                owner["w"] = src
                src.tag_remove("linked", "1.0", "end")
                dst.tag_remove("linked", "1.0", "end")
                dst.tag_remove("sel", "1.0", "end")          # only one real selection at a time
                pts = []
                for idx, end in ((s0, False), (s1, True)):
                    line, col = (int(x) for x in idx.split("."))
                    if line > int(dst.index("end-1c").split(".")[0]):
                        return
                    sl = src.get(f"{line}.0", f"{line}.end")
                    dl = dst.get(f"{line}.0", f"{line}.end")
                    pos = _map_col(sl, dl, col, end)
                    if _at_edge(sl, col):                  # whole token selected -> match whole token
                        pos = _grow(dl, pos, left=not end)
                    pts.append(f"{line}.{pos}")
                if dst.compare(pts[0], "<", pts[1]):
                    dst.tag_add("linked", pts[0], pts[1])
                    if not dst.bbox(pts[0]):
                        dst.see(pts[0])
            src.bind("<<Selection>>", on_sel, add="+")
        follow(a, b)
        follow(b, a)

    def on_sync_toggle():
        masker.cfg["sync_scroll"] = bool(sync_var.get())
        save_config(masker.cfg)
        status.set(_("Sync scrolling ON.") if sync_var.get() else _("Sync scrolling OFF."))

    # ---- header ----------------------------------------------------------
    header = ttk.Frame(root, padding=(16, 12, 16, 4))
    header.pack(fill="x")
    ttk.Label(header, text="Kitman", style="Brand.TLabel").pack(side="left")
    ttk.Label(header, text=" / ", style="BrandSep.TLabel").pack(side="left")
    ttk.Label(header, text="كِتمان", style="Brand.TLabel").pack(side="left")      # kasra on the kaf
    ttk.Label(header, text=_("   Hide sensitive data before you share it"),
              style="Muted.TLabel").pack(side="left", pady=(6, 0))
    ttk.Label(header, text="made by Raed Alghamdi", style="Muted.TLabel").pack(side="right", pady=(6, 0))

    def switch_language():
        """Save the other language and restart the window in it (the mapping is kept)."""
        if (get(in1).strip() or get(in2).strip()) and not messagebox.askyesno(
                _("Language"), _("Switching the language restarts the window.\nThe text in the boxes will be "
                                 "cleared - the mapping stays.\n\nContinue?"), parent=root):
            return
        commit_live()
        masker.cfg["ui_lang"] = "en" if current_lang() == "ar" else "ar"
        save_config(masker.cfg)
        import subprocess
        if getattr(sys, "frozen", False):
            cmd = [sys.executable]
        else:
            py = Path(sys.executable)
            pyw = py.with_name("pythonw.exe")
            cmd = [str(pyw if pyw.exists() else py), str(Path(__file__).resolve())]
        try:
            subprocess.Popen(cmd, cwd=str(app_dir()))
        except Exception as e:
            messagebox.showerror(_("Language"), str(e), parent=root)
            return
        if not clip["app"]:                          # no tray: nobody will ask us to close, so close now
            exit_app(force=True)

    lang_btn = tk.Label(header, text="English" if current_lang() == "ar" else "العربية", bg="#2B2D31",
                        fg=ACCENT, font=(ui_font[0], 10, "bold"), padx=12, pady=3, cursor="hand2")
    lang_btn.pack(side="right", padx=(0, 16), pady=(4, 0))
    lang_btn.bind("<Button-1>", lambda e: switch_language())
    lang_btn.bind("<Enter>", lambda e: lang_btn.config(bg="#3A3D42"))
    lang_btn.bind("<Leave>", lambda e: lang_btn.config(bg="#2B2D31"))

    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=12, pady=(4, 0))
    status = tk.StringVar(value="Offline mode: all network access is disabled inside this app.   "
                                "Tip: Ctrl+Enter = Mask / Unmask")
    ttk.Label(root, textvariable=status, style="Status.TLabel", anchor="w").pack(fill="x", side="bottom")

    # ---- Tab 1: Mask -----------------------------------------------------
    t1 = ttk.Frame(nb, padding=10)
    nb.add(t1, text=_("  1  Mask  "))
    bar1 = ttk.Frame(t1)
    bar1.pack(fill="x", pady=(0, 8))
    pw1 = ttk.Panedwindow(t1, orient="horizontal")
    pw1.pack(fill="both", expand=True)
    f_in1, in1 = editor(pw1, _("ORIGINAL  (real data)"), "raw",
                        [("Clear", clear, "Small.TButton"), ("Paste", paste_clip, "Small.TButton")])
    f_out1, out1 = editor(pw1, _("SAFE TEXT  (share this with anyone)"), "masked",
                          [("Copy", lambda t: (commit_live(), copy_all(t)), "AccentSmall.TButton")])
    pw1.add(f_in1, weight=1)
    pw1.add(f_out1, weight=1)
    bottom1 = ttk.Frame(t1)
    bottom1.pack(side="bottom", fill="x", pady=(8, 0), before=pw1)       # reserved before the panes grow
    legend(bottom1).pack(side="left", fill="x", expand=True)
    ai_status = tk.StringVar(value="")
    ttk.Label(bottom1, textvariable=ai_status, style="Muted.TLabel").pack(side="left", padx=(16, 0))
    ttk.Checkbutton(bottom1, text=_("Sync scrolling (left ⇅ right)"), variable=sync_var,
                    command=on_sync_toggle).pack(side="right")
    live_var = tk.BooleanVar(value=masker.cfg.get("live_mask", True))

    def on_live_toggle():
        masker.cfg["live_mask"] = bool(live_var.get())
        save_config(masker.cfg)
        status.set(_("Live update ON - results update while you type or paste.") if live_var.get()
                   else _("Live update OFF - press MASK / UNMASK (or Ctrl+Enter)."))
        if live_var.get():
            live_preview()
            live_unmask()
    ttk.Checkbutton(bottom1, text=_("Live update"), variable=live_var,
                    command=on_live_toggle).pack(side="right", padx=(0, 18))
    link_scroll(in1, out1)
    link_selection(in1, out1)

    current_file = {"path": None}
    file_lbl = tk.StringVar(value="")
    LIVE_LIMIT = 60_000                                    # characters; bigger texts need the MASK button
    commit_job = {"id": None}
    committed = {"text": None, "key": None}

    def mask_key(text):
        """Everything that decides the masked result: the text, what the AI found, and the settings."""
        return (text, tuple(sorted(masker.ai_terms.items())), json.dumps(masker.cfg, sort_keys=True, default=str))

    def set_file(path):
        current_file["path"] = path
        file_lbl.set(f"📄 {Path(path).name}" if path else "")
        export_btn.state(["!disabled"] if path else ["disabled"])

    def do_ocr(img):
        status.set(_("Running OCR locally..."))
        root.update_idletasks()
        try:
            txt = ocr_image(img, masker.cfg.get("ocr_lang", "eng+ara"), masker.cfg.get("tesseract_cmd", ""))
        except ImportError:
            messagebox.showerror(_("OCR"), _("Install: pip install pillow pytesseract\nand install Tesseract OCR."))
            return
        except Exception as e:
            messagebox.showerror(_("OCR"), _("OCR failed:\n{error}\n\nIs Tesseract installed? (Settings -> Tesseract path)")
                                 .format(error=e))
            return
        cur = get(in1)
        if cur.strip():                                  # add the image text below what's already there
            set_file(None)
            in1.insert("end", ("" if cur.endswith("\n") else "\n") + "\n" + bidi.show(in1, txt))
            bidi.tag_rtl(in1)
            in1.see("end")
            status.set(_("OCR done - added below. ⚠ Review the text (OCR can misread IPs) before sending."))
        else:
            set_file(None)
            put(in1, txt)
            status.set(_("OCR done. ⚠ Review the text (OCR can misread IPs) before sending."))

    IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp", ".gif"}

    def open_file():
        types = [("Documents, text & images",
                  " ".join("*" + e for e in sorted(SUPPORTED_EXTS | IMAGE_EXTS)))] + FILE_TYPES[1:-1] + \
                [("Images", " ".join("*" + e for e in sorted(IMAGE_EXTS))), ("All files", "*.*")]
        p = filedialog.askopenfilename(filetypes=types)
        if not p:
            return
        ext = Path(p).suffix.lower()
        if ext in IMAGE_EXTS:
            try:
                from PIL import Image
            except ImportError:
                messagebox.showerror(_("OCR"), _("Install: pip install pillow pytesseract"))
                return
            do_ocr(Image.open(p))
            return
        root.configure(cursor="watch")
        root.update_idletasks()
        try:
            text = extract_text(p)
        except ImportError as e:
            messagebox.showerror(_("Open file"), _("Missing library for this file type:\n{error}\n\n"
                                                   "Install: pip install python-docx openpyxl python-pptx pymupdf")
                                 .format(error=e))
            return
        except Exception as e:
            messagebox.showerror(_("Open file"), _("Could not read the file:\n{error}").format(error=e))
            return
        finally:
            root.configure(cursor="")
        put(in1, text)
        set_file(p)
        status.set(_("Opened {name}  •  review the safe text, then 'Export masked file' "
                     "to get the same file with the values replaced.").format(name=Path(p).name))

    def image_from_clipboard():
        try:
            from PIL import ImageGrab, Image
        except ImportError:
            messagebox.showerror(_("OCR"), _("Install: pip install pillow pytesseract"))
            return
        data = ImageGrab.grabclipboard()
        if isinstance(data, list) and data:
            data = Image.open(data[0])
        if data is None or isinstance(data, list):
            status.set(_("No image in clipboard."))
            return
        do_ocr(data)

    def do_mask():
        if commit_job["id"]:
            root.after_cancel(commit_job["id"])
            commit_job["id"] = None
        text = get(in1)
        with shared.locked():
            shared.pull()
            out, st_ = masker.mask(text)
            shared.push()
        committed["text"] = text
        committed["key"] = mask_key(text)
        smart_put(out1, out)
        in1._refresh()
        refresh_map()
        parts = [f"{_(k)}: {v}" for k, v in st_.items() if v]
        status.set(_("✔ Masked  →  {details}").format(details="   ".join(parts)) if parts
                   else _("✔ Masked  →  nothing sensitive found"))

    def commit_live():
        """Save the live preview into the real mapping (so Unmask works later)."""
        text = get(in1)
        if text.strip() and committed["key"] != mask_key(text):
            do_mask()

    def live_preview():
        if not live_var.get():
            return
        text = get(in1)
        if len(text) > LIVE_LIMIT:
            status.set(_("Text is large - live preview paused. Press MASK (Ctrl+Enter)."))
            return
        shared.pull()
        out, _unused = masker.clone().mask(text)                 # preview only - real mapping untouched
        smart_put(out1, out)
        if commit_job["id"]:
            root.after_cancel(commit_job["id"])
        commit_job["id"] = root.after(1500, commit_live)    # save once typing pauses

    # ---- local AI double-check (background thread - the window never freezes) ----
    import queue
    import threading
    AI_LIMIT = 300_000
    ai = {"ner": None, "cache": {}, "busy": False, "failed": None, "pending": False}
    ai_q = queue.Queue()

    def ai_worker(lines):
        try:
            if ai["ner"] is None:
                ai_q.put(("status", _("🤖 AI: loading model (first time only)…")))
                ai["ner"] = LocalNER()
            ai_q.put(("status", _("🤖 AI: checking {n} line(s)…").format(n=len(lines))))
            ai_q.put(("done", {ln: ai["ner"].line_entities(ln) for ln in lines}))
        except ImportError:
            ai_q.put(("fail", "libraries missing - run: pip install onnxruntime tokenizers numpy"))
        except FileNotFoundError:
            ai_q.put(("fail", NO_MODEL))         # no model installed: stay quiet about it
        except Exception as e:
            ai_q.put(("fail", str(e)[:120]))

    NO_MODEL = "optional - no model in models\\ner"

    def ai_poll():
        try:
            while True:
                kind, data = ai_q.get_nowait()
                if kind == "status":
                    ai_status.set(data)
                elif kind == "fail":
                    ai["failed"], ai["busy"] = data, False
                    ai_status.set("" if data == NO_MODEL else _("🤖 AI off: {reason}").format(reason=_(data)))
                elif kind == "done":
                    ai["busy"] = False
                    if len(ai["cache"]) > 20000:
                        ai["cache"].clear()
                    ai["cache"].update(data)
                    apply_ai()
                    if ai["pending"]:
                        ai["pending"] = False
                        ai_kick()
        except queue.Empty:
            pass
        if ai["busy"]:
            root.after(150, ai_poll)

    def ai_kick():
        if not masker.cfg.get("ai_check", True):
            ai_status.set(_("🤖 AI: off"))
            return
        if ai["failed"]:
            ai_status.set("" if ai["failed"] == NO_MODEL else
                          _("🤖 AI off: {reason}").format(reason=_(ai["failed"])))
            return
        text = get(in1)
        if len(text) > AI_LIMIT:
            ai_status.set(_("🤖 AI: text too large - skipped"))
            return
        todo = [ln for ln in dict.fromkeys(text.splitlines()) if ln.strip() and ln not in ai["cache"]]
        if not todo:
            apply_ai()
            return
        if ai["busy"]:
            ai["pending"] = True
            return
        ai["busy"] = True
        threading.Thread(target=ai_worker, args=(todo,), daemon=True).start()
        root.after(150, ai_poll)

    def apply_ai():
        text = get(in1)
        ents = [e for ln in dict.fromkeys(text.splitlines()) for e in ai["cache"].get(ln, [])]
        new = masker.add_ai_entities(ents)
        active = live_var.get() or committed["text"] == text
        if new and active:
            do_mask()                                       # create tokens for the new AI finds
        merged = masker.unify_person_variants()            # then link different writings of one person
        if merged and active:
            do_mask()                                       # re-apply with the linked placeholders
        ai_status.set(_("🤖 AI: ✔ checked")
                      + (_("  •  +{n} more hidden").format(n=new) if new else "")
                      + (_("  •  {n} name form(s) linked").format(n=merged) if merged else ""))

    def on_in1_change():
        live_preview()
        ai_kick()
    in1._after_change = on_in1_change
    teach_targets.update({in1, out1})
    out1.bind("<<Copy>>", lambda _e: commit_live(), add="+")     # Ctrl+C / right-click copy also saves

    def export_file():
        src = current_file["path"]
        if not src:
            return
        if ai["busy"] and not messagebox.askyesno(
                _("Export"), _("The AI is still checking the text.\nExport now anyway? (Wait a moment for full coverage.)")):
            return
        commit_live()
        ext = Path(src).suffix.lower()
        dst = filedialog.asksaveasfilename(initialfile=f"{Path(src).stem}_masked{ext}", defaultextension=ext,
                                           filetypes=[(ext.upper().lstrip(".") + " file", "*" + ext)])
        if not dst:
            return
        if Path(dst).resolve() == Path(src).resolve():
            messagebox.showerror(_("Export"), _("Choose a different name - the original file must not be overwritten."))
            return
        root.configure(cursor="watch")
        status.set(_("Exporting... (big PDFs can take a few seconds)"))
        root.update_idletasks()
        try:
            rep_ = export_masked(masker, src, dst)
        except ImportError as e:
            messagebox.showerror(_("Export"), _("Missing library:\n{error}\n\n"
                                                "Install: pip install python-docx openpyxl python-pptx pymupdf")
                                 .format(error=e))
            return
        except Exception as e:
            messagebox.showerror(_("Export"), _("Export failed:\n{error}").format(error=e))
            return
        finally:
            root.configure(cursor="")
        shared.push()
        refresh_map()
        msg = [f"Saved:  {dst}", f"Changed parts:  {rep_['changed']}"]
        if rep_["warnings"]:
            msg += ["", "Notes:"] + ["•  " + w for w in rep_["warnings"]]
        if rep_["leaks"]:
            msg += ["", "⚠  STILL FOUND in the exported file - check before sharing:"] + \
                   ["•  " + x for x in rep_["leaks"][:12]]
            messagebox.showwarning(_("Export - check needed"), "\n".join(msg))
        else:
            msg += ["", "✔  Leak check passed: nothing sensitive was found in the exported file."]
            messagebox.showinfo(_("Export done"), "\n".join(msg))
        status.set(_("✔ Exported {name}").format(name=Path(dst).name))

    ttk.Button(bar1, text=_("📂  Open file"), command=open_file).pack(side="left")
    ttk.Button(bar1, text=_("📋  Clipboard image → Text"), command=image_from_clipboard).pack(side="left", padx=8)
    ttk.Label(bar1, textvariable=file_lbl, style="Muted.TLabel").pack(side="left", padx=8)
    ttk.Button(bar1, text=_("MASK  ➜"), command=do_mask, style="Accent.TButton").pack(side="right")
    export_btn = ttk.Button(bar1, text=_("💾  Export masked file"), command=export_file)
    export_btn.pack(side="right", padx=8)
    export_btn.state(["disabled"])

    # ---- Tab 2: Unmask ---------------------------------------------------
    t2 = ttk.Frame(nb, padding=10)
    nb.add(t2, text=_("  2  Unmask  "))
    bar2 = ttk.Frame(t2)
    bar2.pack(fill="x", pady=(0, 8))
    pw2 = ttk.Panedwindow(t2, orient="horizontal")
    pw2.pack(fill="both", expand=True)
    f_in2, in2 = editor(pw2, _("AI ANSWER  (with fake values)"), "masked",
                        [("Clear", clear, "Small.TButton"), ("Paste", paste_clip, "Small.TButton")])
    f_out2, out2 = editor(pw2, _("REAL ANSWER  (restored)"), "raw",
                          [("Copy", copy_all, "AccentSmall.TButton")])
    pw2.add(f_in2, weight=1)
    pw2.add(f_out2, weight=1)
    warn_var = tk.StringVar()
    ttk.Label(t2, textvariable=warn_var, style="Warn.TLabel", wraplength=1150, justify="left").pack(fill="x", pady=(6, 0))
    bottom2 = ttk.Frame(t2)
    bottom2.pack(side="bottom", fill="x", pady=(6, 0), before=pw2)
    legend(bottom2).pack(side="left", fill="x", expand=True)
    ttk.Checkbutton(bottom2, text=_("Sync scrolling (left ⇅ right)"), variable=sync_var,
                    command=on_sync_toggle).pack(side="right")
    ttk.Checkbutton(bottom2, text=_("Live update"), variable=live_var,
                    command=on_live_toggle).pack(side="right", padx=(0, 18))
    link_scroll(in2, out2)
    link_selection(in2, out2)

    def do_unmask(quiet=False):
        commit_live()                                       # make sure the latest masked text is in the mapping
        shared.pull()                                       # and whatever the clipboard helper added
        res, n, warns = masker.unmask(get(in2))
        smart_put(out2, res)
        warn_var.set("\n".join("⚠  " + w for w in warns))
        if not quiet:
            status.set(_("✔ Restored {n} value(s).").format(n=n))

    def live_unmask():
        if not live_var.get():
            return
        if len(get(in2)) > LIVE_LIMIT:
            status.set(_("Text is large - live update paused. Press UNMASK (Ctrl+Enter)."))
            return
        do_unmask(quiet=True)
    in2._after_change = live_unmask

    ttk.Label(bar2, text=_("Paste the AI reply on the left - the real answer appears on the right."),
              style="Muted.TLabel").pack(side="left")
    ttk.Button(bar2, text=_("UNMASK  ➜"), command=do_unmask, style="Accent.TButton").pack(side="right")

    # ---- Tab 3: Mapping --------------------------------------------------
    t3 = ttk.Frame(nb, padding=10)
    nb.add(t3, text=_("  3  Mapping table  "))
    bar3 = ttk.Frame(t3)
    bar3.pack(fill="x", pady=(0, 8))
    tf = tk.Frame(t3, bg=FIELD)
    tf.pack(fill="both", expand=True)
    tree = ttk.Treeview(tf, columns=("tok", "real", "type"), show="headings")
    for c, w, h in (("tok", 300, "Placeholder (shared)"), ("real", 520, "Real value"), ("type", 220, "Type")):
        tree.heading(c, text=_(h), anchor="w")
        tree.column(c, width=w, anchor="w")
    tsb = ttk.Scrollbar(tf, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=tsb.set)
    tsb.pack(side="right", fill="y")
    tree.pack(side="left", fill="both", expand=True)
    tree.tag_configure("odd", background="#1A1B1F")
    map_count = tk.StringVar(value="0 entries")
    ttk.Label(bar3, textvariable=map_count, style="Muted.TLabel").pack(side="left")

    def refresh_map():
        shared.pull()
        tree.delete(*tree.get_children())
        rows = masker.mapping_rows()
        for i, row in enumerate(rows):
            tree.insert("", "end", values=(row[0], row[1], _(row[2])), tags=("odd",) if i % 2 else ())
        where = (_("shared with the clipboard button  •  kept between runs, sealed for your Windows user")
                 if shared.enabled() else _("kept in memory until you close the app"))
        map_count.set(_("{n} entries  •  {where}").format(n=len(rows), where=where))

    nb.bind("<<NotebookTabChanged>>", lambda e: refresh_map() if nb.select() == str(t3) else None)

    def save_map():
        commit_live()
        try:
            import cryptography  # noqa: F401
        except ImportError:
            messagebox.showerror(_("Save"), _("Install once: pip install cryptography\n(the mapping is never saved unencrypted)"))
            return False
        pw = simpledialog.askstring(_("Password"), _("Password to encrypt the mapping file:"), show="*", parent=root)
        if not pw:
            return False
        if pw != simpledialog.askstring(_("Password"), _("Repeat password:"), show="*", parent=root):
            messagebox.showerror(_("Save"), _("Passwords do not match."))
            return False
        p = filedialog.asksaveasfilename(defaultextension=".spmap", filetypes=[("Kitman map", "*.spmap")])
        if not p:
            return False
        Path(p).write_bytes(encrypt_blob(masker.to_json(), pw))
        status.set(_("✔ Encrypted mapping saved: {path}").format(path=p))
        return True

    def load_map():
        p = filedialog.askopenfilename(filetypes=[("Kitman map", "*.spmap")])
        if not p:
            return
        pw = simpledialog.askstring(_("Password"), _("Mapping file password:"), show="*", parent=root)
        if not pw:
            return
        try:
            masker.load_json(decrypt_blob(Path(p).read_bytes(), pw))
            shared.replaced()
        except ImportError:
            messagebox.showerror(_("Load"), _("Install once: pip install cryptography"))
            return
        except Exception:
            messagebox.showerror(_("Load"), _("Wrong password or damaged file."))
            return
        refresh_map()
        status.set(_("✔ Mapping loaded."))

    def clear_map():
        if messagebox.askyesno(_("Clear"), _("Delete the current mapping?\n"
                                        "This also clears it for the clipboard button.")):
            masker.reset()
            shared.clear()
            refresh_map()
            status.set(_("Mapping cleared."))

    ttk.Button(bar3, text=_("Clear session"), command=clear_map).pack(side="right")
    ttk.Button(bar3, text=_("Load"), command=load_map).pack(side="right", padx=8)
    ttk.Button(bar3, text=_("🔒  Save (encrypted)"), command=save_map, style="AccentSmall.TButton").pack(side="right")

    # ---- Tab 4: Settings -------------------------------------------------
    t4 = ttk.Frame(nb, padding=10)
    nb.add(t4, text=_("  4  Settings  "))
    bar4 = ttk.Frame(t4)
    bar4.pack(fill="x", padx=6, pady=(0, 4))
    tip4 = ttk.Label(bar4, text=_("Lists are saved automatically.  Import a txt / csv file to add many values at once "
                                  "(IPs, domains, names and words are sorted automatically)."),
                     style="Muted.TLabel")
    ttk.Button(bar4, text=_("📤  Export lists"), command=lambda: export_lists()).pack(side="right")
    ttk.Button(bar4, text=_("📥  Import from file"), command=lambda: import_lists(),
               style="AccentSmall.TButton").pack(side="right", padx=8)
    tip4.pack(side="left", fill="x", expand=True)          # packed last: the buttons keep their room
    grid = ttk.Frame(t4)
    grid.pack(fill="both", expand=True)

    def persist(msg=None):
        masker.compile()
        save_config(masker.cfg)
        for t in (in1, out1, in2, out2):
            t._refresh()
        if msg:
            status.set(msg)

    def _valid_cidr(v):
        try:
            ipaddress.ip_network(v, strict=False)
            return True
        except ValueError:
            return False

    list_editors = {}
    list_menu = tk.Menu(root, tearoff=0, bg=PANEL, fg=FG, activebackground=ACCENT, activeforeground=ON_ACCENT,
                        bd=0, font=ui_font)

    def list_editor(parent, key, title, hint, validator=None, extra_menu=None):
        """Numbered list. Add: type + Enter / '+ Add'. Edit: double-click (in place). Remove: right-click."""
        box = ttk.Frame(parent, style="Panel.TFrame", padding=10)
        ttk.Label(box, text=title, style="PanelTitle.TLabel").pack(anchor="w")
        tk.Label(box, text=hint, bg=PANEL, fg=MUTED, font=ui_font, anchor="w").pack(fill="x", pady=(0, 6))

        row = ttk.Frame(box, style="Panel.TFrame")
        row.pack(fill="x")
        var = tk.StringVar()
        ent = ttk.Entry(row, textvariable=var)
        ent.pack(side="left", fill="x", expand=True)
        wire_editing(ent)

        lf = tk.Frame(box, bg=FIELD)
        lf.pack(fill="both", expand=True, pady=(6, 4))
        tv = ttk.Treeview(lf, columns=("n", "v"), show="headings", height=4, style="List.Treeview",
                          selectmode="extended")
        tv.heading("n", text="#", anchor="center")
        tv.heading("v", text=_("Value"), anchor="w")
        tv.column("n", width=42, minwidth=42, stretch=False, anchor="center")
        tv.column("v", width=220, anchor="w")
        sb = ttk.Scrollbar(lf, orient="vertical", command=tv.yview)
        tv.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        tv.pack(side="left", fill="both", expand=True)
        tv.tag_configure("odd", background="#1A1B1F")
        footer = tk.Label(box, text="", bg=PANEL, fg=MUTED, font=(ui_font[0], 9), anchor="w")
        footer.pack(fill="x")

        def items():
            return masker.cfg[key]

        def redraw(select=None):
            """Show the list - filtered by what is typed in the box (type to search, Enter to add)."""
            tv.delete(*tv.get_children())
            flt = _ar_norm(var.get().strip())
            shown = 0
            for i, v in enumerate(items()):
                if flt and flt not in _ar_norm(v):
                    continue
                iid = tv.insert("", "end", iid=f"i{i}", values=(i + 1, v), tags=("odd",) if shown % 2 else ())
                shown += 1
                if select is not None and i == select:
                    tv.selection_set(iid)
                    tv.see(iid)
            if flt:
                msg = (_("{shown} of {total} match   •   press Enter to add it").format(shown=shown, total=len(items()))
                       if shown else _("no match   •   press Enter to add it"))
            else:
                msg = _("{n} item(s)   •   type to search   •   double-click to edit   •   "
                        "drag / Shift / Ctrl to select many   •   Del to remove").format(n=len(items()))
            footer.configure(text=msg)

        def valid(v, skip=None):
            if not v:
                return False
            if validator and not validator(v):
                messagebox.showwarning(title, _("'{value}' is not valid here.").format(value=v), parent=root)
                return False
            if any(v.lower() == x.lower() for j, x in enumerate(items()) if j != skip):
                status.set(_("'{value}' is already in {list}.").format(value=v, list=title))
                return False
            return True

        def add(_e=None):
            v = var.get().strip()
            if valid(v):
                masker.cfg[key] = items() + [v]
                var.set("")
                redraw(select=len(items()) - 1)
                persist(_("✔ Added '{value}' to {list}.").format(value=v, list=title))
            return "break"

        # ---- in-place editing -------------------------------------------
        editing = {}

        def start_edit(iid):
            finish_edit(save=False)
            tv.see(iid)
            tv.update_idletasks()
            bbox = tv.bbox(iid, "v")
            if not bbox:
                return
            x, y, w, h = bbox
            i = int(iid[1:])
            ev = tk.StringVar(value=items()[i])
            e = tk.Entry(tv, textvariable=ev, bg="#24262B", fg=FG, insertbackground=ACCENT, relief="flat",
                         highlightthickness=1, highlightbackground=ACCENT, highlightcolor=ACCENT, font=mono)
            e.place(x=x, y=y, width=w, height=h)
            wire_editing(e)
            e.focus_set()
            e.select_range(0, "end")
            editing.update(entry=e, var=ev, index=i)
            e.bind("<Return>", lambda _e: (finish_edit(save=True), "break")[1])
            e.bind("<KP_Enter>", lambda _e: (finish_edit(save=True), "break")[1])
            e.bind("<Escape>", lambda _e: (finish_edit(save=False), "break")[1])
            e.bind("<FocusOut>", lambda _e: finish_edit(save=True))

        def finish_edit(save):
            e = editing.pop("entry", None)
            if e is None:
                return
            i, new = editing.pop("index"), editing.pop("var").get().strip()
            e.destroy()
            old = items()[i] if i < len(items()) else None
            if not save or old is None or new == old:
                return
            if not new:
                status.set(_("Empty value ignored (use right-click → Remove to delete)."))
                return
            if valid(new, skip=i):
                lst = list(items())
                lst[i] = new
                masker.cfg[key] = lst
                redraw(select=i)
                persist(_("✔ Changed '{old}' → '{new}'.").format(old=old, new=new))

        def on_double(e):
            iid = tv.identify_row(e.y)
            if iid:
                start_edit(iid)
            return "break"

        def remove(iids):
            idxs = sorted({int(x[1:]) for x in ((iids,) if isinstance(iids, str) else iids)}, reverse=True)
            if not idxs:
                return
            if len(idxs) == 1:
                q = _("Remove  '{value}'  from {list}?").format(value=items()[idxs[0]], list=title)
            else:
                q = _("Remove {n} selected item(s) from {list}?").format(n=len(idxs), list=title)
            if not messagebox.askyesno(_("Confirm remove"), q, parent=root):
                return
            lst = list(items())
            for i in idxs:
                del lst[i]
            masker.cfg[key] = lst
            redraw(select=min(idxs[-1], len(lst) - 1) if lst else None)
            persist(_("Removed {n} item(s) from {list}.").format(n=len(idxs), list=title))

        def on_right(e):
            finish_edit(save=True)
            iid = tv.identify_row(e.y)
            list_menu.delete(0, "end")
            sel = tv.selection()
            if iid and iid not in sel:                       # right-clicked outside the current selection
                tv.selection_set(iid)
                sel = (iid,)
            if iid:
                if len(sel) > 1:
                    list_menu.add_command(label=_("✕  Remove {n} selected").format(n=len(sel)),
                                          command=lambda s=sel: remove(s))
                    list_menu.add_separator()
                    list_menu.add_command(label=_("✎  Edit this one"), command=lambda: start_edit(iid))
                else:
                    list_menu.add_command(label=_("✎  Edit"), command=lambda: start_edit(iid))
                    list_menu.add_command(label=_("✕  Remove"), command=lambda: remove(iid))
            else:
                list_menu.add_command(label=_("+  Add new item"), command=lambda: ent.focus_set())
            for label, cmd in (extra_menu or []):
                list_menu.add_separator()
                list_menu.add_command(label=label, command=cmd)
            list_menu.tk_popup(e.x_root, e.y_root)
            return "break"

        def on_key(e):
            sel = tv.selection()
            if not sel:
                return None
            if e.keysym == "F2":
                start_edit(sel[0])
                return "break"
            if e.keysym == "Delete":
                remove(sel)
                return "break"
            if e.keysym.lower() == "a" and (e.state & 0x4):   # Ctrl+A selects all shown
                tv.selection_set(tv.get_children())
                return "break"
            return None

        ttk.Button(row, text=_("+ Add"), command=add, style="AccentSmall.TButton").pack(
            side="right", padx=(6, 0), before=ent)
        ent.bind("<Return>", add)
        ent.bind("<Escape>", lambda _e: var.set(""))
        var.trace_add("write", lambda *_: redraw())
        tv.bind("<Double-1>", on_double)
        tv.bind("<Button-3>", on_right)
        tv.bind("<KeyPress>", on_key)
        tv.bind("<MouseWheel>", lambda _e: finish_edit(save=True), add="+")
        redraw()
        list_editors[key] = redraw
        list_editors_ref[key] = redraw
        return box

    LIST_TITLES = {"domain_keywords": _("Domain keywords"), "internal_domains": _("Internal domains"),
                   "internal_cidrs": _("IP ranges"), "person_names": _("Person names"), "keywords": _("Other keywords"),
                   "identity_terms": _("Organization identity"), "host_names": _("Host / device names"),
                   "user_names": _("Usernames / accounts"), "id_values": _("ID / account / phone numbers"),
                   "never_hide": _("Never hide")}

    def import_lists(target=None):
        """Import a txt/csv list file. target=None -> auto-sort into all lists; else -> only that list."""
        p = filedialog.askopenfilename(
            title=_("Import list file"),
            filetypes=[("Lists: Excel, Word, PDF, PowerPoint, text", " ".join("*" + e for e in LIST_IMPORT_EXTS)),
                       ("Excel", "*.xlsx"), ("Word", "*.docx"), ("PDF", "*.pdf"), ("Text / CSV", "*.txt *.csv"),
                       ("All files", "*.*")])
        if not p:
            return
        try:
            text, loose = read_list_source(p)
        except ImportError as e:
            messagebox.showerror(_("Import"), _("Missing library:\n{error}").format(error=e), parent=root)
            return
        except Exception as e:
            messagebox.showerror(_("Import"), _("Could not read the file:\n{error}").format(error=e), parent=root)
            return
        if target:
            text = f"[{target}]\n" + re.sub(r"(?m)^\s*\[.*\]\s*$", "", text)
        parsed = parse_list_file(text, loose=loose and not target)
        new = {}
        for k, vals in parsed.items():
            have = {x.lower() for x in masker.cfg[k]}
            new[k] = [v for v in vals if v.lower() not in have]
        total = sum(len(v) for v in new.values())
        if not total:
            messagebox.showinfo(_("Import"), _("Nothing new to add - every value is already in your lists."), parent=root)
            return
        lines = [f"Add {total} new value(s) from  {Path(p).name} ?", ""]
        for k, vals in new.items():
            if vals:
                sample = ", ".join(vals[:4]) + (" …" if len(vals) > 4 else "")
                lines.append(f"•  {LIST_TITLES[k]}:  +{len(vals)}     ({sample})")
        if not messagebox.askyesno(_("Import lists"), "\n".join(lines), parent=root):
            return
        for k, vals in new.items():
            if vals:
                masker.cfg[k] = masker.cfg[k] + vals
                list_editors[k]()
        persist(_("✔ Imported {n} value(s) from {name}.").format(n=total, name=Path(p).name))

    def export_lists():
        p = filedialog.asksaveasfilename(title=_("Export lists"), initialfile="kitman_lists.xlsx",
                                         defaultextension=".xlsx",
                                         filetypes=[("Excel (colored)", "*.xlsx"), ("Text", "*.txt")])
        if not p:
            return
        try:
            if p.lower().endswith(".txt"):
                Path(p).write_text(export_list_file(masker.cfg), encoding="utf-8")
            else:
                export_lists_xlsx(masker.cfg, p)
        except Exception as e:
            messagebox.showerror(_("Export lists"), _("Could not save:\n{error}").format(error=e), parent=root)
            return
        status.set(_("✔ Lists exported to {path}   (⚠ it contains your sensitive values - keep it safe)").format(path=p))

    def _import_item(key):
        return [(_("📄  Import file into this list…"), lambda k=key: import_lists(k))]

    specs = (
        ("domain_keywords", _("Domain keywords"), _("Any domain / host containing it is hidden fully"), None,
         _import_item("domain_keywords")),
        ("internal_domains", _("Other internal domains"), _(".local / .corp / .lan are automatic"), None,
         _import_item("internal_domains")),
        ("internal_cidrs", _("Org public IP ranges (CIDR)"), _("e.g. 203.0.113.0/24  •  private ranges are automatic"),
         _valid_cidr, _import_item("internal_cidrs")),
        ("person_names", _("Person names"), _("Full name - Arabic or English"), None, _import_item("person_names")),
        ("keywords", _("Other keywords"), _("Systems, projects, secret words, NetBIOS name"), None,
         _import_item("keywords")),
        ("identity_terms", _("Organization identity"), _("Names, branches, cities that point to your organization"),
         None, _import_item("identity_terms")),
        ("host_names", _("Host / device names"), _("Servers or devices the rules miss"), None,
         _import_item("host_names")),
        ("user_names", _("Usernames / accounts"), _("Hidden anywhere they appear"), None,
         _import_item("user_names")),
        ("id_values", _("ID / account / phone numbers"), _("Numbers that must always be hidden"), None,
         _import_item("id_values")),
        ("never_hide", _("Never hide"), _("Values that must stay visible (from 'Do not hide → Always')"), None,
         _import_item("never_hide")),
    )
    for i, (key, title, hint, val, extra) in enumerate(specs):
        box = list_editor(grid, key, title, hint, val, extra)
        box.grid(row=i // 5, column=i % 5, sticky="nsew", padx=5, pady=5)
        grid.columnconfigure(i % 5, weight=1, uniform="cols")
    grid.rowconfigure(0, weight=1)
    grid.rowconfigure(1, weight=1)


    # options panel (below the lists)
    st.configure("Panel.TRadiobutton", background=PANEL)
    st.map("Panel.TRadiobutton", background=[("active", PANEL)])
    st.configure("Panel.TCheckbutton", background=PANEL)
    st.map("Panel.TCheckbutton", background=[("active", PANEL)])
    opts = ttk.Frame(t4, style="Panel.TFrame", padding=10)
    opts.pack(side="bottom", fill="x", padx=6, pady=(0, 6), before=grid)   # options never pushed off-screen
    flags = {}
    for i, (key, label) in enumerate((
            ("mask_private_ipv4", _("Mask private IPv4")), ("mask_all_ipv4", _("Mask ALL IPv4 (incl. public)")),
            ("mask_ipv6", _("Mask internal IPv6")), ("mask_mac", _("Mask MAC addresses")),
            ("mask_hosts", _("Mask device / host names")),
            ("mask_emails", _("Mask internal emails")), ("mask_usernames", _("Mask usernames in logs")),
            ("detect_names", _("Auto-detect person names")), ("match_name_parts", _("Hide first / last name alone")),
            ("redact_secrets", _("Delete passwords / keys / tokens")),
            ("mask_pii", _("Mask IDs / IBAN / phone / card")), ("ai_check", _("🤖 Local AI double-check")),
            ("remember_mapping", _("Remember mapping (shared, sealed)")))):
        v = tk.BooleanVar(value=masker.cfg[key])
        flags[key] = v
        ttk.Checkbutton(opts, text=label, variable=v, style="Panel.TCheckbutton").grid(
            row=i // 5, column=i % 5, sticky="w", padx=8, pady=3)
        opts.columnconfigure(i % 5, weight=1)

    opt_rows = (len(flags) + 4) // 5                 # rows used by the tick boxes above
    row2 = ttk.Frame(opts, style="Panel.TFrame")
    row2.grid(row=opt_rows, column=0, columnspan=5, sticky="ew", pady=(8, 0))
    ttk.Label(row2, text=_("IP style:"), style="PanelTitle.TLabel").grid(row=0, column=0, sticky="w", padx=(8, 4))
    ipmode_var = tk.StringVar(value=masker.cfg["ip_mode"])
    ttk.Radiobutton(row2, text=_("Same subnet together (A.A.A.A, A.A.A.B)"), variable=ipmode_var, value="subnet",
                    style="Panel.TRadiobutton").grid(row=0, column=1, sticky="w", padx=4)
    ttk.Radiobutton(row2, text=_("Every IP separate (A.A.A.A, A.A.B.A)"), variable=ipmode_var, value="single",
                    style="Panel.TRadiobutton").grid(row=0, column=2, sticky="w", padx=4)
    ttk.Label(row2, text=_("AI hides:"), style="PanelTitle.TLabel").grid(row=1, column=0, sticky="w", padx=(8, 4), pady=(4, 0))
    aiscope_var = tk.StringVar(value=masker.cfg.get("ai_scope", "related"))
    ttk.Radiobutton(row2, text=_("People + orgs/places related to my organization"), variable=aiscope_var,
                    value="related", style="Panel.TRadiobutton").grid(row=1, column=1, sticky="w", padx=4, pady=(4, 0))
    ttk.Radiobutton(row2, text=_("People + ALL organizations and places"), variable=aiscope_var, value="all",
                    style="Panel.TRadiobutton").grid(row=1, column=2, sticky="w", padx=4, pady=(4, 0))
    ttk.Label(row2, text=_("OCR languages:"), style="PanelTitle.TLabel").grid(row=0, column=3, sticky="e", padx=(16, 4))
    lang_var = tk.StringVar(value=masker.cfg["ocr_lang"])
    e1 = ttk.Entry(row2, textvariable=lang_var, width=10)
    e1.grid(row=0, column=4, sticky="w")
    ttk.Label(row2, text=_("Tesseract path:"), style="PanelTitle.TLabel").grid(row=1, column=3, sticky="e", padx=(16, 4), pady=(4, 0))
    tess_var = tk.StringVar(value=masker.cfg["tesseract_cmd"])
    e2 = ttk.Entry(row2, textvariable=tess_var, width=36)
    e2.grid(row=1, column=4, sticky="ew", pady=(4, 0))
    row2.columnconfigure(4, weight=1)
    for e in (e1, e2):
        wire_editing(e)

    def save_settings():
        for k, v in flags.items():
            masker.cfg[k] = bool(v.get())
        if masker.cfg.get("remember_mapping", True):
            shared.push()
        else:
            shared.forget()                           # switched off: remove the stored copy
        masker.cfg["ip_mode"] = ipmode_var.get()
        masker.cfg["ai_scope"] = aiscope_var.get()
        masker.cfg["ocr_lang"] = lang_var.get().strip() or "eng"
        masker.cfg["tesseract_cmd"] = tess_var.get().strip()
        persist(_("✔ Settings saved. (Lists are saved automatically • existing mapping kept)"))
        if masker.config_errors:
            messagebox.showwarning(_("Settings"), "\n".join(masker.config_errors))
        ai_kick()

    ttk.Button(row2, text=_("💾  Save options"), command=save_settings, style="Accent.TButton").grid(
        row=0, column=5, rowspan=2, sticky="e", padx=(16, 0))

    # ---- security: network lockdown ----------------------------------------
    import time
    watch = {"pause_until": 0.0}
    sec = ttk.Frame(opts, style="Panel.TFrame")
    sec.grid(row=opt_rows + 1, column=0, columnspan=5, sticky="ew", pady=(10, 0))
    ttk.Label(sec, text=_("🛡 Network lock:"), style="PanelTitle.TLabel").pack(side="left", padx=(8, 6))
    fw_var = tk.StringVar(value="checking…")
    fw_lbl = tk.Label(sec, textvariable=fw_var, bg=PANEL, fg=MUTED, font=ui_font)
    fw_lbl.pack(side="left")

    def fw_refresh():
        if not sys.platform.startswith("win"):
            fw_var.set(_("Windows only"))
            return
        miss = fw_missing()
        if not miss:
            fw_var.set(_("✔ Windows Firewall blocks this app and Tesseract (in + out)"))
            fw_lbl.configure(fg="#7BE495")
        else:
            fw_var.set(_("✖ Not locked: {names}").format(names=", ".join(p.name for p in miss)))
            fw_lbl.configure(fg="#FF6B6B")

    def do_lock():
        if not getattr(sys, "frozen", False) and not messagebox.askyesno(
                _("Network lock"), _("You are running the Python version (not the .exe).\n\n"
                "Locking will block ALL Python programs on this PC from the network "
                "(pip install won't work until you remove the rule).\n\nContinue?")):
            return
        if not fw_lock():
            messagebox.showerror(_("Network lock"), _("Windows did not allow it (admin approval needed)."))
            return
        status.set(_("Creating firewall rules… approve the Windows prompt."))
        root.after(3000, fw_refresh)

    def do_test():
        if not messagebox.askyesno(
                _("Test the lock"), _("This tries ONE connection to 192.0.2.1 - an address reserved for tests "
                                      "that doesn't exist on the internet, so nothing leaves your PC.\n"
                "If the firewall lock works, Windows blocks it.\n\nRun the test?")):
            return
        watch["pause_until"] = time.time() + 15        # the monitor ignores this one deliberate test
        ok = fw_test()
        if ok:
            messagebox.showinfo(_("Test the lock"), _("✔ Blocked - this app cannot reach the network."))
        else:
            messagebox.showwarning(_("Test the lock"), _("✖ NOT blocked - the connection went through.\n"
                                                    "Use 'Lock network' (needs admin approval)."))
    ttk.Button(sec, text=_("Test the lock"), command=do_test, style="Small.TButton").pack(side="right")
    ttk.Button(sec, text=_("🔒  Lock network (firewall)"), command=do_lock,
               style="AccentSmall.TButton").pack(side="right", padx=8)
    root.after(800, fw_refresh)

    # ---- global shortcuts --------------------------------------------------
    def on_ctrl_enter(_e=None):
        tab = nb.index(nb.select())
        if tab == 0:
            do_mask()
        elif tab == 1:
            do_unmask()
        return "break"
    root.bind_all("<Control-Return>", on_ctrl_enter)

    def on_any_ctrl_key(e):
        step = zoom_key_step(e)
        return zoom(step) if step is not None else None
    root.bind_all("<Control-KeyPress>", on_any_ctrl_key, add="+")
    if is_win:
        root.bind_all("<Control-MouseWheel>", on_ctrl_wheel, add="+")
    else:
        root.bind_all("<Control-Button-4>", on_ctrl_wheel, add="+")
        root.bind_all("<Control-Button-5>", on_ctrl_wheel, add="+")

    clip = {"app": None, "told": False}

    def exit_app(force=False):
        """Really quit (tray > Exit, or closing the window when there's no tray).
        force: Kitman is being restarted - close at once, no questions."""
        commit_live()
        if force:
            if clip["app"]:
                clip["app"].shutdown()
            root.destroy()
            return
        if not root.winfo_viewable():
            show_main()
        if (masker.rev or masker.nets) and not shared.enabled():
            ans = messagebox.askyesnocancel(
                _("Exit"), _("The mapping table will be lost when you close.\n"
                        "Save it encrypted first?"))
            if ans is None:
                return
            if ans and not save_map():
                return
        if clip["app"]:
            clip["app"].shutdown()
        root.destroy()

    def show_main():
        root.deiconify()
        root.state("normal")
        root.lift()
        root.focus_force()

    def open_text(original, direction):
        """'Open in Kitman' from the clipboard window: same text, full view, both sides."""
        show_main()
        if direction == "unmask":
            nb.select(t2)
            put(in2, original)
            do_unmask()
        else:
            nb.select(t1)
            put(in1, original)
            do_mask()

    def on_close():
        if not clip["app"]:
            exit_app()
            return
        commit_live()
        root.withdraw()                             # keep running next to the clock
        if not clip["told"]:
            clip["told"] = True
            app = clip["app"]
            app.tray.notify(app.t("bg_t"), app.t("bg"))

    root.protocol("WM_DELETE_WINDOW", on_close)

    # ---- live network monitor: any connection -> close immediately ------------
    def net_watch():
        if time.time() < watch["pause_until"]:
            root.after(3000, net_watch)
            return
        try:
            conns = own_connections()
        except ImportError:
            status.set(_("⚠ Network monitor unavailable (pip install psutil)."))
            return
        except Exception:
            conns = []
        if conns:
            try:
                import psutil
                for ch in psutil.Process().children(recursive=True):
                    ch.kill()
            except Exception:
                pass
            messagebox.showerror(_("Network activity blocked"),
                                 _("A network connection was detected and the app is closing to protect your data:"
                                   "\n\n{details}").format(details="\n".join(conns[:5])))
            os._exit(1)
        root.after(3000, net_watch)
    root.after(3000, net_watch)

    # ---- strict mode: the .exe only runs while Windows Firewall blocks it --------
    def strict_exit(msg):
        messagebox.showerror(_("Kitman - network lock"), msg, parent=root)
        os._exit(1)

    def strict_wait(tries=0):
        if not fw_missing():
            root.deiconify()
            status.set(_("🛡 Network lock confirmed - this app cannot reach the network."))
            root.after(60000, strict_recheck)
            return
        if tries >= 40:                      # ~40 s for the Windows approval prompt
            strict_exit(_("The network lock was not created, so Kitman will close.\n"
                        "Run it again and approve the Windows prompt."))
        root.after(1000, lambda: strict_wait(tries + 1))

    def strict_start():
        if not fw_missing():
            strict_wait()
            return
        names = ", ".join(p.name for p in fw_missing())
        ok = messagebox.askyesno(
            _("Kitman - network lock required"),
            _("Strict mode: Kitman only runs while Windows Firewall blocks it from the network.\n\n"
              "Not blocked yet: {names}\n\n"
              "Create the lock now? (Windows will ask for admin approval once.)").format(names=names), parent=root)
        if not ok or not fw_lock():
            strict_exit(_("Kitman cannot run without the network lock. It will close now."))
        strict_wait()

    def strict_recheck():
        if fw_missing():
            strict_exit(_("The firewall lock was removed while Kitman was running.\n"
                        "The app is closing to protect your data."))
        root.after(60000, strict_recheck)

    if strict:
        root.after(200, strict_start)
    _set_icon(root)
    if is_win:
        root.after(10, lambda: _dark_titlebar(root))

    # ---- clipboard button + tray icon, in this same process -------------------
    if clip_mod is not None:
        try:
            clip["app"] = clip_mod.ClipApp().attach(root, show_main=show_main, exit_app=exit_app,
                                                   greet=start_hidden, open_text=open_text,
                                                   fonts=(mono, mono_bold), zoom=zoom)
            status.set(_("Clipboard button is on: copy text anywhere and a Kitman button appears.   "
                       "Closing this window keeps it running next to the clock."))
        except Exception as e:
            status.set(_("Clipboard button is off: {error}").format(error=e))
    if start_hidden and clip["app"] and not strict:
        root.withdraw()
        clip["told"] = True                          # the startup balloon already explains it

    def map_watch():
        """Keep the Mapping tab live while the clipboard button adds values."""
        if root.winfo_viewable() and nb.select() == str(t3) and shared._stat() != shared.sig:
            refresh_map()
        root.after(1500, map_watch)
    root.after(1500, map_watch)
    try:
        root.mainloop()
    finally:
        if clip["app"]:
            clip["app"].shutdown()


if __name__ == "__main__":
    run_gui()
