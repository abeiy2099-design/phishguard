"""Reference lists for the rule checks. Edit here to tune detection."""

# brand -> domains the brand really sends from / links to
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "office.com", "live.com", "outlook.com", "microsoftonline.com", "office365.com"),
    "apple": ("apple.com", "icloud.com"),
    "google": ("google.com", "gmail.com", "youtube.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazonaws.com"),
    "netflix": ("netflix.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com",),
    "linkedin": ("linkedin.com",),
    "facebook": ("facebook.com", "facebookmail.com", "meta.com"),
    "instagram": ("instagram.com",),
    "wellsfargo": ("wellsfargo.com",),
    "chase": ("chase.com",),
    "bankofamerica": ("bankofamerica.com", "bofa.com"),
    "adobe": ("adobe.com",),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "usps": ("usps.com",),
    "coinbase": ("coinbase.com",),
}

# brands long enough that one typo is still a strong lookalike signal
TYPO_BRANDS = {b for b in BRANDS if len(b) >= 6}

# character substitutions used to fake brand names
HOMOGLYPHS = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "rn": "m", "vv": "w", "cl": "d"}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
    "rb.gy", "t.ly", "tiny.cc",
}

RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "rest", "icu", "cam", "quest"}

# second-level labels under which registrable domains have three labels (shortcut: not a full public suffix list)
MULTI_LABEL_SUFFIXES = {"co", "com", "org", "net", "ac", "gov", "edu", "ne", "or"}

URGENCY_PHRASES = (
    "urgent", "immediately", "within 24 hours", "within 48 hours", "account will be suspended", "suspended",
    "final notice", "action required", "unusual activity", "unusual sign-in", "expires today", "last warning",
    "verify now", "avoid suspension", "will be closed", "locked",
)

CREDENTIAL_PHRASES = (
    "password", "verify your account", "verify your identity", "confirm your identity", "login details",
    "sign in to", "log in to", "update your payment", "billing information", "social security", "ssn",
    "bank account", "credit card", "gift card", "wire transfer", "one-time code", "security code",
)

EXECUTABLE_EXTS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "ps1", "jar", "msi", "hta", "lnk",
    "iso", "img", "vhd", "dll", "cpl", "reg", "apk",
}
MACRO_EXTS = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam", "xlsb"}
ARCHIVE_EXTS = {"zip", "rar", "7z", "gz", "tar", "ace", "cab"}
HTML_EXTS = {"html", "htm", "shtml", "svg"}
DOCUMENT_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png", "csv"}
