"""Brands scammers impersonate, with their genuine registered domains."""

BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazon.ca", "amazon.com.au", "amzn.to", "amazonaws.com"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "xbox.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "goo.gl", "g.co"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "instagram.com", "meta.com", "messenger.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "telegram": {"telegram.org", "t.me"},
    "linkedin": {"linkedin.com"},
    "usps": {"usps.com"},
    "ups": {"ups.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citibank": {"citi.com", "citibank.com"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
    "paytm": {"paytm.com"},
    "irs": {"irs.gov"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "venmo": {"venmo.com"},
    "cashapp": {"cash.app"},
    "zelle": {"zellepay.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com"},
    "zoom": {"zoom.us"},
    "ebay": {"ebay.com"},
    "walmart": {"walmart.com"},
    "spotify": {"spotify.com"},
    "adobe": {"adobe.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "roblox": {"roblox.com"},
}

DISPLAY = {"bankofamerica": "Bank of America", "wellsfargo": "Wells Fargo", "citibank": "Citibank", "cashapp": "Cash App",
           "usps": "USPS", "ups": "UPS", "dhl": "DHL", "irs": "the IRS", "hdfc": "HDFC Bank", "icici": "ICICI Bank",
           "sbi": "SBI", "paypal": "PayPal", "linkedin": "LinkedIn", "whatsapp": "WhatsApp", "docusign": "DocuSign",
           "ebay": "eBay"}

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "lnkd.in", "bl.ink", "v.gd", "qr.ae"}

RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "link", "gq", "tk", "ml", "cf", "ga", "work", "support", "help", "live",
              "rest", "icu", "cyou", "buzz", "cam", "sbs", "monster", "quest", "cfd", "lol", "men", "loan", "country"}

LOGIN_WORDS = ("login", "log-in", "signin", "sign-in", "verify", "verification", "secure", "account", "update", "support",
               "wallet", "billing", "refund", "unlock", "recover", "confirm", "alert", "helpdesk", "payment", "toll", "track", "pay")
