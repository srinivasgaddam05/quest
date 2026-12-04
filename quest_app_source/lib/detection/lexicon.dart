// Starter lexicons. These are DATA, not logic: extend them as real scam samples are collected.
// Every list here is meant to be reviewed by the team (see blueprint D-11).

const String kCatOtp = 'OTP_SCAM';
const String kCatLottery = 'LOTTERY_SCAM';
const String kCatBank = 'BANK_ALERT_SCAM';
const String kCatUrgency = 'URGENCY_THREAT';
const String kCatOther = 'OTHER_TEXT_SCAM';

/// Detector rule-set version (bump when rules or lists change). Sent with every event.
const String kHeuristicVersion = 'h2';

// ---------------------------------------------------------------- URL data

/// TLDs heavily abused for throw-away phishing domains.
const Set<String> kHighRiskTlds = {
  'zip', 'mov', 'xyz', 'top', 'click', 'link', 'gq', 'ml', 'cf', 'tk', 'ga', 'icu',
  'cyou', 'monster', 'buzz', 'cam', 'sbs', 'rest', 'work', 'support', 'loan',
  'download', 'review', 'win', 'bid', 'party', 'date', 'men', 'trade', 'accountant',
  'country', 'kim', 'vip',
};

/// TLDs that are legitimate but over-represented in abuse; weaker signal.
const Set<String> kMediumRiskTlds = {
  'live', 'shop', 'online', 'site', 'host', 'space', 'fun', 'store', 'club', 'info', 'biz',
};

/// TLDs we accept for BARE domains in chat text (no http:// or www.). Deliberately excludes
/// file-like endings (zip, mov, sh, py) so "report.zip" is not treated as a website.
const Set<String> kKnownTlds = {
  'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'info', 'biz', 'io', 'co', 'in', 'us',
  'uk', 'ca', 'au', 'de', 'fr', 'es', 'it', 'nl', 'ru', 'cn', 'jp', 'kr', 'br', 'mx', 'ae',
  'sg', 'my', 'pk', 'bd', 'lk', 'np', 'id', 'ph', 'vn', 'th', 'tr', 'za', 'ng', 'ke', 'eu',
  'asia', 'me', 'tv', 'cc', 'ws', 'app', 'dev', 'ai', 'ly', 'gl', 'gd', 'im', 'ink', 'one',
  'tech', 'cloud', 'store', 'shop', 'online', 'site', 'website', 'live', 'club', 'blog',
  'news', 'today', 'xyz', 'top', 'click', 'link', 'vip', 'fun', 'space', 'host', 'pw', 'tk',
  'ml', 'ga', 'cf', 'gq', 'icu', 'cyou', 'monster', 'buzz', 'cam', 'sbs', 'rest', 'work',
  'support', 'loan', 'download', 'review', 'win', 'bid', 'party', 'date', 'men', 'trade',
  'accountant', 'country', 'kim', 'page', 'bank', 'pay', 'money', 'finance', 'secure',
  'security', 'help', 'services', 'solutions', 'agency', 'digital', 'network', 'systems',
  'center', 'world', 'life',
};

/// Two-part public suffixes, so "sbi.co.in" is treated as one registrable domain.
const Set<String> kMultiPartSuffixes = {
  'co.in', 'org.in', 'net.in', 'gov.in', 'ac.in', 'edu.in', 'res.in', 'nic.in', 'co.uk',
  'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.za', 'com.br',
  'com.cn', 'com.sg', 'com.my', 'co.jp', 'com.mx', 'com.tr', 'co.id', 'com.pk', 'com.bd',
  'com.np', 'com.lk',
};

/// Generic URL shorteners (resolved lazily, see ShortenerResolver).
const Set<String> kShorteners = {
  'bit.ly', 'tinyurl.com', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly', 'rebrand.ly',
  'shorturl.at', 'tiny.cc', 'rb.gy', 'bl.ink', 's.id', 'v.gd', 't.ly', 'shrtco.de',
  'urlz.fr', 'clck.ru', 'soo.gd', 'trib.al', 'dlvr.it', 'ift.tt', 'tr.ee', 'qr.ae',
  'bit.do', 'adf.ly', 'bc.vc', 'ouo.io', 'shorte.st',
};

/// Brand-owned shorteners: not treated as a risk signal.
const Set<String> kBrandedShorteners = {
  't.co', 'goo.gl', 'amzn.to', 'youtu.be', 'fb.me', 'spoti.fi', 'git.io', 'lnkd.in', 'wa.me',
};

/// Brand -> its real registrable domains. Used for impersonation / look-alike checks.
const Map<String, Set<String>> kBrandDomains = {
  'paypal': {'paypal.com'},
  'google': {'google.com', 'google.co.in', 'gmail.com', 'youtube.com', 'googleapis.com'},
  'microsoft': {'microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com'},
  'apple': {'apple.com', 'icloud.com'},
  'amazon': {'amazon.com', 'amazon.in', 'amazon.co.uk', 'amazonaws.com', 'amzn.to'},
  'facebook': {'facebook.com', 'fb.com', 'meta.com'},
  'instagram': {'instagram.com'},
  'whatsapp': {'whatsapp.com', 'whatsapp.net', 'wa.me'},
  'netflix': {'netflix.com'},
  'sbi': {'sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.com', 'sbicard.com', 'sbilife.co.in'},
  'hdfc': {'hdfcbank.com', 'hdfc.com', 'hdfclife.com'},
  'icici': {'icicibank.com', 'icici.com', 'iciciprulife.com'},
  'axis': {'axisbank.com'},
  'paytm': {'paytm.com', 'paytmbank.com'},
  'phonepe': {'phonepe.com'},
  'flipkart': {'flipkart.com'},
  'irctc': {'irctc.co.in'},
  'uidai': {'uidai.gov.in'},
  'incometax': {'incometax.gov.in', 'incometaxindia.gov.in'},
  'npci': {'npci.org.in'},
};

/// A SIGNAL, not a bypass: lowers the score of an otherwise-ordinary URL, but never
/// silences hard signals (look-alike, '@' trick, nested redirect, IP host).
const Set<String> kSafeDomains = {
  'google.com', 'youtube.com', 'microsoft.com', 'live.com', 'office.com', 'apple.com',
  'icloud.com', 'amazon.com', 'amazon.in', 'wikipedia.org', 'github.com', 'flipkart.com',
  'linkedin.com', 'whatsapp.com', 'facebook.com', 'instagram.com', 'x.com', 'twitter.com',
  'netflix.com', 'paypal.com', 'paytm.com', 'phonepe.com', 'irctc.co.in', 'sbi.co.in',
  'hdfcbank.com', 'icicibank.com', 'axisbank.com', 'uidai.gov.in', 'incometax.gov.in',
  'india.gov.in', 'nic.in', 'mozilla.org', 'stackoverflow.com', 'dart.dev', 'flutter.dev',
  'pub.dev',
};

/// Words that, in a URL path/query, are typical of credential-harvesting pages.
const List<String> kUrlPathKeywords = [
  'login', 'signin', 'verify', 'update', 'secure', 'account', 'webscr', 'banking',
  'confirm', 'password', 'otp', 'kyc', 'wallet', 'suspended', 'unlock',
];

/// Words that, next to a brand name inside a domain, suggest impersonation.
const List<String> kBrandRiskWords = [
  'kyc', 'login', 'secure', 'verify', 'update', 'account', 'support', 'help', 'bank',
  'pay', 'wallet', 'otp', 'alert', 'refund', 'reward',
];

/// Words that, as separate parts of a domain NAME (e.g. "kbc-lucky-winner.xyz"), point to a
/// scam theme: prizes, parcel fees, refunds, reconnection. Two or more is a real signal.
const Set<String> kScamDomainWords = {
  'lucky', 'winner', 'winners', 'prize', 'prizes', 'lottery', 'jackpot', 'claim', 'refund',
  'parcel', 'redelivery', 'customs', 'fee', 'fees', 'bonus', 'cashback', 'disconnect',
  'disconnection', 'unblock', 'reactivate', 'giveaway', 'gift', 'free',
};

/// Credential-harvesting words that should NOT pile up in a host name
/// (e.g. "secure.login.verify.account.update.bank.example.xyz").
const Set<String> kHostCredentialWords = {
  'login', 'signin', 'verify', 'secure', 'account', 'update', 'bank', 'kyc', 'otp', 'wallet',
  'confirm', 'password', 'refund', 'reward', 'alert', 'support', 'pay',
};

/// Characters that look like Latin letters (Cyrillic, Greek, a few others) -> the Latin letter.
const Map<String, String> kConfusables = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y',
  '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u0501': 'd', '\u04bb': 'h',
  '\u04cf': 'l', '\u051b': 'q', '\u051d': 'w', '\u03bd': 'v', '\u03bf': 'o', '\u03b1': 'a',
  '\u03c1': 'p', '\u03b5': 'e', '\u03b9': 'i', '\u03ba': 'k', '\u03c4': 't', '\u03c5': 'u',
  '\u03c7': 'x', '\u0131': 'i', '\u0261': 'g', '\u217c': 'l',
};

// ---------------------------------------------------------------- Text data

class PhraseRule {
  final String category;
  final String phrase;
  final double weight;
  const PhraseRule(this.category, this.phrase, this.weight);
}

/// Words/phrases that cancel an OTP-request match when they appear just before it
/// ("never share your OTP" is a warning, not a request). Already normalised.
const List<String> kNegators = [
  'do not', 'don t', 'dont', 'never', 'not', 'no one', 'nobody', 'mat', 'nahi', 'nahin',
  '\u0928', '\u092e\u0924', '\u0928\u0939\u0940\u0902',
];

/// STARTER phrase lists for English, Hinglish (romanised Hindi), Hindi and Telugu.
/// Hindi/Telugu entries are a starting point and MUST be reviewed with native speakers
/// and extended from real scam messages (blueprint D-11). Weights are tuning knobs.
const List<PhraseRule> kPhraseRules = [
  // ---------------- English: OTP / credential requests
  PhraseRule(kCatOtp, 'share your otp', 0.9),
  PhraseRule(kCatOtp, 'send your otp', 0.9),
  PhraseRule(kCatOtp, 'send me your otp', 0.9),
  PhraseRule(kCatOtp, 'tell me your otp', 0.9),
  PhraseRule(kCatOtp, 'tell me the otp', 0.9),
  PhraseRule(kCatOtp, 'give me the otp', 0.9),
  PhraseRule(kCatOtp, 'share the otp', 0.85),
  PhraseRule(kCatOtp, 'provide your otp', 0.85),
  PhraseRule(kCatOtp, 'read out the otp', 0.85),
  PhraseRule(kCatOtp, 'share the code you received', 0.85),
  PhraseRule(kCatOtp, 'send the code you received', 0.85),
  PhraseRule(kCatOtp, 'share your pin', 0.9),
  PhraseRule(kCatOtp, 'share your cvv', 0.95),
  PhraseRule(kCatOtp, 'send your password', 0.9),
  PhraseRule(kCatOtp, 'do not hang up', 0.6),
  // ---------------- English: lottery / prize
  PhraseRule(kCatLottery, 'you have won', 0.7),
  PhraseRule(kCatLottery, 'you ve won', 0.7),
  PhraseRule(kCatLottery, 'you are a winner', 0.75),
  PhraseRule(kCatLottery, 'lottery winner', 0.8),
  PhraseRule(kCatLottery, 'lucky draw', 0.55),
  PhraseRule(kCatLottery, 'claim your prize', 0.85),
  PhraseRule(kCatLottery, 'claim your reward', 0.8),
  PhraseRule(kCatLottery, 'claim your gift', 0.7),
  PhraseRule(kCatLottery, 'congratulations you won', 0.8),
  PhraseRule(kCatLottery, 'congratulations you have won', 0.85),
  PhraseRule(kCatLottery, 'winning amount', 0.6),
  PhraseRule(kCatLottery, 'prize money', 0.55),
  PhraseRule(kCatLottery, 'processing fee to claim', 0.9),
  PhraseRule(kCatLottery, 'cash prize', 0.7),
  PhraseRule(kCatLottery, 'kbc lottery', 0.85),
  PhraseRule(kCatLottery, 'whatsapp lottery', 0.9),
  PhraseRule(kCatLottery, 'free iphone', 0.8),
  // ---------------- English: bank / account alerts
  PhraseRule(kCatBank, 'your account will be blocked', 0.85),
  PhraseRule(kCatBank, 'your account has been blocked', 0.7),
  PhraseRule(kCatBank, 'your account will be suspended', 0.85),
  PhraseRule(kCatBank, 'your account has been suspended', 0.75),
  PhraseRule(kCatBank, 'account will be closed', 0.7),
  PhraseRule(kCatBank, 'kyc expired', 0.85),
  PhraseRule(kCatBank, 'kyc update', 0.6),
  PhraseRule(kCatBank, 'update your kyc', 0.85),
  PhraseRule(kCatBank, 'complete your kyc', 0.75),
  PhraseRule(kCatBank, 'kyc pending', 0.7),
  PhraseRule(kCatBank, 'your debit card has been blocked', 0.75),
  PhraseRule(kCatBank, 'your card has been blocked', 0.65),
  PhraseRule(kCatBank, 'verify your account', 0.6),
  PhraseRule(kCatBank, 'confirm your account details', 0.75),
  PhraseRule(kCatBank, 'unusual activity', 0.5),
  PhraseRule(kCatBank, 'suspicious activity', 0.45),
  PhraseRule(kCatBank, 'pan card update', 0.85),
  PhraseRule(kCatBank, 'pan card will be blocked', 0.9),
  PhraseRule(kCatBank, 'your sim will be blocked', 0.85),
  PhraseRule(kCatBank, 'net banking will be blocked', 0.9),
  PhraseRule(kCatBank, 'refund pending', 0.6),
  PhraseRule(kCatBank, 'click the link to avoid', 0.8),
  PhraseRule(kCatBank, 'click here to update', 0.75),
  PhraseRule(kCatBank, 'click the link below to verify', 0.75),
  PhraseRule(kCatBank, 'reward points will expire', 0.8),
  PhraseRule(kCatBank, 'redeem your reward points', 0.8),
  // ---------------- English: urgency / threats
  PhraseRule(kCatUrgency, 'act now', 0.4),
  PhraseRule(kCatUrgency, 'act immediately', 0.5),
  PhraseRule(kCatUrgency, 'urgent action required', 0.65),
  PhraseRule(kCatUrgency, 'immediate action required', 0.65),
  PhraseRule(kCatUrgency, 'final notice', 0.55),
  PhraseRule(kCatUrgency, 'last warning', 0.65),
  PhraseRule(kCatUrgency, 'within 24 hours', 0.45),
  PhraseRule(kCatUrgency, 'within 2 hours', 0.45),
  PhraseRule(kCatUrgency, 'failure to comply', 0.6),
  PhraseRule(kCatUrgency, 'legal action will be taken', 0.75),
  PhraseRule(kCatUrgency, 'legal action against you', 0.75),
  PhraseRule(kCatUrgency, 'arrest warrant', 0.85),
  PhraseRule(kCatUrgency, 'you will be arrested', 0.85),
  PhraseRule(kCatUrgency, 'police case', 0.6),
  PhraseRule(kCatUrgency, 'digital arrest', 0.9),
  PhraseRule(kCatUrgency, 'pay immediately', 0.65),
  PhraseRule(kCatUrgency, 'will be disconnected tonight', 0.85),
  PhraseRule(kCatUrgency, 'will be disconnected today', 0.85),
  PhraseRule(kCatUrgency, 'electricity connection will be disconnected', 0.9),
  PhraseRule(kCatUrgency, 'power will be cut tonight', 0.85),
  // ---------------- English: other (delivery, jobs, investment, loans)
  PhraseRule(kCatOther, 'your package could not be delivered', 0.8),
  PhraseRule(kCatOther, 'delivery attempt failed', 0.65),
  PhraseRule(kCatOther, 'pay the delivery fee', 0.85),
  PhraseRule(kCatOther, 'pay customs fee', 0.85),
  PhraseRule(kCatOther, 'your parcel is on hold', 0.8),
  PhraseRule(kCatOther, 'update your address', 0.6),
  PhraseRule(kCatOther, 'earn daily', 0.6),
  PhraseRule(kCatOther, 'part time job', 0.5),
  PhraseRule(kCatOther, 'make money online', 0.5),
  PhraseRule(kCatOther, 'no investment', 0.5),
  PhraseRule(kCatOther, 'double your money', 0.85),
  PhraseRule(kCatOther, 'guaranteed returns', 0.75),
  PhraseRule(kCatOther, 'investment opportunity', 0.45),
  PhraseRule(kCatOther, 'pre approved loan', 0.55),
  PhraseRule(kCatOther, 'loan approved', 0.5),
  PhraseRule(kCatOther, 'instant loan', 0.5),
  // ---------------- Hinglish (romanised Hindi)
  PhraseRule(kCatOtp, 'otp batao', 0.9),
  PhraseRule(kCatOtp, 'otp bata do', 0.9),
  PhraseRule(kCatOtp, 'otp bhejo', 0.9),
  PhraseRule(kCatOtp, 'otp bhej do', 0.9),
  PhraseRule(kCatOtp, 'otp share karo', 0.9),
  PhraseRule(kCatOtp, 'otp share kijiye', 0.9),
  PhraseRule(kCatOtp, 'otp send karo', 0.9),
  PhraseRule(kCatOtp, 'apna otp do', 0.9),
  PhraseRule(kCatOtp, 'otp dijiye', 0.85),
  PhraseRule(kCatOtp, 'code bata do', 0.7),
  PhraseRule(kCatOtp, 'pin batao', 0.9),
  PhraseRule(kCatOtp, 'cvv batao', 0.95),
  PhraseRule(kCatOtp, 'password bhejo', 0.9),
  PhraseRule(kCatLottery, 'aapne lottery jeeti', 0.85),
  PhraseRule(kCatLottery, 'aap lottery jeet gaye', 0.85),
  PhraseRule(kCatLottery, 'aapne inaam jeeta', 0.85),
  PhraseRule(kCatLottery, 'aap jeet gaye hain', 0.7),
  PhraseRule(kCatLottery, 'lottery nikli hai', 0.85),
  PhraseRule(kCatLottery, 'inaam paane ke liye', 0.8),
  PhraseRule(kCatLottery, 'inaam lene ke liye', 0.8),
  PhraseRule(kCatLottery, 'ghar baithe kamao', 0.7),
  PhraseRule(kCatBank, 'aapka account band ho jayega', 0.9),
  PhraseRule(kCatBank, 'aapka account block ho jayega', 0.9),
  PhraseRule(kCatBank, 'aapka khata band ho jayega', 0.9),
  PhraseRule(kCatBank, 'account band kar diya jayega', 0.85),
  PhraseRule(kCatBank, 'kyc update karo', 0.85),
  PhraseRule(kCatBank, 'kyc update karein', 0.85),
  PhraseRule(kCatBank, 'kyc update nahi kiya', 0.85),
  PhraseRule(kCatBank, 'kyc pending hai', 0.75),
  PhraseRule(kCatBank, 'aapka card block ho gaya', 0.75),
  PhraseRule(kCatBank, 'card block ho jayega', 0.85),
  PhraseRule(kCatBank, 'turant link par click karein', 0.85),
  PhraseRule(kCatBank, 'pan card update karein', 0.85),
  PhraseRule(kCatBank, 'pan card update karo', 0.85),
  PhraseRule(kCatBank, 'aapka sim block ho jayega', 0.85),
  PhraseRule(kCatBank, 'reward points expire', 0.75),
  PhraseRule(kCatUrgency, 'turant', 0.35),
  PhraseRule(kCatUrgency, 'abhi turant', 0.5),
  PhraseRule(kCatUrgency, 'jaldi karo', 0.4),
  PhraseRule(kCatUrgency, '24 ghante mein', 0.5),
  PhraseRule(kCatUrgency, 'bijli connection kat', 0.85),
  PhraseRule(kCatUrgency, 'bijli kat jayegi', 0.85),
  PhraseRule(kCatUrgency, 'aaj raat bijli', 0.8),
  PhraseRule(kCatUrgency, 'kanooni karwai', 0.75),
  PhraseRule(kCatUrgency, 'kanuni karwai', 0.75),
  PhraseRule(kCatUrgency, 'giraftar', 0.8),
  PhraseRule(kCatUrgency, 'warna aapka', 0.55),
  // ---------------- Hindi (Devanagari)
  PhraseRule(kCatOtp, '\u0905\u092a\u0928\u093e \u0913\u091f\u0940\u092a\u0940 \u092c\u0924\u093e\u090f\u0902', 0.95),
  PhraseRule(kCatOtp, '\u0913\u091f\u0940\u092a\u0940 \u092c\u0924\u093e\u090f\u0902', 0.9),
  PhraseRule(kCatOtp, '\u0913\u091f\u0940\u092a\u0940 \u092c\u0924\u093e\u0907\u090f', 0.9),
  PhraseRule(kCatOtp, '\u0913\u091f\u0940\u092a\u0940 \u092d\u0947\u091c\u0947\u0902', 0.9),
  PhraseRule(kCatOtp, '\u0913\u091f\u0940\u092a\u0940 \u0936\u0947\u092f\u0930 \u0915\u0930\u0947\u0902', 0.9),
  PhraseRule(kCatOtp, '\u0913\u091f\u0940\u092a\u0940 \u0938\u093e\u091d\u093e \u0915\u0930\u0947\u0902', 0.9),
  PhraseRule(kCatOtp, 'otp \u092c\u0924\u093e\u090f\u0902', 0.9),
  PhraseRule(kCatOtp, 'otp \u092d\u0947\u091c\u0947\u0902', 0.9),
  PhraseRule(kCatOtp, 'otp \u0936\u0947\u092f\u0930 \u0915\u0930\u0947\u0902', 0.9),
  PhraseRule(kCatOtp, '\u092a\u093f\u0928 \u092c\u0924\u093e\u090f\u0902', 0.9),
  PhraseRule(kCatOtp, '\u0938\u0940\u0935\u0940\u0935\u0940 \u092c\u0924\u093e\u090f\u0902', 0.95),
  PhraseRule(kCatLottery, '\u0906\u092a\u0928\u0947 \u0932\u0949\u091f\u0930\u0940 \u091c\u0940\u0924\u0940', 0.85),
  PhraseRule(kCatLottery, '\u0906\u092a\u0928\u0947 \u0907\u0928\u093e\u092e \u091c\u0940\u0924\u093e', 0.85),
  PhraseRule(kCatLottery, '\u0907\u0928\u093e\u092e \u092a\u093e\u0928\u0947 \u0915\u0947 \u0932\u093f\u090f', 0.8),
  PhraseRule(kCatLottery, '\u0932\u0949\u091f\u0930\u0940 \u0928\u093f\u0915\u0932\u0940 \u0939\u0948', 0.85),
  PhraseRule(kCatLottery, '\u0918\u0930 \u092c\u0948\u0920\u0947 \u0915\u092e\u093e\u090f\u0902', 0.7),
  PhraseRule(kCatLottery, '\u0915\u0947\u092c\u0940\u0938\u0940 \u0932\u0949\u091f\u0930\u0940', 0.9),
  PhraseRule(kCatBank, '\u0906\u092a\u0915\u093e \u0916\u093e\u0924\u093e \u092c\u0902\u0926 \u0939\u094b \u091c\u093e\u090f\u0917\u093e', 0.9),
  PhraseRule(kCatBank, '\u0906\u092a\u0915\u093e \u0916\u093e\u0924\u093e \u092c\u094d\u0932\u0949\u0915 \u0939\u094b \u091c\u093e\u090f\u0917\u093e', 0.9),
  PhraseRule(kCatBank, '\u0906\u092a\u0915\u093e \u0905\u0915\u093e\u0909\u0902\u091f \u092c\u0902\u0926 \u0939\u094b \u091c\u093e\u090f\u0917\u093e', 0.9),
  PhraseRule(kCatBank, '\u0915\u0947\u0935\u093e\u0908\u0938\u0940 \u0905\u092a\u0921\u0947\u091f \u0915\u0930\u0947\u0902', 0.85),
  PhraseRule(kCatBank, '\u0915\u0947\u0935\u093e\u0908\u0938\u0940 \u0905\u092a\u0921\u0947\u091f \u0928\u0939\u0940\u0902', 0.85),
  PhraseRule(kCatBank, '\u0915\u0947\u0935\u093e\u0908\u0938\u0940 \u0905\u092a\u0921\u0947\u091f', 0.7),
  PhraseRule(kCatBank, '\u0906\u092a\u0915\u093e \u0915\u093e\u0930\u094d\u0921 \u092c\u094d\u0932\u0949\u0915', 0.75),
  PhraseRule(kCatBank, '\u0924\u0941\u0930\u0902\u0924 \u0932\u093f\u0902\u0915 \u092a\u0930 \u0915\u094d\u0932\u093f\u0915 \u0915\u0930\u0947\u0902', 0.85),
  PhraseRule(kCatBank, '\u092a\u0948\u0928 \u0915\u093e\u0930\u094d\u0921 \u0905\u092a\u0921\u0947\u091f', 0.85),
  PhraseRule(kCatBank, '\u0938\u093f\u092e \u092c\u094d\u0932\u0949\u0915 \u0939\u094b \u091c\u093e\u090f\u0917\u093e', 0.85),
  PhraseRule(kCatUrgency, '\u0924\u0941\u0930\u0902\u0924', 0.35),
  PhraseRule(kCatUrgency, '\u0905\u092d\u0940 \u0915\u094d\u0932\u093f\u0915 \u0915\u0930\u0947\u0902', 0.6),
  PhraseRule(kCatUrgency, '24 \u0918\u0902\u091f\u0947 \u092e\u0947\u0902', 0.5),
  PhraseRule(kCatUrgency, '\u0915\u093e\u0928\u0942\u0928\u0940 \u0915\u093e\u0930\u094d\u0930\u0935\u093e\u0908', 0.75),
  PhraseRule(kCatUrgency, '\u0917\u093f\u0930\u092b\u094d\u0924\u093e\u0930', 0.75),
  PhraseRule(kCatUrgency, '\u0906\u091c \u0930\u093e\u0924 \u092c\u093f\u091c\u0932\u0940', 0.85),
  PhraseRule(kCatUrgency, '\u092c\u093f\u091c\u0932\u0940 \u0915\u0928\u0947\u0915\u094d\u0936\u0928 \u0915\u091f', 0.85),
  PhraseRule(kCatUrgency, '\u092c\u093f\u091c\u0932\u0940 \u0915\u091f \u091c\u093e\u090f\u0917\u0940', 0.85),
  PhraseRule(kCatUrgency, '\u0921\u093f\u091c\u093f\u091f\u0932 \u0905\u0930\u0947\u0938\u094d\u091f', 0.9),
  // ---------------- Telugu
  PhraseRule(kCatOtp, '\u0c2e\u0c40 \u0c13\u0c1f\u0c40\u0c2a\u0c40 \u0c1a\u0c46\u0c2a\u0c4d\u0c2a\u0c02\u0c21\u0c3f', 0.95),
  PhraseRule(kCatOtp, '\u0c13\u0c1f\u0c40\u0c2a\u0c40 \u0c1a\u0c46\u0c2a\u0c4d\u0c2a\u0c02\u0c21\u0c3f', 0.9),
  PhraseRule(kCatOtp, '\u0c13\u0c1f\u0c3f\u0c2a\u0c3f \u0c1a\u0c46\u0c2a\u0c4d\u0c2a\u0c02\u0c21\u0c3f', 0.9),
  PhraseRule(kCatOtp, '\u0c13\u0c1f\u0c40\u0c2a\u0c40 \u0c37\u0c47\u0c30\u0c4d \u0c1a\u0c47\u0c2f\u0c02\u0c21\u0c3f', 0.9),
  PhraseRule(kCatOtp, '\u0c13\u0c1f\u0c40\u0c2a\u0c40 \u0c2a\u0c02\u0c2a\u0c02\u0c21\u0c3f', 0.9),
  PhraseRule(kCatOtp, 'otp \u0c1a\u0c46\u0c2a\u0c4d\u0c2a\u0c02\u0c21\u0c3f', 0.9),
  PhraseRule(kCatOtp, 'otp \u0c37\u0c47\u0c30\u0c4d \u0c1a\u0c47\u0c2f\u0c02\u0c21\u0c3f', 0.9),
  PhraseRule(kCatOtp, 'otp \u0c2a\u0c02\u0c2a\u0c02\u0c21\u0c3f', 0.9),
  PhraseRule(kCatOtp, '\u0c2e\u0c40 \u0c2a\u0c3f\u0c28\u0c4d \u0c1a\u0c46\u0c2a\u0c4d\u0c2a\u0c02\u0c21\u0c3f', 0.9),
  PhraseRule(kCatOtp, '\u0c38\u0c40\u0c35\u0c40\u0c35\u0c40 \u0c1a\u0c46\u0c2a\u0c4d\u0c2a\u0c02\u0c21\u0c3f', 0.95),
  PhraseRule(kCatLottery, '\u0c2e\u0c40\u0c30\u0c41 \u0c32\u0c3e\u0c1f\u0c30\u0c40 \u0c17\u0c46\u0c32\u0c41\u0c1a\u0c41\u0c15\u0c41\u0c28\u0c4d\u0c28\u0c3e\u0c30\u0c41', 0.85),
  PhraseRule(kCatLottery, '\u0c2e\u0c40\u0c30\u0c41 \u0c2c\u0c39\u0c41\u0c2e\u0c24\u0c3f \u0c17\u0c46\u0c32\u0c41\u0c1a\u0c41\u0c15\u0c41\u0c28\u0c4d\u0c28\u0c3e\u0c30\u0c41', 0.85),
  PhraseRule(kCatLottery, '\u0c2e\u0c40\u0c30\u0c41 \u0c32\u0c3e\u0c1f\u0c30\u0c40 \u0c17\u0c46\u0c32\u0c3f\u0c1a\u0c3e\u0c30\u0c41', 0.85),
  PhraseRule(kCatLottery, '\u0c05\u0c2d\u0c3f\u0c28\u0c02\u0c26\u0c28\u0c32\u0c41 \u0c2e\u0c40\u0c30\u0c41 \u0c17\u0c46\u0c32\u0c3f\u0c1a\u0c3e\u0c30\u0c41', 0.75),
  PhraseRule(kCatLottery, '\u0c2c\u0c39\u0c41\u0c2e\u0c24\u0c3f \u0c2a\u0c4a\u0c02\u0c26\u0c21\u0c3e\u0c28\u0c3f\u0c15\u0c3f', 0.8),
  PhraseRule(kCatLottery, '\u0c32\u0c3e\u0c1f\u0c30\u0c40 \u0c24\u0c17\u0c3f\u0c32\u0c3f\u0c02\u0c26\u0c3f', 0.85),
  PhraseRule(kCatBank, '\u0c2e\u0c40 \u0c16\u0c3e\u0c24\u0c3e \u0c2c\u0c4d\u0c32\u0c3e\u0c15\u0c4d \u0c05\u0c35\u0c41\u0c24\u0c41\u0c02\u0c26\u0c3f', 0.9),
  PhraseRule(kCatBank, '\u0c2e\u0c40 \u0c05\u0c15\u0c4c\u0c02\u0c1f\u0c4d \u0c2c\u0c4d\u0c32\u0c3e\u0c15\u0c4d \u0c05\u0c35\u0c41\u0c24\u0c41\u0c02\u0c26\u0c3f', 0.9),
  PhraseRule(kCatBank, '\u0c2e\u0c40 \u0c16\u0c3e\u0c24\u0c3e \u0c28\u0c3f\u0c32\u0c3f\u0c2a\u0c3f\u0c35\u0c47\u0c2f\u0c2c\u0c21\u0c41\u0c24\u0c41\u0c02\u0c26\u0c3f', 0.9),
  PhraseRule(kCatBank, '\u0c15\u0c47\u0c35\u0c48\u0c38\u0c40 \u0c05\u0c2a\u0c4d\u0c21\u0c47\u0c1f\u0c4d \u0c1a\u0c47\u0c2f\u0c02\u0c21\u0c3f', 0.85),
  PhraseRule(kCatBank, '\u0c15\u0c47\u0c35\u0c48\u0c38\u0c40 \u0c05\u0c2a\u0c4d\u0c21\u0c47\u0c1f\u0c4d', 0.75),
  PhraseRule(kCatBank, '\u0c2e\u0c40 \u0c15\u0c3e\u0c30\u0c4d\u0c21\u0c4d \u0c2c\u0c4d\u0c32\u0c3e\u0c15\u0c4d \u0c05\u0c2f\u0c3f\u0c02\u0c26\u0c3f', 0.8),
  PhraseRule(kCatBank, '\u0c35\u0c46\u0c02\u0c1f\u0c28\u0c47 \u0c32\u0c3f\u0c02\u0c15\u0c4d \u0c15\u0c4d\u0c32\u0c3f\u0c15\u0c4d \u0c1a\u0c47\u0c2f\u0c02\u0c21\u0c3f', 0.85),
  PhraseRule(kCatBank, '\u0c2a\u0c3e\u0c28\u0c4d \u0c15\u0c3e\u0c30\u0c4d\u0c21\u0c4d \u0c05\u0c2a\u0c4d\u0c21\u0c47\u0c1f\u0c4d', 0.85),
  PhraseRule(kCatBank, '\u0c38\u0c3f\u0c2e\u0c4d \u0c2c\u0c4d\u0c32\u0c3e\u0c15\u0c4d \u0c05\u0c35\u0c41\u0c24\u0c41\u0c02\u0c26\u0c3f', 0.85),
  PhraseRule(kCatUrgency, '\u0c35\u0c46\u0c02\u0c1f\u0c28\u0c47', 0.35),
  PhraseRule(kCatUrgency, '24 \u0c17\u0c02\u0c1f\u0c32\u0c4d\u0c32\u0c4b', 0.5),
  PhraseRule(kCatUrgency, '\u0c1a\u0c1f\u0c4d\u0c1f\u0c2a\u0c30\u0c2e\u0c48\u0c28 \u0c1a\u0c30\u0c4d\u0c2f', 0.75),
  PhraseRule(kCatUrgency, '\u0c05\u0c30\u0c46\u0c38\u0c4d\u0c1f\u0c4d', 0.8),
  PhraseRule(kCatUrgency, '\u0c08 \u0c30\u0c3e\u0c24\u0c4d\u0c30\u0c3f \u0c15\u0c30\u0c46\u0c02\u0c1f\u0c4d \u0c15\u0c1f\u0c4d', 0.85),
  PhraseRule(kCatUrgency, '\u0c15\u0c30\u0c46\u0c02\u0c1f\u0c4d \u0c15\u0c1f\u0c4d \u0c05\u0c35\u0c41\u0c24\u0c41\u0c02\u0c26\u0c3f', 0.85),
  PhraseRule(kCatUrgency, '\u0c21\u0c3f\u0c1c\u0c3f\u0c1f\u0c32\u0c4d \u0c05\u0c30\u0c46\u0c38\u0c4d\u0c1f\u0c4d', 0.9),
  // ---------------- h2 additions (found by the evaluation tool, see eval_dev results)
  PhraseRule(kCatOther, 'your parcel is held', 0.75),
  PhraseRule(kCatOther, 'parcel is held at customs', 0.8),
  PhraseRule(kCatOther, 'held at customs', 0.7),
  PhraseRule(kCatOther, 'redelivery fee', 0.8),
  PhraseRule(kCatOther, 'customs fee', 0.8),
  PhraseRule(kCatOther, 'release your parcel', 0.7),
  PhraseRule(kCatOther, 'daily working from home', 0.6),
  PhraseRule(kCatOther, 'work from home and earn', 0.75),
  PhraseRule(kCatOther, 'earn money from home', 0.7),
  PhraseRule(kCatOther, 'small registration fee', 0.7),
  PhraseRule(kCatUrgency, 'electricity will be cut', 0.8),
  PhraseRule(kCatUrgency, 'electricity will be disconnected', 0.85),
  PhraseRule(kCatUrgency, 'power will be disconnected', 0.8),
  PhraseRule(kCatUrgency, 'will be cut tonight', 0.75),
  PhraseRule(kCatUrgency, 'connection kat jayega', 0.85),
  PhraseRule(kCatUrgency, 'raat kat jayega', 0.8),
  PhraseRule(kCatUrgency, '\u0915\u0928\u0947\u0915\u094d\u0936\u0928 \u0915\u091f \u091c\u093e\u090f\u0917\u093e', 0.85),
  PhraseRule(kCatUrgency, '\u0930\u093e\u0924 \u0915\u091f \u091c\u093e\u090f\u0917\u093e', 0.8),
  PhraseRule(kCatBank, '\u0c16\u0c3e\u0c24\u0c3e \u0c28\u0c3f\u0c32\u0c3f\u0c2a\u0c3f\u0c35\u0c47\u0c2f\u0c2c\u0c21\u0c41\u0c24\u0c41\u0c02\u0c26\u0c3f', 0.85),
  PhraseRule(kCatBank, '\u0c15\u0c46\u0c35\u0c48\u0c38\u0c40 \u0c05\u0c2a\u0c4d\u0c21\u0c47\u0c1f\u0c4d', 0.75),
  PhraseRule(kCatUrgency, '\u0c35\u0c3f\u0c26\u0c4d\u0c2f\u0c41\u0c24\u0c4d \u0c15\u0c28\u0c46\u0c15\u0c4d\u0c37\u0c28\u0c4d \u0c08 \u0c30\u0c3e\u0c24\u0c4d\u0c30\u0c3f \u0c15\u0c1f\u0c4d', 0.85),
  PhraseRule(kCatUrgency, '\u0c08 \u0c30\u0c3e\u0c24\u0c4d\u0c30\u0c3f \u0c15\u0c1f\u0c4d \u0c05\u0c35\u0c41\u0c24\u0c41\u0c02\u0c26\u0c3f', 0.8),
];
