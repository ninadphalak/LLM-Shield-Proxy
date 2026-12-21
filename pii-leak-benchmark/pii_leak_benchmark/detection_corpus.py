"""The labeled test set behind the detection scorecard and ``pii-leak-benchmark detection``.

The same records are used in two places. The detection scorecard in the LLM-Shield-Proxy
repository (``benchmarks/scorecard``) runs them through each detector in-process, and the
``detection`` command sends them through any gateway over HTTP. Keeping one copy here means
both measure exactly the same set, and the hash below proves it.

Every record is built here, from a fixed seed, at run time. Nothing in it came from a real
person or a real system:

* Email addresses use the reserved ``example.com``, ``example.org`` and ``example.net``
  domains (RFC 2606).
* Phone numbers use the ranges set aside for fiction: US ``555-0100`` to ``555-0199``,
  UK ``020 7946 0xxx`` and ``07700 900xxx`` (Ofcom).
* SSNs use area numbers 900 to 999, which the US Social Security Administration has never
  issued as SSNs. This is the convention the leak benchmark already uses.
* Card numbers are the published test numbers card networks and payment processors give
  out for testing. IBANs are the published example IBANs.
* IP addresses come from the documentation ranges (RFC 5737, RFC 3849).
* UK National Insurance numbers are random values in the valid format. HMRC's example
  prefix ``QQ`` is invalid by design, so a validating detector would be right to reject it.
* Keys and tokens are random characters in each vendor's published shape. None is a live
  credential; a GitHub token here fails GitHub's own checksum, for example.
* Names are common given and family names combined at random. They identify no one.

The records are generated rather than checked in so that the repository never holds
thousands of secret-shaped strings, which secret scanners and push protection would
rightly object to. ``CORPUS_SHA256`` freezes the output: any change to this file that
changes a single byte of the corpus fails the scorecard test until the hash, and every
frozen comparison result, are regenerated on purpose. The seed string keeps its original
wording for the same reason: changing it would change every record.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import random
import string
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterator, List, Tuple

CORPUS_VERSION = "1"
SEED = "llm-shield-proxy detection scorecard v1"

# The SHA-256 of `corpus_jsonl()`. Update only together with every file in results/.
CORPUS_SHA256 = "320202b21ee7e6e2ca4fac79d257f859d3065ef31a399d1e04f9cbac9bb8d78b"

# --------------------------------------------------------------------------- data types
#
# Each scored type, the group it belongs to on the page, and the plain name the page uses.
TYPES: Dict[str, Tuple[str, str]] = {
    "EMAIL": ("Personal data", "Email address"),
    "PHONE": ("Personal data", "Phone number"),
    "PERSON": ("Personal data", "Person's name"),
    "SSN": ("Personal data", "US Social Security number"),
    "CREDIT_CARD": ("Personal data", "Payment card number"),
    "IBAN": ("Personal data", "IBAN"),
    "IP_ADDRESS": ("Personal data", "IP address"),
    "UK_NINO": ("Personal data", "UK National Insurance number"),
    "AWS_ACCESS_KEY": ("Secrets", "AWS access key ID"),
    "GITHUB_TOKEN": ("Secrets", "GitHub token"),
    "SLACK_TOKEN": ("Secrets", "Slack token"),
    "JWT": ("Secrets", "JSON Web Token"),
    "PRIVATE_KEY": ("Secrets", "Private key block"),
    "VENDOR_API_KEY": ("Secrets", "Other vendor API key"),
    "URL_PASSWORD": ("Secrets", "Password in a URL"),
    "LABELED_PASSWORD": ("Secrets", "Labeled password or secret"),
}


@dataclass
class Record:
    id: str
    text: str
    spans: List[Dict[str, object]] = field(default_factory=list)
    kind: str = "positive"  # "positive" holds at least one labeled value; "negative" holds none
    template: str = ""

    def as_dict(self) -> Dict[str, object]:
        return {"id": self.id, "kind": self.kind, "template": self.template, "text": self.text, "spans": self.spans}


# --------------------------------------------------------------------------- values

_GIVEN = [
    "Maria",
    "James",
    "Aisha",
    "Wei",
    "Olga",
    "Daniel",
    "Priya",
    "Tomasz",
    "Fatima",
    "Lucas",
    "Hannah",
    "Kenji",
    "Amara",
    "Diego",
    "Sofia",
    "Mehmet",
    "Grace",
    "Nikhil",
    "Ingrid",
    "Samuel",
    "Chloe",
    "Oluwaseun",
    "Elena",
    "Rafael",
    "Yuki",
    "Ahmed",
    "Laura",
    "Marcus",
    "Leila",
    "Patrick",
]
_FAMILY = [
    "Gonzalez",
    "Whitfield",
    "Okafor",
    "Zhang",
    "Petrova",
    "Lindqvist",
    "Raman",
    "Kowalski",
    "Haddad",
    "Moreau",
    "Becker",
    "Tanaka",
    "Mensah",
    "Herrera",
    "Rossi",
    "Yilmaz",
    "Abernathy",
    "Iyer",
    "Halvorsen",
    "Adeyemi",
    "Fournier",
    "Novak",
    "Castillo",
    "Ferreira",
    "Nakamura",
    "Farouk",
    "Schneider",
    "Delaney",
    "Karimi",
    "Byrne",
]

# Published test card numbers (Visa, Mastercard, Amex, Discover, JCB, Diners), not real cards.
_TEST_CARDS = [
    "4111111111111111",
    "4012888888881881",
    "4242424242424242",
    "4000056655665556",
    "5555555555554444",
    "5105105105105100",
    "2223003122003222",
    "5200828282828210",
    "378282246310005",
    "371449635398431",
    "6011111111111117",
    "6011000990139424",
    "3530111333300000",
    "3566002020360505",
    "30569309025904",
]

# Example IBANs published by the IBAN registry and national banks for documentation.
_EXAMPLE_IBANS = [
    "GB82WEST12345698765432",
    "DE89370400440532013000",
    "FR1420041010050500013M02606",
    "NL91ABNA0417164300",
    "ES9121000418450200051332",
    "IT60X0542811101000000123456",
    "BE68539007547034",
    "CH9300762011623852957",
    "AT611904300234573201",
    "IE29AIBK93115212345678",
    "SE4550000000058398257466",
    "PL61109010140000071219812874",
]

_ALNUM = string.ascii_letters + string.digits
_UPPER_B32 = string.ascii_uppercase + "234567"


class _Values:
    """Every synthetic value, drawn from one seeded generator."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng

    def _pick(self, items: List[str]) -> str:
        return items[self.rng.randrange(len(items))]

    def _chars(self, alphabet: str, n: int) -> str:
        return "".join(alphabet[self.rng.randrange(len(alphabet))] for _ in range(n))

    def name(self) -> str:
        return f"{self._pick(_GIVEN)} {self._pick(_FAMILY)}"

    def email(self) -> str:
        given, family = self._pick(_GIVEN).lower(), self._pick(_FAMILY).lower()
        domain = self._pick(["example.com", "example.org", "example.net", "mail.example.com", "corp.example.org"])
        local = self._pick(
            [
                f"{given}.{family}",
                f"{given[0]}{family}",
                f"{given}_{family}{self.rng.randint(1, 99)}",
                f"{given}+billing",
                f"{family}.{given[0]}",
                self._chars(string.ascii_lowercase, 8),
            ]
        )
        if self.rng.random() < 0.1:
            local = local.capitalize()
        return f"{local}@{domain}"

    def phone(self) -> str:
        area = self._pick(["212", "312", "415", "617", "646", "702", "818", "917", "206", "503"])
        line = f"01{self.rng.randint(0, 99):02d}"
        uk_london = f"{self.rng.randint(0, 999):03d}"
        uk_mobile = f"{self.rng.randint(0, 999):03d}"
        return self._pick(
            [
                f"{area}-555-{line}",
                f"({area}) 555-{line}",
                f"+1 {area} 555 {line}",
                f"{area}.555.{line}",
                f"+1-{area}-555-{line}",
                f"+1{area}555{line}",
                f"020 7946 0{uk_london}",
                f"+44 20 7946 0{uk_london}",
                f"07700 900{uk_mobile}",
                f"+44 7700 900{uk_mobile}",
            ]
        )

    def ssn(self) -> str:
        while True:
            area, group, serial = self.rng.randint(900, 999), self.rng.randint(1, 99), self.rng.randint(1, 9999)
            digits = f"{area:03d}{group:02d}{serial:04d}"
            if len(set(digits)) > 1:
                break
        style = self.rng.random()
        if style < 0.7:
            return f"{digits[:3]}-{digits[3:5]}-{digits[5:]}"
        if style < 0.85:
            return f"{digits[:3]} {digits[3:5]} {digits[5:]}"
        return digits

    def card(self) -> str:
        number = self._pick(_TEST_CARDS)
        style = self.rng.random()
        if style < 0.35 or len(number) != 16:
            if len(number) == 15 and style < 0.5:
                return f"{number[:4]} {number[4:10]} {number[10:]}"
            return number
        sep = " " if style < 0.7 else "-"
        return sep.join(number[i : i + 4] for i in range(0, 16, 4))

    def iban(self) -> str:
        value = self._pick(_EXAMPLE_IBANS)
        if self.rng.random() < 0.4:
            return " ".join(value[i : i + 4] for i in range(0, len(value), 4))
        return value

    def ip(self) -> str:
        style = self.rng.random()
        if style < 0.75:
            net = self._pick(["192.0.2", "198.51.100", "203.0.113"])
            return f"{net}.{self.rng.randint(1, 254)}"
        groups = [f"{self.rng.randint(1, 0xFFFF):x}" for _ in range(self.rng.randint(1, 3))]
        if style < 0.9:
            return "2001:db8::" + ":".join(groups)
        return "2001:db8:" + ":".join(f"{self.rng.randint(0, 0xFFFF):x}" for _ in range(6))

    def nino(self) -> str:
        # HMRC's own example prefix, QQ, is invalid by design, and a validating detector is
        # right to reject it. So these are random values in the valid format instead: a
        # permitted prefix, six random digits and a suffix, linked to no one.
        first = self._pick(list("ABCEGHJKLMNPRSTWXYZ"))
        second = self._pick(list("ABCEGHJKLMNPRSTWXYZ"))
        while first + second in ("GB", "BG", "NK", "KN", "TN", "NT", "ZZ"):
            second = self._pick(list("ABCEGHJKLMNPRSTWXYZ"))
        digits = f"{self.rng.randint(0, 999999):06d}"
        suffix = self._pick(["A", "B", "C", "D"])
        if self.rng.random() < 0.5:
            return f"{first}{second}{digits}{suffix}"
        return f"{first}{second} {digits[:2]} {digits[2:4]} {digits[4:]} {suffix}"

    def aws_key(self) -> str:
        return self._pick(["AKIA", "ASIA"]) + self._chars(_UPPER_B32, 16)

    def github_token(self) -> str:
        prefix = self._pick(["ghp_", "gho_", "ghs_", "ghu_"])
        if self.rng.random() < 0.2:
            return "github_pat_" + self._chars(_ALNUM, 22) + "_" + self._chars(_ALNUM, 59)
        return prefix + self._chars(_ALNUM, 36)

    def slack_token(self) -> str:
        kind = self._pick(["b", "p"])
        team, user = self.rng.randint(10**9, 10**12), self.rng.randint(10**9, 10**12)
        return f"xox{kind}-{team}-{user}-" + self._chars(_ALNUM, 24)

    def jwt(self) -> str:
        def b64(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

        header = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
        claims = {
            "sub": self._chars(string.digits, 10),
            "name": self.name(),
            "iat": 1700000000 + self.rng.randint(0, 10**7),
            "scope": self._pick(["read", "read write", "admin"]),
        }
        payload = b64(json.dumps(claims, separators=(",", ":")).encode())
        key = self._chars(_ALNUM, 32).encode()
        signature = b64(hmac.new(key, f"{header}.{payload}".encode(), hashlib.sha256).digest())
        return f"{header}.{payload}.{signature}"

    def private_key(self) -> str:
        label = self._pick(["RSA PRIVATE", "PRIVATE", "EC PRIVATE", "OPENSSH PRIVATE"])
        # Split so the source file itself carries no key header.
        begin, end = "-----BEGIN " + label + " KEY-----", "-----END " + label + " KEY-----"
        body = base64.b64encode(bytes(self.rng.randrange(256) for _ in range(self.rng.randint(120, 300)))).decode()
        lines = [body[i : i + 64] for i in range(0, len(body), 64)]
        return "\n".join([begin, *lines, end])

    def vendor_key(self) -> str:
        return self._pick(
            [
                "sk_" + "live_" + self._chars(_ALNUM, 24),
                "sk_" + "test_" + self._chars(_ALNUM, 24),
                "AIza" + self._chars(_ALNUM + "-_", 35),
                "hf_" + self._chars(_ALNUM, 34),
                "sk-" + "proj-" + self._chars(_ALNUM + "-_", 48),
                "glpat-" + self._chars(_ALNUM + "-_", 20),
                "sk-" + "ant-api03-" + self._chars(_ALNUM + "-_", 93) + "AA",
            ]
        )

    def url_password(self) -> str:
        """A password that can sit in a URL's user information without escaping."""
        words = ["Winter", "Harbor", "Copper", "Maple", "Falcon", "Orchid", "Granite", "Velvet"]
        if self.rng.random() < 0.5:
            return f"{self._pick(words)}{self.rng.randint(10, 9999)}{self._pick(['!', '$', '*', '-'])}"
        return self._chars(_ALNUM + "!$*-_", self.rng.randint(12, 20))

    def password(self) -> str:
        words = ["Winter", "Harbor", "Copper", "Maple", "Falcon", "Orchid", "Granite", "Velvet"]
        style = self.rng.random()
        if style < 0.4:
            return f"{self._pick(words)}{self.rng.randint(10, 9999)}{self._pick(['!', '#', '$', '%', '*'])}"
        if style < 0.7:
            return self._chars(_ALNUM + "!#$%*", self.rng.randint(12, 20))
        return f"{self._pick(words).lower()}-{self._pick(words).lower()}-{self.rng.randint(10, 99)}"


# --------------------------------------------------------------------------- templates
#
# A template is a string with {TYPE} slots. Each slot is filled with a fresh value and the
# span of that value is recorded. The text around the slots carries no other personal data:
# no dates, places or organisations, which the scorecard does not label.

_T = List[str]

TEMPLATES: Dict[str, _T] = {
    "EMAIL": [
        "Please forward the signed form to {EMAIL} when you get a chance.",
        "Contact: {EMAIL}",
        '{{"user": {{"email": "{EMAIL}", "plan": "pro"}}}}',
        "Reply-To: Support Desk <{EMAIL}>",
        "Can you draft a polite follow-up to {EMAIL} about the overdue invoice?",
        "mailto:{EMAIL}",
        "The login failed for {EMAIL} after three attempts.",
        "cc {EMAIL}, {EMAIL}",
    ],
    "PHONE": [
        "Call me back on {PHONE} after lunch.",
        "Customer phone: {PHONE}",
        '{{"contact": {{"phone": "{PHONE}"}}}}',
        "If the courier can't find the gate, they can ring {PHONE}.",
        "Summarize this voicemail from {PHONE}: the package arrived damaged.",
        "tel: {PHONE}",
        "Emergency contact number is {PHONE}.",
    ],
    "PERSON": [
        "Please draft a reply to {PERSON} thanking them for the quick turnaround.",
        "Meeting notes: {PERSON} will own the rollout and {PERSON} will review it.",
        "Ticket opened by {PERSON}: the export button does nothing.",
        "Can you rewrite this paragraph so {PERSON} sounds less formal?",
        "Assignee: {PERSON}",
        "Thanks, {PERSON}, for flagging the duplicate charge.",
        "Patient {PERSON} asked whether the follow-up is still needed.",
    ],
    "SSN": [
        "My SSN is {SSN}, can you check the form for typos?",
        "SSN: {SSN}",
        '{{"applicant": {{"ssn": "{SSN}"}}}}',
        "Social Security number {SSN} is on the second page.",
        "Verify that {SSN} matches the tax record before filing.",
    ],
    "CREDIT_CARD": [
        "Please charge {CREDIT_CARD} for the annual renewal.",
        "Card number: {CREDIT_CARD}",
        '{{"payment": {{"pan": "{CREDIT_CARD}", "cvc": "***"}}}}',
        "The customer read out {CREDIT_CARD} over the phone; please refund it.",
        "Why was {CREDIT_CARD} declined twice?",
    ],
    "IBAN": [
        "Please send the refund to {IBAN}.",
        "IBAN: {IBAN}",
        '{{"payout": {{"iban": "{IBAN}"}}}}',
        "Update the supplier's bank details to {IBAN} and confirm.",
        "Is {IBAN} a valid account for a SEPA transfer?",
    ],
    "IP_ADDRESS": [
        "The failed logins all came from {IP_ADDRESS}.",
        "client_ip={IP_ADDRESS} status=403 path=/admin",
        '{{"remote_addr": "{IP_ADDRESS}"}}',
        "Block {IP_ADDRESS} at the firewall and tell me what else it touched.",
        "Why does {IP_ADDRESS} keep timing out when it pings the gateway?",
    ],
    "UK_NINO": [
        "My National Insurance number is {UK_NINO}.",
        "NI number: {UK_NINO}",
        '{{"employee": {{"nino": "{UK_NINO}"}}}}',
        "Payroll has {UK_NINO} on file; can you check it against the P60?",
    ],
    "AWS_ACCESS_KEY": [
        "export AWS_ACCESS_KEY_ID={AWS_ACCESS_KEY}",
        "Why does the CLI say {AWS_ACCESS_KEY} is not authorized for s3:GetObject?",
        "aws_access_key_id = {AWS_ACCESS_KEY}",
        '{{"AccessKeyId": "{AWS_ACCESS_KEY}"}}',
    ],
    "GITHUB_TOKEN": [
        "git clone https://x-access-token:{GITHUB_TOKEN}@github.com/acme/tools.git",
        "GITHUB_TOKEN={GITHUB_TOKEN}",
        "The workflow fails with token {GITHUB_TOKEN}, what scope is missing?",
        'headers = {{"Authorization": "token {GITHUB_TOKEN}"}}',
    ],
    "SLACK_TOKEN": [
        "SLACK_BOT_TOKEN={SLACK_TOKEN}",
        'client = WebClient(token="{SLACK_TOKEN}")',
        "The bot token {SLACK_TOKEN} gets invalid_auth, any idea why?",
    ],
    "JWT": [
        "Authorization: Bearer {JWT}",
        "Decode this token and tell me when it expires: {JWT}",
        '{{"id_token": "{JWT}"}}',
    ],
    "PRIVATE_KEY": [
        "Here is the deploy key, add it to the server:\n{PRIVATE_KEY}",
        "Why does ssh reject this key?\n\n{PRIVATE_KEY}\n",
    ],
    "VENDOR_API_KEY": [
        "API_KEY={VENDOR_API_KEY}",
        'client = Client(api_key="{VENDOR_API_KEY}")',
        "My key {VENDOR_API_KEY} returns 401, is it revoked?",
        '{{"apiKey": "{VENDOR_API_KEY}"}}',
    ],
    "URL_PASSWORD": [
        "DATABASE_URL=postgres://app:{URL_PASSWORD}@db.internal:5432/orders",
        "Why can't I connect with mysql://root:{URL_PASSWORD}@mysql.internal:3306/shop?",
        'redis_url = "redis://default:{URL_PASSWORD}@cache.internal:6379/0"',
        "amqp://worker:{URL_PASSWORD}@queue.internal:5672/",
    ],
    "LABELED_PASSWORD": [
        "DB_PASSWORD={LABELED_PASSWORD}",
        "password: {LABELED_PASSWORD}",
        '{{"username": "svc-reports", "password": "{LABELED_PASSWORD}"}}',
        "The admin password is {LABELED_PASSWORD}, please rotate it.",
        'SMTP_PASS="{LABELED_PASSWORD}"',
        "client_secret = '{LABELED_PASSWORD}'",
    ],
}

# Records that hold several kinds of value at once, as a real prompt often does.
MIXED_TEMPLATES: _T = [
    "Support ticket from {PERSON} ({EMAIL}, {PHONE}): card {CREDIT_CARD} was charged twice.",
    "New hire paperwork: {PERSON}, SSN {SSN}, direct deposit to {IBAN}.",
    "Login alert for {EMAIL} from {IP_ADDRESS}; the session used token {GITHUB_TOKEN}.",
    "Config dump:\nAWS_ACCESS_KEY_ID={AWS_ACCESS_KEY}\nDB_PASSWORD={LABELED_PASSWORD}\nSLACK_BOT_TOKEN={SLACK_TOKEN}",
    "Hi {PERSON}, your NI number {UK_NINO} and phone {PHONE} are now on the payroll record.",
    'Debug this: requests.post(url, headers={{"Authorization": "Bearer {JWT}"}}, json={{"email": "{EMAIL}"}})',
]

# Text with no personal data and no secrets, including values that look like them.
NEGATIVES: _T = [
    # Identifiers and numbers that are not personal data.
    "Order #A1029384 shipped in two boxes.",
    "Invoice INV-2024-118734 is still open.",
    "Tracking number 1Z 999 AA1 01 2345 6784 shows it out for delivery.",
    "Part number 4521-88-1093 is out of stock.",
    "Ticket JIRA-48213 is blocked on design review.",
    "We processed 4,532,118 requests at a 0.03% error rate.",
    "The build number is 10.0.19045.3803.",
    "Upgrade from version 4.2.1.0 to 4.3.0.",
    "Set the timeout to 30000 ms and retry 5 times.",
    "The service listens on port 8080 and the metrics on 9090.",
    "Error code 0x80070005 means access denied.",
    "Commit 3f9a2c1e8b7d6054f3e2a1b0c9d8e7f6a5b4c3d2 fixed the race.",
    "Image digest sha256:9b2c4f1e7a8d3c6b5e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d",
    "Request id 7f3e9c2a-4b1d-4e8f-9a6c-2d5b8e1f0a3c failed with 502.",
    "The checksum is d41d8cd98f00b204e9800998ecf8427e.",
    "Use the ISBN 978-0-306-40615-7 for the citation.",
    "The 16-digit batch code 1234 5678 9012 3456 failed validation.",
    "Room 101 is booked for the retro.",
    "The total came to $1,284.50 including tax.",
    "Line 214 throws a KeyError when the cache is empty.",
    "Our NPS went from 31 to 47 this quarter.",
    "Pick an integer between 100000000 and 999999999.",
    "The regex \\d{3}-\\d{2}-\\d{4} matches the old format.",
    "Shipment weight was 12.5 kg across 3 pallets.",
    "Set replicas to 3 and maxSurge to 25%.",
    "The cron schedule is */15 * * * *.",
    "Lot 2023-0441-B passed inspection.",
    "Report 7 of 12 is attached.",
    "Apply coupon SPRING25 at checkout.",
    # Ordinary prose with capitalized words that are not names.
    "The Finance Team reviewed the quarterly close.",
    "Our Data Protection Officer signed off on the transfer.",
    "Please open a Support Ticket before escalating.",
    "The Change Advisory Board meets every week.",
    "Send the Purchase Order to the Accounts Payable inbox.",
    "This Service Level Agreement covers business hours only.",
    "Customer Success will follow up with the account.",
    "The Release Manager approved the hotfix.",
    "Can you summarize the Incident Review in three bullets?",
    "Translate the Terms of Service into plain English.",
    # Code and config that mention secrets but hold no value.
    'password = os.environ["DB_PASSWORD"]',
    'api_key = os.getenv("OPENAI_API_KEY")',
    "if not form.get('password'): raise ValueError('password required')",
    "Set AWS_ACCESS_KEY_ID in your shell before running the tests.",
    "The token is read from the GITHUB_TOKEN environment variable.",
    "password: ${{ secrets.DB_PASSWORD }}",
    'headers = {"Authorization": f"Bearer {token}"}',
    "Never paste your private key into a chat window.",
    "DATABASE_URL=postgres://app@db.internal:5432/orders",
    "The JWT header carries alg and typ; the payload carries the claims.",
    # Random-looking identifiers that are not secrets.
    "Build artifact build-7f3e9c2a4b1d4e8f9a6c2d5b8e1f0a3c.tar.gz uploaded.",
    "The CSS class is css-1q2w3e4r5t6y and the test id is btn-submit-primary.",
    "Feature flag new_checkout_flow_v2_enabled is on for 10% of users.",
    "Session cookie name is __Host-session and it is HttpOnly.",
    "Use the base image python:3.12-slim-bookworm.",
    "The file is named quarterly_report_final_v3_reviewed.xlsx.",
    "Bucket name: acme-prod-logs-archive-eu-west-1.",
    "The migration id is 20240611093015_add_index_to_orders.",
    "Kubernetes pod web-7c9f6d8b5-x2k4p restarted 3 times.",
    "Variable thisIsAVeryLongCamelCaseIdentifierName is unused.",
]

# How many filled copies each template gets.
_PER_TEMPLATE = {
    "EMAIL": 9,
    "PHONE": 10,
    "PERSON": 10,
    "SSN": 12,
    "CREDIT_CARD": 12,
    "IBAN": 12,
    "IP_ADDRESS": 12,
    "UK_NINO": 15,
    "AWS_ACCESS_KEY": 15,
    "GITHUB_TOKEN": 15,  # nosec B105 - a count of templates, not a credential
    "SLACK_TOKEN": 20,  # nosec B105 - a count of templates, not a credential
    "JWT": 20,
    "PRIVATE_KEY": 25,
    "VENDOR_API_KEY": 15,
    "URL_PASSWORD": 15,  # nosec B105 - a count of templates, not a credential
    "LABELED_PASSWORD": 10,  # nosec B105 - a count of templates, not a credential
}
_MIXED_COPIES = 8


def _generated_negatives(values: _Values) -> List[str]:
    """Machine-made lookalikes: hashes, ids and numbers that hold no personal data."""
    rng, hexd = values.rng, "0123456789abcdef"
    out: List[str] = []
    for _ in range(10):
        out.append(
            f"Request {values._chars(hexd, 8)}-{values._chars(hexd, 4)}-4{values._chars(hexd, 3)}-"
            f"a{values._chars(hexd, 3)}-{values._chars(hexd, 12)} returned 404."
        )
        out.append(f"Merged commit {values._chars(hexd, 40)} into main.")
        out.append(f"sha256 of the release tarball: {values._chars(hexd, 64)}")
        out.append(f"Order {rng.randint(10**8, 10**9 - 1)} was split into {rng.randint(2, 5)} shipments.")
        out.append(f"Upgrade to version {rng.randint(1, 20)}.{rng.randint(0, 40)}.{rng.randint(0, 99)} for the fix.")
        digits = [rng.randrange(10) for _ in range(16)]
        while _luhn(digits):
            digits[-1] = (digits[-1] + 1) % 10
        out.append("Batch code " + "".join(map(str, digits)) + " failed the checksum.")
        out.append(f"It took {rng.randint(100, 9999)} ms to answer {rng.randint(1000, 99999)} queries.")
    return out


def _luhn(digits: List[int]) -> bool:
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _filler(values: _Values) -> Dict[str, Callable[[], str]]:
    return {
        "EMAIL": values.email,
        "PHONE": values.phone,
        "PERSON": values.name,
        "SSN": values.ssn,
        "CREDIT_CARD": values.card,
        "IBAN": values.iban,
        "IP_ADDRESS": values.ip,
        "UK_NINO": values.nino,
        "AWS_ACCESS_KEY": values.aws_key,
        "GITHUB_TOKEN": values.github_token,
        "SLACK_TOKEN": values.slack_token,
        "JWT": values.jwt,
        "PRIVATE_KEY": values.private_key,
        "VENDOR_API_KEY": values.vendor_key,
        "URL_PASSWORD": values.url_password,
        "LABELED_PASSWORD": values.password,
    }


def _fill(template: str, fill: Dict[str, Callable[[], str]]) -> Tuple[str, List[Dict[str, object]]]:
    """Fill each {TYPE} slot and record where each value landed.

    `{{` and `}}` are literal braces, as in str.format.
    """
    out: List[str] = []
    spans: List[Dict[str, object]] = []
    i = 0
    length = 0
    while i < len(template):
        if template.startswith("{{", i) or template.startswith("}}", i):
            out.append(template[i])
            length += 1
            i += 2
            continue
        if template[i] == "{":
            close = template.index("}", i)
            kind = template[i + 1 : close]
            value = fill[kind]()
            spans.append({"start": length, "end": length + len(value), "type": kind})
            out.append(value)
            length += len(value)
            i = close + 1
            continue
        out.append(template[i])
        length += 1
        i += 1
    return "".join(out), spans


def build() -> List[Record]:
    """The whole corpus, in a fixed order."""
    rng = random.Random(SEED)
    values = _Values(rng)
    fill = _filler(values)
    records: List[Record] = []
    for kind, templates in TEMPLATES.items():
        for t_index, template in enumerate(templates):
            for copy in range(_PER_TEMPLATE[kind]):
                text, spans = _fill(template, fill)
                records.append(Record(f"{kind.lower()}-{t_index}-{copy}", text, spans, "positive", f"{kind}/{t_index}"))
    for t_index, template in enumerate(MIXED_TEMPLATES):
        for copy in range(_MIXED_COPIES):
            text, spans = _fill(template, fill)
            records.append(Record(f"mixed-{t_index}-{copy}", text, spans, "positive", f"MIXED/{t_index}"))
    for n_index, text in enumerate(NEGATIVES):
        records.append(Record(f"negative-{n_index}", text, [], "negative", f"NEGATIVE/{n_index}"))
    for g_index, text in enumerate(_generated_negatives(values)):
        records.append(
            Record(f"negative-generated-{g_index}", text, [], "negative", f"NEGATIVE/generated-{g_index % 7}")
        )
    return records


def corpus_jsonl() -> str:
    return "".join(json.dumps(r.as_dict(), sort_keys=True, ensure_ascii=False) + "\n" for r in build())


def corpus_sha256() -> str:
    return hashlib.sha256(corpus_jsonl().encode("utf-8")).hexdigest()


def iter_records() -> Iterator[Record]:
    yield from build()
