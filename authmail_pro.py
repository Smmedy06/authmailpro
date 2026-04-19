"""
AuthMail Pro - Email Authentication Protocol Simulator
=======================================================
Demonstrates SPF, DKIM, and DMARC email authentication
protocols to detect and prevent email spoofing attacks.

Author : Saad Nadeem
Roll No: BITF24M052
Course : Information Security
"""

import hashlib
import hmac
import base64
import time
import json
import random
import re
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend


# ─────────────────────────────────────────────────────────
#  DATA MODELS
# ─────────────────────────────────────────────────────────

@dataclass
class EmailMessage:
    """Represents a raw email message."""
    from_address: str
    to_address: str
    subject: str
    body: str
    sending_server_ip: str
    headers: dict = field(default_factory=dict)
    dkim_signature: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %Human:%M:%S"))

    def __post_init__(self):
        self.headers.setdefault("From", self.from_address)
        self.headers.setdefault("To", self.to_address)
        self.headers.setdefault("Subject", self.subject)
        self.headers.setdefault("Date", self.timestamp)


@dataclass
class SPFRecord:
    """Simulates a DNS SPF TXT record for a domain."""
    domain: str
    authorized_ips: list
    policy: str = "~all"   # -all (hard fail) | ~all (soft fail) | ?all (neutral) | +all (pass all)

    def to_txt(self):
        ips = " ".join(f"ip4:{ip}" for ip in self.authorized_ips)
        return f"v=spf1 {ips} {self.policy}"


@dataclass
class DKIMKeyPair:
    """Holds a simulated DKIM RSA key pair."""
    domain: str
    selector: str
    private_key: object
    public_key: object


@dataclass
class DMARCPolicy:
    """Simulates a DNS DMARC TXT record."""
    domain: str
    policy: str = "reject"       # none | quarantine | reject
    subdomain_policy: str = "reject"
    rua: str = "mailto:dmarc-reports@example.com"
    pct: int = 100               # percentage of messages subject to filtering
    alignment_spf: str = "strict"
    alignment_dkim: str = "relaxed"

    def to_txt(self):
        return (
            f"v=DMARC1; p={self.policy}; sp={self.subdomain_policy}; "
            f"rua={self.rua}; pct={self.pct}; "
            f"aspf={self.alignment_spf[0]}; adkim={self.alignment_dkim[0]}"
        )


@dataclass
class AuthResult:
    """Holds the combined authentication result for one email."""
    email: EmailMessage
    spf_result: str = "none"
    spf_detail: str = ""
    dkim_result: str = "none"
    dkim_detail: str = ""
    dmarc_result: str = "none"
    dmarc_detail: str = ""
    final_decision: str = "pending"
    threat_score: int = 0
    warnings: list = field(default_factory=list)


# ─────────────────────────────────────────────────────────
#  DNS SIMULATOR
# ─────────────────────────────────────────────────────────

class DNSSimulator:
    """
    Simulates a DNS resolver with pre-loaded records for
    legitimate domains and intentionally absent records for
    spoofed/attacker domains.
    """

    def __init__(self):
        # ---- Generate real RSA key pairs for DKIM ----
        self._dkim_keys: dict[str, DKIMKeyPair] = {}
        for domain in ["bank-secure.com", "company.com", "university.edu"]:
            priv = rsa.generate_private_key(
                public_exponent=65537, key_size=2048, backend=default_backend()
            )
            self._dkim_keys[domain] = DKIMKeyPair(
                domain=domain,
                selector="default",
                private_key=priv,
                public_key=priv.public_key(),
            )

        # ---- SPF Records ----
        self._spf: dict[str, SPFRecord] = {
            "bank-secure.com": SPFRecord(
                "bank-secure.com",
                ["192.168.1.10", "192.168.1.11", "10.0.0.5"],
                policy="-all",
            ),
            "company.com": SPFRecord(
                "company.com",
                ["203.0.113.10", "203.0.113.11"],
                policy="-all",
            ),
            "university.edu": SPFRecord(
                "university.edu",
                ["172.16.0.1", "172.16.0.2"],
                policy="~all",
            ),
        }

        # ---- DMARC Policies ----
        self._dmarc: dict[str, DMARCPolicy] = {
            "bank-secure.com": DMARCPolicy("bank-secure.com", policy="reject"),
            "company.com": DMARCPolicy("company.com", policy="quarantine"),
            "university.edu": DMARCPolicy("university.edu", policy="none"),
        }

    # --- Public query methods ---

    def query_spf(self, domain: str) -> Optional[SPFRecord]:
        return self._spf.get(domain)

    def query_dkim_pubkey(self, domain: str) -> Optional[object]:
        kp = self._dkim_keys.get(domain)
        return kp.public_key if kp else None

    def query_dkim_keypair(self, domain: str) -> Optional[DKIMKeyPair]:
        return self._dkim_keys.get(domain)

    def query_dmarc(self, domain: str) -> Optional[DMARCPolicy]:
        return self._dmarc.get(domain)


# ─────────────────────────────────────────────────────────
#  SPF CHECKER
# ─────────────────────────────────────────────────────────

class SPFChecker:
    """
    Performs SPF validation:
    1. Extracts the sender domain from the MAIL FROM header.
    2. Looks up the domain's SPF TXT record.
    3. Checks whether the sending IP is in the authorized list.
    4. Returns pass / fail / softfail / neutral / none.
    """

    def __init__(self, dns: DNSSimulator):
        self.dns = dns

    def check(self, email: EmailMessage) -> tuple[str, str]:
        domain = email.from_address.split("@")[-1]
        record = self.dns.query_spf(domain)

        if not record:
            return "none", f"No SPF record found for domain '{domain}'"

        ip = email.sending_server_ip
        authorized = ip in record.authorized_ips

        if authorized:
            return "pass", (
                f"IP {ip} is listed in SPF record for {domain}. "
                f"Record: [{record.to_txt()}]"
            )

        # Map policy to result
        policy_map = {"-all": "fail", "~all": "softfail", "?all": "neutral", "+all": "pass"}
        result = policy_map.get(record.policy, "neutral")

        return result, (
            f"IP {ip} NOT in SPF record for {domain}. "
            f"Record: [{record.to_txt()}] → Result: {result.upper()}"
        )


# ─────────────────────────────────────────────────────────
#  DKIM SIGNER & VERIFIER
# ─────────────────────────────────────────────────────────

class DKIMHandler:
    """
    Implements a simplified DKIM workflow:
    - sign()   : RSA-SHA256 sign selected headers + body hash
    - verify() : Re-hash and verify using the stored public key
    """

    def __init__(self, dns: DNSSimulator):
        self.dns = dns
        self._signed_headers = ["from", "to", "subject", "date"]

    def _canonicalize(self, email: EmailMessage) -> str:
        """Simple relaxed canonicalization of header + body."""
        parts = []
        for hdr in self._signed_headers:
            for key, val in email.headers.items():
                if key.lower() == hdr:
                    parts.append(f"{key.lower()}:{val.strip()}")
        body_hash = hashlib.sha256(email.body.encode()).hexdigest()
        parts.append(f"body_hash:{body_hash}")
        return "\n".join(parts)

    def sign(self, email: EmailMessage, domain: str) -> Optional[str]:
        """Sign the email with the domain's private key. Returns base64 signature."""
        kp = self.dns.query_dkim_keypair(domain)
        if not kp:
            return None
        canonical = self._canonicalize(email)
        sig_bytes = kp.private_key.sign(
            canonical.encode(),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        b64 = base64.b64encode(sig_bytes).decode()
        # Store a compact DKIM-Signature header value
        return (
            f"v=1; a=rsa-sha256; d={domain}; s={kp.selector}; "
            f"h={':'.join(self._signed_headers)}; b={b64[:40]}..."
        ), sig_bytes

    def verify(self, email: EmailMessage, raw_sig: bytes, domain: str) -> tuple[str, str]:
        """Verify a DKIM signature. Returns (result, detail)."""
        pub = self.dns.query_dkim_pubkey(domain)
        if not pub:
            return "none", f"No DKIM public key found for domain '{domain}'"

        canonical = self._canonicalize(email)
        try:
            pub.verify(raw_sig, canonical.encode(), padding.PKCS1v15(), hashes.SHA256())
            return "pass", f"DKIM signature valid for domain '{domain}' (rsa-sha256)"
        except Exception as e:
            return "fail", f"DKIM signature INVALID for domain '{domain}': {e}"


# ─────────────────────────────────────────────────────────
#  DMARC EVALUATOR
# ─────────────────────────────────────────────────────────

class DMARCEvaluator:
    """
    Evaluates DMARC based on SPF and DKIM results:
    - Checks alignment between header-From domain and authenticated domains.
    - Applies the domain's DMARC policy (none/quarantine/reject).
    """

    def __init__(self, dns: DNSSimulator):
        self.dns = dns

    def evaluate(
        self,
        email: EmailMessage,
        spf_result: str,
        dkim_result: str,
    ) -> tuple[str, str]:
        domain = email.from_address.split("@")[-1]
        policy_rec = self.dns.query_dmarc(domain)

        if not policy_rec:
            return "none", f"No DMARC record found for domain '{domain}'"

        spf_pass = spf_result == "pass"
        dkim_pass = dkim_result == "pass"

        if not spf_pass and not dkim_pass:
            action = policy_rec.policy
            return "fail", (
                f"DMARC FAIL: Neither SPF nor DKIM passed for '{domain}'. "
                f"Policy: p={action.upper()} → Action: {action.upper()} message. "
                f"[{policy_rec.to_txt()}]"
            )

        passing_check = "SPF" if spf_pass else "DKIM"
        return "pass", (
            f"DMARC PASS: {passing_check} aligned with header-From domain '{domain}'. "
            f"Policy: p={policy_rec.policy}. [{policy_rec.to_txt()}]"
        )


# ─────────────────────────────────────────────────────────
#  THREAT SCORER
# ─────────────────────────────────────────────────────────

class ThreatScorer:
    """
    Assigns a threat score 0-100 and a risk label based on
    authentication outcomes and suspicious content patterns.
    """

    SCORE_MAP = {
        ("spf", "fail"): 35,
        ("spf", "softfail"): 20,
        ("spf", "none"): 15,
        ("dkim", "fail"): 30,
        ("dkim", "none"): 15,
        ("dmarc", "fail"): 40,
        ("dmarc", "none"): 10,
    }

    PHISHING_KEYWORDS = [
        "verify your account", "click here immediately", "your account will be suspended",
        "confirm your password", "urgent action required", "win a prize",
        "you have been selected", "limited time offer", "bank account details",
    ]

    def score(self, result: AuthResult) -> tuple[int, list]:
        score = 0
        warnings = []

        for check, res in [
            ("spf", result.spf_result),
            ("dkim", result.dkim_result),
            ("dmarc", result.dmarc_result),
        ]:
            pts = self.SCORE_MAP.get((check, res), 0)
            if pts:
                score += pts
                warnings.append(f"{check.upper()} {res.upper()} (+{pts} threat pts)")

        # Content analysis
        body_lower = result.email.body.lower()
        for kw in self.PHISHING_KEYWORDS:
            if kw in body_lower:
                score += 10
                warnings.append(f"Phishing keyword detected: '{kw}' (+10 threat pts)")
                break  # Only penalise once for content

        return min(score, 100), warnings

    @staticmethod
    def label(score: int) -> str:
        if score == 0:
            return "✅ CLEAN"
        if score < 25:
            return "⚠️  LOW RISK"
        if score < 55:
            return "🟠 MEDIUM RISK"
        if score < 75:
            return "🔴 HIGH RISK"
        return "🚨 CRITICAL — LIKELY PHISHING/SPOOFED"


# ─────────────────────────────────────────────────────────
#  EMAIL GATEWAY (orchestrator)
# ─────────────────────────────────────────────────────────

class EmailAuthGateway:
    """
    Simulates a mail server's inbound authentication pipeline:
      SPF check → DKIM verify → DMARC evaluate → Threat score → Decision
    """

    def __init__(self):
        self.dns = DNSSimulator()
        self.spf = SPFChecker(self.dns)
        self.dkim = DKIMHandler(self.dns)
        self.dmarc = DMARCEvaluator(self.dns)
        self.scorer = ThreatScorer()

    def send_legitimate(self, domain: str, to: str, subject: str, body: str, ip: str) -> AuthResult:
        """Create and authenticate a LEGITIMATELY signed email."""
        email = EmailMessage(
            from_address=f"noreply@{domain}",
            to_address=to,
            subject=subject,
            body=body,
            sending_server_ip=ip,
        )
        # Sign with DKIM
        sign_result = self.dkim.sign(email, domain)
        raw_sig = None
        if sign_result:
            header_val, raw_sig = sign_result
            email.dkim_signature = header_val
        return self._process(email, domain, raw_sig)

    def send_spoofed(self, impersonated_domain: str, to: str, subject: str, body: str, attacker_ip: str) -> AuthResult:
        """Simulate an attacker spoofing a trusted domain."""
        email = EmailMessage(
            from_address=f"security@{impersonated_domain}",
            to_address=to,
            subject=subject,
            body=body,
            sending_server_ip=attacker_ip,
        )
        # Attacker has no DKIM private key → no valid signature
        return self._process(email, impersonated_domain, None)

    def _process(self, email: EmailMessage, domain: str, raw_dkim_sig: Optional[bytes]) -> AuthResult:
        result = AuthResult(email=email)

        # 1. SPF
        result.spf_result, result.spf_detail = self.spf.check(email)

        # 2. DKIM
        if raw_dkim_sig:
            result.dkim_result, result.dkim_detail = self.dkim.verify(email, raw_dkim_sig, domain)
        else:
            result.dkim_result = "none"
            result.dkim_detail = "No DKIM signature present in message"

        # 3. DMARC
        result.dmarc_result, result.dmarc_detail = self.dmarc.evaluate(
            email, result.spf_result, result.dkim_result
        )

        # 4. Threat score
        result.threat_score, result.warnings = self.scorer.score(result)

        # 5. Final decision
        if result.dmarc_result == "fail":
            policy = self.dns.query_dmarc(domain)
            if policy:
                result.final_decision = {"reject": "REJECTED", "quarantine": "QUARANTINED"}.get(
                    policy.policy, "DELIVERED (monitoring)"
                )
            else:
                result.final_decision = "DELIVERED (no policy)"
        elif result.threat_score >= 55:
            result.final_decision = "QUARANTINED (threat score)"
        else:
            result.final_decision = "DELIVERED"

        return result


# ─────────────────────────────────────────────────────────
#  REPORT PRINTER
# ─────────────────────────────────────────────────────────

def print_report(result: AuthResult, label: str = ""):
    width = 70
    sep = "═" * width
    thin = "─" * width

    print(f"\n{sep}")
    if label:
        print(f"  📧  {label}")
        print(thin)

    e = result.email
    print(f"  From    : {e.from_address}")
    print(f"  To      : {e.to_address}")
    print(f"  Subject : {e.subject}")
    print(f"  Sent IP : {e.sending_server_ip}")
    print(thin)

    def fmt(name, res, detail):
        icons = {"pass": "✅", "fail": "❌", "softfail": "⚠️ ", "none": "ℹ️ ", "neutral": "➖"}
        icon = icons.get(res, "❓")
        print(f"  {name:<6} {icon} {res.upper():<10}  {detail}")

    fmt("SPF   ", result.spf_result, result.spf_detail[:60])
    fmt("DKIM  ", result.dkim_result, result.dkim_detail[:60])
    fmt("DMARC ", result.dmarc_result, result.dmarc_detail[:60])

    print(thin)
    print(f"  Threat Score : {result.threat_score}/100  {ThreatScorer.label(result.threat_score)}")
    if result.warnings:
        for w in result.warnings:
            print(f"    • {w}")
    print(thin)
    print(f"  Final Decision : ⚡ {result.final_decision}")
    print(sep)


# ─────────────────────────────────────────────────────────
#  DEMO SCENARIOS
# ─────────────────────────────────────────────────────────

def run_demo():
    print("\n" + "=" * 70)
    print("   AuthMail Pro — Email Authentication Protocol Simulator")
    print("   SPF | DKIM | DMARC  —  Roll No: BITF24M052")
    print("=" * 70)

    gateway = EmailAuthGateway()

    # ── SCENARIO 1: Legitimate email from bank ──────────────────────────
    print("\n[SCENARIO 1] Legitimate email from bank-secure.com")
    r1 = gateway.send_legitimate(
        domain="bank-secure.com",
        to="customer@gmail.com",
        subject="Your January Statement is Ready",
        body="Dear Customer,\n\nYour January bank statement is now available in your online portal.\n\nThank you,\nBank Secure",
        ip="192.168.1.10",
    )
    print_report(r1, "LEGITIMATE BANK EMAIL")

    # ── SCENARIO 2: Spoofed email impersonating the same bank ───────────
    print("\n[SCENARIO 2] Attacker spoofs bank-secure.com")
    r2 = gateway.send_spoofed(
        impersonated_domain="bank-secure.com",
        to="victim@gmail.com",
        subject="URGENT: Verify Your Account Immediately",
        body="Dear Customer,\n\nYour account will be suspended! Click here immediately to verify your account and confirm your password.\n\nBank Secure Security Team",
        attacker_ip="45.33.32.156",
    )
    print_report(r2, "SPOOFED BANK EMAIL (ATTACK)")

    # ── SCENARIO 3: Legitimate corporate email ───────────────────────────
    print("\n[SCENARIO 3] Legitimate email from company.com")
    r3 = gateway.send_legitimate(
        domain="company.com",
        to="partner@example.com",
        subject="Q1 2025 Report Attached",
        body="Hi Partner,\n\nPlease find the Q1 2025 financial report attached.\n\nBest regards,\nFinance Team",
        ip="203.0.113.10",
    )
    print_report(r3, "LEGITIMATE CORPORATE EMAIL")

    # ── SCENARIO 4: Spoofed corporate email ─────────────────────────────
    print("\n[SCENARIO 4] Attacker spoofs company.com HR department")
    r4 = gateway.send_spoofed(
        impersonated_domain="company.com",
        to="employee@company.com",
        subject="Action Required: Update Payroll Information",
        body="Dear Employee,\n\nPlease click here immediately to update your bank account details for payroll.\n\nHR Department",
        attacker_ip="198.51.100.77",
    )
    print_report(r4, "SPOOFED HR EMAIL (ATTACK)")

    # ── SCENARIO 5: University with soft-fail SPF policy ─────────────────
    print("\n[SCENARIO 5] Spoofed university email (softfail SPF, no DKIM)")
    r5 = gateway.send_spoofed(
        impersonated_domain="university.edu",
        to="student@gmail.com",
        subject="Important: Fee Challan Update",
        body="Dear Student,\n\nYou have been selected for a scholarship! Please submit your bank account details urgently.\n\nRegistrar Office",
        attacker_ip="91.108.4.0",
    )
    print_report(r5, "SPOOFED UNIVERSITY EMAIL (ATTACK)")

    # ── Summary ───────────────────────────────────────────────────────────
    results = [r1, r2, r3, r4, r5]
    labels  = ["Legit Bank", "Spoofed Bank", "Legit Corp", "Spoofed Corp", "Spoofed Uni"]

    print("\n" + "═" * 70)
    print("  SUMMARY TABLE")
    print("─" * 70)
    print(f"  {'#':<3} {'Email':<20} {'SPF':<10} {'DKIM':<10} {'DMARC':<10} {'Decision'}")
    print("─" * 70)
    for i, (r, lbl) in enumerate(zip(results, labels), 1):
        print(f"  {i:<3} {lbl:<20} {r.spf_result:<10} {r.dkim_result:<10} {r.dmarc_result:<10} {r.final_decision}")
    print("═" * 70)

    # Export JSON report
    report = []
    for r, lbl in zip(results, labels):
        report.append({
            "scenario": lbl,
            "from": r.email.from_address,
            "ip": r.email.sending_server_ip,
            "spf": r.spf_result,
            "dkim": r.dkim_result,
            "dmarc": r.dmarc_result,
            "threat_score": r.threat_score,
            "decision": r.final_decision,
        })
    with open("auth_report.json", "w") as f:
        json.dump(report, f, indent=2)
    print("\n  📄 Full report saved to auth_report.json")


if __name__ == "__main__":
    run_demo()
