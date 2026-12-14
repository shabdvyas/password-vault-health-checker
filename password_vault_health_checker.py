"""Password Vault Health Checker - audits strength, reuse and age (sample data)."""
import math
import re
from collections import Counter
from datetime import date

COMMON = {"password", "123456", "qwerty", "letmein", "admin", "welcome", "india123"}

# Sample vault: site, password (demo only), last changed
SAMPLE_VAULT = [
    ("gmail.com", "Tr7!kQ9#mZ2x", date(2026, 11, 2)),
    ("github.com", "Tr7!kQ9#mZ2x", date(2025, 6, 14)),
    ("instagram.com", "shabd@123", date(2025, 1, 20)),
    ("bank.example", "P@ssw0rd!2024", date(2024, 8, 5)),
    ("linkedin.com", "BlueTiger#88RunsFast", date(2026, 10, 18)),
    ("old-forum.example", "qwerty", date(2023, 3, 1)),
    ("netflix.com", "MovieNight!42", date(2026, 5, 30)),
    ("school-portal.example", "student2026", date(2026, 9, 1)),
]


def entropy_bits(pw):
    pool = 0
    if re.search(r"[a-z]", pw): pool += 26
    if re.search(r"[A-Z]", pw): pool += 26
    if re.search(r"\d", pw): pool += 10
    if re.search(r"[^A-Za-z0-9]", pw): pool += 33
    return round(len(pw) * math.log2(pool), 1) if pool else 0.0


def strength_score(pw):
    score = min(50, len(pw) * 3)
    score += 10 * sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if pw.lower() in COMMON or re.search(r"(123|abc|qwerty|password)", pw.lower()):
        score -= 35
    if re.search(r"(.)\1\1", pw):
        score -= 10
    return max(0, min(100, score))


def grade(score):
    return "Excellent" if score >= 85 else "Good" if score >= 65 else "Weak" if score >= 40 else "Critical"


def audit(vault, today=date(2026, 12, 14)):
    reuse = Counter(pw for _, pw, _ in vault)
    rows = []
    for site, pw, changed in vault:
        age_days = (today - changed).days
        score = strength_score(pw)
        issues = []
        if reuse[pw] > 1: issues.append(f"reused on {reuse[pw]} sites")
        if age_days > 365: issues.append(f"not changed in {age_days // 30} months")
        if len(pw) < 12: issues.append("shorter than 12 characters")
        if pw.lower() in COMMON: issues.append("commonly breached password")
        rows.append({"site": site, "score": score, "grade": grade(score),
                     "entropy": entropy_bits(pw), "age_days": age_days, "issues": issues})
    return sorted(rows, key=lambda r: r["score"])


def main():
    rows = audit(SAMPLE_VAULT)
    print("Password Vault Health Checker (sample data only)")
    print(f"{'Site':<24}{'Score':<7}{'Grade':<11}{'Entropy':<10}{'Age(days)'}")
    for r in rows:
        print(f"{r['site']:<24}{r['score']:<7}{r['grade']:<11}{r['entropy']:<10}{r['age_days']}")
        for issue in r["issues"]:
            print(f"    ! {issue}")
    overall = round(sum(r["score"] for r in rows) / len(rows))
    critical = sum(1 for r in rows if r["grade"] in ("Weak", "Critical"))
    print(f"\nOverall vault health: {overall}/100 ({grade(overall)})")
    print(f"Entries needing urgent action: {critical} of {len(rows)}")
    print("Fix order: change reused passwords first, then oldest, then weakest.")


if __name__ == "__main__":
    main()
