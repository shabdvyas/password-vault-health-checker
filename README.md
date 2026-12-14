# Password Vault Health Checker

![Python](https://img.shields.io/badge/Python-3.x-blue.svg)

Audit a password vault for strength, reuse and age, and get a prioritised fix list.

## Features
- Scores each password 0–100 using length, character classes and common-pattern penalties
- Estimates entropy in bits from the character pool actually used
- Detects password reuse across sites and passwords not changed in over a year
- Flags short and commonly breached passwords, graded Excellent to Critical
- Runs on safe sample data — never enter real passwords into demo tools

## How to run
```bash
python3 password_vault_health_checker.py
```

## Author
Shabd Vyas — AI Engineer
Website: https://shabdvyas.in
LinkedIn: https://www.linkedin.com/in/shabdvyas
