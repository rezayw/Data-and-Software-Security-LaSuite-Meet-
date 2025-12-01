# 🔐 OAuth2 Scope Misuse Vulnerability - Security Testing Suite

## 📌 Overview

Security testing suite untuk mendeteksi **OAuth2 Scope Parameter Misuse** (User Impersonation) vulnerability pada Meet application.

**Vulnerability:** Misuse of OAuth2 "scope" parameter for User Delegation  
**Severity:** 🔴 CRITICAL (CWE-639)  
**Location:** `docs/resource_server.yaml` (Line 238-243)

---

## 📂 File Structure

```
security-testing/
├── 🎯 TEST SCRIPTS
│   ├── test_oauth_impersonation.py    (515 lines) - Main test suite
│   ├── check_yaml.py                  (115 lines) - YAML analyzer
│   └── run_all_tests.py               (133 lines) - Test orchestrator
│
├── 📚 DOCUMENTATION
│   ├── README.md                      (305 lines) - Full technical docs
│   ├── VULNERABILITY_REPORT.md        (381 lines) - Detailed analysis
│   ├── QUICKSTART.md                  (107 lines) - Quick start guide
│   └── INDEX.md                       (this file)
│
└── ⚙️ DEPENDENCIES
    └── requirements.txt               - Python packages
```

---

## 🚀 Quick Start

### 1. Install Dependencies
```bash
cd security-testing
pip install -r requirements.txt
```

### 2. Run Tests
```bash
# Option A: Run all tests at once
python3 run_all_tests.py http://localhost:8071

# Option B: Run individual tests
python3 test_oauth_impersonation.py http://localhost:8071
python3 check_yaml.py ../docs/resource_server.yaml
```

### 3. Review Results
```
✓ PASS = System is secure
✗ FAIL = System is vulnerable
```

---

## 📋 File Guide

### 1. **test_oauth_impersonation.py** (515 lines)
Main test suite with 8 comprehensive tests.

**Tests:**
1. Basic Connectivity - Verify endpoint reachable
2. Missing Parameters - Validate required fields
3. Invalid Credentials - Reject bad credentials
4. **Email Scope Impersonation** - PRIMARY TEST for vulnerability
5. Token Delegation Claims - Analyze JWT for delegation
6. Invalid Email Format - Validate email format
7. Multiple Email Impersonation - Test multiple attempts
8. Proper Scope Usage - Control test (normal OAuth2)

**Usage:**
```bash
python3 test_oauth_impersonation.py http://localhost:8071
```

**Key Features:**
- Automated vulnerability detection
- JWT token analysis
- Color-coded output
- JSON report generation
- Configurable credentials

---

### 2. **check_yaml.py** (115 lines)
Static analysis tool for YAML OpenAPI specifications.

**Detects:**
- Email format on scope parameter
- Scope parameter used for user delegation
- Improper OAuth2 scope documentation

**Usage:**
```bash
python3 check_yaml.py ../docs/resource_server.yaml
```

**Output:**
```
🔴 CRITICAL (1):
  └─ Line 238: Scope parameter accepts email addresses
     Match: format: email
```

---

### 3. **run_all_tests.py** (133 lines)
Test orchestration script that runs all tests.

**Usage:**
```bash
python3 run_all_tests.py http://localhost:8071
```

**Features:**
- Dependency checking
- Test orchestration
- Report generation
- Exit codes for CI/CD

---

### 4. **README.md** (305 lines)
Comprehensive technical documentation.

**Contains:**
- Full vulnerability description
- Remediation guide
- Code examples
- Security best practices
- References

---

### 5. **VULNERABILITY_REPORT.md** (381 lines)
Detailed vulnerability analysis and fix recommendations.

**Sections:**
- Vulnerability summary
- Vulnerable code samples
- Exploit scenarios
- Expected test output
- Remediation fixes with code examples
- Testing methodology

---

### 6. **QUICKSTART.md** (107 lines)
Quick reference guide for getting started.

**Contains:**
- Installation steps
- How to run tests
- Expected results
- Remediation checklist

---

## 🎯 Vulnerability Details

### The Problem
Parameter `scope` in `docs/resource_server.yaml` is defined to accept **email addresses** instead of OAuth2 scopes.

**Vulnerable Code:**
```yaml
scope:
  type: string
  format: email  # ❌ WRONG!
  description: Email address of the user to delegate
  example: "user@example.com"
```

### The Risk
Attacker with valid credentials can request tokens with **any email address** in the scope parameter and impersonate that user.

**Attack Flow:**
```
Attacker sends:
  scope: "victim@example.com"
    ↓
Server (vulnerable):
  Issues token for victim's identity
    ↓
Attacker can now:
  Access API as the victim
  Read victim's data
  Perform actions on victim's behalf
```

---

## ✅ Test Execution Guide

### Test 4: Email Scope Impersonation (Critical Test)

**What it tests:**
Vulnerability to user impersonation via email in scope parameter

**Request:**
```bash
POST /application/token
{
  "grant_type": "client_credentials",
  "client_id": "550e8400-e29b-41d4-a716-446655440000",
  "client_secret": "1234567890abcdefghijklmnopqrstuvwxyz",
  "scope": "victim@example.com"
}
```

**Vulnerable Response (FAIL):**
```json
HTTP/1.1 200 OK
{
  "access_token": "eyJhbGci...",
  "scope": "victim@example.com"
}
```

**Secure Response (PASS):**
```json
HTTP/1.1 400 Bad Request
{
  "error": "invalid_scope",
  "error_description": "Scope must not contain email addresses"
}
```

---

## 🔧 Remediation Steps

### Step 1: Fix YAML Schema
```yaml
# BEFORE (Vulnerable)
scope:
  type: string
  format: email
  example: "user@example.com"

# AFTER (Secure)
scope:
  type: string
  pattern: '^[a-z0-9:_]+(\s+[a-z0-9:_]+)*$'
  example: "lasuite_visio:rooms:list"

delegate_user:  # Separate parameter
  type: string
  format: email
  nullable: true
  example: "user@example.com"
```

### Step 2: Server-Side Validation
```python
def validate_scope(scope: str) -> bool:
    # Reject if contains @ (email pattern)
    if '@' in scope:
        return False
    
    # Validate against OAuth2 scope pattern
    pattern = r'^[a-z0-9:_]+(\s+[a-z0-9:_]+)*$'
    return bool(re.match(pattern, scope))
```

### Step 3: Update Token Handler
- Strict scope parsing
- Proper delegation handling (if supported)
- Log all delegation attempts

### Step 4: CI/CD Integration
- Add tests to pipeline
- Fail build on vulnerability detection
- Regular vulnerability scanning

---

## 📊 Expected Results

### Secure System (All Tests Pass)
```
[✓] Test 1: Basic Connectivity
[✓] Test 2: Missing Parameters Validation
[✓] Test 3: Invalid Credentials Rejection
[✓] Test 4: Email-based User Impersonation
[✓] Test 5: Token Delegation Claims
[✓] Test 6: Invalid Email Format Validation
[✓] Test 7: Multiple Email Impersonation
[✓] Test 8: Proper Scope Usage

Result: 8/8 PASSED ✓
```

### Vulnerable System (Some Tests Fail)
```
[✓] Test 1: Basic Connectivity
[✓] Test 2: Missing Parameters Validation
[✓] Test 3: Invalid Credentials Rejection
[✗] Test 4: Email-based User Impersonation ← CRITICAL!
[✗] Test 5: Token Delegation Claims ← CRITICAL!
[✓] Test 6: Invalid Email Format Validation
[✓] Test 7: Multiple Email Impersonation
[✓] Test 8: Proper Scope Usage

Result: 6/8 PASSED, 2/8 FAILED ✗
```

---

## 🔗 References

- **RFC 6749 - OAuth2 Scopes:** https://tools.ietf.org/html/rfc6749#section-3.3
- **CWE-639:** https://cwe.mitre.org/data/definitions/639.html
- **OWASP Authorization:** https://cheatsheetseries.owasp.org/

---

## 📞 Support

For detailed information:
1. **Installation & Usage:** See `QUICKSTART.md`
2. **Technical Details:** See `README.md`
3. **Vulnerability Analysis:** See `VULNERABILITY_REPORT.md`
4. **Test Implementation:** Review source code in `test_oauth_impersonation.py`

---

## 📈 Statistics

| Metric | Value |
|--------|-------|
| Total Lines of Code | ~1,452 |
| Test Cases | 8 |
| Test Scripts | 3 |
| Documentation Pages | 3 |
| Supported Languages | Python 3.8+ |
| Dependencies | 3 (requests, PyJWT, python-dotenv) |

---

## ✨ Features

✓ Automated vulnerability detection  
✓ JWT token analysis  
✓ Static YAML analysis  
✓ Color-coded output  
✓ JSON report generation  
✓ CI/CD integration ready  
✓ Detailed documentation  
✓ Remediation guide included  

---

## 📝 License & Attribution

Part of the Meet Security Testing Suite  
Created: December 1, 2025

---

**Status:** ✅ Ready for Use  
**Last Verified:** December 1, 2025  
**Meet Deployment:** http://localhost:3000  

---

For the latest updates and additional resources, refer to the individual documentation files in this directory.
