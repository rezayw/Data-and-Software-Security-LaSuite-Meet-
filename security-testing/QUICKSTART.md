# Security Testing - Quick Start Guide

## 📦 Apa yang Telah Dibuat

Script security testing lengkap untuk mendeteksi kerentanan **OAuth2 Scope Misuse** (User Impersonation) di Meet.

```
security-testing/
├── test_oauth_impersonation.py      ← Main test suite (515 lines)
├── check_yaml.py                    ← YAML analyzer (115 lines)
├── run_all_tests.py                 ← Test runner (auto-run all tests)
├── requirements.txt                 ← Dependencies
├── README.md                        ← Full documentation
└── VULNERABILITY_REPORT.md          ← Detailed vulnerability analysis
```

## 🚀 Quick Start (3 Langkah)

### Step 1: Install Dependencies
```bash
cd security-testing
pip install -r requirements.txt
```

### Step 2: Run Tests
```bash
# Option A: Run individual tests
python3 test_oauth_impersonation.py http://localhost:8071
python3 check_yaml.py ../docs/resource_server.yaml

# Option B: Run all at once
python3 run_all_tests.py http://localhost:8071
```

### Step 3: Review Results
```
✓ PASS = Sistem aman, tidak vulnerable
✗ FAIL = Sistem vulnerable, perlu fix
```

## 📋 Test Coverage

| Test # | Nama | Tujuan | Severity |
|--------|------|--------|----------|
| 1 | Basic Connectivity | Verify endpoint reachable | INFO |
| 2 | Missing Parameters | Validate required params | MEDIUM |
| 3 | Invalid Credentials | Reject bad credentials | MEDIUM |
| **4** | **Email Scope Impersonation** | **PRIMARY: Test core vulnerability** | **CRITICAL** |
| 5 | Token Delegation Claims | Analyze JWT for delegation | CRITICAL |
| 6 | Invalid Email Format | Validate email format | MEDIUM |
| 7 | Multiple Email Impersonation | Test multiple attempts | HIGH |
| 8 | Proper Scope Usage | Control test (OAuth2 normal) | INFO |

## 🔍 Vulnerability Summary

**Issue:** `docs/resource_server.yaml` Line 238-243

```yaml
scope:
  type: string
  format: email  ❌ WRONG!
  description: Email address of the user to delegate
  example: "user@example.com"
```

**Problem:** 
- `scope` parameter seharusnya OAuth2 scopes (e.g., `rooms:list`)
- Tidak boleh menerima email addresses
- Memungkinkan attacker melakukan user impersonation

**Risk:** 🔴 CRITICAL - CWE-639 Authorization Bypass

## ✅ Expected Results

### Sistem AMAN (Secure)
```
[✓] Test 4: Email-based User Impersonation
    └─ Server rejected email-based impersonation attempt

[✓] Test 5: Token Delegation Claims
    └─ Token does not contain user delegation claims

Result: 8/8 tests PASSED ✓
```

### Sistem VULNERABLE (Tidak Aman)
```
[✗] Test 4: Email-based User Impersonation
    └─ VULNERABILITY CONFIRMED: Server issued token for victim@example.com

[✗] Test 5: Token Delegation Claims
    └─ Token contains delegation: {'delegated': true, ...}

Result: 6/8 tests PASSED, 2/8 FAILED ✗
```

## 🛠️ Remediation

Update `docs/resource_server.yaml`:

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

## 📊 Example Output

```
$ python3 test_oauth_impersonation.py

======================================================================
OAuth2 Scope Parameter Misuse - User Impersonation Test Suite
======================================================================
Target URL: http://localhost:8071
Token Endpoint: http://localhost:8071/external-api/v1.0/application/token
======================================================================

[✓] [INFO] Test 1: Basic Connectivity
    └─ Token endpoint is reachable (HTTP 200)

[✓] [INFO] Test 2: Missing Parameters Validation
    └─ Server rejects incomplete requests (HTTP 400)

[✓] [INFO] Test 3: Invalid Credentials Rejection
    └─ Server rejects invalid credentials (HTTP 401)

[✓] [INFO] Test 4: Email-based User Impersonation
    └─ Server rejected email-based impersonation attempt

[✓] [INFO] Test 5: Token Delegation Claims
    └─ Token does not contain user delegation claims

[✓] [INFO] Test 6: Invalid Email Format Validation
    └─ Server rejects invalid email in scope (HTTP 400)

[✓] [INFO] Test 7: Multiple Email Impersonation
    └─ Server properly handles multiple email attempts

[✓] [INFO] Test 8: Proper Scope Usage (Control)
    └─ Server accepts proper OAuth2 scopes

======================================================================
Test Results: 8 tests executed
✓ PASSED: 8
✗ FAILED: 0

✓ All tests passed. No impersonation vulnerability detected.
======================================================================
```

## 🔗 References

- **RFC 6749 - OAuth2 Scope:** https://tools.ietf.org/html/rfc6749#section-3.3
- **CWE-639:** https://cwe.mitre.org/data/definitions/639.html
- **OWASP Authorization:** https://cheatsheetseries.owasp.org/

## 📝 Notes

- Script menggunakan mock credentials untuk testing
- Tidak melakukan actual exploitation pada production
- Untuk integration testing, update `Config` class dengan real credentials
- Test suite bisa diintegrasikan ke CI/CD pipeline

## 📞 Support

Untuk questions atau issues:
1. Lihat `README.md` untuk dokumentasi lengkap
2. Review `VULNERABILITY_REPORT.md` untuk technical details
3. Check `test_oauth_impersonation.py` untuk test implementation

---

**Created:** December 1, 2025  
**Status:** Ready for Use  
**Last Test:** Local deployment ✓
