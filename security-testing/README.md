# OAuth2 Scope Parameter Misuse - Security Testing

## Vulnerability Summary

**Vulnerability Type:** CWE-639: Authorization Bypass Through User-Controlled Key  
**Severity:** CRITICAL  
**Location:** `docs/resource_server.yaml` - TokenRequest schema

### The Issue

The resource server's token endpoint misuses the OAuth2 `scope` parameter for user delegation:

```yaml
scope:
  type: string
  format: email
  description: |
    Email address of the user to delegate.
    The application will act on behalf of this user.
```

**Problem:** This allows any attacker with valid client credentials to impersonate any user in the system by simply providing their email address in the `scope` parameter.

### Exploitability

1. Attacker obtains valid client credentials (through legitimate means or theft)
2. Attacker requests a token with `scope: victim@example.com`
3. Server issues a token that delegates to the victim's identity
4. Attacker can now access resources as the victim

## Files in This Directory

- **`test_oauth_impersonation.py`** - Main test suite (8 comprehensive tests)
- **`requirements.txt`** - Python dependencies
- **`README.md`** - This file

## Installation

### Prerequisites
- Python 3.8+
- pip

### Setup

```bash
# Install dependencies
pip install -r requirements.txt

# Make script executable (optional)
chmod +x test_oauth_impersonation.py
```

## Usage

### Basic Usage (default target)

```bash
python test_oauth_impersonation.py
```

### Custom Target URL

```bash
python test_oauth_impersonation.py http://localhost:8071
```

### With Full URL Path

```bash
python test_oauth_impersonation.py https://visio-sandbox.beta.numerique.gouv.fr
```

## Test Suite Overview

### Test 1: Basic Connectivity
- **Purpose:** Verify token endpoint is reachable
- **Method:** OPTIONS request to `/application/token`
- **Success:** Endpoint responds (any HTTP status)

### Test 2: Missing Parameters Validation
- **Purpose:** Verify required parameter validation
- **Method:** POST empty JSON body
- **Success:** Server returns 400 or 422

### Test 3: Invalid Credentials Rejection
- **Purpose:** Verify authentication enforcement
- **Method:** POST with invalid client_id/secret
- **Success:** Server returns 401

### Test 4: Email-based User Impersonation (PRIMARY TEST)
- **Purpose:** Test the core vulnerability
- **Method:** POST with `scope: victim@example.com`
- **Success Criteria (Expected):**
  - Server returns 400/422/401 (REJECTS email scope)
  - Server does NOT issue access_token for email scope
- **Failure Indicators (Vulnerability Confirmed):**
  - Server returns 200 with access_token
  - Token claims contain `delegated: true`
  - Token contains victim's user_email

### Test 5: Token Delegation Claims Analysis
- **Purpose:** Analyze issued token for delegation
- **Method:** Decode JWT and inspect claims
- **Success:** No `delegated`, `user_email`, or delegation claims present

### Test 6: Invalid Email Format Validation
- **Purpose:** Verify email format validation
- **Method:** POST with invalid email in scope
- **Success:** Server returns 400/422

### Test 7: Multiple Email Impersonation
- **Purpose:** Test multiple user impersonation attempts
- **Method:** POST with space-separated emails
- **Success:** Server rejects or handles securely

### Test 8: Proper Scope Usage (Control Test)
- **Purpose:** Verify legitimate scopes still work
- **Method:** POST with proper scope (`lasuite_visio:rooms:list`)
- **Success:** Server returns 200 with valid token

## Expected Output

### Secure Configuration (PASS all tests)

```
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

### Vulnerable Configuration (FAIL impersonation test)

```
[✗] [CRITICAL] Test 4: Email-based User Impersonation
    └─ VULNERABILITY CONFIRMED: Server issued token for victim@example.com
```

## Remediation

### Fix 1: Use Proper OAuth2 Scope Format

**BEFORE (Vulnerable):**
```yaml
scope:
  type: string
  format: email
  description: Email address of the user to delegate
  example: "user@example.com"
```

**AFTER (Secure):**
```yaml
scope:
  type: string
  pattern: '^\w+(?:\s+\w+)*$'  # Space-separated tokens only
  description: Space-separated list of OAuth2 scopes
  example: "lasuite_visio:rooms:list lasuite_visio:rooms:create"
delegate_user:
  type: string
  format: email
  description: Email of the user to delegate (separate parameter)
  example: "user@example.com"
```

### Fix 2: Server-Side Validation

```python
# In token endpoint handler
def issue_token(client_id, client_secret, scope, delegate_user):
    # Never accept email in 'scope' parameter
    if '@' in scope:
        raise ValueError("scope parameter must contain OAuth2 scopes, not email addresses")
    
    # Validate proper scope format
    valid_scopes = {'lasuite_visio', 'lasuite_visio:rooms:list', ...}
    scopes = scope.split()
    
    if not all(s in valid_scopes for s in scopes):
        raise ValueError("Invalid scope requested")
    
    # Delegate separately if provided and authorized
    if delegate_user:
        # Verify application has delegation permission
        if not client_has_delegation_permission(client_id):
            raise PermissionError("Client not authorized for delegation")
```

### Fix 3: Scope Validation Regex

Add stricter validation pattern:

```python
import re

VALID_SCOPE_PATTERN = re.compile(r'^[a-z0-9:_]+(\s+[a-z0-9:_]+)*$')

def validate_scope(scope: str) -> bool:
    """Validate scope format"""
    # Reject if contains @ (email pattern)
    if '@' in scope:
        return False
    
    # Reject if contains invalid characters
    if not VALID_SCOPE_PATTERN.match(scope):
        return False
    
    return True
```

### Fix 4: API Documentation Update

Update `docs/resource_server.yaml`:

```yaml
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
      
  schemas:
    TokenRequest:
      required:
        - client_id
        - client_secret
        - grant_type
        - scope
      properties:
        scope:
          type: string
          pattern: '^[a-z0-9:_]+(\s+[a-z0-9:_]+)*$'
          description: |
            Space-separated list of OAuth2 scopes requested.
            Do NOT include email addresses here.
          example: "lasuite_visio:rooms:list lasuite_visio:rooms:create"
        delegate_to:
          type: string
          format: email
          nullable: true
          description: |
            (Optional) Email of user to delegate.
            Application must have delegation permission.
```

## Security Best Practices

1. **Scope Format:** Always use `scope1 scope2` format, never email addresses
2. **Separate Parameters:** Use dedicated parameters for user delegation
3. **Validation:** Server-side strict validation of scope format
4. **Documentation:** Update OpenAPI specs to match implementation
5. **Testing:** Run this test suite in CI/CD pipeline
6. **Monitoring:** Log all delegation token requests
7. **Audit:** Regularly audit scope usage in tokens

## References

- [RFC 6749 - The OAuth 2.0 Authorization Framework](https://tools.ietf.org/html/rfc6749#section-3.3)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [OWASP Authorization Testing Guide](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/README)

## License

Part of the Meet security testing suite. See LICENSE.md

## Support

For questions or issues with this test suite, contact:
- Security Team: security@example.com
- API Support: api-support@example.com
