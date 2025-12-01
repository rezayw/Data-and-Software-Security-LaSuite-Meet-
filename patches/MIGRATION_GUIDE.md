# OAuth2 Patch Implementation - Migration Guide

## Overview

This guide provides step-by-step instructions for implementing the OAuth2 scope misuse vulnerability fix in your Meet deployment.

**Timeline:** 30-60 minutes (including testing)  
**Downtime:** 5-10 minutes (for migrations)  
**Risk Level:** LOW (backward compatible with secure fallback)

---

## Pre-Implementation Checklist

Before starting, verify:

- [ ] Database backups completed
- [ ] Test/staging environment available
- [ ] Team notified of maintenance window
- [ ] Rollback plan reviewed and tested
- [ ] All application instances updated to same version

---

## Phase 1: Database Preparation (5 minutes)

### Step 1.1: Apply Django Migrations

The patch includes new models for delegation tracking. Create and apply migrations:

```bash
# Navigate to your Meet backend directory
cd src/backend

# Create migrations for new models
python manage.py makemigrations meet.external_api

# Expected output:
# Migrations for 'meet.external_api':
#   meet/external_api/migrations/0003_applicationclient.py
#   meet/external_api/migrations/0003_delegationconsent.py
#   meet/external_api/migrations/0003_delegationauditlog.py

# Review migrations (IMPORTANT - verify before applying)
cat meet/external_api/migrations/0003_*.py

# Apply migrations
python manage.py migrate meet.external_api

# Expected output:
# Running migrations:
#   Applying meet.external_api.0003_applicationclient... OK
#   Applying meet.external_api.0003_delegationconsent... OK
#   Applying meet.external_api.0003_delegationauditlog... OK
```

### Step 1.2: Verify Tables Created

```bash
# Connect to your database
psql postgresql://user:password@localhost:5432/meet

# Verify tables exist
\dt meet_external_api*

# Expected output:
#                           List of relations
#  Schema |        Name        | Type  | Owner
# --------+--------------------+-------+-------
#  public | meet_external_api_applicationclient       | table | meet
#  public | meet_external_api_delegationconsent       | table | meet
#  public | meet_external_api_delegationauditlog      | table | meet
```

---

## Phase 2: Code Deployment (10 minutes)

### Step 2.1: Copy Validation Module

```bash
# Copy the validation implementation
cp patches/oauth2_validation_implementation.py \
   src/backend/meet/external_api/oauth2_validation.py

# Copy the models
cp patches/oauth2_models.py \
   src/backend/meet/external_api/models.py

# Copy the views
cp patches/oauth2_views.py \
   src/backend/meet/external_api/views.py
```

### Step 2.2: Update Django Settings (if needed)

Add validation configuration to your `settings.py`:

```python
# settings.py

# OAuth2 Configuration
OAUTH2_CONFIG = {
    'TOKEN_EXPIRY': 3600,  # 1 hour
    'REFRESH_TOKEN_EXPIRY': 86400,  # 24 hours
    
    # Scope validation
    'VALID_SCOPE_PATTERN': r'^[a-z0-9:_]+(\s+[a-z0-9:_]+)*$',
    'AVAILABLE_SCOPES': [
        'meeting:read',
        'meeting:write',
        'meeting:delete',
        'recording:read',
        'recording:delete',
    ],
    
    # Delegation configuration
    'ALLOW_DELEGATION': True,
    'DELEGATION_REQUIRES_CONSENT': True,
    'DEFAULT_CONSENT_EXPIRY_DAYS': 365,
}
```

### Step 2.3: Update URL Routes

Add the new endpoints to `urls.py`:

```python
# urls.py
from django.urls import path
from meet.external_api.views import (
    ApplicationTokenView,
    DelegationConsentView,
    DelegationConsentRevokeView,
    DelegationAuditLogView
)

urlpatterns = [
    # OAuth2 token endpoint
    path('api/oauth2/token', ApplicationTokenView.as_view(), name='token'),
    
    # Delegation consent management
    path('api/delegation/consents', 
         DelegationConsentView.as_view(), 
         name='consents'),
    
    path('api/delegation/consents/<int:consent_id>/revoke', 
         DelegationConsentRevokeView.as_view(), 
         name='revoke-consent'),
    
    # Audit logs
    path('api/delegation/audit-logs', 
         DelegationAuditLogView.as_view(), 
         name='audit-logs'),
]
```

### Step 2.4: Apply YAML Schema Patch

Apply the schema changes to your OpenAPI documentation:

```bash
# Apply unified diff patch
cd meet_root_directory
patch -p1 < patches/0001-fix-oauth2-scope-parameter-schema.patch

# Verify changes
git diff docs/resource_server.yaml

# Expected output: Shows scope changed from email format to array of permissions
```

---

## Phase 3: Testing (10-15 minutes)

### Step 3.1: Unit Tests

Run the validation tests:

```bash
cd src/backend

# Run the test suite
python manage.py test meet.external_api.tests.test_oauth2_validation

# Expected output:
# test_reject_scope_with_email_address ... ok
# test_accept_valid_oauth2_scopes ... ok
# test_delegation_requires_permission ... ok
# test_delegation_requires_consent ... ok
# 
# Ran 4 tests in 0.234s
# OK
```

### Step 3.2: Integration Tests

Test the token endpoint with actual requests:

```bash
# Test 1: Reject email in scope (CRITICAL)
curl -X POST http://localhost:8071/api/oauth2/token \
  -H "Content-Type: application/json" \
  -d '{
    "grant_type": "client_credentials",
    "client_id": "test-app",
    "client_secret": "test-secret",
    "scope": "victim@example.com"
  }' | jq .

# Expected response (ERROR - scope rejected):
# {
#   "error": "invalid_scope",
#   "error_description": "Scope parameter must not contain email addresses"
# }

# Test 2: Accept valid scopes
curl -X POST http://localhost:8071/api/oauth2/token \
  -H "Content-Type: application/json" \
  -d '{
    "grant_type": "client_credentials",
    "client_id": "test-app",
    "client_secret": "test-secret",
    "scope": "meeting:read meeting:write"
  }' | jq .

# Expected response (SUCCESS):
# {
#   "access_token": "...",
#   "token_type": "bearer",
#   "expires_in": 3600,
#   "scope": "meeting:read meeting:write"
# }

# Test 3: Delegation with consent
curl -X POST http://localhost:8071/api/oauth2/token \
  -H "Content-Type: application/json" \
  -d '{
    "grant_type": "client_credentials",
    "client_id": "test-app",
    "client_secret": "test-secret",
    "scope": "meeting:read meeting:write",
    "delegated_user": "john.doe@example.com"
  }' | jq .

# Expected response (depends on consent):
# If consent exists:
# {
#   "access_token": "...",
#   "scope": "meeting:read meeting:write",
#   "delegated": true,
#   "delegated_user": "john.doe@example.com"
# }
#
# If no consent:
# {
#   "error": "consent_required",
#   "error_description": "No valid delegation consent from 'john.doe@example.com'"
# }
```

### Step 3.3: Security Tests

Run the comprehensive security test suite:

```bash
cd security-testing

# Run OAuth2 impersonation tests
python3 test_oauth_impersonation.py

# Expected output shows:
# Test 4 (Email Scope Impersonation): PASS ✓
#   Server correctly rejects email in scope parameter
#
# Test 5 (Token Delegation Analysis): PASS ✓
#   Token claims correctly separate scope from delegated_user

# Run static YAML analysis
python3 check_yaml.py ../docs/resource_server.yaml

# Expected output:
# Analyzing: ../docs/resource_server.yaml
# ✓ FIXED: email_in_scope - No longer found
# ✓ IMPROVED: scope_validation_documentation - Now documented
```

---

## Phase 4: Migration of Existing Data (5 minutes)

If you have existing OAuth2 applications, migrate them:

```bash
# Create management command to migrate existing clients
cat > src/backend/meet/external_api/management/commands/migrate_oauth_clients.py << 'EOF'
from django.core.management.base import BaseCommand
from meet.external_api.models import ApplicationClient
import hashlib

class Command(BaseCommand):
    help = 'Migrate existing OAuth clients to new model'
    
    def handle(self, *args, **options):
        # Assuming you have existing clients somewhere
        # This is a template - adjust to your actual client storage
        
        existing_clients = [
            # {'client_id': 'app-1', 'secret': 'secret-1', ...}
        ]
        
        for client_data in existing_clients:
            client, created = ApplicationClient.objects.get_or_create(
                client_id=client_data['client_id'],
                defaults={
                    'name': client_data.get('name', 'Migrated Client'),
                    'allowed_scopes': client_data.get('scopes', []),
                    'can_delegate': client_data.get('can_delegate', False),
                }
            )
            
            # Set the secret hash
            if 'secret' in client_data:
                client.set_secret(client_data['secret'])
                client.save()
            
            if created:
                self.stdout.write(f"✓ Created: {client.name}")
            else:
                self.stdout.write(f"→ Updated: {client.name}")
        
        self.stdout.write("Migration complete!")
EOF

# Run the migration
python manage.py migrate_oauth_clients
```

---

## Phase 5: Deployment & Monitoring (5 minutes)

### Step 5.1: Deploy to Production

```bash
# For Docker deployments
docker compose down
docker compose pull
docker compose up -d

# Or for Kubernetes
kubectl set image deployment/meet-backend \
  meet-backend=meet:vX.Y.Z

# For traditional deployments
systemctl restart meet-backend
```

### Step 5.2: Health Checks

```bash
# Check that the service is running
curl http://localhost:8071/health | jq .

# Check the token endpoint is accessible
curl -X POST http://localhost:8071/api/oauth2/token \
  -H "Content-Type: application/json" \
  -d '{"grant_type": "invalid"}' | jq .status

# Should return 400 (validation error, which is expected)
```

### Step 5.3: Monitor Logs

```bash
# Watch for any errors in the OAuth2 validation
docker logs -f meet-backend | grep -i "oauth\|scope\|validation"

# Check audit logs for any denied requests
curl http://localhost:8071/api/delegation/audit-logs \
  -H "Authorization: Bearer <your-token>" | jq '.[] | select(.status=="failure")'
```

---

## Phase 6: Rollback Plan (if needed)

If you need to revert the changes:

```bash
# Option 1: Revert to previous code version
git checkout HEAD~1 src/backend/meet/external_api/

# Option 2: Revert migrations
python manage.py migrate meet.external_api 0002
# (adjust version number as needed)

# Option 3: Full rollback
docker compose down
git reset --hard HEAD~1
docker compose up -d

# Restart services
systemctl restart meet-backend
```

---

## Post-Implementation Tasks

### Checklist for After Deployment

- [ ] Health checks passing
- [ ] No error logs in service logs
- [ ] Token endpoint responding correctly
- [ ] Test token requests with both vulnerable and valid scopes
- [ ] Verify audit logs are being created
- [ ] Update API documentation for clients
- [ ] Notify API consumers of changes

### Notify API Consumers

Send update to applications using the token endpoint:

```
Subject: Important OAuth2 Security Update - Action Required

The OAuth2 scope parameter format has been updated for security reasons.

BREAKING CHANGE:
❌ OLD (Vulnerable): scope=victim@example.com
✓ NEW (Secure): scope=meeting:read&delegated_user=victim@example.com

User delegation now uses separate 'delegated_user' parameter.
Please update your implementation by [DATE].

More details: https://docs.example.com/oauth2-migration
Support: security@example.com
```

---

## Troubleshooting

### Issue: "Module not found" errors

```bash
# Solution: Verify files are in correct location
ls -la src/backend/meet/external_api/oauth2_*.py

# If missing, copy them again
cp patches/oauth2_*.py src/backend/meet/external_api/
```

### Issue: Migration fails with "duplicate key"

```bash
# Solution: Check for existing tables
python manage.py showmigrations meet.external_api

# If already migrated, skip with:
python manage.py migrate meet.external_api --fake 0003
```

### Issue: Token endpoint returns 404

```bash
# Solution: Verify URLs are registered
python manage.py show_urls | grep oauth

# Restart Django:
systemctl restart meet-backend
```

### Issue: Audit logs not appearing

```bash
# Check database connection
python manage.py dbshell
\dt meet_external_api_delegationauditlog

# Check that logs are being created
psql -c "SELECT * FROM meet_external_api_delegationauditlog LIMIT 5"
```

---

## References

- **Patch Documentation:** `PATCH_DOCUMENTATION.md`
- **Security Report:** `security-testing/VULNERABILITY_REPORT.md`
- **Implementation:** `oauth2_validation_implementation.py`
- **Models:** `oauth2_models.py`
- **Views:** `oauth2_views.py`
- **Tests:** `test_oauth2_validation.py`

---

## Support

For issues during implementation:

1. Check `PATCH_DOCUMENTATION.md` for detailed information
2. Review test output in `security-testing/` folder
3. Enable debug logging: `DEBUG=1 python manage.py runserver`
4. Contact security team for CWE-639 related questions

---

**Patch Version:** 1.0  
**Last Updated:** December 1, 2025  
**Status:** Production Ready ✓
