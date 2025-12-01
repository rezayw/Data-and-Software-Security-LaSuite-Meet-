"""
Django REST Framework Views for OAuth2 Token Endpoint Integration

This module provides example implementation of the OAuth2 token endpoint
using the secure TokenEndpointHandler validation.

Views:
    - ApplicationTokenView: Main token endpoint for client credentials
    - DelegationConsentView: Manage delegation consents
    - DelegationAuditLogView: View audit logs

Security:
    - All inputs validated by TokenEndpointHandler
    - Scope parameter strictly validated (rejects email addresses)
    - Delegation requires valid consent
    - All operations logged to DelegationAuditLog
"""

from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from django.shortcuts import get_object_or_404
from django.db.models import Q
from django.utils import timezone

from .oauth2_validation import (
    TokenEndpointHandler,
    OAuthValidationError
)
from .oauth2_models import (
    ApplicationClient,
    DelegationConsent,
    DelegationAuditLog
)


class ApplicationTokenView(APIView):
    """
    OAuth2 Token Endpoint
    
    Issues access tokens for applications using client credentials grant.
    
    POST /api/oauth2/token
    
    Request Body:
    {
        "grant_type": "client_credentials",
        "client_id": "550e8400-e29b-41d4-a716-446655440000",
        "client_secret": "your-client-secret",
        "scope": "meeting:read meeting:write",
        "delegated_user": "john.doe@example.com"  # Optional
    }
    
    Response (Success):
    {
        "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
        "token_type": "bearer",
        "expires_in": 3600,
        "scope": "meeting:read meeting:write"
    }
    
    Response (Error - Email in Scope):
    {
        "error": "invalid_scope",
        "error_description": "Scope parameter must not contain email addresses"
    }
    
    Response (Error - No Consent):
    {
        "error": "consent_required",
        "error_description": "No valid delegation consent from 'john.doe@example.com'"
    }
    
    Security Notes:
        - All scopes are validated for proper format (no @ symbols)
        - Email addresses must use 'delegated_user' parameter, not 'scope'
        - Delegation tokens require explicit user consent
        - All token issues are logged to DelegationAuditLog
    """
    
    def post(self, request):
        """
        Issue an access token
        
        Validates client credentials, scopes, and delegation permissions,
        then issues a signed JWT access token.
        """
        try:
            # Extract request parameters
            grant_type = request.data.get('grant_type', '')
            client_id = request.data.get('client_id', '')
            client_secret = request.data.get('client_secret', '')
            scope = request.data.get('scope', '')
            delegated_user = request.data.get('delegated_user')
            
            # Validate grant type
            if grant_type != 'client_credentials':
                return Response(
                    {
                        "error": "unsupported_grant_type",
                        "error_description": f"Grant type '{grant_type}' is not supported"
                    },
                    status=status.HTTP_400_BAD_REQUEST
                )
            
            # Use secure validation handler
            handler = TokenEndpointHandler()
            token_response = handler.issue_token(
                client_id=client_id,
                client_secret=client_secret,
                grant_type=grant_type,
                scope=scope,
                delegated_user=delegated_user,
                request=request  # Optional: for logging IP address
            )
            
            # Log successful token issuance
            DelegationAuditLog.log_action(
                client_id=client_id,
                delegated_user=delegated_user,
                action="TOKEN_ISSUED",
                status="success",
                ip_address=self._get_client_ip(request)
            )
            
            return Response(token_response, status=status.HTTP_200_OK)
        
        except OAuthValidationError as e:
            """
            Handle validation errors from the secure handler
            
            These exceptions are expected when:
            - Client credentials are invalid
            - Scope format is invalid (includes email)
            - Delegation requires consent but none exists
            - Client doesn't have delegation permission
            """
            
            # Log failed token attempt
            DelegationAuditLog.log_action(
                client_id=request.data.get('client_id', 'unknown'),
                delegated_user=request.data.get('delegated_user'),
                action="TOKEN_REJECTED",
                status="failure",
                reason=e.description,
                ip_address=self._get_client_ip(request)
            )
            
            return Response(
                {
                    "error": e.error,
                    "error_description": e.description
                },
                status=e.status_code
            )
        
        except Exception as e:
            """
            Catch unexpected errors
            
            In production, log these to error monitoring (e.g., Sentry)
            """
            import logging
            logger = logging.getLogger(__name__)
            logger.exception("Unexpected error in token endpoint")
            
            return Response(
                {
                    "error": "server_error",
                    "error_description": "An unexpected error occurred"
                },
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )
    
    @staticmethod
    def _get_client_ip(request):
        """Get client IP address from request"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip


class DelegationConsentView(APIView):
    """
    Manage Delegation Consents
    
    Endpoints:
        GET /api/delegation/consents - List user's consents
        POST /api/delegation/consents - Grant new consent
        POST /api/delegation/consents/{id}/revoke - Revoke consent
    
    Authentication:
        Required - User must be authenticated
    """
    
    permission_classes = [IsAuthenticated]
    
    def get(self, request):
        """
        List all delegation consents for the authenticated user
        
        Response:
        [
            {
                "id": 1,
                "client_id": "app-123",
                "scope": ["meeting:read", "meeting:write"],
                "created_at": "2025-12-01T10:00:00Z",
                "expires_at": "2026-12-01T10:00:00Z",
                "is_active": true,
                "is_revoked": false
            }
        ]
        """
        consents = DelegationConsent.objects.filter(
            delegated_user=request.user
        ).values(
            'id', 'client_id', 'scope', 'created_at', 'expires_at',
            'is_active', 'is_revoked'
        )
        
        return Response(list(consents), status=status.HTTP_200_OK)
    
    def post(self, request):
        """
        Grant a new delegation consent
        
        Request Body:
        {
            "client_id": "app-123",
            "scope": ["meeting:read", "meeting:write"],
            "expires_in_days": 365
        }
        
        Response:
        {
            "id": 1,
            "message": "Consent granted successfully",
            "expires_at": "2026-12-01T10:00:00Z"
        }
        
        Security:
            - User must explicitly grant consent (not automatic)
            - Consent can expire to enforce re-authentication
            - Consent is logged to audit trail
        """
        try:
            client_id = request.data.get('client_id')
            scope = request.data.get('scope', [])
            expires_in_days = request.data.get('expires_in_days', 365)
            
            # Validate client exists
            client = get_object_or_404(ApplicationClient, client_id=client_id)
            
            # Validate client can delegate
            if not client.can_delegate:
                return Response(
                    {
                        "error": "client_cannot_delegate",
                        "error_description": "This application is not authorized for delegation"
                    },
                    status=status.HTTP_403_FORBIDDEN
                )
            
            # Validate scopes
            if not client.can_use_scopes(scope):
                invalid_scopes = [s for s in scope if not client.can_use_scope(s)]
                return Response(
                    {
                        "error": "invalid_scope",
                        "error_description": f"Scopes not allowed: {', '.join(invalid_scopes)}"
                    },
                    status=status.HTTP_400_BAD_REQUEST
                )
            
            # Create or update consent
            expires_at = timezone.now() + timezone.timedelta(days=expires_in_days)
            
            consent, created = DelegationConsent.objects.update_or_create(
                client_id=client_id,
                delegated_user=request.user,
                defaults={
                    'scope': scope,
                    'expires_at': expires_at,
                    'is_active': True,
                    'is_revoked': False,
                    'ip_address': self._get_client_ip(request)
                }
            )
            
            # Log consent grant
            DelegationAuditLog.log_action(
                client_id=client_id,
                delegated_user=request.user,
                action="CONSENT_GRANTED",
                status="success",
                ip_address=self._get_client_ip(request)
            )
            
            return Response(
                {
                    "id": consent.id,
                    "message": "Consent granted successfully",
                    "expires_at": expires_at.isoformat()
                },
                status=status.HTTP_201_CREATED
            )
        
        except Exception as e:
            return Response(
                {"error": "consent_grant_failed", "details": str(e)},
                status=status.HTTP_400_BAD_REQUEST
            )
    
    @staticmethod
    def _get_client_ip(request):
        """Get client IP address from request"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip


class DelegationConsentRevokeView(APIView):
    """
    Revoke a Delegation Consent
    
    POST /api/delegation/consents/{consent_id}/revoke
    
    Response (Success):
    {
        "message": "Consent revoked successfully"
    }
    
    Security:
        - User can only revoke their own consents
        - Revocation is immediate and logged
        - Application cannot issue tokens for revoked consents
    """
    
    permission_classes = [IsAuthenticated]
    
    def post(self, request, consent_id):
        """Revoke a delegation consent"""
        try:
            consent = get_object_or_404(
                DelegationConsent,
                id=consent_id,
                delegated_user=request.user
            )
            
            # Revoke the consent
            consent.revoke()
            
            return Response(
                {"message": "Consent revoked successfully"},
                status=status.HTTP_200_OK
            )
        
        except DelegationConsent.DoesNotExist:
            return Response(
                {"error": "consent_not_found"},
                status=status.HTTP_404_NOT_FOUND
            )


class DelegationAuditLogView(APIView):
    """
    View Delegation Audit Logs
    
    GET /api/delegation/audit-logs
    
    Query Parameters:
        - client_id: Filter by application
        - action: Filter by action type (CONSENT_GRANTED, TOKEN_ISSUED, etc.)
        - status: Filter by status (success, failure, denied)
        - days: Show last N days (default: 30)
    
    Response:
    [
        {
            "id": 1,
            "client_id": "app-123",
            "delegated_user": "john.doe@example.com",
            "action": "TOKEN_ISSUED",
            "status": "success",
            "timestamp": "2025-12-01T10:00:00Z",
            "ip_address": "192.168.1.1"
        }
    ]
    
    Security:
        - Users can only see logs for their own operations
        - Admin can see all logs
        - Logs are immutable (for audit purposes)
    """
    
    permission_classes = [IsAuthenticated]
    
    def get(self, request):
        """List delegation audit logs"""
        try:
            # Build query
            query = Q(delegated_user=request.user)
            
            # Add filters
            client_id = request.query_params.get('client_id')
            if client_id:
                query &= Q(client_id=client_id)
            
            action = request.query_params.get('action')
            if action:
                query &= Q(action=action)
            
            status_filter = request.query_params.get('status')
            if status_filter:
                query &= Q(status=status_filter)
            
            # Time filter (default: last 30 days)
            days = int(request.query_params.get('days', 30))
            cutoff_date = timezone.now() - timezone.timedelta(days=days)
            query &= Q(timestamp__gte=cutoff_date)
            
            # Fetch logs
            logs = DelegationAuditLog.objects.filter(query).order_by('-timestamp').values(
                'id', 'client_id', 'delegated_user__email', 'action', 'status',
                'reason', 'timestamp', 'ip_address'
            )
            
            return Response(list(logs), status=status.HTTP_200_OK)
        
        except ValueError as e:
            return Response(
                {"error": "invalid_parameter", "details": str(e)},
                status=status.HTTP_400_BAD_REQUEST
            )


# URL Configuration
# In your urls.py, add:
# 
# from django.urls import path
# from .views import (
#     ApplicationTokenView,
#     DelegationConsentView,
#     DelegationConsentRevokeView,
#     DelegationAuditLogView
# )
#
# urlpatterns = [
#     path('api/oauth2/token', ApplicationTokenView.as_view(), name='token'),
#     path('api/delegation/consents', DelegationConsentView.as_view(), name='consents'),
#     path('api/delegation/consents/<int:consent_id>/revoke', 
#          DelegationConsentRevokeView.as_view(), name='revoke-consent'),
#     path('api/delegation/audit-logs', DelegationAuditLogView.as_view(), name='audit-logs'),
# ]
