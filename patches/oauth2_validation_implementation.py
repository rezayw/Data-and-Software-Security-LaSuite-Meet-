"""
OAuth2 Token Endpoint - Server-Side Validation
Implements secure scope validation and delegation verification

This module provides secure validation for OAuth2 token requests,
preventing user impersonation attacks via scope parameter misuse.

Usage in your token endpoint:
    from patches.oauth2_validation import TokenEndpointHandler
    
    handler = TokenEndpointHandler()
    token_response = handler.issue_token(
        client_id=request.data.get('client_id'),
        client_secret=request.data.get('client_secret'),
        grant_type=request.data.get('grant_type'),
        scope=request.data.get('scope'),
        delegated_user=request.data.get('delegated_user')
    )
"""

from typing import List, Optional, Dict
import re
from django.contrib.auth import get_user_model

User = get_user_model()


class OAuthValidationError(Exception):
    """Base exception for OAuth2 validation errors"""
    def __init__(self, error: str, description: str, status_code: int = 400):
        self.error = error
        self.description = description
        self.status_code = status_code
        super().__init__(description)


class ScopeValidator:
    """Validates OAuth2 scopes according to proper OAuth2 conventions"""
    
    # Valid scope pattern: resource:action format
    VALID_SCOPE_PATTERN = re.compile(r'^[a-z0-9:_]+(\s+[a-z0-9:_]+)*$')
    
    # List of available scopes (customize based on your app)
    AVAILABLE_SCOPES = {
        "meeting:read",
        "meeting:write",
        "meeting:delete",
        "recording:read",
        "recording:delete",
        "user:read",
    }
    
    @staticmethod
    def validate_scope_format(scope: str) -> bool:
        """
        Validate scope format - must be proper OAuth2 scopes, not email addresses.
        
        CRITICAL: This prevents the core vulnerability - email addresses in scope.
        
        Valid: "meeting:read meeting:write"
        Invalid: "user@example.com" <- Would trigger error
        
        Args:
            scope: Scope string to validate
            
        Returns:
            True if valid
            
        Raises:
            OAuthValidationError: If scope format is invalid or contains email
        """
        if not scope:
            raise OAuthValidationError(
                error="invalid_scope",
                description="Scope parameter is required",
                status_code=400
            )
        
        # SECURITY: Reject if contains @ (email pattern)
        if '@' in scope:
            raise OAuthValidationError(
                error="invalid_scope",
                description="Scope parameter must not contain email addresses. "
                           "Use 'delegated_user' parameter for user delegation.",
                status_code=400
            )
        
        # Validate against proper OAuth2 scope pattern
        if not ScopeValidator.VALID_SCOPE_PATTERN.match(scope):
            raise OAuthValidationError(
                error="invalid_scope",
                description="Scope format invalid. Use space-separated scopes like: "
                           "'meeting:read meeting:write'",
                status_code=400
            )
        
        return True
    
    @staticmethod
    def validate_requested_scopes(scope: str) -> List[str]:
        """
        Validate that requested scopes are available.
        
        Args:
            scope: Space-separated scope string
            
        Returns:
            List of validated scopes
            
        Raises:
            OAuthValidationError: If any scope is not available
        """
        requested_scopes = scope.split()
        valid_scopes = []
        
        for scope_name in requested_scopes:
            if scope_name not in ScopeValidator.AVAILABLE_SCOPES:
                raise OAuthValidationError(
                    error="invalid_scope",
                    description=f"Scope '{scope_name}' is not available. "
                               f"Available scopes: {', '.join(sorted(ScopeValidator.AVAILABLE_SCOPES))}",
                    status_code=400
                )
            valid_scopes.append(scope_name)
        
        return valid_scopes


class DelegationValidator:
    """Validates user delegation with full verification"""
    
    @staticmethod
    def has_delegation_permission(client_id: str) -> bool:
        """
        Check if client has the 'delegation:act_as_user' permission.
        
        This is the GATE KEEPER: Without this permission, clients cannot
        request delegated tokens regardless of other factors.
        
        Args:
            client_id: Client application ID
            
        Returns:
            True if client has delegation permission
        """
        from .models import ApplicationClient
        try:
            client = ApplicationClient.objects.get(client_id=client_id)
            return client.has_permission("delegation:act_as_user")
        except Exception:
            return False
    
    @staticmethod
    def user_exists(email: str) -> bool:
        """
        Verify that the delegated user exists in the system.
        
        Args:
            email: Email of user to verify
            
        Returns:
            True if user exists
        """
        try:
            User.objects.get(email=email)
            return True
        except User.DoesNotExist:
            return False
    
    @staticmethod
    def has_valid_consent(client_id: str, delegated_user_email: str) -> bool:
        """
        Check if valid delegation consent exists.
        
        This verifies that the delegated user has explicitly consented to
        this client application acting on their behalf. This is crucial to
        prevent abuse.
        
        Args:
            client_id: Client application ID
            delegated_user_email: Email of delegated user
            
        Returns:
            True if valid consent exists
        """
        from .models import DelegationConsent
        try:
            consent = DelegationConsent.objects.get(
                client_id=client_id,
                delegated_user__email=delegated_user_email,
                is_active=True,
                is_revoked=False
            )
            return consent.is_valid()
        except Exception:
            return False
    
    @staticmethod
    def validate_delegation(
        client_id: str,
        delegated_user: Optional[str]
    ) -> Optional[Dict]:
        """
        Validate user delegation request with full verification.
        
        Performs 3 critical checks:
        1. Client has delegation permission
        2. Delegated user exists
        3. User has consented to delegation
        
        Args:
            client_id: Client application ID
            delegated_user: Optional email of user to delegate to
            
        Returns:
            Delegation context dict if valid, None if no delegation requested
            
        Raises:
            OAuthValidationError: If any validation check fails
        """
        if not delegated_user:
            # No delegation requested
            return None
        
        # Verify email format
        if not delegated_user or '@' not in delegated_user:
            raise OAuthValidationError(
                error="invalid_request",
                description="delegated_user must be a valid email address",
                status_code=400
            )
        
        # CHECK 1: Client has delegation permission
        if not DelegationValidator.has_delegation_permission(client_id):
            raise OAuthValidationError(
                error="unauthorized_delegation",
                description="Client is not authorized for user delegation. "
                           "Contact the administrator to enable 'delegation:act_as_user' permission.",
                status_code=403
            )
        
        # CHECK 2: Delegated user exists
        if not DelegationValidator.user_exists(delegated_user):
            raise OAuthValidationError(
                error="invalid_user",
                description=f"User '{delegated_user}' does not exist",
                status_code=400
            )
        
        # CHECK 3: Valid delegation consent exists
        if not DelegationValidator.has_valid_consent(client_id, delegated_user):
            raise OAuthValidationError(
                error="consent_required",
                description=f"No valid delegation consent from '{delegated_user}'. "
                           f"The user must explicitly consent to delegation first.",
                status_code=403
            )
        
        # All checks passed - return delegation context
        return {
            "delegated_user_email": delegated_user,
            "delegated_user": User.objects.get(email=delegated_user),
            "verified": True
        }


class TokenEndpointHandler:
    """
    Secure token endpoint handler with proper OAuth2 validation.
    
    This handler enforces the fix for OAuth2 scope misuse vulnerability:
    - Scopes are for permissions, not user identities
    - User delegation uses separate parameter (delegated_user)
    - Full verification required for any delegation
    
    Example usage in Django view:
        class TokenView(APIView):
            def post(self, request):
                try:
                    handler = TokenEndpointHandler()
                    token_response = handler.issue_token(
                        client_id=request.data.get('client_id'),
                        client_secret=request.data.get('client_secret'),
                        grant_type=request.data.get('grant_type'),
                        scope=request.data.get('scope'),
                        delegated_user=request.data.get('delegated_user')
                    )
                    return Response(token_response)
                except OAuthValidationError as e:
                    return Response(
                        {"error": e.error, "error_description": e.description},
                        status=e.status_code
                    )
    """
    
    @staticmethod
    def issue_token(
        client_id: str,
        client_secret: str,
        grant_type: str,
        scope: str,
        delegated_user: Optional[str] = None
    ) -> Dict:
        """
        Issue OAuth2 token with secure validation.
        
        Validation flow:
        1. Verify grant type is supported
        2. Authenticate client credentials
        3. Validate scope format (CRITICAL: prevents email in scope)
        4. Validate requested scopes are available
        5. If delegation requested, verify all consent requirements
        6. Generate token with proper claims
        
        Args:
            client_id: Application client ID
            client_secret: Application secret
            grant_type: OAuth2 grant type (must be 'client_credentials')
            scope: Space-separated list of OAuth2 scopes
            delegated_user: Optional email of user to delegate to
        
        Returns:
            Dictionary with token response
        
        Raises:
            OAuthValidationError: If any validation check fails
        """
        
        # Step 1: Validate grant type
        if grant_type != "client_credentials":
            raise OAuthValidationError(
                error="unsupported_grant_type",
                description=f"Grant type '{grant_type}' is not supported",
                status_code=400
            )
        
        # Step 2: Authenticate client (verify credentials)
        client = authenticate_client(client_id, client_secret)
        if not client:
            raise OAuthValidationError(
                error="invalid_client",
                description="Client authentication failed",
                status_code=401
            )
        
        # Step 3: Validate scope format (SECURITY CRITICAL)
        # This is where the vulnerability is prevented:
        # Email addresses in scope will be rejected here
        ScopeValidator.validate_scope_format(scope)
        
        # Step 4: Validate requested scopes are available
        validated_scopes = ScopeValidator.validate_requested_scopes(scope)
        
        # Step 5: Validate delegation if requested
        delegation_context = DelegationValidator.validate_delegation(
            client_id=client_id,
            delegated_user=delegated_user
        )
        
        # Step 6: Generate token with proper claims
        token_data = generate_token(
            client=client,
            scopes=validated_scopes,
            delegation_context=delegation_context
        )
        
        return token_data


def authenticate_client(client_id: str, client_secret: str) -> Optional[object]:
    """
    Authenticate client credentials.
    
    TODO: Implement actual authentication logic based on your application.
    This should verify that the provided credentials are valid and belong
    to a registered application.
    
    Args:
        client_id: Client ID to authenticate
        client_secret: Client secret to verify
        
    Returns:
        Authenticated client object or None if authentication fails
    """
    # Example implementation:
    # from .models import ApplicationClient
    # try:
    #     client = ApplicationClient.objects.get(client_id=client_id)
    #     if client.verify_secret(client_secret):
    #         return client
    # except ApplicationClient.DoesNotExist:
    #     pass
    # return None
    pass


def generate_token(
    client: object,
    scopes: List[str],
    delegation_context: Optional[Dict] = None
) -> Dict:
    """
    Generate JWT token with proper claims.
    
    TODO: Implement actual token generation based on your JWT library.
    Important: Include proper claims in the JWT:
    - client_id
    - scopes (NOT user email)
    - delegated_user (if delegation active)
    - delegated flag (if delegation active)
    - iat, exp timestamps
    
    Args:
        client: Authenticated client object
        scopes: List of approved scopes
        delegation_context: Optional delegation context
        
    Returns:
        Token response dictionary with access_token, token_type, etc.
    """
    # Example structure:
    # return {
    #     "access_token": jwt_token,
    #     "token_type": "Bearer",
    #     "expires_in": 3600,
    #     "scope": " ".join(scopes),
    #     "delegated": delegation_context is not None
    # }
    pass
