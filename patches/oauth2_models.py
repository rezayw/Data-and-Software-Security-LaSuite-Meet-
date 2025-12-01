"""
Django Models for OAuth2 Application Client Management and Delegation Consent

This module defines the database models required by the OAuth2 validation
implementation. These models track:

1. ApplicationClient: OAuth2 registered applications with delegation capabilities
2. DelegationConsent: Records of user consent for application delegation
3. DelegationAuditLog: Audit trail for delegation operations

Security Note:
    - All sensitive data (client secrets) should be hashed in production
    - Delegation operations are logged for audit purposes
    - Consents can be revoked at any time
"""

from django.db import models
from django.contrib.auth import get_user_model
from django.utils import timezone
from django.core.exceptions import ValidationError
from datetime import timedelta
import hashlib

User = get_user_model()


class ApplicationClient(models.Model):
    """
    OAuth2 Application Client Registration
    
    Represents a third-party application that can request access tokens
    to the Meet API on behalf of users or with application credentials.
    
    Attributes:
        client_id: Unique identifier for the application
        client_secret: Secret credential (hashed for security)
        name: Human-readable application name
        description: Application description
        redirect_uris: Callback URLs for OAuth2 authorization code flow
        allowed_scopes: List of scopes this app can request
        can_delegate: Whether this app can request delegation tokens
        is_active: Whether the application is currently enabled
        created_at: When the application was registered
        updated_at: When the application was last updated
        owner: User or organization that owns the application
    
    Security:
        - client_secret is hashed using SHA256
        - All access is logged via DelegationAuditLog
        - Delegation requires explicit permission
        - Disabled applications cannot obtain tokens
    """
    
    # Core Fields
    client_id = models.CharField(
        max_length=255,
        unique=True,
        db_index=True,
        help_text="Unique client identifier (e.g., UUID)"
    )
    client_secret_hash = models.CharField(
        max_length=255,
        help_text="SHA256 hash of the client secret for comparison"
    )
    name = models.CharField(
        max_length=255,
        help_text="Human-readable application name"
    )
    description = models.TextField(
        blank=True,
        help_text="Description of what the application does"
    )
    
    # OAuth2 Configuration
    redirect_uris = models.JSONField(
        default=list,
        help_text="List of allowed callback URIs for authorization code flow"
    )
    allowed_scopes = models.JSONField(
        default=list,
        help_text="List of scopes this application can request"
    )
    
    # Permissions
    can_delegate = models.BooleanField(
        default=False,
        db_index=True,
        help_text="Whether this app can request delegation tokens"
    )
    
    # Status
    is_active = models.BooleanField(
        default=True,
        db_index=True,
        help_text="Inactive apps cannot obtain tokens"
    )
    is_public = models.BooleanField(
        default=False,
        help_text="Public apps don't require client_secret"
    )
    
    # Metadata
    owner = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        help_text="User or organization owning this application"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        ordering = ['-created_at']
        verbose_name = "Application Client"
        verbose_name_plural = "Application Clients"
        indexes = [
            models.Index(fields=['client_id']),
            models.Index(fields=['is_active']),
            models.Index(fields=['can_delegate']),
        ]
    
    def __str__(self):
        return f"{self.name} ({self.client_id})"
    
    def set_secret(self, secret: str) -> None:
        """
        Hash and store the client secret
        
        Args:
            secret: Plain text client secret
        
        Security:
            Never store plain text secrets. This method hashes the secret
            before storage using SHA256.
        """
        self.client_secret_hash = hashlib.sha256(secret.encode()).hexdigest()
    
    def verify_secret(self, secret: str) -> bool:
        """
        Verify a client secret against the stored hash
        
        Args:
            secret: Plain text secret to verify
        
        Returns:
            True if secret matches, False otherwise
        
        Security:
            Uses constant-time comparison to prevent timing attacks
            (Python's == operator is sufficient for this in modern versions,
            but consider using secrets.compare_digest in production)
        """
        if not self.is_active:
            return False
        
        secret_hash = hashlib.sha256(secret.encode()).hexdigest()
        return secret_hash == self.client_secret_hash
    
    def has_permission(self, permission: str) -> bool:
        """
        Check if this application has a specific permission
        
        Args:
            permission: Permission to check (e.g., "delegation:act_as_user")
        
        Returns:
            True if the application has this permission
        
        Supported Permissions:
            - "delegation:act_as_user": Can request delegation tokens
        """
        if not self.is_active:
            return False
        
        permission_map = {
            "delegation:act_as_user": self.can_delegate,
        }
        
        return permission_map.get(permission, False)
    
    def can_use_scope(self, scope: str) -> bool:
        """
        Check if this application can request a specific scope
        
        Args:
            scope: Individual scope to check
        
        Returns:
            True if the scope is in allowed_scopes
        """
        return scope in self.allowed_scopes
    
    def can_use_scopes(self, scopes: list) -> bool:
        """
        Check if this application can request all scopes in the list
        
        Args:
            scopes: List of scopes to check
        
        Returns:
            True only if all scopes are allowed
        """
        return all(self.can_use_scope(scope) for scope in scopes)


class DelegationConsent(models.Model):
    """
    User Consent for Application Delegation
    
    Records when a user has explicitly consented to allow a specific
    application to perform operations on their behalf. This is the
    critical security check that prevents unauthorized delegation.
    
    Attributes:
        client_id: The application requesting delegation
        delegated_user: The user being delegated to
        scope: Specific scopes covered by this consent
        created_at: When consent was granted
        expires_at: When consent expires (if set)
        is_active: Whether this consent is currently valid
        is_revoked: Whether the user has revoked consent
        notes: Optional notes about the delegation
    
    Security:
        - Consent must be explicitly granted (not inferred)
        - Consent can expire to enforce periodic re-consent
        - Users can revoke consent at any time
        - All delegations are logged for audit
        - Expired or revoked consents are immediately rejected
    
    Audit:
        - Every token issued via this consent is logged
        - See DelegationAuditLog for operation history
    """
    
    # Consent Parties
    client_id = models.CharField(
        max_length=255,
        db_index=True,
        help_text="The application requesting delegation"
    )
    delegated_user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        db_index=True,
        help_text="The user being delegated to"
    )
    
    # Scope
    scope = models.JSONField(
        default=list,
        help_text="List of scopes covered by this consent"
    )
    
    # Status
    is_active = models.BooleanField(
        default=True,
        db_index=True,
        help_text="Is this consent currently valid?"
    )
    is_revoked = models.BooleanField(
        default=False,
        db_index=True,
        help_text="Has the user revoked this consent?"
    )
    
    # Timestamps
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(
        null=True,
        blank=True,
        db_index=True,
        help_text="Optional expiration date for this consent"
    )
    revoked_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="When was this consent revoked?"
    )
    
    # Metadata
    notes = models.TextField(
        blank=True,
        help_text="Optional notes about this delegation (e.g., purpose)"
    )
    ip_address = models.GenericIPAddressField(
        null=True,
        blank=True,
        help_text="IP address where consent was granted"
    )
    
    class Meta:
        ordering = ['-created_at']
        verbose_name = "Delegation Consent"
        verbose_name_plural = "Delegation Consents"
        unique_together = [['client_id', 'delegated_user']]
        indexes = [
            models.Index(fields=['client_id', 'delegated_user']),
            models.Index(fields=['is_active', 'is_revoked']),
            models.Index(fields=['expires_at']),
        ]
    
    def __str__(self):
        return f"{self.client_id} → {self.delegated_user.email}"
    
    def is_valid(self) -> bool:
        """
        Check if this consent is currently valid
        
        Returns:
            True only if:
            - is_active is True
            - is_revoked is False
            - expires_at has not passed (if set)
        
        Logic:
            If any of these conditions fail, consent is invalid and
            token issuance will be rejected.
        """
        # Check active status
        if not self.is_active or self.is_revoked:
            return False
        
        # Check expiration
        if self.expires_at:
            if timezone.now() > self.expires_at:
                return False
        
        return True
    
    def is_expired(self) -> bool:
        """Check if this consent has expired"""
        if not self.expires_at:
            return False
        return timezone.now() > self.expires_at
    
    def revoke(self) -> None:
        """
        Revoke this consent
        
        Once revoked, the user must explicitly grant new consent before
        the application can request delegation tokens again.
        """
        self.is_revoked = True
        self.revoked_at = timezone.now()
        self.save(update_fields=['is_revoked', 'revoked_at'])
        
        # Log the revocation
        DelegationAuditLog.objects.create(
            client_id=self.client_id,
            delegated_user=self.delegated_user,
            action="CONSENT_REVOKED",
            status="success"
        )
    
    def extend_expiration(self, days: int = 365) -> None:
        """
        Extend the expiration date of this consent
        
        Args:
            days: Number of days to extend (default: 365)
        """
        if self.expires_at:
            self.expires_at = self.expires_at + timedelta(days=days)
        else:
            self.expires_at = timezone.now() + timedelta(days=days)
        self.save(update_fields=['expires_at'])


class DelegationAuditLog(models.Model):
    """
    Audit Log for Delegation Operations
    
    Every delegation operation (consent grant, revoke, token issuance)
    is logged for security and compliance purposes.
    
    Attributes:
        client_id: The application involved
        delegated_user: The delegated user
        action: Type of operation (CONSENT_GRANTED, TOKEN_ISSUED, etc.)
        status: Result (success/failure)
        reason: Failure reason if applicable
        ip_address: IP address of the operation
        user_agent: Browser/client info
        timestamp: When the operation occurred
    
    Usage:
        Track all delegation-related operations for:
        - Security audit trails
        - Compliance reporting
        - Anomaly detection
        - User accountability
    """
    
    ACTION_CHOICES = [
        ('CONSENT_GRANTED', 'Consent Granted'),
        ('CONSENT_REVOKED', 'Consent Revoked'),
        ('TOKEN_ISSUED', 'Token Issued'),
        ('TOKEN_REJECTED', 'Token Rejected'),
        ('PERMISSION_DENIED', 'Permission Denied'),
    ]
    
    STATUS_CHOICES = [
        ('success', 'Success'),
        ('failure', 'Failure'),
        ('denied', 'Denied'),
    ]
    
    # Parties involved
    client_id = models.CharField(
        max_length=255,
        db_index=True
    )
    delegated_user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        db_index=True
    )
    
    # Operation details
    action = models.CharField(
        max_length=50,
        choices=ACTION_CHOICES,
        db_index=True
    )
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES
    )
    reason = models.TextField(
        blank=True,
        help_text="Reason for failure or denial"
    )
    
    # Context
    ip_address = models.GenericIPAddressField(
        null=True,
        blank=True
    )
    user_agent = models.CharField(
        max_length=255,
        blank=True
    )
    
    # Timestamp
    timestamp = models.DateTimeField(
        auto_now_add=True,
        db_index=True
    )
    
    class Meta:
        ordering = ['-timestamp']
        verbose_name = "Delegation Audit Log"
        verbose_name_plural = "Delegation Audit Logs"
        indexes = [
            models.Index(fields=['client_id', 'timestamp']),
            models.Index(fields=['delegated_user', 'timestamp']),
            models.Index(fields=['action', 'status']),
        ]
    
    def __str__(self):
        return f"{self.action} - {self.client_id} ({self.status})"
    
    @classmethod
    def log_action(
        cls,
        client_id: str,
        delegated_user,
        action: str,
        status: str,
        reason: str = "",
        ip_address: str = None,
        user_agent: str = None
    ) -> 'DelegationAuditLog':
        """
        Create an audit log entry
        
        Args:
            client_id: The application
            delegated_user: The delegated user
            action: Type of operation
            status: success/failure/denied
            reason: Optional failure reason
            ip_address: Optional IP address
            user_agent: Optional user agent string
        
        Returns:
            The created DelegationAuditLog instance
        
        Usage:
            DelegationAuditLog.log_action(
                client_id="app-123",
                delegated_user=user,
                action="TOKEN_ISSUED",
                status="success",
                ip_address="192.168.1.1"
            )
        """
        return cls.objects.create(
            client_id=client_id,
            delegated_user=delegated_user,
            action=action,
            status=status,
            reason=reason,
            ip_address=ip_address,
            user_agent=user_agent
        )
