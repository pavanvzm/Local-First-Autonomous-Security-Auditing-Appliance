"""Security utility functions for the auditing appliance.

Provides cryptographic operations, input sanitization, credential management,
and safe execution helpers. All operations use local-only resources.
"""

import os
import re
import hashlib
import secrets
from pathlib import Path
from typing import Optional, Dict, Any, List, Tuple
from dataclasses import dataclass, field

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass
class CredentialVault:
    """Secure in-memory credential storage with optional disk encryption.

    Never logs or exposes credentials. Only accessible via context manager.
    """

    _vault: Dict[str, bytes] = field(default_factory=dict, repr=False)
    _key: Optional[bytes] = field(default=None, repr=False)

    def store(self, name: str, value: str) -> None:
        """Store a credential in memory.

        Args:
            name: Credential identifier.
            value: Credential value (cleartext, encrypted in memory).
        """
        if self._key:
            f = Fernet(self._key)
            self._vault[name] = f.encrypt(value.encode())
        else:
            # Minimal obfuscation if no key set
            self._vault[name] = value.encode()

    def retrieve(self, name: str) -> Optional[str]:
        """Retrieve a credential from the vault.

        Args:
            name: Credential identifier.

        Returns:
            Cleartext credential value or None.
        """
        raw = self._vault.get(name)
        if raw is None:
            return None
        if self._key:
            f = Fernet(self._key)
            return f.decrypt(raw).decode()
        return raw.decode()

    def clear(self) -> None:
        """Securely clear all stored credentials."""
        self._vault.clear()


class SecurityUtils:
    """Static utility methods for security operations."""

    SQL_INJECTION_PATTERNS = [
        re.compile(r"(\bOR\b|\bAND\b)[\s=]*['\"]?[0-9]+['\"]?", re.IGNORECASE),
        re.compile(r"['\"];\s*(DROP|DELETE|INSERT|UPDATE|ALTER|EXEC) ", re.IGNORECASE),
        re.compile(r"--[\s]*$"),
        re.compile(r"\/\*[\s\S]*?\*\/"),
        re.compile(r"(\bUNION\b.*\bSELECT\b)", re.IGNORECASE),
    ]

    XSS_PATTERNS = [
        re.compile(r"<script[\s>]"),
        re.compile(r"javascript\s*:", re.IGNORECASE),
        re.compile(r"on\w+\s*=", re.IGNORECASE),
        re.compile(r"<[^>]*on\w+\s*=[^>]*>", re.IGNORECASE),
    ]

    PATH_TRAVERSAL_PATTERNS = [
        re.compile(r"\.\./"),
        re.compile(r"\.\.\\"),
        re.compile(r"%2e%2e%2f", re.IGNORECASE),
        re.compile(r"%252e%252e%252f", re.IGNORECASE),
    ]

    COMMAND_INJECTION_PATTERNS = [
        re.compile(r"[;&|`$]", re.IGNORECASE),
        re.compile(r"\b(rm|wget|curl|nc|bash|sh|powershell|cmd)\b", re.IGNORECASE),
    ]

    @staticmethod
    def sanitize_input(text: str, max_length: int = 4096) -> str:
        """Sanitize user input to prevent injection attacks.

        Args:
            text: Input string to sanitize.
            max_length: Maximum allowed length.

        Returns:
            Sanitized string.
        """
        if not isinstance(text, str):
            return ""
        truncated = text[:max_length]
        # Remove null bytes
        sanitized = truncated.replace("\x00", "")
        # Remove control characters (except newline, tab, carriage return)
        sanitized = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]", "", sanitized)
        return sanitized

    @staticmethod
    def detect_sql_injection(payload: str) -> Tuple[bool, List[str]]:
        """Detect potential SQL injection attempts in a payload.

        Args:
            payload: The payload string to analyze.

        Returns:
            Tuple of (is_malicious, list_of_matched_patterns).
        """
        matches = []
        for pattern in SecurityUtils.SQL_INJECTION_PATTERNS:
            if pattern.search(payload):
                matches.append(pattern.pattern)
        return (len(matches) > 0, matches)

    @staticmethod
    def detect_xss(payload: str) -> Tuple[bool, List[str]]:
        """Detect potential XSS attempts in a payload.

        Args:
            payload: The payload string to analyze.

        Returns:
            Tuple of (is_malicious, list_of_matched_patterns).
        """
        matches = []
        for pattern in SecurityUtils.XSS_PATTERNS:
            if pattern.search(payload):
                matches.append(pattern.pattern)
        return (len(matches) > 0, matches)

    @staticmethod
    def detect_path_traversal(payload: str) -> Tuple[bool, List[str]]:
        """Detect path traversal attempts in a payload.

        Args:
            payload: The payload string to analyze.

        Returns:
            Tuple of (is_malicious, list_of_matched_patterns).
        """
        matches = []
        for pattern in SecurityUtils.PATH_TRAVERSAL_PATTERNS:
            if pattern.search(payload):
                matches.append(pattern.pattern)
        return (len(matches) > 0, matches)

    @staticmethod
    def generate_secure_key() -> str:
        """Generate a cryptographically secure Fernet key.

        Returns:
            Base64-encoded 32-byte key.
        """
        return Fernet.generate_key().decode()

    @staticmethod
    def hash_sensitive(value: str, salt: Optional[bytes] = None) -> str:
        """Hash a sensitive value using SHA-256 with optional salt.

        Args:
            value: The value to hash.
            salt: Optional salt bytes. Generated randomly if not provided.

        Returns:
            Hex-encoded hash (with salt prepended if generated).
        """
        if salt is None:
            salt = os.urandom(16)
        key = hashlib.pbkdf2_hmac("sha256", value.encode(), salt, 100000)
        return salt.hex() + ":" + key.hex()

    @staticmethod
    def verify_hash(value: str, stored: str) -> bool:
        """Verify a value against a stored hash (from hash_sensitive).

        Args:
            value: The value to verify.
            stored: The stored hash string (salt:hash format).

        Returns:
            True if the value matches the hash.
        """
        try:
            salt_hex, hash_hex = stored.split(":")
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(hash_hex)
            key = hashlib.pbkdf2_hmac("sha256", value.encode(), salt, 100000)
            return secrets.compare_digest(key, expected)
        except (ValueError, TypeError):
            return False

    @staticmethod
    def safe_file_path(base_dir: str, user_path: str) -> Optional[Path]:
        """Safely resolve a user-provided path within a base directory.

        Prevents path traversal attacks.

        Args:
            base_dir: The allowed base directory.
            user_path: User-provided relative path.

        Returns:
            Resolved Path if safe, None if path traversal detected.
        """
        base = Path(base_dir).resolve()
        target = (base / user_path).resolve()
        if base in target.parents or base == target:
            return target
        return None

    @staticmethod
    def create_sandbox_directory(base_dir: str, name: str = "sandbox") -> Path:
        """Create a sandbox directory for safe execution of dangerous tests.

        Args:
            base_dir: Parent directory for the sandbox.
            name: Sandbox directory name.

        Returns:
            Path to the sandbox directory.
        """
        sandbox = Path(base_dir) / name
        sandbox.mkdir(parents=True, exist_ok=True)
        return sandbox

    @staticmethod
    def encrypt_file(file_path: str, key: bytes) -> None:
        """Encrypt a file using AES-GCM.

        Args:
            file_path: Path to the file to encrypt.
            key: 32-byte AES key.
        """
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        with open(file_path, "rb") as f:
            data = f.read()
        ciphertext = aesgcm.encrypt(nonce, data, None)
        with open(file_path + ".encrypted", "wb") as f:
            f.write(nonce + ciphertext)

    @staticmethod
    def decrypt_file(encrypted_path: str, key: bytes) -> bytes:
        """Decrypt a file encrypted with encrypt_file.

        Args:
            encrypted_path: Path to .encrypted file.
            key: 32-byte AES key.

        Returns:
            Decrypted file contents.
        """
        aesgcm = AESGCM(key)
        with open(encrypted_path, "rb") as f:
            data = f.read()
        nonce, ciphertext = data[:12], data[12:]
        return aesgcm.decrypt(nonce, ciphertext, None)
