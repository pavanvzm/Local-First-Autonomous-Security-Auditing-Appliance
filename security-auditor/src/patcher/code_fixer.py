"""Defensive coding agent — generates secure code patches for discovered vulnerabilities.

Analyzes vulnerability reports and produces secure code fixes
using LLM-guided code generation. Supports multiple programming
languages and follows language-specific secure coding standards.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from pathlib import Path
import re
import hashlib

from ..utils.logger import Logger
from ..models.llm_loader import LLMLoader
from ..scanner.vulnerability_scanner import Finding

logger = Logger.get_logger("patcher")


@dataclass
class CodePatch:
    """A generated code patch for a security vulnerability."""

    id: str = ""
    vulnerability_id: str = ""
    language: str = ""
    file_path: str = ""
    original_code: str = ""
    patched_code: str = ""
    patch_type: str = "security_fix"  # security_fix, config_change, dependency_update
    description: str = ""
    diff: str = ""
    test_code: str = ""
    status: str = "generated"  # generated, applied, verified, rejected
    llm_model_used: str = "heuristic"

    def to_dict(self) -> Dict[str, Any]:
        """Serialize patch to dictionary."""
        return {
            "id": self.id,
            "vulnerability_id": self.vulnerability_id,
            "language": self.language,
            "file_path": self.file_path,
            "patch_type": self.patch_type,
            "description": self.description,
            "diff": self.diff[:500],
            "status": self.status,
        }


class CodeFixer:
    """Generates secure code patches for discovered vulnerabilities.

    Features:
    - LLM-guided patch generation
    - Language-specific secure coding patterns
    - Input validation and sanitization fixes
    - Authentication/authorization fix patterns
    - Configuration hardening patches
    - Diff generation with unified format

    Usage:
        fixer = CodeFixer(llm_loader)
        patch = fixer.generate_patch(finding, original_code, language="python")
    """

    # Secure coding templates by vulnerability type and language
    SECURE_PATTERNS = {
        "python": {
            "sql_injection": (
                "# Fix: Use parameterized queries\n"
                "# Before: cursor.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n"
                "# After:\n"
                "cursor.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))\n"
            ),
            "command_injection": (
                "# Fix: Use subprocess with argument list (no shell=True)\n"
                "# Before: os.system(f\"ping {host}\")\n"
                "# After:\n"
                "import subprocess\n"
                "subprocess.run([\"ping\", \"-c\", \"1\", host], check=True)\n"
            ),
            "path_traversal": (
                "# Fix: Validate and restrict file paths\n"
                "# Before: open(user_input, 'r')\n"
                "# After:\n"
                "import os\n"
                "BASE_DIR = \"/app/data\"\n"
                "safe_path = os.path.normpath(os.path.join(BASE_DIR, user_input))\n"
                "if not safe_path.startswith(BASE_DIR):\n"
                "    raise ValueError(\"Invalid path\")\n"
                "with open(safe_path, 'r') as f:\n"
                "    content = f.read()\n"
            ),
            "xss": (
                "# Fix: Sanitize output with HTML escaping\n"
                "# Before: return f\"<div>{user_input}</div>\"\n"
                "# After:\n"
                "import html\n"
                "return f\"<div>{html.escape(user_input)}</div>\"\n"
            ),
        },
        "javascript": {
            "sql_injection": (
                "// Fix: Use parameterized queries\n"
                "// Before: db.query(`SELECT * FROM users WHERE id = '${userId}'`)\n"
                "// After:\n"
                "db.query('SELECT * FROM users WHERE id = ?', [userId])\n"
            ),
            "xss": (
                "// Fix: Sanitize output (React auto-escapes, but be explicit)\n"
                "// Before: element.innerHTML = userInput\n"
                "// After:\n"
                "element.textContent = userInput  // Safe: no HTML parsing\n"
            ),
            "command_injection": (
                "// Fix: Avoid shell execution with user input\n"
                "// Before: exec(`ping ${host}`)\n"
                "// After:\n"
                "const { execFile } = require('child_process');\n"
                "execFile('ping', ['-c', '1', host]);\n"
            ),
        },
        "typescript": {
            "sql_injection": (
                "// Fix: Use parameterized queries\n"
                "// Before: await db.query(`SELECT * FROM users WHERE id = '${userId}'`)\n"
                "// After:\n"
                "await db.query('SELECT * FROM users WHERE id = ?', [userId])\n"
            ),
            "xss": (
                "// Fix: Use DOMPurify or Angular's built-in sanitization\n"
                "// Before: this.sanitizedHtml = userInput\n"
                "// After:\n"
                "import DOMPurify from 'dompurify';\n"
                "this.sanitizedHtml = DOMPurify.sanitize(userInput)\n"
            ),
        },
        "go": {
            "sql_injection": (
                "// Fix: Use parameterized queries\n"
                "// Before: db.Query(fmt.Sprintf(\"SELECT * FROM users WHERE id = '%s'\", userID))\n"
                "// After:\n"
                "db.Query(\"SELECT * FROM users WHERE id = ?\", userID)\n"
            ),
            "command_injection": (
                "// Fix: Use exec.Command with argument list\n"
                "// Before: exec.Command(\"sh\", \"-c\", fmt.Sprintf(\"ping %s\", host))\n"
                "// After:\n"
                "exec.Command(\"ping\", \"-c\", \"1\", host)\n"
            ),
        },
        "java": {
            "sql_injection": (
                "// Fix: Use PreparedStatement\n"
                "// Before: stmt.executeQuery(\"SELECT * FROM users WHERE id = '\" + userId + \"'\")\n"
                "// After:\n"
                "PreparedStatement pstmt = conn.prepareStatement(\n"
                "    \"SELECT * FROM users WHERE id = ?\");\n"
                "pstmt.setString(1, userId);\n"
                "ResultSet rs = pstmt.executeQuery();\n"
            ),
        },
        "rust": {
            "sql_injection": (
                "// Fix: Use parameterized queries via sqlx\n"
                "// Before: sqlx::query(&format!(\"SELECT * FROM users WHERE id = '{}'\", user_id))\n"
                "// After:\n"
                "sqlx::query(\"SELECT * FROM users WHERE id = $1\")\n"
                "    .bind(user_id)\n"
                "    .fetch_one(&pool)\n"
                "    .await\n"
            ),
        },
    }

    def __init__(self, llm_loader: Optional[LLMLoader] = None) -> None:
        self._llm = llm_loader
        self._patches: Dict[str, CodePatch] = {}
        self._generated_count = 0

    @property
    def total_patches(self) -> int:
        """Get total number of generated patches."""
        return len(self._patches)

    def generate_patch(
        self,
        finding: Finding,
        original_code: str = "",
        language: str = "python",
        file_path: str = "",
        use_llm: bool = True,
    ) -> CodePatch:
        """Generate a security patch for a vulnerability finding.

        Args:
            finding: The vulnerability finding to patch.
            original_code: The original vulnerable code (optional).
            language: Programming language of the code.
            file_path: Path to the source file.
            use_llm: Whether to use LLM for patch generation.

        Returns:
            CodePatch with generated fix.
        """
        patch_id = f"patch-{hashlib.md5((finding.id + language + original_code + str(self._generated_count)).encode()).hexdigest()[:8]}"

        # Determine patch type from vulnerability
        patch_type = self._classify_patch_type(finding)

        if use_llm and self._llm and self._llm.is_loaded and original_code:
            patched_code, description = self._generate_with_llm(
                finding, original_code, language
            )
        elif original_code:
            patched_code, description = self._generate_with_template(
                finding, original_code, language
            )
        else:
            patched_code, description = self._generate_generic_guidance(
                finding, language
            )

        diff = self._generate_diff(original_code, patched_code) if original_code else ""

        patch = CodePatch(
            id=patch_id,
            vulnerability_id=finding.id,
            language=language,
            file_path=file_path,
            original_code=original_code,
            patched_code=patched_code,
            patch_type=patch_type,
            description=description,
            diff=diff,
            llm_model_used="llm" if (use_llm and self._llm and self._llm.is_loaded) else "template",
        )

        self._patches[patch_id] = patch
        self._generated_count += 1

        logger.info(
            f"Generated patch {patch_id} for {finding.id} ({language})",
            extra={"component": "patcher"},
        )
        return patch

    def get_patch(self, patch_id: str) -> Optional[CodePatch]:
        """Get a specific patch by ID.

        Args:
            patch_id: Patch identifier.

        Returns:
            CodePatch or None.
        """
        return self._patches.get(patch_id)

    def get_all_patches(self) -> List[CodePatch]:
        """Get all generated patches.

        Returns:
            List of CodePatch objects.
        """
        return list(self._patches.values())

    def get_patches_for_vulnerability(self, vuln_id: str) -> List[CodePatch]:
        """Get all patches for a specific vulnerability.

        Args:
            vuln_id: Vulnerability identifier.

        Returns:
            List of CodePatch objects.
        """
        return [p for p in self._patches.values() if p.vulnerability_id == vuln_id]

    def validate_patch(self, patch: CodePatch) -> bool:
        """Validate that a patch is syntactically valid (basic checks).

        Args:
            patch: Patch to validate.

        Returns:
            True if patch passes basic validation.
        """
        if not patch.patched_code or len(patch.patched_code) < 5:
            logger.warning(f"Patch {patch.id} has no content")
            return False

        # Check for dangerous patterns in the patch
        dangerous_patterns = [
            r"eval\s*\(",
            r"exec\s*\(",
            r"shell\s*=\s*True",
            r"system\s*\(",
            r"unsafe\s*\{",
        ]

        import re
        for pattern in dangerous_patterns:
            if re.search(pattern, patch.patched_code):
                logger.warning(
                    f"Patch {patch.id} contains potentially dangerous pattern: {pattern}"
                )
                return False

        return True

    def _generate_with_llm(
        self,
        finding: Finding,
        original_code: str,
        language: str,
    ) -> tuple[str, str]:
        """Generate a patch using the LLM.

        Args:
            finding: Vulnerability finding.
            original_code: Original vulnerable code.
            language: Programming language.

        Returns:
            Tuple of (patched_code, description).
        """
        prompt = f"""Generate a SECURE code fix for the following vulnerability.

Language: {language}

Vulnerability: {finding.title}
Description: {finding.description}
Severity: {finding.severity}
OWASP: {finding.owasp_category or 'N/A'}
Remediation: {finding.remediation or 'N/A'}

Original vulnerable code:
```{language}
{original_code}
```

Generate:
1. The COMPLETE fixed code (replace the entire function/block)
2. A brief description of what you changed and why

IMPORTANT: Follow secure coding best practices for {language}.
Use parameterized queries for SQL, input validation, output encoding, etc.
"""
        try:
            result = self._llm.infer(prompt, temperature=0.1, max_tokens=4096)
            if result and result.text:
                text = result.text
                # Extract code block
                code_match = re.search(
                    rf"```(?:{language})?\s*\n(.*?)```", text, re.DOTALL
                )
                if code_match:
                    patched_code = code_match.group(1).strip()
                else:
                    patched_code = text

                # Extract description (everything after the code block)
                if code_match:
                    after_code = text[code_match.end():].strip()
                    description = after_code[:500] if after_code else f"LLM-generated fix for {finding.title}"
                else:
                    description = f"LLM-generated fix for {finding.title}"

                return patched_code, description
        except Exception as e:
            logger.warning(f"LLM patch generation failed: {e}")

        return self._generate_with_template(finding, original_code, language)

    def _generate_with_template(
        self,
        finding: Finding,
        original_code: str,
        language: str,
    ) -> tuple[str, str]:
        """Generate a patch using secure coding templates.

        Args:
            finding: Vulnerability finding.
            original_code: Original vulnerable code.
            language: Programming language.

        Returns:
            Tuple of (patched_code, description).
        """
        lang_templates = self.SECURE_PATTERNS.get(language, {})
        desc = finding.description.lower() if finding.description else ""

        # Find matching template
        if "sql" in desc or "injection" in desc:
            template_key = "sql_injection"
        elif "xss" in desc or "cross-site" in desc:
            template_key = "xss"
        elif "command" in desc:
            template_key = "command_injection"
        elif "path" in desc or "traversal" in desc:
            template_key = "path_traversal"
        else:
            template_key = None

        if template_key and template_key in lang_templates:
            template = lang_templates[template_key]
            description = f"Applied {template_key} fix pattern for {language}"
            return original_code + "\n\n# --- SECURITY FIX ---\n" + template, description

        # Generic security wrapper
        wrapped = (
            f"# TODO: Security fix needed for: {finding.title}\n"
            f"# {finding.description[:200] if finding.description else ''}\n"
            f"# Refer to: {finding.remediation[:200] if finding.remediation else 'Secure coding guidelines'}\n"
            f"{original_code}"
        )
        return wrapped, f"Added security TODO annotations for {finding.title}"

    @staticmethod
    def _generate_generic_guidance(
        finding: Finding,
        language: str,
    ) -> tuple[str, str]:
        """Generate generic remediation guidance when no code is provided.

        Args:
            finding: Vulnerability finding.
            language: Programming language.

        Returns:
            Tuple of (guidance_text, description).
        """
        guidance = (
            f"# Security Fix Guidance for: {finding.title}\n"
            f"# Language: {language}\n"
            f"# Severity: {finding.severity}\n"
            f"#\n"
            f"# Issue: {finding.description[:300] if finding.description else 'Security vulnerability'}\n"
            f"#\n"
            f"# Recommended Actions:\n"
            f"# 1. Validate all input at {finding.affected_endpoint}\n"
            f"# 2. Use parameterized queries if database access is involved\n"
            f"# 3. Implement proper output encoding\n"
            f"# 4. Apply principle of least privilege\n"
            f"# 5. {finding.remediation[:200] if finding.remediation else 'Review and test the fix thoroughly'}\n"
        )
        return guidance, f"Generated remediation guidance for {finding.title}"

    @staticmethod
    def _generate_diff(original: str, patched: str) -> str:
        """Generate a unified diff between original and patched code.

        Args:
            original: Original code.
            patched: Patched code.

        Returns:
            Unified diff string.
        """
        if not original or not patched:
            return ""

        import difflib
        original_lines = original.splitlines(keepends=True)
        patched_lines = patched.splitlines(keepends=True)

        diff = difflib.unified_diff(
            original_lines,
            patched_lines,
            fromfile="original",
            tofile="patched",
            lineterm="",
        )
        return "".join(diff)

    @staticmethod
    def _classify_patch_type(finding: Finding) -> str:
        """Classify the type of patch needed.

        Args:
            finding: Vulnerability finding.

        Returns:
            Patch type string.
        """
        desc = (finding.description or "").lower() + (finding.title or "").lower()
        if "sql" in desc or "injection" in desc:
            return "security_fix"
        elif "misconfig" in desc or "header" in desc:
            return "config_change"
        elif "component" in desc or "dependency" in desc or "version" in desc:
            return "dependency_update"
        elif "xss" in desc or "cross-site" in desc:
            return "security_fix"
        return "security_fix"
