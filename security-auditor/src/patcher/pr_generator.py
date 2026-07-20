"""PR generator for creating formatted pull request descriptions.

Generates comprehensive PR descriptions including:
- Vulnerability details and reproduction steps
- Patch description and rationale
- Test coverage information
- Security considerations
- Commit message suggestions
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone
import re

from ..utils.logger import Logger
from ..models.llm_loader import LLMLoader
from .code_fixer import CodePatch

logger = Logger.get_logger("patcher")


@dataclass
class PRDescription:
    """A complete pull request description."""

    title: str
    branch_name: str
    commit_message: str
    description: str
    vulnerability_summary: str
    fix_explanation: str
    testing_notes: str
    security_notes: str
    affected_files: List[str]
    related_issues: List[str]
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_markdown(self) -> str:
        """Convert PR description to formatted markdown.

        Returns:
            Complete PR description in markdown format.
        """
        return f"""# {self.title}

## Summary
{self.description}

## Vulnerability Details
{self.vulnerability_summary}

## Fix Description
{self.fix_explanation}

## Testing Notes
{self.testing_notes}

## Security Considerations
{self.security_notes}

## Files Changed
{chr(10).join(f"- `{{f}}`" for f in self.affected_files) if self.affected_files else "N/A"}

## Related Issues
{chr(10).join(f"- #{{i}}" for i in self.related_issues) if self.related_issues else "N/A"}

## Suggested Commit Message
```
{self.commit_message}
```
"""


class PRGenerator:
    """Generates formatted pull request descriptions for security patches.

    Features:
    - Structured PR descriptions with vulnerability context
    - Commit message suggestions following conventional commits
    - Branch name suggestions
    - Test coverage notes
    - Security review considerations
    - LLM-enhanced descriptions when available

    Usage:
        gen = PRGenerator()
        pr = gen.generate(patch, finding)
        markdown = pr.to_markdown()
    """

    def __init__(self, llm_loader: Optional[LLMLoader] = None) -> None:
        self._llm = llm_loader
        self._generated_count = 0

    def generate(
        self,
        patch: CodePatch,
        vulnerability_title: str = "",
        vulnerability_description: str = "",
        severity: str = "medium",
    ) -> PRDescription:
        """Generate a complete PR description for a security patch.

        Args:
            patch: The code patch to describe.
            vulnerability_title: Title of the vulnerability.
            vulnerability_description: Description of the vulnerability.
            severity: Severity of the vulnerability.

        Returns:
            PRDescription with all fields populated.
        """
        title = self._generate_title(patch, vulnerability_title, severity)
        branch = self._generate_branch_name(patch, vulnerability_title)
        commit_msg = self._generate_commit_message(patch, vulnerability_title, severity)
        description = self._generate_description(patch, vulnerability_title, vulnerability_description)
        vuln_summary = self._generate_vulnerability_summary(vulnerability_title, vulnerability_description, severity)
        fix_explanation = self._generate_fix_explanation(patch)
        testing_notes = self._generate_testing_notes(patch)
        security_notes = self._generate_security_notes(patch, severity)

        self._generated_count += 1

        return PRDescription(
            title=title,
            branch_name=branch,
            commit_message=commit_msg,
            description=description,
            vulnerability_summary=vuln_summary,
            fix_explanation=fix_explanation,
            testing_notes=testing_notes,
            security_notes=security_notes,
            affected_files=[patch.file_path] if patch.file_path else [],
            related_issues=[],
        )

    def generate_batch(
        self,
        patches: List[CodePatch],
        vulnerability_titles: Optional[Dict[str, str]] = None,
        severities: Optional[Dict[str, str]] = None,
    ) -> List[PRDescription]:
        """Generate PR descriptions for multiple patches.

        Args:
            patches: List of patches.
            vulnerability_titles: Optional dict of patch_id -> title.
            severities: Optional dict of patch_id -> severity.

        Returns:
            List of PRDescription objects.
        """
        return [
            self.generate(
                p,
                vulnerability_title=(vulnerability_titles or {}).get(p.id, ""),
                severity=(severities or {}).get(p.id, "medium"),
            )
            for p in patches
        ]

    @staticmethod
    def _generate_title(
        patch: CodePatch, vuln_title: str, severity: str
    ) -> str:
        """Generate a PR title.

        Args:
            patch: The code patch.
            vuln_title: Vulnerability title.
            severity: Severity level.

        Returns:
            PR title string.
        """
        prefix = "[SECURITY]" if severity in ("critical", "high") else "[FIX]"
        vuln = vuln_title or patch.description[:80]
        return f"{prefix} Fix {vuln} in {patch.file_path or patch.language}"

    @staticmethod
    def _generate_branch_name(
        patch: CodePatch, vuln_title: str
    ) -> str:
        """Generate a suggested branch name.

        Args:
            patch: The code patch.
            vuln_title: Vulnerability title.

        Returns:
            Branch name string.
        """
        safe_title = re.sub(r"[^a-zA-Z0-9]+", "-", (vuln_title or patch.description)[:40]).strip("-").lower()
        return f"fix/{safe_title or 'security-patch'}-{patch.id[:6]}"

    @staticmethod
    def _generate_commit_message(
        patch: CodePatch, vuln_title: str, severity: str
    ) -> str:
        """Generate a commit message following conventional commits format.

        Args:
            patch: The code patch.
            vuln_title: Vulnerability title.
            severity: Severity level.

        Returns:
            Commit message string.
        """
        scope = f"({patch.language})" if patch.language else ""
        type_prefix = "fix(security)" if severity in ("critical", "high") else f"fix{scope}"
        vuln = vuln_title or patch.description[:80]
        return (
            f"{type_prefix}: fix {vuln.lower()}\n\n"
            f"Severity: {severity}\n"
            f"Patch ID: {patch.id}\n"
            f"Patch Type: {patch.patch_type}\n\n"
            f"--- {patch.description} ---"
        )

    @staticmethod
    def _generate_description(
        patch: CodePatch, vuln_title: str, vuln_description: str
    ) -> str:
        """Generate the PR description body.

        Args:
            patch: The code patch.
            vuln_title: Vulnerability title.
            vuln_description: Vulnerability description.

        Returns:
            Description text.
        """
        parts = [
            f"This PR addresses a security vulnerability found during automated auditing." if not vuln_title
            else f"This PR addresses: **{vuln_title}**.",
        ]
        if vuln_description:
            parts.append(f"\n{vuln_description[:500]}")
        if patch.description:
            parts.append(f"\n\n**Fix applied:** {patch.description}")
        if patch.file_path:
            parts.append(f"\n\n**File:** `{patch.file_path}`")
        return "".join(parts)

    @staticmethod
    def _generate_vulnerability_summary(
        title: str, description: str, severity: str
    ) -> str:
        """Generate the vulnerability summary section.

        Args:
            title: Vulnerability title.
            description: Vulnerability description.
            severity: Severity level.

        Returns:
            Summary text.
        """
        return (
            f"- **Title:** {title or 'Unspecified vulnerability'}\n"
            f"- **Severity:** {severity.upper()}\n"
            f"- **Description:** {description[:500] if description else 'Automatically detected during security audit.'}\n"
        )

    @staticmethod
    def _generate_fix_explanation(patch: CodePatch) -> str:
        """Generate explanation of the fix.

        Args:
            patch: The code patch.

        Returns:
            Fix explanation text.
        """
        explanation = patch.description[:500] if patch.description else ""
        if patch.diff:
            explanation += "\n\n**Code Changes:**\n```diff\n" + patch.diff[:1000] + "\n```"
        return explanation or "No detailed fix explanation available."

    @staticmethod
    def _generate_testing_notes(patch: CodePatch) -> str:
        """Generate testing notes for the fix.

        Args:
            patch: The code patch.

        Returns:
            Testing notes text.
        """
        notes = [
            "1. Verify that the fix does not break existing functionality",
        ]
        if patch.patch_type == "security_fix":
            notes.append("2. Test with original vulnerability payload to confirm fix")
            notes.append("3. Verify input validation works for edge cases")
        elif patch.patch_type == "config_change":
            notes.append("2. Verify the configuration change is applied correctly")
            notes.append("3. Test that the service restarts without issues")
        elif patch.patch_type == "dependency_update":
            notes.append("2. Verify dependency compatibility with other modules")
            notes.append("3. Run full test suite to catch regressions")

        notes.extend([
            "4. Run unit tests for affected module",
            "5. Perform integration test if applicable",
        ])

        return "\n".join(notes)

    @staticmethod
    def _generate_security_notes(patch: CodePatch, severity: str) -> str:
        """Generate security review notes.

        Args:
            patch: The code patch.
            severity: Severity of vulnerability.

        Returns:
            Security notes text.
        """
        notes = [
            f"- This patch addresses a **{severity}** severity vulnerability",
            "- Review for potential bypass scenarios",
            "- Verify principle of least privilege is maintained",
        ]
        if severity in ("critical", "high"):
            notes.append("- **REQUIRED**: Obtain security team approval before merging")
            notes.append("- Consider hotfix/vulnerability release process")
        else:
            notes.append("- Standard code review process applies")

        return "\n".join(notes)

    def get_statistics(self) -> Dict[str, int]:
        """Get PR generation statistics.

        Returns:
            Dictionary with generation stats.
        """
        return {"total_generated": self._generated_count}
