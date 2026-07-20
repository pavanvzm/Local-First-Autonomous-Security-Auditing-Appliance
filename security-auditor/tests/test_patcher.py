"""Tests for the patcher module."""

import pytest
from unittest.mock import MagicMock, patch
from src.patcher.code_fixer import CodeFixer, CodePatch
from src.patcher.pr_generator import PRGenerator, PRDescription
from src.patcher.test_creator import TestCreator, TestCase
from src.scanner.vulnerability_scanner import Finding


class TestCodeFixer:
    """Test suite for CodeFixer."""

    def test_init(self):
        """Test initialization."""
        fixer = CodeFixer()
        assert fixer.total_patches == 0

    def test_generate_patch_sql_injection(self):
        """Test generating patch for SQL injection."""
        fixer = CodeFixer()
        finding = Finding(
            title="SQL Injection in Login",
            description="SQL injection vulnerability in user login endpoint",
            severity="critical",
            affected_endpoint="/api/login",
            confidence=0.95,
        )
        code = 'cursor.execute(f"SELECT * FROM users WHERE id = \'{user_id}\'")'
        patch = fixer.generate_patch(
            finding,
            original_code=code,
            language="python",
        )
        assert isinstance(patch, CodePatch)
        assert patch.language == "python"
        assert patch.patch_type == "security_fix"
        assert len(patch.patched_code) > 0

    def test_generate_patch_no_code(self):
        """Test generating guidance when no code provided."""
        fixer = CodeFixer()
        finding = Finding(title="Missing CSP Header", severity="medium")
        patch = fixer.generate_patch(finding, language="python")
        assert "Security Fix Guidance" in patch.patched_code
        assert patch.status == "generated"

    def test_validate_patch(self):
        """Test patch validation."""
        fixer = CodeFixer()
        valid_patch = CodePatch(
            id="patch-1",
            vulnerability_id="vuln-1",
            language="python",
            patched_code="valid_code_here",
            description="Test patch",
        )
        assert fixer.validate_patch(valid_patch) is True

        invalid_patch = CodePatch(
            id="patch-2",
            vulnerability_id="vuln-2",
            language="python",
            patched_code="",
            description="Empty patch",
        )
        assert fixer.validate_patch(invalid_patch) is False

    def test_get_all_patches(self):
        """Test retrieving all patches."""
        fixer = CodeFixer()
        finding = Finding(title="Test Vuln", severity="medium")
        fixer.generate_patch(finding, original_code="test", language="python")
        fixer.generate_patch(finding, original_code="test2", language="python")
        patches = fixer.get_all_patches()
        assert len(patches) == 2

    def test_secure_patterns_structure(self):
        """Test that secure patterns exist for common languages."""
        fixer = CodeFixer()
        for lang in ("python", "javascript", "typescript", "go", "java", "rust"):
            assert lang in fixer.SECURE_PATTERNS, f"Missing patterns for {lang}"


class TestPRGenerator:
    """Test suite for PRGenerator."""

    def test_generate_pr(self):
        """Test PR generation."""
        gen = PRGenerator()
        patch = CodePatch(
            id="patch-1",
            vulnerability_id="vuln-1",
            language="python",
            patched_code="fixed_code()",
            description="Fixed SQL injection",
            file_path="src/auth/login.py",
        )
        pr = gen.generate(patch, vulnerability_title="SQL Injection in Login", severity="critical")
        assert isinstance(pr, PRDescription)
        assert pr.title.startswith("[SECURITY]")
        assert "SQL Injection" in pr.title
        assert len(pr.commit_message) > 0

    def test_markdown_output(self):
        """Test markdown generation."""
        gen = PRGenerator()
        patch = CodePatch(id="p-1", vulnerability_id="v-1", language="python",
                         patched_code="fix", description="Test")
        pr = gen.generate(patch, vulnerability_title="Test Vuln", severity="medium")
        markdown = pr.to_markdown()
        assert "# " in markdown
        assert "## Summary" in markdown
        assert "## Vulnerability Details" in markdown

    def test_branch_name_format(self):
        """Test branch name generation."""
        gen = PRGenerator()
        patch = CodePatch(id="p-1", vulnerability_id="v-1", language="python",
                         patched_code="fix", description="SQL injection in login")
        pr = gen.generate(patch, vulnerability_title="SQL Injection Test")
        assert pr.branch_name.startswith("fix/")

    def test_generate_batch(self):
        """Test batch PR generation."""
        gen = PRGenerator()
        patches = [
            CodePatch(id="p-1", vulnerability_id="v-1", language="python",
                     patched_code="fix1", description="Vuln 1"),
            CodePatch(id="p-2", vulnerability_id="v-2", language="python",
                     patched_code="fix2", description="Vuln 2"),
        ]
        prs = gen.generate_batch(patches)
        assert len(prs) == 2


class TestTestCreator:
    """Test suite for TestCreator."""

    def test_create_security_test(self):
        """Test security test creation."""
        creator = TestCreator()
        patch = CodePatch(
            id="patch-1",
            vulnerability_id="vuln-1",
            language="python",
            patched_code="def process_input(data): pass",
            description="Fix SQL injection",
            patch_type="security_fix",
        )
        test = creator.create_security_test(patch, language="python")
        assert isinstance(test, TestCase)
        assert test.language == "python"
        assert test.framework == "pytest"
        assert test.test_type == "security"

    def test_create_regression_test(self):
        """Test regression test creation."""
        creator = TestCreator()
        patch = CodePatch(
            id="patch-2",
            vulnerability_id="vuln-2",
            language="python",
            patched_code="fixed_code()",
            description="Regression test",
        )
        test = creator.create_regression_test(patch, language="python")
        assert isinstance(test, TestCase)
        assert test.test_type == "unit"

    def test_create_test_suite(self):
        """Test complete test suite creation."""
        creator = TestCreator()
        patch = CodePatch(
            id="patch-3",
            vulnerability_id="vuln-3",
            language="python",
            patched_code="def secure_func(): pass",
            description="Security fix",
        )
        suite = creator.create_test_suite(patch, language="python")
        assert len(suite) == 2
        assert any(t.test_type == "security" for t in suite)
        assert any(t.test_type == "unit" for t in suite)

    def test_get_all_tests(self):
        """Test retrieving all tests."""
        creator = TestCreator()
        patch = CodePatch(id="p-1", vulnerability_id="v-1", language="python",
                         patched_code="fix", description="Test")
        creator.create_security_test(patch, "python")
        creator.create_regression_test(patch, "python")
        tests = creator.get_all_tests()
        assert len(tests) == 2
