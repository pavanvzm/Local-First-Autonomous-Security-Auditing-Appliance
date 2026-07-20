"""Test case creator for security patches.

Generates test cases that validate:
- Security fix correctness (vulnerability no longer exploitable)
- No regression in expected functionality
- Edge case handling
- Input validation behavior
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..utils.logger import Logger
from .code_fixer import CodePatch

logger = Logger.get_logger("patcher")


@dataclass
class TestCase:
    """A generated test case for a security patch."""

    name: str
    language: str
    framework: str
    description: str
    code: str
    test_type: str  # unit, integration, security

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "language": self.language,
            "framework": self.framework,
            "description": self.description,
            "code": self.code[:500],
            "test_type": self.test_type,
        }


class TestCreator:
    """Generates test cases to validate security patches.

    Features:
    - Language-specific test frameworks (pytest, jest, go-test, etc.)
    - Security-specific test patterns
    - Positive and negative test cases
    - Edge case coverage
    - Regression test generation

    Usage:
        creator = TestCreator()
        test = creator.create_security_test(patch, "python")
    """

    TEST_TEMPLATES = {
        "python": {
            "unit": '''"""Test: {name}"""

import pytest


class Test{Class}:
    """Test suite for {description}."""

    def test_normal_operation(self):
        """Test that normal operation still works."""
        # Arrange
        {arrange}
        
        # Act
        {act}
        
        # Assert
        {assert_normal}

    def test_security_fix(self):
        """Test that the vulnerability is no longer exploitable."""
        # Arrange
        {arrange_malicious}
        
        # Act
        {act}
        
        # Assert
        {assert_security}

    def test_edge_cases(self):
        """Test edge cases around the fix."""
        {edge_cases}
''',
            "security": '''"""Security test: {name}"""

import pytest


class TestSecurity{Class}:
    """Security-focused test cases for {description}."""

    @pytest.mark.security
    def test_malicious_input_rejected(self):
        """Verify malicious input is properly rejected."""
        malicious_inputs = {payloads}
        for payload in malicious_inputs:
            with pytest.raises((ValueError, PermissionError)):
                process_input(payload)

    @pytest.mark.security
    def test_boundary_conditions(self):
        """Test boundary conditions around the fix."""
        {boundary_tests}
''',
        },
        "javascript": {
            "unit": '''/**
 * Test: {name}
 */

describe('{Class}', () => {
    test('normal operation still works', () => {
        // Arrange
        {arrange}
        
        // Act
        {act}
        
        // Assert
        {assert_normal}
    });

    test('security fix prevents exploitation', () => {
        // Arrange
        {arrange_malicious}
        
        // Act
        {act}
        
        // Assert
        {assert_security}
    });
});
''',
            "security": '''/**
 * Security test: {name}
 */

const maliciousInputs = {payloads};

describe('Security: {Class}', () => {
    test.each(maliciousInputs)(
        'rejects malicious input: %s',
        (payload) => {
            expect(() => processInput(payload)).toThrow();
        }
    );

    test('handles boundary conditions', () => {
        {boundary_tests}
    });
});
''',
        },
    }

    def __init__(self) -> None:
        self._tests: Dict[str, TestCase] = {}

    def create_security_test(
        self,
        patch: CodePatch,
        language: str = "python",
    ) -> TestCase:
        """Create a security-focused test case for a patch.

        Args:
            patch: The code patch to test.
            language: Programming language.

        Returns:
            TestCase object.
        """
        framework = self._get_framework(language)
        test_name = f"test_security_{patch.vulnerability_id[:8]}"
        class_name = f"Security{patch.vulnerability_id[:8].title()}"

        # Generate test code based on vulnerability type
        payloads = self._get_test_payloads(patch.patch_type)
        test_code = self._render_template(language, "security", {
            "name": test_name,
            "Class": class_name,
            "description": patch.description[:100],
            "payloads": str(payloads),
            "boundary_tests": self._generate_boundary_tests(language),
        })

        test_case = TestCase(
            name=test_name,
            language=language,
            framework=framework,
            description=f"Security test for: {patch.description[:200]}",
            code=test_code,
            test_type="security",
        )
        self._tests[test_name] = test_case
        return test_case

    def create_regression_test(
        self,
        patch: CodePatch,
        language: str = "python",
    ) -> TestCase:
        """Create a regression test to ensure normal operation still works.

        Args:
            patch: The code patch to test.
            language: Programming language.

        Returns:
            TestCase object.
        """
        framework = self._get_framework(language)
        test_name = f"test_regression_{patch.vulnerability_id[:8]}"
        class_name = f"Regression{patch.vulnerability_id[:8].title()}"

        test_code = self._render_template(language, "unit", {
            "name": test_name,
            "Class": class_name,
            "description": f"Regression tests for {patch.description[:100]}",
            "arrange": "valid_input = 'test'",
            "act": "result = process_input(valid_input)",
            "assert_normal": "assert result is not None",
            "arrange_malicious": "malicious_input = \"' OR '1'='1\"",
            "assert_security": "with pytest.raises((ValueError, PermissionError)):\n    process_input(malicious_input)",
            "edge_cases": self._generate_edge_cases(language),
        })

        test_case = TestCase(
            name=test_name,
            language=language,
            framework=framework,
            description=f"Regression test for: {patch.description[:200]}",
            code=test_code,
            test_type="unit",
        )
        self._tests[test_name] = test_case
        return test_case

    def create_test_suite(
        self,
        patch: CodePatch,
        language: str = "python",
    ) -> List[TestCase]:
        """Create a complete test suite for a patch.

        Args:
            patch: The code patch to test.
            language: Programming language.

        Returns:
            List of TestCase objects.
        """
        return [
            self.create_security_test(patch, language),
            self.create_regression_test(patch, language),
        ]

    def get_test(self, test_name: str) -> Optional[TestCase]:
        """Get a specific test case by name.

        Args:
            test_name: Test case name.

        Returns:
            TestCase or None.
        """
        return self._tests.get(test_name)

    def get_all_tests(self) -> List[TestCase]:
        """Get all generated test cases.

        Returns:
            List of TestCase objects.
        """
        return list(self._tests.values())

    @staticmethod
    def _get_framework(language: str) -> str:
        """Get the test framework for a language.

        Args:
            language: Programming language.

        Returns:
            Test framework name.
        """
        frameworks = {
            "python": "pytest",
            "javascript": "jest",
            "typescript": "jest",
            "go": "go-test",
            "java": "junit",
            "rust": "cargo-test",
        }
        return frameworks.get(language, "unknown")

    @staticmethod
    def _render_template(language: str, template_type: str, vars: Dict[str, Any]) -> str:
        """Render a test template with variable substitution.

        Args:
            language: Programming language.
            template_type: Type of template (unit, security).
            vars: Template variables.

        Returns:
            Rendered template string.
        """
        templates = TestCreator.TEST_TEMPLATES.get(language, TestCreator.TEST_TEMPLATES["python"])
        template = templates.get(template_type, templates["unit"])
        result = template
        for key, value in vars.items():
            placeholder = "{" + key + "}"
            result = result.replace(placeholder, str(value))
        return result

    @staticmethod
    def _get_test_payloads(patch_type: str) -> List[str]:
        """Get test payloads appropriate for the vulnerability type.

        Args:
            patch_type: Type of security patch.

        Returns:
            List of test payload strings.
        """
        payloads: Dict[str, List[str]] = {
            "security_fix": [
                "' OR '1'='1",
                "<script>alert(1)</script>",
                "../../etc/passwd",
                "'; DROP TABLE users;--",
            ],
            "config_change": [
                "*",
                "null",
                "undefined",
                "",
            ],
            "dependency_update": [
                "",
                "invalid",
                None,
            ],
        }
        return payloads.get(patch_type, payloads["security_fix"])

    @staticmethod
    def _generate_boundary_tests(language: str) -> str:
        """Generate boundary condition test code.

        Args:
            language: Programming language.

        Returns:
            Test code string.
        """
        if language == "python":
            return (
                "# Test empty input\n"
                "with pytest.raises((ValueError, TypeError)):\n"
                "    process_input('')\n\n"
                "# Test very long input\n"
                "with pytest.raises((ValueError, OverflowError)):\n"
                "    process_input('A' * 10000)\n\n"
                "# Test special characters\n"
                "with pytest.raises((ValueError, PermissionError)):\n"
                "    process_input('\\\\x00\\\\x01\\\\x02')\n"
            )
        elif language in ("javascript", "typescript"):
            return (
                "// Test empty input\n"
                "expect(() => processInput('')).toThrow();\n\n"
                "// Test very long input\n"
                "expect(() => processInput('A'.repeat(10000))).toThrow();\n\n"
                "// Test special characters\n"
                "expect(() => processInput('\\x00\\x01\\x02')).toThrow();\n"
            )
        return "// Boundary tests"

    @staticmethod
    def _generate_edge_cases(language: str) -> str:
        """Generate edge case tests.

        Args:
            language: Programming language.

        Returns:
            Edge case test code.
        """
        if language == "python":
            return (
                "# Test None input\n"
                "with pytest.raises(TypeError):\n"
                "    process_input(None)\n\n"
                "# Test non-string input\n"
                "with pytest.raises(TypeError):\n"
                "    process_input(123)\n"
            )
        elif language in ("javascript", "typescript"):
            return (
                "// Test null input\n"
                "expect(() => processInput(null)).toThrow();\n\n"
                "// Test undefined input\n"
                "expect(() => processInput(undefined)).toThrow();\n\n"
                "// Test numeric input\n"
                "expect(() => processInput(123)).toThrow();\n"
            )
        return "// Edge cases"
