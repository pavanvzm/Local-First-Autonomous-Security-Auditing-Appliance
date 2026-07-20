"""False positive filter for vulnerability findings.

Reduces noise by:
- Applying heuristic rules to identify likely false positives
- Corroborating findings across multiple detection methods
- Using LLM-based contextual analysis when available
- Maintaining a learning database of known false positive patterns
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
import re
import hashlib

from ..utils.logger import Logger
from ..scanner.vulnerability_scanner import Finding
from .llm_analyzer import LLMAnalyzer, AnalysisReport

logger = Logger.get_logger("analyzer")


@dataclass
class FilterResult:
    """Result of false positive filtering for a finding."""

    finding_id: str
    is_false_positive: bool
    confidence: float  # 0.0 = no confidence, 1.0 = very confident
    reason: str
    filter_source: str  # heuristic, llm, multi_source, pattern_db
    suggested_action: str  # keep, discard, review


class FalsePositiveFilter:
    """Filters and reduces false positives from vulnerability findings.

    Features:
    - Heuristic-based pattern matching
    - Multi-source finding corroboration
    - LLM-based contextual analysis
    - Known false positive pattern database
    - Confidence scoring for filter decisions

    Usage:
        filter = FalsePositiveFilter()
        result = filter.evaluate(finding, analysis)
        if not result.is_false_positive:
            process_finding(finding)
    """

    def __init__(self, llm_analyzer: Optional[LLMAnalyzer] = None) -> None:
        self._llm = llm_analyzer
        self._known_patterns: Set[str] = set()
        self._filter_stats: Dict[str, int] = {
            "total_evaluated": 0,
            "false_positives_removed": 0,
            "kept": 0,
        }
        self._threshold = 0.7

    def evaluate(
        self,
        finding: Finding,
        analysis: Optional[AnalysisReport] = None,
        related_findings: Optional[List[Finding]] = None,
    ) -> FilterResult:
        """Evaluate whether a finding is a false positive.

        Uses multiple strategies in order of reliability:
        1. Known pattern database check
        2. Heuristic rule evaluation
        3. Multi-source corroboration
        4. LLM-based contextual analysis

        Args:
            finding: Finding to evaluate.
            analysis: Optional detailed analysis for context.
            related_findings: Optional related findings for corroboration.

        Returns:
            FilterResult with verdict and reasoning.
        """
        self._filter_stats["total_evaluated"] += 1

        # 1. Known pattern check
        pattern_result = self._check_known_patterns(finding)
        if pattern_result:
            self._filter_stats["false_positives_removed"] += 1
            return pattern_result

        # 2. Heuristic evaluation
        heuristic_result = self._evaluate_heuristics(finding)
        if heuristic_result and heuristic_result.confidence >= self._threshold:
            if heuristic_result.is_false_positive:
                self._filter_stats["false_positives_removed"] += 1
            else:
                self._filter_stats["kept"] += 1
            return heuristic_result

        # 3. Multi-source corroboration
        if related_findings:
            corr_result = self._check_corroboration(finding, related_findings)
            if corr_result and corr_result.confidence >= self._threshold:
                if not corr_result.is_false_positive:
                    self._filter_stats["kept"] += 1
                    return corr_result

        # 4. LLM-based filtering
        if self._llm and self._llm.is_available and analysis:
            llm_result = self._evaluate_with_llm(finding, analysis)
            if llm_result:
                if llm_result.is_false_positive:
                    self._filter_stats["false_positives_removed"] += 1
                else:
                    self._filter_stats["kept"] += 1
                return llm_result

        # Default: keep the finding with low confidence
        self._filter_stats["kept"] += 1
        return FilterResult(
            finding_id=finding.id,
            is_false_positive=False,
            confidence=0.5,
            reason="No filtering could be applied; keeping finding by default.",
            filter_source="default",
            suggested_action="review",
        )

    def evaluate_batch(
        self,
        findings: List[Finding],
        analyses: Optional[Dict[str, AnalysisReport]] = None,
    ) -> List[FilterResult]:
        """Evaluate multiple findings.

        Args:
            findings: List of findings to evaluate.
            analyses: Optional dict of finding_id -> AnalysisReport.

        Returns:
            List of FilterResult objects.
        """
        related = findings  # Use all findings for cross-correlation
        return [
            self.evaluate(
                f,
                analyses.get(f.id) if analyses else None,
                [rf for rf in related if rf.id != f.id],
            )
            for f in findings
        ]

    def get_filtered_findings(
        self,
        findings: List[Finding],
        analyses: Optional[Dict[str, AnalysisReport]] = None,
    ) -> List[Finding]:
        """Filter findings, returning only those that pass.

        Args:
            findings: List of findings to filter.
            analyses: Optional analysis reports.

        Returns:
            Filtered list of findings (false positives removed).
        """
        results = self.evaluate_batch(findings, analyses)
        return [
            f for f, r in zip(findings, results)
            if not r.is_false_positive
        ]

    def add_known_pattern(self, pattern: str, description: str) -> None:
        """Add a known false positive pattern to the database.

        Args:
            pattern: Regex pattern or finding title pattern.
            description: Human-readable description.
        """
        pattern_hash = hashlib.md5(pattern.encode()).hexdigest()
        self._known_patterns.add(pattern_hash)
        logger.info(
            f"Added FP pattern: {description}",
            extra={"component": "fp_filter"},
        )

    def get_statistics(self) -> Dict[str, int]:
        """Get filter performance statistics.

        Returns:
            Dictionary with filter statistics.
        """
        stats = self._filter_stats.copy()
        if stats["total_evaluated"] > 0:
            stats["removal_rate"] = (
                stats["false_positives_removed"] / stats["total_evaluated"]
            )
        return stats

    # ─── Pattern Check ──────────────────────────────────────────

    def _check_known_patterns(self, finding: Finding) -> Optional[FilterResult]:
        """Check against known false positive patterns.

        Args:
            finding: Finding to check.

        Returns:
            FilterResult if pattern matched, None otherwise.
        """
        # Common false positive patterns
        fp_patterns = [
            (r"(?i)missing\s+security\s+headers", "Security header checks are often non-exploitable on APIs"),
            (r"(?i)server\s+information\s+disclosure", "Version disclosure in headers is low-risk"),
            (r"(?i)cookie.*missing.*httponly", "Some frameworks set cookies server-side"),
            (r"(?i)missing.*content.security.policy", "CSP is not applicable to all endpoints"),
            (r"(?i)missing.*x-content-type-options", "Modern browsers handle this automatically"),
        ]

        for pattern, reason in fp_patterns:
            if re.search(pattern, finding.title + " " + (finding.description or "")):
                return FilterResult(
                    finding_id=finding.id,
                    is_false_positive=True,
                    confidence=0.6,
                    reason=f"Known false positive pattern: {reason}",
                    filter_source="pattern_db",
                    suggested_action="discard",
                )
        return None

    # ─── Heuristic Evaluation ───────────────────────────────────

    def _evaluate_heuristics(self, finding: Finding) -> Optional[FilterResult]:
        """Apply heuristic rules to identify false positives.

        Args:
            finding: Finding to evaluate.

        Returns:
            FilterResult if heuristic applied, None otherwise.
        """
        reasons = []
        fp_score = 0.0

        # Low confidence findings are more likely false positive
        if finding.confidence < 0.3:
            fp_score += 0.4
            reasons.append("Very low confidence score")

        # Missing OWASP category suggests weak detection
        if not finding.owasp_category:
            fp_score += 0.1

        # Very repetitive findings across many endpoints
        if hasattr(finding, '_endpoint_count') and finding._endpoint_count > 10:  # type: ignore
            fp_score += 0.2
            reasons.append("Identical finding on many endpoints")

        # Missing proof of concept
        if not finding.proof_of_concept:
            fp_score += 0.1
            reasons.append("No proof of concept provided")

        # Generic description (no specific details)
        generic_phrases = ["possible", "potential", "may indicate", "could be"]
        if any(phrase in (finding.description or "").lower() for phrase in generic_phrases):
            fp_score += 0.1
            reasons.append("Generic/vague description language")

        if fp_score >= 0.5:
            return FilterResult(
                finding_id=finding.id,
                is_false_positive=True,
                confidence=min(fp_score, 0.95),
                reason="; ".join(reasons) or "Heuristic evaluation",
                filter_source="heuristic",
                suggested_action="discard",
            )

        if fp_score >= 0.3:
            return FilterResult(
                finding_id=finding.id,
                is_false_positive=False,
                confidence=1.0 - fp_score,
                reason="Some FP indicators found but not conclusive",
                filter_source="heuristic",
                suggested_action="review",
            )

        return None

    # ─── Multi-Source Corroboration ────────────────────────────

    def _check_corroboration(
        self,
        finding: Finding,
        related_findings: List[Finding],
    ) -> Optional[FilterResult]:
        """Corroborate a finding against other related findings.

        A finding is more likely valid if multiple sources agree.

        Args:
            finding: Finding to evaluate.
            related_findings: Related findings from other sources.

        Returns:
            FilterResult if corroboration provides a verdict.
        """
        # Count how many related findings mention the same issue
        similar = 0
        for other in related_findings:
            if (other.title == finding.title
                    and other.affected_endpoint == finding.affected_endpoint):
                similar += 1

        if similar >= 3:
            return FilterResult(
                finding_id=finding.id,
                is_false_positive=False,
                confidence=0.8,
                reason=f"Confirmed by {similar + 1} independent detections",
                filter_source="multi_source",
                suggested_action="keep",
            )

        # If no other source found this, mark for review
        if similar == 0 and related_findings:
            return FilterResult(
                finding_id=finding.id,
                is_false_positive=True,
                confidence=0.3,
                reason="Finding not corroborated by any other detection method",
                filter_source="multi_source",
                suggested_action="review",
            )

        return None

    # ─── LLM Evaluation ─────────────────────────────────────────

    def _evaluate_with_llm(
        self,
        finding: Finding,
        analysis: AnalysisReport,
    ) -> Optional[FilterResult]:
        """Use LLM to determine if finding is a false positive.

        Args:
            finding: Finding to evaluate.
            analysis: Detailed analysis report.

        Returns:
            FilterResult if LLM provided a verdict, None otherwise.
        """
        if not self._llm or not self._llm.is_loaded:
            return None

        prompt = f"""Evaluate if this security finding is a TRUE vulnerability or a FALSE POSITIVE.

Finding Title: {finding.title}
Description: {finding.description}
Severity: {finding.severity}
Confidence: {finding.confidence}
Detection Method: {finding.detection_method}
OWASP Category: {finding.owasp_category or 'Unknown'}
CWE ID: {finding.cwe_id or 'Unknown'}
CVSS Score: {analysis.cvss_score}
Root Cause: {analysis.root_cause[:200]}

Based on this information, is this likely a TRUE vulnerability or a FALSE POSITIVE?
Respond with ONLY one of:
- TRUE_POSITIVE (high confidence this is real)
- LIKELY_TRUE (probably real, needs manual review)
- UNCERTAIN (cannot determine)
- LIKELY_FALSE (probably not real)
- FALSE_POSITIVE (high confidence this is wrong)

Then provide a brief one-sentence justification on the next line.
"""

        try:
            result = self._llm.infer(prompt, temperature=0.1, max_tokens=200)
            if result:
                text = result.text.strip().upper()

                if "TRUE_POSITIVE" in text or "LIKELY_TRUE" in text:
                    return FilterResult(
                        finding_id=finding.id,
                        is_false_positive=False,
                        confidence=0.9 if "TRUE_POSITIVE" in text else 0.7,
                        reason=text.split('\n')[1] if '\n' in text else "LLM analysis confirms",
                        filter_source="llm",
                        suggested_action="keep",
                    )
                elif "FALSE_POSITIVE" in text or "LIKELY_FALSE" in text:
                    return FilterResult(
                        finding_id=finding.id,
                        is_false_positive=True,
                        confidence=0.9 if "FALSE_POSITIVE" in text else 0.7,
                        reason=text.split('\n')[1] if '\n' in text else "LLM analysis suggests false positive",
                        filter_source="llm",
                        suggested_action="discard",
                    )
        except Exception as e:
            logger.debug(f"LLM FP filter error: {e}")

        return None

    def reset_statistics(self) -> None:
        """Reset filter performance statistics."""
        self._filter_stats = {
            "total_evaluated": 0,
            "false_positives_removed": 0,
            "kept": 0,
        }
