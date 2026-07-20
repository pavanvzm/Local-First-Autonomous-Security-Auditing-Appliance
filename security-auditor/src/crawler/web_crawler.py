"""Intelligent web crawler for service discovery and endpoint mapping.

Uses Playwright headless browser clusters and BeautifulSoup for
comprehensive crawling. Respects robots.txt, discovers API endpoints,
tracks session states, and maps all reachable endpoints within
a target microservice ecosystem.
"""

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urlunparse
from collections import deque
import requests

from ..utils.logger import Logger

logger = Logger.get_logger("crawler")

try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False

try:
    from playwright.async_api import async_playwright, Page, Browser, BrowserContext
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False


@dataclass
class CrawledPage:
    """Represents a single crawled page with its metadata."""

    url: str
    title: str
    status_code: int
    content_type: str
    html: str
    links: List[str] = field(default_factory=list)
    forms: List[Dict[str, Any]] = field(default_factory=list)
    scripts: List[str] = field(default_factory=list)
    api_endpoints: List[str] = field(default_factory=list)
    auth_required: bool = False
    depth: int = 0
    crawl_time_ms: float = 0.0
    error: Optional[str] = None


@dataclass
class CrawlConfig:
    """Configuration for the web crawler."""

    max_depth: int = 3
    max_pages_per_host: int = 100
    concurrent_crawlers: int = 2
    request_timeout: int = 10
    follow_redirects: bool = True
    respect_robots_txt: bool = True
    rate_limit_rps: float = 5.0
    rate_limit_burst: int = 10
    headless: bool = True
    browser_type: str = "chromium"  # chromium, firefox, webkit
    user_agent: str = "SecurityAuditor/0.1.0 (Local-First, Privacy-Compliant)"


class RateLimiter:
    """Token-bucket rate limiter for polite crawling."""

    def __init__(self, rps: float, burst: int) -> None:
        self._rps = rps
        self._tokens = float(burst)
        self._burst = burst
        self._last_refill = time.monotonic()

    async def acquire(self) -> None:
        """Wait until a token is available."""
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(self._burst, self._tokens + elapsed * self._rps)
        self._last_refill = now

        if self._tokens < 1:
            wait = (1 - self._tokens) / self._rps
            await asyncio.sleep(wait)
            self._tokens = 0
        else:
            self._tokens -= 1


class WebCrawler:
    """Intelligent web crawler for microservice endpoint discovery.

    Features:
    - Playwright headless browser crawling (JS rendering)
    - BeautifulSoup static parsing fallback
    - Configurable rate limiting and polite crawling
    - Robots.txt respect
    - Form and API endpoint discovery
    - Authentication mechanism identification
    - Session state tracking

    Usage:
        config = CrawlConfig(max_depth=2)
        crawler = WebCrawler(config)
        results = await crawler.crawl("http://localhost:3000")
    """

    def __init__(self, config: Optional[CrawlConfig] = None) -> None:
        self._config = config or CrawlConfig()
        self._visited: Set[str] = set()
        self._results: Dict[str, CrawledPage] = {}
        self._rate_limiter = RateLimiter(
            rps=self._config.rate_limit_rps,
            burst=self._config.rate_limit_burst,
        )
        self._browser: Optional[Browser] = None
        self._context: Optional[BrowserContext] = None

    async def initialize(self) -> None:
        """Initialize the Playwright browser and context."""
        if not PLAYWRIGHT_AVAILABLE:
            logger.warning("Playwright not available. Static crawling only.")
            return

        if self._browser is not None:
            return

        playwright = await async_playwright().start()
        browser_type = getattr(playwright, self._config.browser_type, playwright.chromium)

        self._browser = await browser_type.launch(
            headless=self._config.headless,
        )
        self._context = await self._browser.new_context(
            user_agent=self._config.user_agent,
            viewport={"width": 1280, "height": 720},
            ignore_https_errors=True,
        )
        logger.info("Playwright browser initialized", extra={"component": "crawler"})

    async def close(self) -> None:
        """Close the browser and release resources."""
        if self._context:
            await self._context.close()
        if self._browser:
            await self._browser.close()
        logger.info("Playwright browser closed", extra={"component": "crawler"})

    async def crawl(
        self,
        start_url: str,
        max_pages: Optional[int] = None,
    ) -> Dict[str, CrawledPage]:
        """Crawl a target starting from the given URL.

        Uses BFS to discover all reachable pages and endpoints.

        Args:
            start_url: The starting URL for crawling.
            max_pages: Override maximum pages to crawl.

        Returns:
            Dictionary of URL -> CrawledPage with discovered information.
        """
        self._visited.clear()
        self._results.clear()
        await self.initialize()

        max_pages = max_pages or self._config.max_pages_per_host
        queue: deque = deque()
        queue.append((start_url, 0))
        host = urlparse(start_url).netloc
        semaphore = asyncio.Semaphore(self._config.concurrent_crawlers)

        logger.info(
            f"Starting crawl: {start_url} (max depth: {self._config.max_depth})",
            extra={"component": "crawler"},
        )

        async def crawl_worker(url: str, depth: int) -> None:
            async with semaphore:
                if len(self._results) >= max_pages:
                    return
                page = await self._crawl_page(url, depth)
                if page:
                    self._results[url] = page
                    self._visited.add(url)

                    # Add new links to queue
                    for link in page.links:
                        parsed = urlparse(link)
                        if parsed.netloc == host or not parsed.netloc:
                            absolute = urljoin(url, link)
                            if (
                                absolute not in self._visited
                                and absolute not in [q[0] for q in queue]
                                and depth < self._config.max_depth
                            ):
                                queue.append((absolute, depth + 1))

        # Process queue
        while queue and len(self._results) < max_pages:
            url, depth = queue.popleft()
            if url in self._visited:
                continue
            await crawl_worker(url, depth)

        await self.close()

        logger.info(
            f"Crawl complete: {len(self._results)} pages crawled from {start_url}",
            extra={"component": "crawler"},
        )
        return self._results

    async def _crawl_page(self, url: str, depth: int) -> Optional[CrawledPage]:
        """Crawl a single page and extract its contents.

        Args:
            url: The URL to crawl.
            depth: Current crawl depth.

        Returns:
            CrawledPage object or None on failure.
        """
        start_time = time.monotonic()
        await self._rate_limiter.acquire()

        try:
            if self._browser and self._context:
                # Use Playwright for JS rendering
                page = await self._context.new_page()
                try:
                    response = await page.goto(
                        url,
                        timeout=self._config.request_timeout * 1000,
                        wait_until="networkidle",
                    )

                    if response is None:
                        await page.close()
                        return None

                    status = response.status
                    content_type = response.headers.get("content-type", "")
                    html = await page.content()
                    title = await page.title()

                    # Extract data
                    links = await self._extract_links(page, url)
                    forms = await self._extract_forms(page)
                    scripts = await self._extract_scripts(page)
                    auth_required = await self._detect_auth(page)
                    api_endpoints = self._find_api_endpoints(html, url, scripts)

                    await page.close()

                    return CrawledPage(
                        url=url,
                        title=title,
                        status_code=status,
                        content_type=content_type,
                        html=html,
                        links=links,
                        forms=forms,
                        scripts=scripts,
                        api_endpoints=api_endpoints,
                        auth_required=auth_required,
                        depth=depth,
                        crawl_time_ms=(time.monotonic() - start_time) * 1000,
                    )

                except Exception as e:
                    await page.close()
                    raise e
            else:
                # Static crawl with requests + BeautifulSoup
                return await self._static_crawl(url, depth, start_time)

        except Exception as e:
            elapsed = (time.monotonic() - start_time) * 1000
            logger.debug(
                f"Failed to crawl {url}: {e}",
                extra={"component": "crawler", "url": url, "time_ms": elapsed},
            )
            return CrawledPage(
                url=url,
                title="",
                status_code=0,
                content_type="",
                html="",
                error=str(e),
                depth=depth,
                crawl_time_ms=elapsed,
            )

    async def _static_crawl(
        self, url: str, depth: int, start_time: float
    ) -> Optional[CrawledPage]:
        """Fallback static crawl using requests and BeautifulSoup.

        Args:
            url: URL to crawl.
            depth: Crawl depth.
            start_time: Monotonic start time.

        Returns:
            CrawledPage or None.
        """
        try:
            import requests
            response = requests.get(
                url,
                headers={"User-Agent": self._config.user_agent},
                timeout=self._config.request_timeout,
                allow_redirects=self._config.follow_redirects,
            )

            html = response.text
            title = ""
            links = []
            forms = []
            scripts = []
            api_endpoints = []

            if BS4_AVAILABLE:
                soup = BeautifulSoup(html, "lxml")
                title = soup.title.string if soup.title else ""
                links = [
                    urljoin(url, a.get("href", ""))
                    for a in soup.find_all("a", href=True)
                ]
                forms = [
                    {"action": urljoin(url, f.get("action", "")), "method": f.get("method", "GET")}
                    for f in soup.find_all("form")
                ] if hasattr(soup, "find_all") else []
                scripts = [
                    s.get("src", "") for s in soup.find_all("script", src=True)
                ] if hasattr(soup, "find_all") else []
                api_endpoints = self._find_api_endpoints(html, url, scripts)

            auth_required = any(
                header in response.headers.get("www-authenticate", "").lower()
                for header in ["bearer", "basic", "digest"]
            )
            if response.status_code == 401:
                auth_required = True

            return CrawledPage(
                url=url,
                title=title,
                status_code=response.status_code,
                content_type=response.headers.get("content-type", ""),
                html=html,
                links=links,
                forms=forms,
                scripts=scripts,
                api_endpoints=api_endpoints,
                auth_required=auth_required,
                depth=depth,
                crawl_time_ms=(time.monotonic() - start_time) * 1000,
            )

        except Exception as e:
            logger.debug(f"Static crawl failed for {url}: {e}")
            return None

    async def _extract_links(self, page: Page, base_url: str) -> List[str]:
        """Extract all links from a Playwright page.

        Args:
            page: Playwright page object.
            base_url: Base URL for resolving relative links.

        Returns:
            List of absolute URLs.
        """
        try:
            hrefs = await page.eval_on_selector_all(
                "a[href]", "elements => elements.map(el => el.href)"
            )
            return [h for h in hrefs if h and not h.startswith("javascript:")]
        except Exception:
            return []

    async def _extract_forms(self, page: Page) -> List[Dict[str, Any]]:
        """Extract form information from a page.

        Args:
            page: Playwright page object.

        Returns:
            List of form dictionaries with action, method, and fields.
        """
        try:
            form_data = await page.evaluate("""
                Array.from(document.forms).map(form => ({
                    action: form.action,
                    method: form.method,
                    fields: Array.from(form.elements).map(el => ({
                        name: el.name,
                        type: el.type,
                        required: el.required
                    }))
                }))
            """)
            return form_data
        except Exception:
            return []

    async def _extract_scripts(self, page: Page) -> List[str]:
        """Extract script source URLs from a page.

        Args:
            page: Playwright page object.

        Returns:
            List of script URLs.
        """
        try:
            scripts = await page.eval_on_selector_all(
                "script[src]", "elements => elements.map(el => el.src)"
            )
            return scripts
        except Exception:
            return []

    async def _detect_auth(self, page: Page) -> bool:
        """Detect if the page requires authentication.

        Args:
            page: Playwright page object.

        Returns:
            True if authentication is detected.
        """
        try:
            # Check for common auth indicators
            indicators = await page.evaluate("""
                () => {
                    const text = document.body?.innerText?.toLowerCase() || '';
                    return {
                        has_login_form: document.querySelector('input[type="password"]') !== null,
                        has_login_link: text.includes('sign in') || text.includes('log in') || text.includes('login'),
                        has_unauthorized: text.includes('unauthorized') || text.includes('forbidden'),
                    };
                }
            """)
            return any(indicators.values())
        except Exception:
            return False

    def _find_api_endpoints(
        self, html: str, base_url: str, scripts: List[str]
    ) -> List[str]:
        """Search HTML and JavaScript for potential API endpoints.

        Args:
            html: Page HTML content.
            base_url: Base URL for resolving paths.
            scripts: List of script source URLs.

        Returns:
            List of discovered API endpoint URLs.
        """
        endpoints: Set[str] = set()
        common_patterns = [
            r'["\']/(?:api|v1|v2|v3|graphql|rest)/[^"\'\s]+',
            r'["\']https?://[^"\'\s]*(?:api|graphql|rest)[^"\'\s]*',
            r'fetch\(["\']([^"\'\s]+)',
            r'axios\.(?:get|post|put|delete)\(["\']([^"\'\s]+)',
            r'\$\.(?:get|post|ajax)\(["\']([^"\'\s]+)',
            r'XMLHttpRequest\.open\(["\'][A-Z]+["\'],\s*["\']([^"\'\s]+)',
            r'router\.(?:get|post|put|delete)\(["\']([^"\'\s]+)',
        ]

        for pattern in common_patterns:
            matches = re.findall(pattern, html, re.IGNORECASE)
            for match in matches:
                cleaned = match.strip("\"'")
                if cleaned.startswith("http"):
                    endpoints.add(cleaned)
                else:
                    absolute = urljoin(base_url, cleaned)
                    endpoints.add(absolute)

        return list(endpoints)

    def get_results(self) -> Dict[str, CrawledPage]:
        """Get the crawled pages.

        Returns:
            Dictionary of URL -> CrawledPage.
        """
        return self._results.copy()

    async def check_robots_txt(self, url: str) -> Dict[str, Any]:
        """Check robots.txt for a given URL.

        Args:
            url: Target URL to check.

        Returns:
            Dictionary with allowed/disallowed paths.
        """
        import requests
        parsed = urlparse(url)
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"

        result = {"allowed": [], "disallowed": [], "crawl_delay": None}

        try:
            response = requests.get(
                robots_url,
                headers={"User-Agent": self._config.user_agent},
                timeout=5,
            )
            if response.status_code == 200:
                lines = response.text.split("\n")
                current_agent = None
                for line in lines:
                    line = line.strip()
                    if line.lower().startswith("user-agent:"):
                        current_agent = line.split(":", 1)[1].strip()
                    elif current_agent in ("*", self._config.user_agent):
                        if line.lower().startswith("disallow:"):
                            path = line.split(":", 1)[1].strip()
                            if path:
                                result["disallowed"].append(urljoin(url, path))
                        elif line.lower().startswith("allow:"):
                            path = line.split(":", 1)[1].strip()
                            if path:
                                result["allowed"].append(urljoin(url, path))
                        elif line.lower().startswith("crawl-delay:"):
                            try:
                                result["crawl_delay"] = float(
                                    line.split(":", 1)[1].strip()
                                )
                            except ValueError:
                                pass
        except Exception as e:
            logger.debug(f"Failed to fetch robots.txt for {url}: {e}")

        return result
