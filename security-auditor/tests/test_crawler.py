"""Tests for the crawler module."""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from src.crawler.web_crawler import WebCrawler, CrawlConfig, CrawledPage
from src.crawler.api_discoverer import APIDiscoverer, APIEndpoint, APIEndpointGroup
from src.crawler.topology_builder import TopologyBuilder, TopologyGraph


class TestWebCrawler:
    """Test suite for WebCrawler."""

    def test_init_default_config(self):
        """Test initialization with default config."""
        crawler = WebCrawler()
        assert crawler._config.max_depth == 3
        assert crawler._config.concurrent_crawlers == 2
        assert crawler._config.rate_limit_rps == 5.0

    def test_init_custom_config(self):
        """Test initialization with custom config."""
        config = CrawlConfig(max_depth=5, concurrent_crawlers=4)
        crawler = WebCrawler(config)
        assert crawler._config.max_depth == 5
        assert crawler._config.concurrent_crawlers == 4

    @pytest.mark.asyncio
    async def test_static_crawl(self):
        """Test static crawling fallback."""
        config = CrawlConfig(headless=True)
        crawler = WebCrawler(config)

        with patch('src.crawler.web_crawler.requests') as mock_requests:
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.text = "<html><body><a href='/test'>link</a></body></html>"
            mock_response.headers = {"content-type": "text/html"}
            mock_requests.get.return_value = mock_response

            results = await crawler.crawl("http://test.local", max_pages=5)
            assert isinstance(results, dict)

    def test_find_api_endpoints(self):
        """Test API endpoint extraction from HTML."""
        config = CrawlConfig()
        crawler = WebCrawler(config)

        html = '''
        <html>
        <script>fetch("/api/users")</script>
        <script>axios.get("/api/v1/products")</script>
        </html>
        '''
        endpoints = crawler._find_api_endpoints(html, "http://test.local", [])
        assert len(endpoints) > 0
        assert any("/api/users" in e for e in endpoints)


class TestAPIDiscoverer:
    """Test suite for APIDiscoverer."""

    def test_discover_all(self):
        """Test full API discovery."""
        discoverer = APIDiscoverer()
        html = '<html><body><form action="/api/login" method="POST"></form></body></html>'
        group = discoverer.discover_all("http://test.local", html_content=html, scripts=[])
        assert isinstance(group, APIEndpointGroup)
        assert group.base_url == "http://test.local"

    def test_common_api_paths(self):
        """Test that common API paths are generated."""
        discoverer = APIDiscoverer()
        assert len(discoverer.COMMON_API_PATHS) > 0
        assert "/api" in discoverer.COMMON_API_PATHS
        assert "/graphql" in discoverer.COMMON_API_PATHS

    def test_summarize_empty(self):
        """Test summary for untargeted URL."""
        discoverer = APIDiscoverer()
        summary = discoverer.summarize("http://unknown.local")
        assert summary["endpoint_count"] == 0


class TestTopologyBuilder:
    """Test suite for TopologyBuilder."""

    def test_add_host(self):
        """Test adding a host."""
        builder = TopologyBuilder()
        host = builder.add_host("192.168.1.10", hostname="web-server")
        assert host.address == "192.168.1.10"
        assert host.hostname == "web-server"
        assert "192.168.1.10" in builder._graph.hosts

    def test_add_service(self):
        """Test adding a service."""
        builder = TopologyBuilder()
        builder.add_host("192.168.1.10")
        service = builder.add_service("auth-service", "192.168.1.10", 3000)
        assert service.name == "auth-service"
        assert service.port == 3000

    def test_add_endpoint(self):
        """Test adding an endpoint."""
        builder = TopologyBuilder()
        ep = builder.add_endpoint("http://localhost:3000/api/login", method="POST")
        assert ep.url == "http://localhost:3000/api/login"
        assert ep.method == "POST"

    def test_add_dependency(self):
        """Test adding dependencies."""
        builder = TopologyBuilder()
        builder.add_dependency("service-a", "service-b", "network")
        assert ("service-a", "service-b", "network") in builder._graph.dependencies

    def test_build(self):
        """Test building the complete topology."""
        builder = TopologyBuilder()
        builder.add_host("192.168.1.10")
        builder.add_service("svc-a", "192.168.1.10", 8080)
        builder.add_service("svc-b", "192.168.1.10", 8081)
        builder.add_dependency("svc-a", "svc-b")

        graph = builder.build()
        assert isinstance(graph, TopologyGraph)
        assert graph.host_count == 1
        assert graph.service_count >= 2

    def test_to_dict(self):
        """Test topology serialization."""
        builder = TopologyBuilder()
        builder.add_host("10.0.0.1")
        builder.add_service("test", "10.0.0.1", 80)
        graph = builder.build()

        data = graph.to_dict()
        assert "host_count" in data
        assert "services" in data
        assert "dependencies" in data
