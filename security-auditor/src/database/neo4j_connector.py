"""Neo4j database connector for graph-based topology and vulnerability storage.

Provides connection pooling, session management, and high-level CRUD
operations for all graph entities in the security audit system.
"""

from typing import Any, Dict, List, Optional, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from neo4j import GraphDatabase, Driver, Session, Query, Record
from neo4j.exceptions import ServiceUnavailable, AuthError, ClientError

from ..utils.logger import Logger

logger = Logger.get_logger("database")


class Neo4jConnectionError(Exception):
    """Raised when Neo4j connection fails."""

    pass


@dataclass
class Neo4jConfig:
    """Configuration for Neo4j connection."""

    uri: str = "bolt://localhost:7687"
    user: str = "neo4j"
    password: str = "changeme"
    database: str = "neo4j"
    max_connection_pool_size: int = 50
    connection_timeout: int = 30
    encryption: bool = False


class Neo4jConnector:
    """Manages Neo4j connection lifecycle and provides query execution.

    Usage:
        config = Neo4jConfig(uri="bolt://localhost:7687", user="neo4j", password="s3cret")
        with Neo4jConnector(config) as db:
            results = db.run_query("MATCH (n) RETURN n LIMIT 5")
    """

    def __init__(self, config: Neo4jConfig) -> None:
        self._config = config
        self._driver: Optional[Driver] = None

    def connect(self) -> None:
        """Establish connection to Neo4j with configured parameters."""
        if self._driver is not None:
            return
        try:
            self._driver = GraphDatabase.driver(
                self._config.uri,
                auth=(self._config.user, self._config.password),
                max_connection_pool_size=self._config.max_connection_pool_size,
                connection_timeout=self._config.connection_timeout,
                encrypted=self._config.encryption,
            )
            # Verify connectivity
            self._driver.verify_connectivity()
            logger.info(
                "Connected to Neo4j",
                extra={"component": "neo4j", "uri": self._config.uri},
            )
        except (ServiceUnavailable, AuthError) as e:
            raise Neo4jConnectionError(f"Failed to connect to Neo4j: {e}") from e

    def disconnect(self) -> None:
        """Close the Neo4j connection pool."""
        if self._driver is not None:
            self._driver.close()
            self._driver = None
            logger.info("Disconnected from Neo4j", extra={"component": "neo4j"})

    @property
    def is_connected(self) -> bool:
        """Check if the driver is connected."""
        return self._driver is not None

    @contextmanager
    def session(self) -> Generator[Session, None, None]:
        """Provide a transactional context for Neo4j operations.

        Yields:
            Neo4j session object.
        """
        if self._driver is None:
            self.connect()
        session = self._driver.session(database=self._config.database)  # type: ignore
        try:
            yield session
        finally:
            session.close()

    def run_query(
        self,
        query: str,
        parameters: Optional[Dict[str, Any]] = None,
    ) -> List[Record]:
        """Execute a Cypher query and return results.

        Args:
            query: Cypher query string.
            parameters: Optional query parameters.

        Returns:
            List of Neo4j Record objects.
        """
        with self.session() as session:
            result = session.run(query, parameters or {})
            records = list(result)
            logger.debug(
                "Query executed",
                extra={
                    "component": "neo4j",
                    "query_preview": query[:100],
                    "record_count": len(records),
                },
            )
            return records

    def run_transaction(
        self,
        queries: List[tuple[str, Optional[Dict[str, Any]]]],
    ) -> List[List[Record]]:
        """Execute multiple queries in a single transaction.

        Args:
            queries: List of (query, parameters) tuples.

        Returns:
            List of result record lists, one per query.
        """
        with self.session() as session:
            results = []
            with session.begin_transaction() as tx:
                for query, params in queries:
                    result = tx.run(query, params or {})
                    results.append(list(result))
                tx.commit()
            return results

    def create_constraints(self) -> None:
        """Create graph constraints for data integrity.

        Should be called once during initial setup.
        """
        constraints = [
            "CREATE CONSTRAINT service_name IF NOT EXISTS FOR (s:Service) REQUIRE s.name IS UNIQUE",
            "CREATE CONSTRAINT endpoint_url IF NOT EXISTS FOR (e:Endpoint) REQUIRE e.url IS UNIQUE",
            "CREATE CONSTRAINT vulnerability_id IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.id IS UNIQUE",
            "CREATE CONSTRAINT host_address IF NOT EXISTS FOR (h:Host) REQUIRE h.address IS UNIQUE",
        ]
        for cypher in constraints:
            try:
                self.run_query(cypher)
            except ClientError as e:
                logger.warning(
                    f"Constraint creation warning: {e}",
                    extra={"component": "neo4j", "query": cypher[:80]},
                )
        logger.info("Database constraints initialized", extra={"component": "neo4j"})

    def create_indexes(self) -> None:
        """Create indexes on frequently queried properties."""
        indexes = [
            "CREATE INDEX service_port IF NOT EXISTS FOR (s:Service) ON (s.port)",
            "CREATE INDEX endpoint_method IF NOT EXISTS FOR (e:Endpoint) ON (e.method)",
            "CREATE INDEX vulnerability_severity IF NOT EXISTS FOR (v:Vulnerability) ON (v.severity)",
            "CREATE INDEX finding_status IF NOT EXISTS FOR (f:Finding) ON (f.status)",
        ]
        for cypher in indexes:
            try:
                self.run_query(cypher)
            except ClientError as e:
                logger.warning(
                    f"Index creation warning: {e}",
                    extra={"component": "neo4j", "query": cypher[:80]},
                )
        logger.info("Database indexes initialized", extra={"component": "neo4j"})

    def clear_database(self) -> None:
        """Remove all nodes and relationships from the database.

        Use with extreme caution — primarily for testing.
        """
        self.run_query("MATCH (n) DETACH DELETE n")
        logger.warning("Database cleared", extra={"component": "neo4j"})

    def __enter__(self) -> "Neo4jConnector":
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.disconnect()
