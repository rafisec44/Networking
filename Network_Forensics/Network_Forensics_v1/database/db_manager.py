
import sqlite3
from pathlib import Path
from datetime import datetime


class DatabaseManager:
    """Manage the local SQLite investigation database."""

    def __init__(self, database_path=None):

        self.project_root = Path(__file__).resolve().parent.parent

        if database_path is None:
            database_path = (
                self.project_root
                / "database"
                / "investigation.db"
            )

        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.create_tables()

    def connect(self):
        """Create a database connection."""

        connection = sqlite3.connect(
            str(self.database_path),
            timeout=30
        )

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")

        return connection

    def create_tables(self):
        """Create all required database tables."""

        with self.connect() as connection:

            connection.execute("PRAGMA journal_mode = WAL")

            # Capture sessions
            connection.execute("""
                CREATE TABLE IF NOT EXISTS captures (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_name TEXT,
                    interface TEXT,
                    start_time TEXT,
                    end_time TEXT,
                    duration REAL DEFAULT 0,
                    pcap_path TEXT,
                    file_size INTEGER DEFAULT 0,
                    packet_count INTEGER DEFAULT 0,
                    status TEXT DEFAULT 'created'
                )
            """)

            # Individual packet metadata
            connection.execute("""
                CREATE TABLE IF NOT EXISTS packets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    capture_id INTEGER NOT NULL,
                    packet_index INTEGER NOT NULL,
                    timestamp REAL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT,
                    app_protocol TEXT,
                    length INTEGER DEFAULT 0,
                    flags TEXT,
                    ttl INTEGER,
                    pcap_path TEXT,
                    payload_preview TEXT,

                    FOREIGN KEY (capture_id)
                    REFERENCES captures(id)
                    ON DELETE CASCADE,

                    UNIQUE(capture_id, packet_index)
                )
            """)

            # Network communication flows
            connection.execute("""
                CREATE TABLE IF NOT EXISTS flows (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    capture_id INTEGER NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT,
                    first_seen REAL,
                    last_seen REAL,
                    packet_count INTEGER DEFAULT 0,
                    total_bytes INTEGER DEFAULT 0,

                    FOREIGN KEY (capture_id)
                    REFERENCES captures(id)
                    ON DELETE CASCADE
                )
            """)

            # DNS records
            connection.execute("""
                CREATE TABLE IF NOT EXISTS dns_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    capture_id INTEGER NOT NULL,
                    packet_index INTEGER,
                    timestamp REAL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    query_name TEXT,
                    query_type TEXT,
                    response TEXT,

                    FOREIGN KEY (capture_id)
                    REFERENCES captures(id)
                    ON DELETE CASCADE
                )
            """)

            # Indexes for faster investigation
            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_packets_capture
                ON packets(capture_id)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_packets_src_ip
                ON packets(src_ip)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_packets_dst_ip
                ON packets(dst_ip)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_packets_src_port
                ON packets(src_port)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_packets_dst_port
                ON packets(dst_port)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_packets_protocol
                ON packets(protocol)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_flows_capture
                ON flows(capture_id)
            """)

    # --------------------------------------------------
    # CAPTURE SESSION METHODS
    # --------------------------------------------------

    def create_capture(
        self,
        session_name,
        interface,
        pcap_path,
        start_time=None
    ):
        """Create a new capture session."""

        if start_time is None:
            start_time = datetime.now().isoformat(
                timespec="seconds"
            )

        with self.connect() as connection:

            cursor = connection.execute("""
                INSERT INTO captures (
                    session_name,
                    interface,
                    start_time,
                    pcap_path,
                    status
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                session_name,
                interface,
                start_time,
                str(pcap_path),
                "running"
            ))

            return cursor.lastrowid

    def finish_capture(
        self,
        capture_id,
        packet_count,
        duration,
        status="completed"
    ):
        """Update a capture session after it finishes."""

        end_time = datetime.now().isoformat(
            timespec="seconds"
        )

        with self.connect() as connection:

            connection.execute("""
                UPDATE captures
                SET
                    end_time = ?,
                    duration = ?,
                    packet_count = ?,
                    status = ?,
                    file_size = ?
                WHERE id = ?
            """, (
                end_time,
                duration,
                packet_count,
                status,
                self._get_file_size(capture_id),
                capture_id
            ))

    def _get_file_size(self, capture_id):
        """Get the PCAP file size for a capture."""

        capture = self.get_capture(capture_id)

        if not capture:
            return 0

        pcap_path = capture["pcap_path"]

        if pcap_path and Path(pcap_path).is_file():
            return Path(pcap_path).stat().st_size

        return 0

    def get_captures(self):
        """Return all capture sessions."""

        with self.connect() as connection:

            rows = connection.execute("""
                SELECT *
                FROM captures
                ORDER BY id DESC
            """).fetchall()

            return [dict(row) for row in rows]

    def get_capture(self, capture_id):
        """Return one capture session."""

        with self.connect() as connection:

            row = connection.execute("""
                SELECT *
                FROM captures
                WHERE id = ?
            """, (capture_id,)).fetchone()

            return dict(row) if row else None

    # --------------------------------------------------
    # PACKET METHODS
    # --------------------------------------------------

    def insert_packets(self, packets):
        """Insert a batch of packet metadata."""

        if not packets:
            return 0

        values = []

        for packet in packets:

            values.append((
                packet.get("capture_id"),
                packet.get("packet_index"),
                packet.get("timestamp"),
                packet.get("src_ip"),
                packet.get("dst_ip"),
                packet.get("src_port"),
                packet.get("dst_port"),
                packet.get("protocol"),
                packet.get("app_protocol"),
                packet.get("length", 0),
                packet.get("flags"),
                packet.get("ttl"),
                packet.get("pcap_path"),
                packet.get("payload_preview")
            ))

        with self.connect() as connection:

            connection.executemany("""
                INSERT OR IGNORE INTO packets (
                    capture_id,
                    packet_index,
                    timestamp,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol,
                    app_protocol,
                    length,
                    flags,
                    ttl,
                    pcap_path,
                    payload_preview
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, values)

        return len(values)

    def get_packets(
        self,
        capture_id,
        limit=None,
        offset=0
    ):
        """Retrieve packet records."""

        query = """
            SELECT *
            FROM packets
            WHERE capture_id = ?
            ORDER BY packet_index
        """

        parameters = [capture_id]

        if limit is not None:
            query += " LIMIT ? OFFSET ?"
            parameters.extend([limit, offset])

        with self.connect() as connection:

            rows = connection.execute(
                query,
                parameters
            ).fetchall()

            return [dict(row) for row in rows]

    def get_packet_count(self, capture_id):
        """Return the total number of packets."""

        with self.connect() as connection:

            row = connection.execute("""
                SELECT COUNT(*) AS total
                FROM packets
                WHERE capture_id = ?
            """, (capture_id,)).fetchone()

            return row["total"]

    def get_packet(self, capture_id, packet_index):
        """Retrieve a specific packet."""

        with self.connect() as connection:

            row = connection.execute("""
                SELECT *
                FROM packets
                WHERE capture_id = ?
                AND packet_index = ?
            """, (
                capture_id,
                packet_index
            )).fetchone()

            return dict(row) if row else None

    # --------------------------------------------------
    # FLOW METHODS
    # --------------------------------------------------

    def insert_flows(self, flows):
        """Insert analyzed network flows."""

        if not flows:
            return 0

        values = []

        for flow in flows:

            values.append((
                flow.get("capture_id"),
                flow.get("src_ip"),
                flow.get("dst_ip"),
                flow.get("src_port"),
                flow.get("dst_port"),
                flow.get("protocol"),
                flow.get("first_seen"),
                flow.get("last_seen"),
                flow.get("packet_count", 0),
                flow.get("total_bytes", 0)
            ))

        with self.connect() as connection:

            connection.executemany("""
                INSERT INTO flows (
                    capture_id,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol,
                    first_seen,
                    last_seen,
                    packet_count,
                    total_bytes
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, values)

        return len(values)

    def get_flows(self, capture_id):
        """Return all flows for a capture."""

        with self.connect() as connection:

            rows = connection.execute("""
                SELECT *
                FROM flows
                WHERE capture_id = ?
                ORDER BY packet_count DESC
            """, (capture_id,)).fetchall()

            return [dict(row) for row in rows]

    # --------------------------------------------------
    # DNS METHODS
    # --------------------------------------------------

    def insert_dns_records(self, records):
        """Insert DNS investigation records."""

        if not records:
            return 0

        values = []

        for record in records:

            values.append((
                record.get("capture_id"),
                record.get("packet_index"),
                record.get("timestamp"),
                record.get("src_ip"),
                record.get("dst_ip"),
                record.get("query_name"),
                record.get("query_type"),
                record.get("response")
            ))

        with self.connect() as connection:

            connection.executemany("""
                INSERT INTO dns_records (
                    capture_id,
                    packet_index,
                    timestamp,
                    src_ip,
                    dst_ip,
                    query_name,
                    query_type,
                    response
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, values)

        return len(values)

    def get_dns_records(self, capture_id):
        """Retrieve DNS records."""

        with self.connect() as connection:

            rows = connection.execute("""
                SELECT *
                FROM dns_records
                WHERE capture_id = ?
                ORDER BY timestamp
            """, (capture_id,)).fetchall()

            return [dict(row) for row in rows]
