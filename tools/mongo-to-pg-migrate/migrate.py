#!/usr/bin/env python3
"""
MeshHarbor Offline MongoDB-Dump (.bson) -> PostgreSQL 17 ETL & SHA-256 Verification Tool.

Zero third-party Python dependencies (pure Python 3.10+ standard library + `psql`).
Works identically on local development hosts and production Linux servers (e.g. isvoro-hk).

Core invariants:
  1. Preserves and strictly validates 24-hex ObjectId strings in all ObjectId columns so
     0 enrolled devices need re-enrollment and malformed IDs fail closed before commit.
  2. Preserves `users.email_identity` (lowercased/trimmed email), `password_hash`,
     `is_verified`, `is_mfa_enabled`, `account_approval`, and exact `security_rev`
     nullability (`NULL` when absent — matching `0001_initial.sql` invariant #3 so
     `SECURITY_REV_BUMP_EXPR` initializes NULL -> 1 rather than freezing on <= 0).
  3. Maps all 92 tables in `crates/db/migrations/0001_initial.sql` plus the 2
     auxiliary fleet meta tables (`device_invite_feature_meta`, `device_service_epochs`)
     with exact hybrid relational + JSONB shapes matching every Rust DAO.
  4. Prunes expired high-volume telemetry rows (`agent_logs`, `stats_*`, `peer_relay_audit`)
     beyond a pinned `--cutoff-utc` (persisted in `--manifest` / `--json-report`) while
     NEVER pruning any control-plane, identity, device, overlay, share, invite, VPN, or
     tombstone row.
  5. Streams ALL tables + derived child reconciliations inside ONE atomic PostgreSQL
     transaction (`BEGIN ... COMMIT`) in an explicit validated `--schema` (`SET search_path`),
     verifying `current_database()` and `current_schema()` before any write or read.
  6. Built-in `--verify` hard cutover gate checking 0 PK-set diff, 0 duplicate source PKs,
     and exact canonical full-column SHA-256 checksums across ALL migrated, derived, and
     retained telemetry tables (auto-derived from `0001_initial.sql`).
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime
import hashlib
import json
import math
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple


# ---------------------------------------------------------------------------
# Typed BSON Wrapper Classes + Pure-Python BSON Decoder & Encoder
# ---------------------------------------------------------------------------

_UTC = datetime.timezone.utc
_UNPACK_I32 = struct.Struct("<i").unpack_from
_UNPACK_I64 = struct.Struct("<q").unpack_from
_UNPACK_F64 = struct.Struct("<d").unpack_from
_UNPACK_TS = struct.Struct("<II").unpack_from
_SCHEMA_IDENT_RE = re.compile(r"^[a-z0-9_]{1,63}$")
_OBJECTID_HEX_RE = re.compile(r"^[0-9a-fA-F]{24}$")


def validate_schema_ident(schema: str) -> str:
    """Strictly validate a PostgreSQL schema identifier against `^[a-z0-9_]{1,63}$`."""
    if not _SCHEMA_IDENT_RE.match(schema):
        raise ValueError(
            f"Invalid PostgreSQL schema identifier {schema!r}: must match ^[a-z0-9_]{{1,63}}$"
        )
    return schema


@dataclasses.dataclass
class CoercionTracker:
    """Tracks every lossy value coercion performed during BSON -> PostgreSQL conversion."""

    by_kind: Dict[str, int] = dataclasses.field(default_factory=dict)
    by_table: Dict[str, Dict[str, int]] = dataclasses.field(default_factory=dict)

    def record(self, kind: str, table_name: Optional[str] = None, count: int = 1) -> None:
        if count <= 0:
            return
        self.by_kind[kind] = self.by_kind.get(kind, 0) + count
        if table_name:
            tbl = self.by_table.setdefault(table_name, {})
            tbl[kind] = tbl.get(kind, 0) + count

    @property
    def total(self) -> int:
        return sum(self.by_kind.values())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total": self.total,
            "by_kind": dict(sorted(self.by_kind.items())),
            "by_table": {t: dict(sorted(m.items())) for t, m in sorted(self.by_table.items())},
        }


@dataclasses.dataclass(frozen=True)
class BsonObjectId:
    hex_str: str  # 24 lowercase hex chars

    def __str__(self) -> str:
        return self.hex_str


@dataclasses.dataclass(frozen=True)
class BsonDateTime:
    epoch_ms: int  # signed 64-bit UTC milliseconds since Unix epoch

    def to_iso_utc(self) -> str:
        # Format exact millisecond UTC timestamp matching chrono DateTime<Utc>
        secs, ms = divmod(self.epoch_ms, 1000)
        dt = datetime.datetime.fromtimestamp(secs, tz=_UTC)
        return f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{ms:03d}Z"

    def to_pg_timestamptz(self) -> str:
        secs, ms = divmod(self.epoch_ms, 1000)
        dt = datetime.datetime.fromtimestamp(secs, tz=_UTC)
        return f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{ms:03d}+00:00"


@dataclasses.dataclass(frozen=True)
class BsonBinary:
    subtype: int
    data: bytes

    def to_pg_bytea_hex(self) -> str:
        return "\\x" + self.data.hex()


@dataclasses.dataclass(frozen=True)
class BsonTimestamp:
    increment: int
    seconds: int


@dataclasses.dataclass(frozen=True)
class BsonRegex:
    pattern: str
    options: str


@dataclasses.dataclass(frozen=True)
class BsonDecimal128:
    raw: bytes


def _strip_nul(
    s: str,
    tracker: Optional[CoercionTracker] = None,
    table_name: Optional[str] = None,
) -> str:
    if "\x00" in s:
        if tracker is not None:
            tracker.record("nul_stripped", table_name, s.count("\x00"))
        return s.replace("\x00", "")
    return s


def _decode_bson_value(b: bytes, etype: int, p: int, end: int) -> Tuple[Any, int]:
    if etype == 0x02 or etype == 0x0D or etype == 0x0E:  # UTF-8 string, JS, Symbol
        slen = _UNPACK_I32(b, p)[0]
        p += 4
        return b[p : p + slen - 1].decode("utf-8", errors="replace"), p + slen
    if etype == 0x03:  # Embedded document
        return decode_bson_document(b, p)
    if etype == 0x04:  # Array
        return _decode_bson_array(b, p)
    if etype == 0x07:  # ObjectId
        return BsonObjectId(b[p : p + 12].hex()), p + 12
    if etype == 0x09:  # UTC datetime
        return BsonDateTime(_UNPACK_I64(b, p)[0]), p + 8
    if etype == 0x08:  # Boolean
        return bool(b[p]), p + 1
    if etype == 0x10:  # Int32
        return _UNPACK_I32(b, p)[0], p + 4
    if etype == 0x12:  # Int64
        return _UNPACK_I64(b, p)[0], p + 8
    if etype == 0x01:  # Double
        return _UNPACK_F64(b, p)[0], p + 8
    if etype == 0x0A or etype == 0x06 or etype == 0x7F or etype == 0xFF:
        return None, p
    if etype == 0x05:  # Binary
        blen = _UNPACK_I32(b, p)[0]
        subtype = b[p + 4]
        p += 5
        return BsonBinary(subtype=subtype, data=b[p : p + blen]), p + blen
    if etype == 0x0B:  # Regex
        p1 = b.find(0, p, end)
        pat = b[p:p1].decode("utf-8", errors="replace")
        p2 = b.find(0, p1 + 1, end)
        opts = b[p1 + 1 : p2].decode("utf-8", errors="replace")
        return BsonRegex(pat, opts), p2 + 1
    if etype == 0x11:  # Timestamp
        inc, secs = _UNPACK_TS(b, p)
        return BsonTimestamp(inc, secs), p + 8
    if etype == 0x0C:  # DBPointer
        slen = _UNPACK_I32(b, p)[0]
        p += 4
        ns = b[p : p + slen - 1].decode("utf-8", errors="replace")
        p += slen
        oid = BsonObjectId(b[p : p + 12].hex())
        return {"$ref": ns, "$id": oid}, p + 12
    if etype == 0x0F:  # JS with scope
        total = _UNPACK_I32(b, p)[0]
        code_len = _UNPACK_I32(b, p + 4)[0]
        code = b[p + 8 : p + 8 + code_len - 1].decode("utf-8", errors="replace")
        return code, p + total
    if etype == 0x13:  # Decimal128
        return BsonDecimal128(b[p : p + 16]), p + 16
    raise ValueError(f"Unsupported BSON element type 0x{etype:02x}")


def _decode_bson_array(b: bytes, pos: int) -> Tuple[List[Any], int]:
    doc_len = _UNPACK_I32(b, pos)[0]
    end = pos + doc_len - 1
    p = pos + 4
    arr: List[Any] = []
    append = arr.append
    find = b.find
    while p < end:
        etype = b[p]
        if etype == 0:
            break
        p = find(0, p + 1, end) + 1
        val, p = _decode_bson_value(b, etype, p, end)
        append(val)
    return arr, pos + doc_len


def decode_bson_document(buf: memoryview | bytes, pos: int = 0) -> Tuple[Dict[str, Any], int]:
    """Decode one BSON document starting at `pos`; return `(dict, next_pos)`."""
    b = buf if isinstance(buf, bytes) else bytes(buf)
    doc_len = _UNPACK_I32(b, pos)[0]
    if doc_len < 5 or pos + doc_len > len(b):
        raise ValueError(f"Invalid BSON document length {doc_len} at offset {pos}")
    end = pos + doc_len - 1
    if b[end] != 0:
        raise ValueError(f"Missing BSON NUL terminator at offset {end}")
    p = pos + 4
    out: Dict[str, Any] = {}
    find = b.find
    while p < end:
        etype = b[p]
        if etype == 0:
            break
        p += 1
        nul = find(0, p, end)
        if nul < 0:
            raise ValueError(f"Unterminated BSON key at offset {p}")
        key = b[p:nul].decode("utf-8", errors="replace")
        p = nul + 1
        val, p = _decode_bson_value(b, etype, p, end)
        out[key] = val
    return out, pos + doc_len


def _fast_extract_top_level_dt_ms(raw_doc: bytes, field_bytes: bytes) -> Optional[int]:
    """
    Fast pre-filter scanner for large telemetry BSON files: scan ONLY top-level
    elements without decoding nested arrays/documents to extract a UTC datetime
    field (`created_at`, `ts`, `at`) in milliseconds. Returns `None` if absent.
    """
    end = len(raw_doc) - 1
    p = 4
    flen = len(field_bytes)
    while p < end:
        t = raw_doc[p]
        if t == 0:
            break
        p += 1
        nul = raw_doc.find(0, p, end)
        if nul < 0:
            break
        is_match = (nul - p == flen) and (raw_doc[p:nul] == field_bytes)
        p = nul + 1
        if t == 0x09:  # UTC datetime
            if is_match:
                return struct.unpack_from("<q", raw_doc, p)[0]
            p += 8
        elif t == 0x01 or t in (0x11, 0x12):
            p += 8
        elif t in (0x02, 0x0D, 0x0E):
            slen = struct.unpack_from("<i", raw_doc, p)[0]
            p += 4 + slen
        elif t in (0x03, 0x04, 0x0F):
            sub_len = struct.unpack_from("<i", raw_doc, p)[0]
            p += sub_len
        elif t == 0x05:
            blen = struct.unpack_from("<i", raw_doc, p)[0]
            p += 5 + blen
        elif t in (0x06, 0x0A, 0x7F, 0xFF):
            pass
        elif t == 0x07:
            p += 12
        elif t == 0x08:
            p += 1
        elif t == 0x0B:
            p1 = raw_doc.find(0, p, end)
            p = raw_doc.find(0, p1 + 1, end) + 1
        elif t == 0x0C:
            slen = struct.unpack_from("<i", raw_doc, p)[0]
            p += 4 + slen + 12
        elif t == 0x10:
            p += 4
        elif t == 0x13:
            p += 16
        else:
            return None
    return None


def iter_bson_file(
    path: Path,
    min_dt_field: Optional[str] = None,
    min_dt_ms: Optional[int] = None,
    stats_out: Optional[Dict[str, int]] = None,
) -> Iterator[Dict[str, Any]]:
    """
    Stream BSON documents from a `mongodump` `.bson` file.
    If `min_dt_field` and `min_dt_ms` are provided, skips expired rows using a
    zero-allocation top-level BSON scan before full decoding!
    """
    if not path.exists() or path.stat().st_size == 0:
        if stats_out is not None:
            stats_out["total"] = 0
            stats_out["pruned"] = 0
        return
    field_bytes = min_dt_field.encode("utf-8") if (min_dt_field and min_dt_ms is not None) else None
    total = 0
    pruned = 0
    with open(path, "rb", buffering=1024 * 1024) as f:
        while True:
            hdr = f.read(4)
            if not hdr:
                break
            if len(hdr) < 4:
                raise ValueError(f"Truncated BSON header in {path}")
            doc_len = struct.unpack("<i", hdr)[0]
            if doc_len < 5:
                raise ValueError(f"Invalid BSON doc_len={doc_len} in {path}")
            body = f.read(doc_len - 4)
            if len(body) != doc_len - 4:
                raise ValueError(f"Truncated BSON document body in {path}")
            raw = hdr + body
            total += 1
            if field_bytes is not None and min_dt_ms is not None:
                dt_ms = _fast_extract_top_level_dt_ms(raw, field_bytes)
                if dt_ms is not None and dt_ms < min_dt_ms:
                    pruned += 1
                    continue
            doc, _ = decode_bson_document(raw, 0)
            yield doc
    if stats_out is not None:
        stats_out["total"] = total
        stats_out["pruned"] = pruned


def _encode_bson_element(key: str, val: Any, out: bytearray) -> None:
    kb = key.encode("utf-8") + b"\x00"
    if val is None:
        out.append(0x0A)
        out.extend(kb)
    elif isinstance(val, bool):
        out.append(0x08)
        out.extend(kb)
        out.append(1 if val else 0)
    elif isinstance(val, BsonObjectId):
        out.append(0x07)
        out.extend(kb)
        out.extend(bytes.fromhex(val.hex_str))
    elif isinstance(val, BsonDateTime):
        out.append(0x09)
        out.extend(kb)
        out.extend(struct.pack("<q", val.epoch_ms))
    elif isinstance(val, BsonBinary):
        out.append(0x05)
        out.extend(kb)
        out.extend(struct.pack("<iB", len(val.data), val.subtype))
        out.extend(val.data)
    elif isinstance(val, BsonTimestamp):
        out.append(0x11)
        out.extend(kb)
        out.extend(struct.pack("<II", val.increment, val.seconds))
    elif isinstance(val, BsonRegex):
        out.append(0x0B)
        out.extend(kb)
        out.extend(val.pattern.encode("utf-8") + b"\x00" + val.options.encode("utf-8") + b"\x00")
    elif isinstance(val, int):
        if -(1 << 31) <= val < (1 << 31):
            out.append(0x10)
            out.extend(kb)
            out.extend(struct.pack("<i", val))
        else:
            out.append(0x12)
            out.extend(kb)
            out.extend(struct.pack("<q", val))
    elif isinstance(val, float):
        out.append(0x01)
        out.extend(kb)
        out.extend(struct.pack("<d", val))
    elif isinstance(val, str):
        sb = val.encode("utf-8") + b"\x00"
        out.append(0x02)
        out.extend(kb)
        out.extend(struct.pack("<i", len(sb)))
        out.extend(sb)
    elif isinstance(val, dict):
        out.append(0x03)
        out.extend(kb)
        out.extend(encode_bson_document(val))
    elif isinstance(val, (list, tuple)):
        out.append(0x04)
        out.extend(kb)
        out.extend(encode_bson_document({str(i): v for i, v in enumerate(val)}))
    elif isinstance(val, (bytes, bytearray)):
        out.append(0x05)
        out.extend(kb)
        out.extend(struct.pack("<iB", len(val), 0))
        out.extend(val)
    else:
        raise TypeError(f"Unsupported value type for BSON encoding: {type(val).__name__}")


def encode_bson_document(doc: Dict[str, Any]) -> bytes:
    """Pure-Python BSON document encoder (used by offline tests and fixtures)."""
    body = bytearray()
    for k, v in doc.items():
        _encode_bson_element(k, v, body)
    body.append(0)
    return struct.pack("<i", len(body) + 4) + bytes(body)


# ---------------------------------------------------------------------------
# PostgreSQL Schema Parser (Reads exact DDL from crates/db/migrations/0001_initial.sql)
# ---------------------------------------------------------------------------

AUXILIARY_META_DDL = """
CREATE TABLE IF NOT EXISTS device_invite_feature_meta (
    invite_id TEXT PRIMARY KEY,
    features_updated_at TIMESTAMPTZ,
    revocation_closed_revision INTEGER,
    revocation_acked_revision INTEGER,
    revocation_acked_at TIMESTAMPTZ,
    revocation_acked_by_agent TEXT
);

CREATE TABLE IF NOT EXISTS device_service_epochs (
    collection TEXT NOT NULL,
    request_key TEXT NOT NULL,
    epoch TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (collection, request_key)
);
"""


@dataclasses.dataclass(frozen=True)
class ColumnSpec:
    name: str
    pg_type: str  # TEXT, BIGINT, INTEGER, SMALLINT, BOOLEAN, DOUBLE PRECISION, TIMESTAMPTZ, JSONB, BYTEA, TEXT[], INTEGER[], BIGINT[]
    not_null: bool
    default_expr: Optional[str]


@dataclasses.dataclass(frozen=True)
class TableSpec:
    name: str
    columns: Tuple[ColumnSpec, ...]
    pk_columns: Tuple[str, ...]

    def column_map(self) -> Dict[str, ColumnSpec]:
        return {c.name: c for c in self.columns}


def parse_schema_sql(sql_text: str) -> Dict[str, TableSpec]:
    """Parse all `CREATE TABLE IF NOT EXISTS` definitions from SQL DDL."""
    full_sql = sql_text + "\n" + AUXILIARY_META_DDL
    pattern = re.compile(
        r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+(\w+)\s*\((.*?)\)(?:\s*WITH\s*\([^)]*\))?\s*;",
        re.S | re.I,
    )
    col_type_re = re.compile(
        r"^(DOUBLE\s+PRECISION|TEXT\[\]|INTEGER\[\]|BIGINT\[\]|TIMESTAMPTZ|JSONB|BIGINT|INTEGER|SMALLINT|BOOLEAN|TEXT|BYTEA)(?=\s|,|$)",
        re.I,
    )
    tables: Dict[str, TableSpec] = {}
    for m in pattern.finditer(full_sql):
        tname = m.group(1)
        body = m.group(2)
        cols: List[ColumnSpec] = []
        pk_cols: List[str] = []
        for raw_line in body.splitlines():
            # Strip SQL line comments
            line = raw_line.split("--", 1)[0].strip().rstrip(",")
            if not line:
                continue
            upper = line.upper()
            if upper.startswith("PRIMARY KEY"):
                pm = re.search(r"PRIMARY\s+KEY\s*\(([^)]+)\)", line, re.I)
                if pm:
                    pk_cols = [c.strip() for c in pm.group(1).split(",")]
                continue
            if upper.startswith(("CONSTRAINT", "UNIQUE", "CHECK", "FOREIGN")):
                continue
            parts = line.split(None, 1)
            if len(parts) < 2:
                continue
            cname, rest = parts[0], parts[1]
            tm = col_type_re.match(rest)
            if not tm:
                raise ValueError(f"Unable to parse SQL column type in {tname}.{cname}: {line!r}")
            pg_type = re.sub(r"\s+", " ", tm.group(1).upper())
            not_null = ("NOT NULL" in rest.upper()) or ("PRIMARY KEY" in rest.upper())
            if "PRIMARY KEY" in rest.upper():
                pk_cols = [cname]
            dm = re.search(r"\bDEFAULT\s+(.+?)(?:\s+CHECK\b|\s+REFERENCES\b|$)", rest, re.I)
            default_expr = dm.group(1).strip() if dm else None
            cols.append(ColumnSpec(name=cname, pg_type=pg_type, not_null=not_null, default_expr=default_expr))
        if not pk_cols:
            pk_cols = ["id"]
        tables[tname] = TableSpec(name=tname, columns=tuple(cols), pk_columns=tuple(pk_cols))
    return tables


# Core identity/device collections that MUST exist and be non-empty unless
# `--allow-empty-core` is explicitly specified (P0-1 fail-closed gate).
REQUIRED_CORE_COLLECTIONS: Tuple[str, ...] = ("users", "tenants", "agents")

# Parent -> derived child table dependency map (P1-1).
# Whenever a parent table is migrated or verified, all derived children are
# automatically included in the closure and reconciled (including truncation
# when 0 child rows are emitted).
DERIVED_CHILD_TABLES: Dict[str, Tuple[str, ...]] = {
    "overlay_nodes": ("overlay_node_retired_keys",),
    "device_invites": ("device_invite_feature_meta", "device_service_epochs"),
}
CHILD_TO_PARENT_TABLE: Dict[str, str] = {
    child: parent
    for parent, children in DERIVED_CHILD_TABLES.items()
    for child in children
}

# Explicit, documented column exclusions from full-column SHA-256 verification.
# Keep empty unless a column is intentionally server-generated outside migration.
VERIFY_EXCLUDED_COLUMNS: Dict[str, Tuple[str, ...]] = {}

# Tables whose `id` PK is intentionally a free-form / deterministic string (NOT a 24-hex ObjectId).
STRING_PK_TABLES: Set[str] = {
    "used_tokens",
    "business_device_roles",
    "business_connection_observations",
    "locks",
    "enroll_token_issued",
    "setup_diagnostics",
    "stats_relay",
    "stats_relay_1h",
    "stats_relay_1d",
    "stats_usage",
    "stats_usage_1h",
    "stats_usage_1d",
    "stats_machine",
    "stats_machine_1h",
    "stats_machine_1d",
    "stats_gpu",
    "stats_gpu_1h",
    "stats_gpu_1d",
    "stats_mesh",
    "stats_meta",
    "ws_sessions",
    "page_views",
    "stats_call",
    "stats_call_1h",
    "stats_call_1d",
    "stats_call_user",
    "stats_call_user_1h",
    "stats_call_user_1d",
    "device_service_epochs",
}

# Columns ending in `_id` that store free-form string identifiers (NOT 24-hex ObjectIds).
NON_OBJECTID_ID_COLUMNS: Set[str] = {
    "machine_id",
    "connection_id",
    "access_connection_id",
    "access_applied_connection_id",
    "netmap_delivered_connection_id",
    "request_id",
    "pinned_zone_id",
    "last_clean_zone_id",
    "template_id",
    "boot_id",
    "grant_id",
    "tunnel_session_id",
}

# Table-specific string `*_id` columns that are NOT 24-hex ObjectIds.
NON_OBJECTID_TABLE_COLUMNS: Set[Tuple[str, str]] = {
    ("agent_logs", "session_id"),  # "rc:..." correlation string
}

# Known retired / legacy Mongo collections present in production dumps that
# were retired prior to MeshHarbor 7 PG 17 schema and intentionally have no PG table.
RETIRED_MONGO_COLLECTIONS: Set[str] = {
    "billing_events",
    "custom_emojis",
    "files",
    "growth_alerts",
    "growth_content",
    "growth_daily",
    "growth_digests",
    "growth_exclusions",
    "growth_keys",
    "growth_org_daily",
    "growth_post_snapshots",
    "growth_posts",
    "growth_pulls",
    "growth_quality_daily",
    "growth_weekly",
    "messages",
    "newsletter_issues",
    "newsletter_sends",
    "reactions",
    "recordings",
    "room_members",
    "rooms",
    "stripe_events",
    "subscribers",
}

# Tables eligible for retention cutoff pruning (high-volume telemetry ONLY).
# NEVER add control-plane, identity, device, overlay, share, invite, VPN, or tombstone tables here!
TELEMETRY_RETENTION_GROUPS: Dict[str, Tuple[str, str]] = {
    # table_name -> (group_name, bson_datetime_field)
    "agent_logs": ("logs", "created_at"),
    "stats_gpu": ("stats", "ts"),
    "stats_machine": ("stats", "ts"),
    "stats_mesh": ("stats", "ts"),
    "stats_relay": ("stats", "ts"),
    "stats_usage": ("stats", "ts"),
    "stats_call": ("stats", "ts"),
    "stats_call_user": ("stats", "ts"),
    "peer_relay_audit": ("audit", "at"),
}

# Tables whose full document is serialized into `payload` JSONB alongside promoted index columns.
FULL_DOC_PAYLOAD_TABLES: Set[str] = {
    "exec_audit",
    "external_rc_audit",
    "keep_busy_events",
    "recording_activity",
    "transfer_activity",
    "privacy_activity",
    "tunnel_audit",
    "key_rotation_audit",
    "peer_relay_audit",
    "ssh_audit",
    "ssh_activity",
    "managed_forward_audit",
}


def is_objectid_column(table_name: str, col: ColumnSpec) -> bool:
    """Return True if `(table_name, col)` must contain 24-hex ObjectId value(s)."""
    if col.pg_type not in ("TEXT", "TEXT[]"):
        return False
    if (table_name, col.name) in NON_OBJECTID_TABLE_COLUMNS:
        return False
    if col.name == "id":
        return table_name not in STRING_PK_TABLES
    if col.name in NON_OBJECTID_ID_COLUMNS:
        return False
    return col.name.endswith("_id") or col.name.endswith("_ids")


def validate_objectid_str(raw: Any, table_name: str, col_name: str) -> str:
    """Validate and canonicalize a 24-hex ObjectId string; reject malformed values."""
    if isinstance(raw, BsonObjectId):
        s = raw.hex_str
    elif isinstance(raw, str):
        s = raw
    else:
        raise ValueError(
            f"Invalid ObjectId type {type(raw).__name__} ({raw!r}) for {table_name}.{col_name}: expected 24-hex ObjectId"
        )
    if not _OBJECTID_HEX_RE.match(s):
        raise ValueError(
            f"Malformed 24-hex ObjectId {s!r} for {table_name}.{col_name}"
        )
    return s.lower()


def checksum_fields_for_table(spec: TableSpec) -> Tuple[str, ...]:
    """Derive full-column verification fields from `0001_initial.sql`, minus explicit exclusions."""
    excluded = set(VERIFY_EXCLUDED_COLUMNS.get(spec.name, ()))
    return tuple(c.name for c in spec.columns if c.name not in excluded)


def expand_table_closure(
    only_tables: Optional[Set[str]],
    schema: Dict[str, TableSpec],
) -> Optional[Set[str]]:
    """
    Validate `--tables` against `schema` and compute the dependency closure
    including derived child tables whenever a parent is selected (P0-1 & P1-1).
    """
    if only_tables is None:
        return None
    if len(only_tables) == 0:
        raise ValueError("--tables produced an empty table selection")
    unknown = sorted(t for t in only_tables if t not in schema)
    if unknown:
        raise ValueError(f"Unknown table(s) in --tables not present in PostgreSQL schema: {unknown}")
    expanded = set(only_tables)
    for t in list(only_tables):
        for child in DERIVED_CHILD_TABLES.get(t, ()):
            if child in schema:
                expanded.add(child)
    return expanded


# ---------------------------------------------------------------------------
# BSON -> Canonical Python / PostgreSQL Value Normalization
# ---------------------------------------------------------------------------

def bson_to_jsonable(
    val: Any,
    tracker: Optional[CoercionTracker] = None,
    table_name: Optional[str] = None,
) -> Any:
    """Convert any decoded BSON value into JSONB-compatible Python primitives matching Rust serde_json."""
    if val is None:
        return None
    if isinstance(val, BsonObjectId):
        return val.hex_str
    if isinstance(val, BsonDateTime):
        return val.to_iso_utc()
    if isinstance(val, BsonBinary):
        return {"subtype": val.subtype, "base64": base64.b64encode(val.data).decode("ascii")}
    if isinstance(val, BsonTimestamp):
        return {"t": val.seconds, "i": val.increment}
    if isinstance(val, BsonRegex):
        return {
            "$regex": _strip_nul(val.pattern, tracker, table_name),
            "$options": _strip_nul(val.options, tracker, table_name),
        }
    if isinstance(val, BsonDecimal128):
        return val.raw.hex()
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            if tracker is not None:
                tracker.record("nonfinite_float_replaced", table_name)
            return None
        return val
    if isinstance(val, str):
        return _strip_nul(val, tracker, table_name)
    if isinstance(val, dict):
        return {
            _strip_nul(str(k), tracker, table_name): bson_to_jsonable(v, tracker, table_name)
            for k, v in val.items()
        }
    if isinstance(val, (list, tuple)):
        return [bson_to_jsonable(v, tracker, table_name) for v in val]
    return _strip_nul(str(val), tracker, table_name)


def parse_default_value(col: ColumnSpec, ref_now_ms: int) -> Any:
    """Evaluate a DDL `DEFAULT` clause into a typed Python value."""
    d = col.default_expr
    if d is None:
        return None
    du = d.upper().strip()
    if du == "NOW()":
        return BsonDateTime(ref_now_ms)
    if du == "TRUE":
        return True
    if du == "FALSE":
        return False
    if du.endswith("::JSONB"):
        lit = d[: -len("::jsonb")].strip()
        if lit.startswith("'") and lit.endswith("'"):
            raw_json = lit[1:-1].replace("''", "'")
            return json.loads(raw_json)
    if du == "'{}'" and col.pg_type.endswith("[]"):
        return []
    if d.startswith("'") and d.endswith("'"):
        return d[1:-1].replace("''", "'")
    try:
        if col.pg_type == "DOUBLE PRECISION":
            return float(d)
        return int(d)
    except ValueError:
        return d


def coerce_to_pg_value(
    val: Any,
    col: ColumnSpec,
    ref_now_ms: int,
    table_name: str = "<unknown>",
    tracker: Optional[CoercionTracker] = None,
) -> Any:
    """Coerce a decoded BSON value to the exact Python representation expected for `col.pg_type`."""
    if val is None:
        if col.not_null:
            if col.default_expr is not None:
                return parse_default_value(col, ref_now_ms)
            # Safe structural fallbacks for NOT NULL columns with no DDL default
            if col.pg_type == "JSONB":
                return {}
            if col.pg_type.endswith("[]"):
                return []
            if col.pg_type == "BOOLEAN":
                return False
            raise ValueError(
                f"NULL/missing value for NOT NULL column {table_name}.{col.name} ({col.pg_type}) with no default"
            )
        return None

    pt = col.pg_type
    oid_col = is_objectid_column(table_name, col)

    if pt == "TEXT":
        if oid_col:
            return validate_objectid_str(val, table_name, col.name)
        if isinstance(val, BsonObjectId):
            return val.hex_str
        if isinstance(val, BsonDateTime):
            return val.to_iso_utc()
        if isinstance(val, BsonBinary):
            if tracker is not None:
                tracker.record("binary_to_base64_text", table_name)
            return base64.b64encode(val.data).decode("ascii")
        if isinstance(val, bool):
            return "true" if val else "false"
        return _strip_nul(str(val), tracker, table_name)

    if pt == "BYTEA":
        if isinstance(val, BsonBinary):
            return val
        if isinstance(val, (bytes, bytearray)):
            return BsonBinary(0, bytes(val))
        if isinstance(val, str):
            if val.startswith("\\x"):
                return BsonBinary(0, bytes.fromhex(val[2:]))
            return BsonBinary(0, val.encode("utf-8"))
        raise ValueError(f"Cannot coerce {type(val).__name__} to BYTEA for {table_name}.{col.name}")

    if pt in ("BIGINT", "INTEGER", "SMALLINT"):
        if isinstance(val, bool):
            ival = int(val)
        elif isinstance(val, int):
            ival = val
        elif isinstance(val, float):
            if not math.isfinite(val) or not val.is_integer():
                raise ValueError(
                    f"Lossy non-integer float {val!r} cannot be coerced to {pt} for {table_name}.{col.name}"
                )
            ival = int(val)
        elif isinstance(val, str):
            ival = int(val)
        else:
            raise ValueError(
                f"Cannot coerce {type(val).__name__} ({val!r}) to {pt} for {table_name}.{col.name}"
            )
        lo, hi = {
            "SMALLINT": (-32768, 32767),
            "INTEGER": (-2147483648, 2147483647),
            "BIGINT": (-9223372036854775808, 9223372036854775807),
        }[pt]
        if ival < lo or ival > hi:
            raise ValueError(
                f"Integer {ival} out of range [{lo}, {hi}] for {pt} column {table_name}.{col.name}"
            )
        return ival

    if pt == "DOUBLE PRECISION":
        if isinstance(val, (int, float)):
            fval = float(val)
            if not math.isfinite(fval):
                if tracker is not None:
                    tracker.record("nonfinite_float_replaced", table_name)
                return 0.0 if col.not_null else None
            return fval
        return float(val)

    if pt == "BOOLEAN":
        if isinstance(val, bool):
            return val
        if isinstance(val, int):
            return bool(val)
        if isinstance(val, str):
            return val.strip().lower() in ("true", "t", "1", "yes")
        return bool(val)

    if pt == "TIMESTAMPTZ":
        if isinstance(val, BsonDateTime):
            return val
        if isinstance(val, (int, float)):
            if isinstance(val, float) and not math.isfinite(val):
                raise ValueError(f"Non-finite numeric timestamp for {table_name}.{col.name}")
            return BsonDateTime(int(val))
        if isinstance(val, str):
            s = val.strip()
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            dt = datetime.datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return BsonDateTime(int(round(dt.timestamp() * 1000)))
        raise ValueError(f"Cannot coerce {type(val).__name__} to TIMESTAMPTZ for {table_name}.{col.name}")

    if pt == "JSONB":
        return bson_to_jsonable(val, tracker, table_name)

    if pt == "TEXT[]":
        if not isinstance(val, (list, tuple)):
            val = [val]
        out_t: List[str] = []
        for item in val:
            if item is None:
                continue
            if oid_col:
                out_t.append(validate_objectid_str(item, table_name, col.name))
            elif isinstance(item, BsonObjectId):
                out_t.append(item.hex_str)
            elif isinstance(item, BsonDateTime):
                out_t.append(item.to_iso_utc())
            else:
                out_t.append(_strip_nul(str(item), tracker, table_name))
        return out_t

    if pt in ("INTEGER[]", "BIGINT[]"):
        if not isinstance(val, (list, tuple)):
            val = [val]
        lo, hi = (
            (-2147483648, 2147483647)
            if pt == "INTEGER[]"
            else (-9223372036854775808, 9223372036854775807)
        )
        out_i: List[int] = []
        for x in val:
            if x is None:
                continue
            if isinstance(x, float) and (not math.isfinite(x) or not x.is_integer()):
                raise ValueError(f"Lossy non-integer float {x!r} in {pt} column {table_name}.{col.name}")
            ix = int(x)
            if ix < lo or ix > hi:
                raise ValueError(f"Integer {ix} out of range for {pt} column {table_name}.{col.name}")
            out_i.append(ix)
        return out_i

    raise ValueError(f"Unhandled PG type {pt} for column {table_name}.{col.name}")


# ---------------------------------------------------------------------------
# Per-Table Mongo BSON -> PG Row Transformers (All 94 Tables)
# ---------------------------------------------------------------------------

def _extract_id(doc: Dict[str, Any]) -> Any:
    if "_id" in doc:
        return doc["_id"]
    if "id" in doc:
        return doc["id"]
    raise ValueError(f"Document missing _id/id: keys={sorted(doc.keys())}")


def transform_document(
    table_name: str,
    doc: Dict[str, Any],
    schema: Dict[str, TableSpec],
    ref_now_ms: int,
    tracker: Optional[CoercionTracker] = None,
) -> Tuple[Dict[str, Any], List[Tuple[str, Dict[str, Any]]]]:
    """
    Transform one MongoDB BSON document for `table_name` into:
      1. A dict mapping every PG column name of `table_name` -> typed Python value.
      2. Optional derived child rows `(child_table_name, row_dict)` (e.g.
         `overlay_node_retired_keys` from `overlay_nodes`, `device_invite_feature_meta`
         from `device_invites`).
    """
    spec = schema[table_name]
    derived: List[Tuple[str, Dict[str, Any]]] = []
    raw: Dict[str, Any] = {}

    if table_name == "rc_resume_scope":
        raw["id"] = _extract_id(doc)
        raw["kind"] = doc.get("kind")
        # CRITICAL: In Mongo `rc_resume_scope`, `id` holds the optional org/device target ObjectId
        # (NULL when kind == 'all'), while `_id` is the document PK!
        raw["target_id"] = doc.get("target_id") if "target_id" in doc else doc.get("id")
        raw["note"] = doc.get("note")
        raw["by"] = doc.get("by")
        raw["at"] = doc.get("at")

    elif table_name == "users":
        for c in spec.columns:
            if c.name == "id":
                raw["id"] = _extract_id(doc)
            elif c.name == "email_identity":
                email = str(doc.get("email") or "")
                raw["email_identity"] = doc.get("email_identity") or email.strip().lower()
            elif c.name == "security_rev":
                # Invariant #3 in 0001_initial.sql: preserve exact NULL when absent!
                raw["security_rev"] = doc.get("security_rev")
            elif c.name == "pending_email_change_request_id":
                pec = doc.get("pending_email_change")
                if "pending_email_change_request_id" in doc:
                    raw["pending_email_change_request_id"] = doc["pending_email_change_request_id"]
                elif isinstance(pec, dict) and pec.get("request_id") is not None:
                    raw["pending_email_change_request_id"] = pec["request_id"]
                else:
                    raw["pending_email_change_request_id"] = None
            elif c.name == "updated_at":
                raw["updated_at"] = doc.get("updated_at") or doc.get("created_at")
            else:
                raw[c.name] = doc.get(c.name)

    elif table_name == "tenants":
        for c in spec.columns:
            if c.name == "id":
                raw["id"] = _extract_id(doc)
            elif c.name == "security_rev":
                raw["security_rev"] = doc.get("security_rev")
            elif c.name == "billing":
                # Mongo stores `billing: null`; PG `billing` is JSONB NOT NULL DEFAULT '{}'::jsonb
                raw["billing"] = doc.get("billing") if doc.get("billing") is not None else {}
            elif c.name == "updated_at":
                raw["updated_at"] = doc.get("updated_at") or doc.get("created_at")
            else:
                raw[c.name] = doc.get(c.name)

    elif table_name == "agents":
        name_sync = doc.get("name_sync")
        for c in spec.columns:
            if c.name == "id":
                raw["id"] = _extract_id(doc)
            elif c.name == "name_sync_revision":
                if isinstance(name_sync, dict) and name_sync.get("revision") is not None:
                    raw["name_sync_revision"] = name_sync["revision"]
                else:
                    raw["name_sync_revision"] = doc.get("name_sync_revision", 0)
            elif c.name == "name_sync_event_seq":
                if isinstance(name_sync, dict) and name_sync.get("event_seq") is not None:
                    raw["name_sync_event_seq"] = name_sync["event_seq"]
                else:
                    raw["name_sync_event_seq"] = doc.get("name_sync_event_seq", 0)
            elif c.name == "updated_at":
                raw["updated_at"] = doc.get("updated_at") or doc.get("created_at") or doc.get("last_seen_at")
            elif c.name == "last_seen_at":
                raw["last_seen_at"] = doc.get("last_seen_at") or doc.get("updated_at") or doc.get("created_at")
            else:
                raw[c.name] = doc.get(c.name)

    elif table_name == "overlay_nodes":
        node_ref = doc.get("node_ref")
        for c in spec.columns:
            if c.name == "id":
                raw["id"] = _extract_id(doc)
            elif c.name == "node_ref_kind":
                if isinstance(node_ref, dict) and node_ref.get("kind") is not None:
                    raw["node_ref_kind"] = node_ref["kind"]
                else:
                    raw["node_ref_kind"] = doc.get("node_ref_kind", "agent")
            elif c.name == "node_ref_id":
                if isinstance(node_ref, dict):
                    raw["node_ref_id"] = (
                        node_ref.get("id")
                        or node_ref.get("agent_id")
                        or node_ref.get("tunnel_client_id")
                    )
                else:
                    raw["node_ref_id"] = doc.get("node_ref_id")
            elif c.name == "updated_at":
                raw["updated_at"] = doc.get("updated_at") or doc.get("created_at") or doc.get("last_seen_at")
            elif c.name == "last_seen_at":
                raw["last_seen_at"] = doc.get("last_seen_at") or doc.get("updated_at") or doc.get("created_at")
            else:
                raw[c.name] = doc.get(c.name)

        # Extract retired WireGuard key history into `overlay_node_retired_keys`
        retired = doc.get("retired_wg_keys")
        if isinstance(retired, list) and retired and "overlay_node_retired_keys" in schema:
            rk_spec = schema["overlay_node_retired_keys"]
            node_id_val = raw["id"]
            net_id_val = raw["network_id"]
            fallback_ts = raw.get("updated_at") or raw.get("created_at") or BsonDateTime(ref_now_ms)
            for item in retired:
                if not isinstance(item, dict) or not item.get("public_key"):
                    continue
                rk_raw = {
                    "node_id": node_id_val,
                    "network_id": net_id_val,
                    "public_key": item["public_key"],
                    "key_epoch": item.get("key_epoch", 0),
                    "retired_at": item.get("retired_at") or fallback_ts,
                    "reason": item.get("reason"),
                }
                derived.append((
                    "overlay_node_retired_keys",
                    {
                        col.name: coerce_to_pg_value(
                            rk_raw.get(col.name), col, ref_now_ms, "overlay_node_retired_keys", tracker
                        )
                        for col in rk_spec.columns
                    },
                ))

    elif table_name in ("business_device_roles", "business_connection_observations"):
        doc_id = _extract_id(doc)
        id_str = doc_id.hex_str if isinstance(doc_id, BsonObjectId) else str(doc_id)
        parts = id_str.split(":")
        ident = doc.get("identity") if isinstance(doc.get("identity"), dict) else {}
        for c in spec.columns:
            if c.name == "id":
                raw["id"] = id_str
            elif c.name == "device_kind":
                raw["device_kind"] = doc.get("device_kind") or ident.get("kind") or (parts[0] if len(parts) >= 3 else "agent")
            elif c.name == "tenant_id":
                raw["tenant_id"] = doc.get("tenant_id") or ident.get("tenant_id") or (parts[1] if len(parts) >= 3 else "")
            elif c.name == "device_id":
                raw["device_id"] = doc.get("device_id") or ident.get("device_id") or (parts[2] if len(parts) >= 3 else "")
            elif c.name == "connection_id":
                raw["connection_id"] = doc.get("connection_id") or (parts[3] if len(parts) >= 4 else "")
            else:
                raw[c.name] = doc.get(c.name)

    elif table_name == "device_invites":
        for c in spec.columns:
            raw[c.name] = _extract_id(doc) if c.name == "id" else doc.get(c.name)
        meta_fields = (
            "features_updated_at",
            "revocation_closed_revision",
            "revocation_acked_revision",
            "revocation_acked_at",
            "revocation_acked_by_agent",
        )
        if any(doc.get(k) is not None for k in meta_fields) and "device_invite_feature_meta" in schema:
            mspec = schema["device_invite_feature_meta"]
            mraw = {"invite_id": raw["id"]}
            for k in meta_fields:
                mraw[k] = doc.get(k)
            derived.append((
                "device_invite_feature_meta",
                {
                    col.name: coerce_to_pg_value(
                        mraw.get(col.name), col, ref_now_ms, "device_invite_feature_meta", tracker
                    )
                    for col in mspec.columns
                },
            ))

    elif table_name == "agent_crashes":
        raw["id"] = _extract_id(doc)
        raw["tenant_id"] = doc.get("tenant_id")
        raw["agent_id"] = doc.get("agent_id")
        raw["reported_at"] = doc.get("reported_at")
        raw["crashed_at_unix"] = (
            doc["crashed_at_unix"] if doc.get("crashed_at_unix") is not None else doc.get("crashedAtUnix", 0)
        )
        raw["reason"] = doc.get("reason") or "panic"
        if isinstance(doc.get("payload"), dict):
            raw["payload"] = doc["payload"]
        else:
            raw["payload"] = {
                k: v for k, v in doc.items() if k not in ("_id", "tenant_id", "agent_id", "reported_at")
            }

    elif table_name == "device_move_audit":
        raw["id"] = _extract_id(doc)
        raw["tenant_id"] = doc.get("tenant_id")
        raw["agent_id"] = doc.get("agent_id")
        raw["created_at"] = doc.get("created_at")
        raw["outcome"] = doc.get("outcome") or doc.get("decision") or "unknown"
        raw["reason"] = doc.get("reason")
        if isinstance(doc.get("payload"), dict):
            raw["payload"] = doc["payload"]
        else:
            raw["payload"] = {
                k: v for k, v in doc.items() if k not in ("_id", "tenant_id", "agent_id", "created_at")
            }

    elif table_name == "overlay_policies":
        raw["id"] = _extract_id(doc)
        raw["tenant_id"] = doc.get("tenant_id")
        raw["name"] = doc.get("name") or ""
        if isinstance(doc.get("payload"), dict):
            raw["payload"] = doc["payload"]
        else:
            raw["payload"] = {
                "enabled": doc.get("enabled", True),
                "sources": doc.get("sources", []),
                "via": doc.get("via", []),
                "destinations": doc.get("destinations", []),
            }
        raw["created_at"] = doc.get("created_at")
        raw["updated_at"] = doc.get("updated_at") or doc.get("created_at")
        raw["deleted_at"] = doc.get("deleted_at")

    elif table_name == "tunnel_policies":
        raw["id"] = _extract_id(doc)
        raw["tenant_id"] = doc.get("tenant_id")
        raw["name"] = doc.get("name") or ""
        if isinstance(doc.get("payload"), dict):
            raw["payload"] = doc["payload"]
        else:
            raw["payload"] = {
                "subjects": doc.get("subjects", []),
                "targets": doc.get("targets", []),
                "allowlist": doc.get("allowlist", []),
                "max_concurrent_flows": doc.get("max_concurrent_flows"),
                "max_bytes_per_session": doc.get("max_bytes_per_session"),
            }
        raw["created_at"] = doc.get("created_at")
        raw["updated_at"] = doc.get("updated_at") or doc.get("created_at")
        raw["deleted_at"] = doc.get("deleted_at")

    elif table_name == "remote_sessions":
        for c in spec.columns:
            if c.name == "id":
                raw["id"] = _extract_id(doc)
            elif c.name == "stats":
                st = doc.get("stats")
                st_dict = dict(st) if isinstance(st, dict) else {}
                # Preserve Mongo top-level `transfer_totals` inside PG `stats->'transfer_totals'`
                if doc.get("transfer_totals") is not None and "transfer_totals" not in st_dict:
                    st_dict["transfer_totals"] = doc["transfer_totals"]
                raw["stats"] = st_dict
            elif c.name == "permissions":
                raw["permissions"] = doc.get("permissions") if doc.get("permissions") is not None else "VIEW"
            else:
                raw[c.name] = doc.get(c.name)

    elif table_name in FULL_DOC_PAYLOAD_TABLES:
        for c in spec.columns:
            if c.name == "id":
                raw["id"] = _extract_id(doc)
            elif c.name == "payload":
                raw["payload"] = doc["payload"] if isinstance(doc.get("payload"), dict) else doc
            else:
                raw[c.name] = doc.get(c.name)

    elif table_name in ("stats_machine_1h", "stats_machine_1d"):
        promoted = {"_id", "id", "tenant_id", "agent_id", "ts", "sample_count", "online_minutes", "active_sessions_max"}
        for c in spec.columns:
            if c.name == "id":
                raw["id"] = _extract_id(doc)
            elif c.name == "metrics":
                if isinstance(doc.get("metrics"), dict):
                    raw["metrics"] = doc["metrics"]
                else:
                    raw["metrics"] = {k: v for k, v in doc.items() if k not in promoted and v is not None}
            else:
                raw[c.name] = doc.get(c.name)

    elif table_name in (
        "page_views",
        "stats_call",
        "stats_call_1h",
        "stats_call_1d",
        "stats_call_user_1h",
        "stats_call_user_1d",
    ):
        col_names = {c.name for c in spec.columns} | {"_id"}
        for c in spec.columns:
            if c.name == "id":
                raw["id"] = _extract_id(doc)
            elif c.name == "payload":
                if isinstance(doc.get("payload"), dict):
                    raw["payload"] = doc["payload"]
                else:
                    raw["payload"] = {k: v for k, v in doc.items() if k not in col_names and v is not None}
            else:
                raw[c.name] = doc.get(c.name)

    else:
        # Generic schema-driven mapper covering all remaining tables faithfully
        for c in spec.columns:
            if c.name == "id":
                raw["id"] = _extract_id(doc)
            elif c.name == "updated_at" and doc.get("updated_at") is None and doc.get("created_at") is not None:
                raw["updated_at"] = doc["created_at"]
            else:
                raw[c.name] = doc.get(c.name)

    coerced = {
        col.name: coerce_to_pg_value(raw.get(col.name), col, ref_now_ms, table_name, tracker)
        for col in spec.columns
    }
    return coerced, derived


# ---------------------------------------------------------------------------
# PostgreSQL COPY Text Formatting + `psql` Transport
# ---------------------------------------------------------------------------

def _escape_copy_text(s: str) -> str:
    return (
        s.replace("\\", "\\\\")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def _format_pg_array_text(items: Sequence[str]) -> str:
    if not items:
        return "{}"
    escaped = []
    for item in items:
        e = item.replace("\\", "\\\\").replace('"', '\\"')
        escaped.append(f'"{e}"')
    return "{" + ",".join(escaped) + "}"


def format_copy_field(val: Any, col: ColumnSpec) -> str:
    """Format a coerced Python value into one PostgreSQL COPY TEXT column value."""
    if val is None:
        return r"\N"
    pt = col.pg_type
    if pt == "TEXT":
        return _escape_copy_text(str(val))
    if pt == "BYTEA":
        # `\xdeadbeef` must have its leading backslash escaped in COPY text format (`\\xdeadbeef`)
        hex_str = val.to_pg_bytea_hex() if isinstance(val, BsonBinary) else str(val)
        return _escape_copy_text(hex_str)
    if pt in ("BIGINT", "INTEGER", "SMALLINT"):
        return str(int(val))
    if pt == "DOUBLE PRECISION":
        return repr(float(val))
    if pt == "BOOLEAN":
        return "t" if val else "f"
    if pt == "TIMESTAMPTZ":
        return val.to_pg_timestamptz() if isinstance(val, BsonDateTime) else _escape_copy_text(str(val))
    if pt == "JSONB":
        s = json.dumps(val, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        return _escape_copy_text(_strip_nul(s))
    if pt == "TEXT[]":
        return _escape_copy_text(_format_pg_array_text(val))
    if pt in ("INTEGER[]", "BIGINT[]"):
        return "{" + ",".join(str(int(x)) for x in val) + "}"
    raise ValueError(f"Unsupported COPY type: {pt}")


def format_copy_row(row: Dict[str, Any], spec: TableSpec) -> str:
    return "\t".join(format_copy_field(row[c.name], c) for c in spec.columns) + "\n"


def _psql_bin() -> str:
    p = shutil.which("psql")
    if not p:
        raise RuntimeError("`psql` executable not found on PATH")
    return p


def run_psql_sql(
    pg_url: str,
    sql: str,
    fetch_rows: bool = False,
    pg_schema: str = "public",
    create_schema: bool = False,
) -> str:
    validate_schema_ident(pg_schema)
    prefix = ""
    if create_schema:
        prefix += f'CREATE SCHEMA IF NOT EXISTS "{pg_schema}";\n'
    prefix += f'SET search_path TO "{pg_schema}";\n'

    cmd = [
        _psql_bin(),
        pg_url,
        "-X",
        "-v",
        "ON_ERROR_STOP=1",
        "-q",
    ]
    if fetch_rows:
        cmd.extend(["-t", "-A", "-F", "\t"])
    r = subprocess.run(cmd, input=prefix + sql, text=True, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"psql failed (rc={r.returncode}): {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout


def verify_pg_target(
    pg_url: str,
    pg_schema: str = "public",
    create_schema: bool = False,
) -> Dict[str, str]:
    """
    Corroborate PostgreSQL `current_database()` and `current_schema()` after
    applying `SET search_path TO "<pg_schema>"`. Fails closed on mismatch (P0-5).
    """
    validate_schema_ident(pg_schema)
    out = run_psql_sql(
        pg_url,
        "SELECT current_database(), COALESCE(current_schema(), '');\n",
        fetch_rows=True,
        pg_schema=pg_schema,
        create_schema=create_schema,
    ).strip()
    lines = [ln for ln in out.splitlines() if ln.strip()]
    if not lines or "\t" not in lines[-1]:
        raise RuntimeError(f"Unable to verify PostgreSQL target database/schema: {out!r}")
    actual_db, actual_schema = lines[-1].split("\t", 1)
    if actual_schema != pg_schema:
        raise RuntimeError(
            f"Target PostgreSQL schema mismatch: requested {pg_schema!r}, "
            f"active current_schema()={actual_schema!r} (database={actual_db!r}). "
            "Pass --apply-schema to create a new schema first."
        )
    return {"database": actual_db, "schema": actual_schema}


def _emit_table_copy_into_tx(
    stdin: Any,
    spec: TableSpec,
    rows_iter: Iterable[Dict[str, Any]],
    truncate_first: bool = False,
    reconcile_delete_stale: bool = False,
) -> int:
    """Emit one table's COPY + upsert/reconcile commands inside an already-open transaction."""
    col_list = ", ".join(f'"{c.name}"' for c in spec.columns)
    pk_list = ", ".join(f'"{c}"' for c in spec.pk_columns)
    non_pk = [c.name for c in spec.columns if c.name not in spec.pk_columns]

    count = 0
    if truncate_first:
        stdin.write(f'TRUNCATE TABLE "{spec.name}";\n')
        stdin.write(f'COPY "{spec.name}" ({col_list}) FROM STDIN;\n')
        for row in rows_iter:
            stdin.write(format_copy_row(row, spec))
            count += 1
        stdin.write("\\.\n")
        return count

    stage = f"_stage_{spec.name}"
    stdin.write(f'DROP TABLE IF EXISTS pg_temp."{stage}";\n')
    stdin.write(f'CREATE TEMP TABLE "{stage}" (LIKE "{spec.name}") ON COMMIT DROP;\n')
    stdin.write(f'COPY "{stage}" ({col_list}) FROM STDIN;\n')
    for row in rows_iter:
        stdin.write(format_copy_row(row, spec))
        count += 1
    stdin.write("\\.\n")

    if count > 0:
        if non_pk:
            updates = ", ".join(f'"{c}" = EXCLUDED."{c}"' for c in non_pk)
            conflict_clause = f"ON CONFLICT ({pk_list}) DO UPDATE SET {updates}"
        else:
            conflict_clause = f"ON CONFLICT ({pk_list}) DO NOTHING"
        stdin.write(
            f'INSERT INTO "{spec.name}" ({col_list}) '
            f'SELECT {col_list} FROM "{stage}" {conflict_clause};\n'
        )

    if reconcile_delete_stale:
        if count == 0:
            stdin.write(f'DELETE FROM "{spec.name}";\n')
        else:
            pk_match = " AND ".join(f'dst."{c}" = src."{c}"' for c in spec.pk_columns)
            stdin.write(
                f'DELETE FROM "{spec.name}" dst '
                f'WHERE NOT EXISTS (SELECT 1 FROM "{stage}" src WHERE {pk_match});\n'
            )

    return count


def load_table_via_copy(
    pg_url: str,
    spec: TableSpec,
    rows_iter: Iterable[Dict[str, Any]],
    truncate_first: bool = False,
    pg_schema: str = "public",
    reconcile_delete_stale: bool = False,
) -> int:
    """
    Stream rows for one table into PostgreSQL via `psql -v ON_ERROR_STOP=1` in a
    single atomic transaction (`BEGIN ... COMMIT`).
    """
    validate_schema_ident(pg_schema)
    cmd = [_psql_bin(), pg_url, "-X", "-v", "ON_ERROR_STOP=1", "-q"]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        bufsize=1024 * 1024,
    )
    assert proc.stdin is not None

    count = 0
    failed = False
    try:
        proc.stdin.write("SET client_encoding = 'UTF8';\n")
        proc.stdin.write("SET TimeZone = 'UTC';\n")
        proc.stdin.write(f'SET search_path TO "{pg_schema}";\n')
        proc.stdin.write("BEGIN;\n")
        count = _emit_table_copy_into_tx(
            proc.stdin,
            spec,
            rows_iter,
            truncate_first=truncate_first,
            reconcile_delete_stale=reconcile_delete_stale,
        )
        proc.stdin.write("COMMIT;\n")
        proc.stdin.flush()
    except BrokenPipeError:
        failed = True
    except Exception:
        failed = True
        raise
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        proc.stdin = None
        if failed:
            proc.wait()

    out = proc.stdout.read() if proc.stdout is not None else ""
    err = proc.stderr.read() if proc.stderr is not None else ""
    proc.wait()
    if proc.returncode != 0:
        raise RuntimeError(
            f"COPY load failed for table {spec.name} (rc={proc.returncode}): {(err or out).strip()}"
        )
    return count


# ---------------------------------------------------------------------------
# Retention Cutoff Parsing
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class RetentionConfig:
    logs_days: int = 3
    stats_days: int = 7
    audit_days: int = 14
    no_prune: bool = False
    ref_now_ms: int = 0

    def cutoff_for_table(self, table_name: str) -> Tuple[Optional[str], Optional[int]]:
        if self.no_prune:
            return (None, None)
        entry = TELEMETRY_RETENTION_GROUPS.get(table_name)
        if not entry:
            return (None, None)
        group, dt_field = entry
        days = {"logs": self.logs_days, "stats": self.stats_days, "audit": self.audit_days}[group]
        if days <= 0:
            return (None, None)
        return (dt_field, self.ref_now_ms - days * 86400 * 1000)


def parse_telemetry_days(arg: Optional[str], logs_days: int, stats_days: int, audit_days: int) -> Tuple[int, int, int]:
    if not arg:
        return (logs_days, stats_days, audit_days)
    s = arg.strip()
    if s.isdigit():
        n = int(s)
        return (n, n, n)
    l, st, au = logs_days, stats_days, audit_days
    for part in s.split(","):
        if "=" in part or ":" in part:
            sep = "=" if "=" in part else ":"
            k, v = part.split(sep, 1)
            k = k.strip().lower()
            n = int(v.strip())
            if k in ("logs", "log"):
                l = n
            elif k in ("stats", "stat"):
                st = n
            elif k == "audit":
                au = n
            else:
                raise ValueError(f"Unknown --telemetry-days key: {k!r}")
        else:
            raise ValueError(f"Invalid --telemetry-days token: {part!r}")
    return (l, st, au)


def parse_reference_time_ms(val: Optional[str]) -> int:
    if not val:
        return int(time.time() * 1000)
    s = val.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return int(round(dt.timestamp() * 1000))


# ---------------------------------------------------------------------------
# Hard Cutover Gate: `--verify` Mode (0 PK Diff + Full-Column SHA-256)
# ---------------------------------------------------------------------------

def _canonicalize_for_hash(val: Any, pg_type: str) -> Any:
    """Normalize both Mongo-transformed and PG-read values to one canonical JSON form for SHA-256."""
    if val is None:
        return None
    if pg_type == "TIMESTAMPTZ":
        if isinstance(val, BsonDateTime):
            return val.epoch_ms
        if isinstance(val, int):
            return val
        s = str(val).strip()
        if s.lstrip("-").isdigit():
            return int(s)
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(s)
        return int(round(dt.timestamp() * 1000))
    if pg_type == "BOOLEAN":
        if isinstance(val, bool):
            return val
        return str(val).lower() in ("t", "true", "1")
    if pg_type in ("BIGINT", "INTEGER", "SMALLINT"):
        return int(val)
    if pg_type == "DOUBLE PRECISION":
        return round(float(val), 9)
    if pg_type == "BYTEA":
        if isinstance(val, BsonBinary):
            return val.to_pg_bytea_hex().lower()
        return str(val).lower()
    if pg_type == "TEXT":
        return _strip_nul(str(val))
    if pg_type == "TEXT[]":
        if isinstance(val, list):
            return [_strip_nul(str(x)) for x in val]
        return list(val)
    if pg_type in ("INTEGER[]", "BIGINT[]"):
        return [int(x) for x in val]
    if pg_type == "JSONB":
        return _canonicalize_json_tree(val)
    return val


def _canonicalize_json_tree(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int)):
        return v
    if isinstance(v, float):
        if not math.isfinite(v):
            return None
        # Normalize integer-valued floats identically across Python & PG JSONB
        if v.is_integer():
            return int(v)
        return round(v, 9)
    if isinstance(v, str):
        return _strip_nul(v)
    if isinstance(v, dict):
        return {str(k): _canonicalize_json_tree(v[k]) for k in sorted(v.keys())}
    if isinstance(v, list):
        return [_canonicalize_json_tree(x) for x in v]
    return str(v)


def _pk_key_str(row: Dict[str, Any], pk_cols: Tuple[str, ...]) -> str:
    return "|".join(str(row[c]) for c in pk_cols)


def _compute_table_hash(
    rows_by_pk: Dict[str, Dict[str, Any]],
    fields: Sequence[str],
    col_map: Dict[str, ColumnSpec],
) -> str:
    h = hashlib.sha256()
    for pk in sorted(rows_by_pk.keys()):
        row = rows_by_pk[pk]
        tup = [_canonicalize_for_hash(row.get(f), col_map[f].pg_type) for f in fields]
        line = json.dumps(tup, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        h.update(line.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()


def _fetch_pg_rows_json(
    pg_url: str,
    spec: TableSpec,
    fields: Sequence[str],
    pg_schema: str = "public",
) -> Dict[str, Dict[str, Any]]:
    """
    Fetch selected columns from PostgreSQL as JSON lines using `row_to_json(sub)`
    so tables with >50 columns (e.g. `agents`, `overlay_nodes`) never hit
    PostgreSQL's 100-argument `json_build_object` limit.
    """
    col_map = spec.column_map()
    needed = list(dict.fromkeys(list(spec.pk_columns) + list(fields)))
    select_cols = []
    for cname in needed:
        c = col_map[cname]
        if c.pg_type == "TIMESTAMPTZ":
            expr = (
                f'CASE WHEN "{cname}" IS NULL THEN NULL '
                f'ELSE ROUND(EXTRACT(EPOCH FROM "{cname}")::numeric * 1000)::bigint END AS "{cname}"'
            )
        elif c.pg_type == "BYTEA":
            expr = (
                f'CASE WHEN "{cname}" IS NULL THEN NULL '
                f'ELSE E\'\\\\x\' || encode("{cname}", \'hex\') END AS "{cname}"'
            )
        else:
            expr = f'"{cname}" AS "{cname}"'
        select_cols.append(expr)
    order_by = ", ".join(f'"{c}" ASC' for c in spec.pk_columns)
    sql = (
        f"SET TimeZone = 'UTC';\n"
        f"SELECT row_to_json(sub)::text FROM ("
        f"SELECT {', '.join(select_cols)} "
        f'FROM "{spec.name}" ORDER BY {order_by}'
        f") sub;\n"
    )
    out = run_psql_sql(pg_url, sql, fetch_rows=True, pg_schema=pg_schema)
    rows: Dict[str, Dict[str, Any]] = {}
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        pk = _pk_key_str(obj, spec.pk_columns)
        rows[pk] = obj
    return rows


def _fetch_pg_table_count(pg_url: str, table_name: str, pg_schema: str = "public") -> int:
    out = run_psql_sql(
        pg_url, f'SELECT COUNT(*) FROM "{table_name}";\n', fetch_rows=True, pg_schema=pg_schema
    ).strip()
    return int(out.splitlines()[-1]) if out else 0


def _compare_table_rows(
    spec: TableSpec,
    mongo_rows: Dict[str, Dict[str, Any]],
    pg_rows: Dict[str, Dict[str, Any]],
    checksum_fields: Sequence[str],
    duplicate_source_pks: List[str],
) -> Dict[str, Any]:
    col_map = spec.column_map()
    mongo_pks = set(mongo_rows.keys())
    pg_pks = set(pg_rows.keys())
    missing_in_pg = sorted(mongo_pks - pg_pks)
    extra_in_pg = sorted(pg_pks - mongo_pks)
    pk_ok = (len(missing_in_pg) == 0) and (len(extra_in_pg) == 0) and (len(duplicate_source_pks) == 0)

    mongo_sha = _compute_table_hash(mongo_rows, checksum_fields, col_map)
    pg_sha = _compute_table_hash(pg_rows, checksum_fields, col_map)
    sha_ok = (mongo_sha == pg_sha)

    first_diff = None
    if pk_ok and not sha_ok:
        for pk in sorted(mongo_pks):
            m_tup = [_canonicalize_for_hash(mongo_rows[pk].get(f), col_map[f].pg_type) for f in checksum_fields]
            p_tup = [_canonicalize_for_hash(pg_rows[pk].get(f), col_map[f].pg_type) for f in checksum_fields]
            if m_tup != p_tup:
                diff_cols = [
                    {"field": f, "mongo": m_tup[i], "pg": p_tup[i]}
                    for i, f in enumerate(checksum_fields)
                    if m_tup[i] != p_tup[i]
                ]
                first_diff = {"pk": pk, "fields": diff_cols}
                break

    passed = pk_ok and sha_ok
    return {
        "mongo_count": len(mongo_pks),
        "pg_count": len(pg_pks),
        "duplicate_source_pk_count": len(duplicate_source_pks),
        "duplicate_source_pk_sample": duplicate_source_pks[:5],
        "missing_in_pg_count": len(missing_in_pg),
        "extra_in_pg_count": len(extra_in_pg),
        "missing_in_pg_sample": missing_in_pg[:5],
        "extra_in_pg_sample": extra_in_pg[:5],
        "mongo_sha256": mongo_sha,
        "pg_sha256": pg_sha,
        "checksum_fields": list(checksum_fields),
        "first_diff": first_diff,
        "pass": passed,
    }


def _validate_core_files_present(
    dump_dir: Path,
    selected_tables: Optional[Set[str]],
    allow_empty_core: bool,
) -> List[str]:
    if allow_empty_core:
        return []
    errors: List[str] = []
    required = [
        t for t in REQUIRED_CORE_COLLECTIONS
        if selected_tables is None or t in selected_tables
    ]
    for core in required:
        bpath = dump_dir / f"{core}.bson"
        if not bpath.exists():
            errors.append(
                f"Required core collection file missing: {bpath.name} "
                "(pass --allow-empty-core only for intentionally empty deployments)"
            )
    return errors


def run_verify(
    dump_dir: Path,
    pg_url: str,
    schema: Dict[str, TableSpec],
    retention: RetentionConfig,
    only_tables: Optional[Set[str]] = None,
    pg_schema: str = "public",
    allow_empty_core: bool = False,
) -> Dict[str, Any]:
    """
    Hard Cutover Verification Gate:
      - Verifies target PostgreSQL `current_database()` and `current_schema()`.
      - Fails closed on unknown `--tables`, empty verification plans, missing
        required core collections, 0-row core collections (unless `--allow-empty-core`),
        and duplicate normalized source PKs.
      - Verifies 0 PK-set diff + FULL-COLUMN SHA-256 across ALL non-telemetry,
        derived child, and retained telemetry tables in `schema`.
    """
    t0 = time.monotonic()
    if not dump_dir.is_dir():
        raise FileNotFoundError(f"Dump directory not found: {dump_dir}")

    effective_tables = expand_table_closure(only_tables, schema)
    target_info = verify_pg_target(pg_url, pg_schema=pg_schema, create_schema=False)

    errors: List[str] = _validate_core_files_present(dump_dir, effective_tables, allow_empty_core)
    tracker = CoercionTracker()

    # Determine full table set to verify (ALL schema tables, or dependency closure of --tables)
    all_non_telemetry = [t for t in schema.keys() if t not in TELEMETRY_RETENTION_GROUPS]
    all_telemetry = [t for t in sorted(TELEMETRY_RETENTION_GROUPS.keys()) if t in schema]

    if effective_tables is not None:
        verify_non_telemetry = [t for t in all_non_telemetry if t in effective_tables]
        verify_telemetry = [t for t in all_telemetry if t in effective_tables]
    else:
        verify_non_telemetry = all_non_telemetry
        verify_telemetry = all_telemetry

    # If a derived child table was explicitly requested without its parent, we still need to
    # decode the parent `.bson` file to reconstruct expected child rows.
    parents_to_decode: Set[str] = set()
    for t in verify_non_telemetry:
        if t in CHILD_TO_PARENT_TABLE:
            child_bpath = dump_dir / f"{t}.bson"
            if not child_bpath.exists():
                parents_to_decode.add(CHILD_TO_PARENT_TABLE[t])
        else:
            parents_to_decode.add(t)

    derived_mongo_rows: Dict[str, Dict[str, Dict[str, Any]]] = {}
    derived_dup_pks: Dict[str, List[str]] = {}
    mongo_control_tables: Dict[str, Dict[str, Dict[str, Any]]] = {}
    source_dup_pks: Dict[str, List[str]] = {}

    for tname in sorted(parents_to_decode):
        if tname in CHILD_TO_PARENT_TABLE:
            continue
        bpath = dump_dir / f"{tname}.bson"
        spec = schema[tname]
        rows_by_pk: Dict[str, Dict[str, Any]] = {}
        dups: List[str] = []
        if bpath.exists() and bpath.stat().st_size > 0:
            for doc in iter_bson_file(bpath):
                row, derived = transform_document(tname, doc, schema, retention.ref_now_ms, tracker)
                pk = _pk_key_str(row, spec.pk_columns)
                if pk in rows_by_pk:
                    dups.append(pk)
                rows_by_pk[pk] = row
                for child_tbl, child_row in derived:
                    cspec = schema[child_tbl]
                    cpk = _pk_key_str(child_row, cspec.pk_columns)
                    cdict = derived_mongo_rows.setdefault(child_tbl, {})
                    if cpk in cdict:
                        derived_dup_pks.setdefault(child_tbl, []).append(cpk)
                    cdict[cpk] = child_row
        mongo_control_tables[tname] = rows_by_pk
        source_dup_pks[tname] = dups

    for child_tbl in CHILD_TO_PARENT_TABLE:
        if child_tbl not in verify_non_telemetry:
            continue
        child_bpath = dump_dir / f"{child_tbl}.bson"
        if child_bpath.exists() and child_bpath.stat().st_size > 0:
            spec = schema[child_tbl]
            rows_by_pk = {}
            dups = []
            for doc in iter_bson_file(child_bpath):
                row, _ = transform_document(child_tbl, doc, schema, retention.ref_now_ms, tracker)
                pk = _pk_key_str(row, spec.pk_columns)
                if pk in rows_by_pk:
                    dups.append(pk)
                rows_by_pk[pk] = row
            mongo_control_tables[child_tbl] = rows_by_pk
            source_dup_pks[child_tbl] = dups
        else:
            mongo_control_tables[child_tbl] = derived_mongo_rows.get(child_tbl, {})
            source_dup_pks[child_tbl] = derived_dup_pks.get(child_tbl, [])

    table_results: Dict[str, Dict[str, Any]] = {}
    all_pass = len(errors) == 0

    for tname in verify_non_telemetry:
        spec = schema[tname]
        mongo_rows = mongo_control_tables.get(tname, {})
        checksum_fields = checksum_fields_for_table(spec)
        pg_rows = _fetch_pg_rows_json(pg_url, spec, checksum_fields, pg_schema=pg_schema)

        res = _compare_table_rows(
            spec,
            mongo_rows,
            pg_rows,
            checksum_fields,
            source_dup_pks.get(tname, []),
        )
        if tname in REQUIRED_CORE_COLLECTIONS and not allow_empty_core and len(mongo_rows) == 0:
            res["pass"] = False
            errors.append(
                f"Required core collection {tname!r} has 0 rows in source dump "
                "(pass --allow-empty-core only for intentionally empty deployments)"
            )
        if not res["pass"]:
            all_pass = False
        table_results[tname] = res

    # Verify telemetry tables: BOTH exact retention counts AND full-column SHA-256 over retained rows!
    telemetry_results: Dict[str, Dict[str, Any]] = {}
    for tname in verify_telemetry:
        spec = schema[tname]
        bpath = dump_dir / f"{tname}.bson"
        dt_field, cutoff_ms = retention.cutoff_for_table(tname)
        st: Dict[str, int] = {"total": 0, "pruned": 0}
        mongo_rows: Dict[str, Dict[str, Any]] = {}
        dups: List[str] = []
        retained = 0
        if bpath.exists() and bpath.stat().st_size > 0:
            for doc in iter_bson_file(bpath, min_dt_field=dt_field, min_dt_ms=cutoff_ms, stats_out=st):
                retained += 1
                row, _ = transform_document(tname, doc, schema, retention.ref_now_ms, tracker)
                pk = _pk_key_str(row, spec.pk_columns)
                if pk in mongo_rows:
                    dups.append(pk)
                mongo_rows[pk] = row
        checksum_fields = checksum_fields_for_table(spec)
        pg_rows = _fetch_pg_rows_json(pg_url, spec, checksum_fields, pg_schema=pg_schema)
        cmp_res = _compare_table_rows(spec, mongo_rows, pg_rows, checksum_fields, dups)
        cnt_ok = (len(pg_rows) == retained)
        ok = cmp_res["pass"] and cnt_ok
        if not ok:
            all_pass = False
        telemetry_results[tname] = {
            "mongo_total": st["total"],
            "mongo_pruned": st["pruned"],
            "mongo_retained": retained,
            **cmp_res,
            "pass": ok,
        }

    verified_count = len(table_results) + len(telemetry_results)
    if verified_count == 0:
        all_pass = False
        errors.append("Verification plan is empty: 0 tables verified")

    return {
        "mode": "verify",
        "elapsed_secs": round(time.monotonic() - t0, 2),
        "target": target_info,
        "cutoff_utc": BsonDateTime(retention.ref_now_ms).to_iso_utc(),
        "verified_table_count": verified_count,
        "excluded_columns": {k: list(v) for k, v in VERIFY_EXCLUDED_COLUMNS.items()},
        "lossy_coercions": tracker.to_dict(),
        "errors": errors,
        "verdict": "PASS" if all_pass else "FAIL",
        "control_plane": table_results,
        "telemetry": telemetry_results,
    }


# ---------------------------------------------------------------------------
# Full Migration Orchestrator (Single-Transaction Cross-Table Atomic Load)
# ---------------------------------------------------------------------------

def run_migration(
    dump_dir: Path,
    pg_url: Optional[str],
    schema: Dict[str, TableSpec],
    schema_sql_text: str,
    retention: RetentionConfig,
    apply_schema: bool = False,
    truncate_first: bool = False,
    dry_run: bool = False,
    only_tables: Optional[Set[str]] = None,
    allow_unknown: bool = False,
    pg_schema: str = "public",
    allow_empty_core: bool = False,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    validate_schema_ident(pg_schema)

    if dry_run and (apply_schema or truncate_first):
        raise ValueError("--dry-run cannot be combined with --apply-schema or --truncate-first")
    if not dump_dir.is_dir():
        raise FileNotFoundError(f"Dump directory not found: {dump_dir}")

    # Pre-flight validations BEFORE opening any DB connection or applying DDL (P0-1, P0-6)
    effective_tables = expand_table_closure(only_tables, schema)

    bson_files = sorted(dump_dir.glob("*.bson"))
    discovered = [p.stem for p in bson_files]
    unknown = [c for c in discovered if c not in schema and c not in RETIRED_MONGO_COLLECTIONS]
    if unknown and not allow_unknown:
        raise ValueError(
            f"Unknown MongoDB collections not in PostgreSQL schema or retired list: {unknown}. "
            "Pass --allow-unknown-collections to skip them explicitly."
        )

    core_errors = _validate_core_files_present(dump_dir, effective_tables, allow_empty_core)
    if core_errors:
        raise ValueError("; ".join(core_errors))

    skipped_retired = [c for c in discovered if c in RETIRED_MONGO_COLLECTIONS]
    tracker = CoercionTracker()
    table_stats: Dict[str, Dict[str, Any]] = {}
    total_loaded = 0
    total_pruned = 0

    ordered_tables = [t for t in schema.keys() if (effective_tables is None or t in effective_tables)]

    # Pre-initialize derived child buffers for every parent in ordered_tables (P1-1)
    # unless the child table has its own dedicated `.bson` source file.
    derived_buffers: Dict[str, List[Dict[str, Any]]] = {}
    for parent_tbl, children in DERIVED_CHILD_TABLES.items():
        if parent_tbl in ordered_tables:
            for child_tbl in children:
                if child_tbl in schema and not (dump_dir / f"{child_tbl}.bson").exists():
                    derived_buffers[child_tbl] = []

    target_info: Dict[str, Any] = {"database": None, "schema": pg_schema}

    def iter_transformed_rows(
        tname: str,
        bpath: Path,
        dt_field: Optional[str],
        cutoff_ms: Optional[int],
        st: Dict[str, int],
    ) -> Iterator[Dict[str, Any]]:
        for doc in iter_bson_file(bpath, min_dt_field=dt_field, min_dt_ms=cutoff_ms, stats_out=st):
            row, derived = transform_document(tname, doc, schema, retention.ref_now_ms, tracker)
            for child_tbl, child_row in derived:
                derived_buffers.setdefault(child_tbl, []).append(child_row)
            yield row

    if dry_run:
        # Strict zero-DB-write guarantee: never touch pg_url or spawn psql.
        for tname in ordered_tables:
            if tname in derived_buffers:
                continue
            bpath = dump_dir / f"{tname}.bson"
            if not bpath.exists():
                continue
            spec = schema[tname]
            dt_field, cutoff_ms = retention.cutoff_for_table(tname)
            st: Dict[str, int] = {"total": 0, "pruned": 0}
            t_tbl = time.monotonic()
            loaded = 0
            for row in iter_transformed_rows(tname, bpath, dt_field, cutoff_ms, st):
                _ = format_copy_row(row, spec)
                loaded += 1
            if tname in REQUIRED_CORE_COLLECTIONS and not allow_empty_core and loaded == 0:
                raise ValueError(
                    f"Required core collection {tname!r} has 0 rows in source dump "
                    "(pass --allow-empty-core only for intentionally empty deployments)"
                )
            total_loaded += loaded
            total_pruned += st["pruned"]
            table_stats[tname] = {
                "source_docs": st["total"],
                "pruned_docs": st["pruned"],
                "loaded_rows": loaded,
                "elapsed_secs": round(time.monotonic() - t_tbl, 3),
            }

        for child_tbl, child_rows in derived_buffers.items():
            cspec = schema[child_tbl]
            for r in child_rows:
                _ = format_copy_row(r, cspec)
            loaded = len(child_rows)
            total_loaded += loaded
            table_stats[child_tbl] = {
                "source_docs": loaded,
                "pruned_docs": 0,
                "loaded_rows": loaded,
                "derived": True,
            }
    else:
        assert pg_url is not None
        target_info = verify_pg_target(pg_url, pg_schema=pg_schema, create_schema=apply_schema)

        # Single atomic PostgreSQL transaction across schema DDL + ALL tables + derived children (P0-6)
        cmd = [_psql_bin(), pg_url, "-X", "-v", "ON_ERROR_STOP=1", "-q"]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1024 * 1024,
        )
        assert proc.stdin is not None
        aborted = False
        try:
            proc.stdin.write("SET client_encoding = 'UTF8';\n")
            proc.stdin.write("SET TimeZone = 'UTC';\n")
            proc.stdin.write(f'SET search_path TO "{pg_schema}";\n')
            proc.stdin.write("SET client_min_messages = warning;\n")
            proc.stdin.write("BEGIN;\n")
            if apply_schema:
                proc.stdin.write(schema_sql_text)
                proc.stdin.write("\n")
                proc.stdin.write(AUXILIARY_META_DDL)
                proc.stdin.write("\n")

            for tname in ordered_tables:
                if tname in derived_buffers:
                    continue
                bpath = dump_dir / f"{tname}.bson"
                if not bpath.exists():
                    if truncate_first:
                        proc.stdin.write(f'TRUNCATE TABLE "{tname}";\n')
                    continue
                spec = schema[tname]
                dt_field, cutoff_ms = retention.cutoff_for_table(tname)
                st = {"total": 0, "pruned": 0}
                t_tbl = time.monotonic()

                if bpath.stat().st_size == 0:
                    if truncate_first:
                        proc.stdin.write(f'TRUNCATE TABLE "{tname}";\n')
                    loaded = 0
                else:
                    loaded = _emit_table_copy_into_tx(
                        proc.stdin,
                        spec,
                        iter_transformed_rows(tname, bpath, dt_field, cutoff_ms, st),
                        truncate_first=truncate_first,
                        reconcile_delete_stale=False,
                    )

                if tname in REQUIRED_CORE_COLLECTIONS and not allow_empty_core and loaded == 0:
                    raise ValueError(
                        f"Required core collection {tname!r} has 0 rows in source dump "
                        "(pass --allow-empty-core only for intentionally empty deployments)"
                    )

                total_loaded += loaded
                total_pruned += st["pruned"]
                table_stats[tname] = {
                    "source_docs": st["total"],
                    "pruned_docs": st["pruned"],
                    "loaded_rows": loaded,
                    "elapsed_secs": round(time.monotonic() - t_tbl, 3),
                }

            # Reconcile ALL derived child tables (including truncating/deleting stale rows
            # when 0 child rows are emitted!) inside the same atomic transaction (P1-1).
            for child_tbl, child_rows in derived_buffers.items():
                cspec = schema[child_tbl]
                loaded = _emit_table_copy_into_tx(
                    proc.stdin,
                    cspec,
                    child_rows,
                    truncate_first=truncate_first,
                    reconcile_delete_stale=True,
                )
                total_loaded += loaded
                table_stats[child_tbl] = {
                    "source_docs": len(child_rows),
                    "pruned_docs": 0,
                    "loaded_rows": loaded,
                    "derived": True,
                }

            proc.stdin.write("COMMIT;\n")
            proc.stdin.flush()
        except BrokenPipeError:
            aborted = True
        except Exception:
            aborted = True
            raise
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass
            proc.stdin = None
            if aborted:
                proc.wait()

        out = proc.stdout.read() if proc.stdout is not None else ""
        err = proc.stderr.read() if proc.stderr is not None else ""
        proc.wait()
        if proc.returncode != 0:
            raise RuntimeError(
                f"Atomic PostgreSQL migration transaction failed and rolled back (rc={proc.returncode}): "
                f"{(err or out).strip()}"
            )

    cutoff_iso = BsonDateTime(retention.ref_now_ms).to_iso_utc()
    return {
        "mode": "dry_run" if dry_run else "migrate",
        "elapsed_secs": round(time.monotonic() - t0, 2),
        "dump_dir": str(dump_dir),
        "target": target_info,
        "cutoff_utc": cutoff_iso,
        "tables_in_schema": len(schema),
        "collections_discovered": len(discovered),
        "skipped_retired_collections": skipped_retired,
        "unknown_collections_skipped": unknown,
        "total_loaded_rows": total_loaded,
        "total_pruned_rows": total_pruned,
        "lossy_coercions": tracker.to_dict(),
        "retention": {
            "no_prune": retention.no_prune,
            "logs_days": retention.logs_days,
            "stats_days": retention.stats_days,
            "audit_days": retention.audit_days,
            "reference_time_utc": cutoff_iso,
            "cutoff_utc": cutoff_iso,
        },
        "tables": table_stats,
        "verdict": "PASS",
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def default_schema_sql_path() -> Path:
    here = Path(__file__).resolve()
    cand = here.parents[2] / "crates" / "db" / "migrations" / "0001_initial.sql"
    return cand


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="MeshHarbor Offline MongoDB (.bson) -> PostgreSQL 17 ETL & SHA-256 Verification Tool"
    )
    p.add_argument("--dump-dir", required=True, help="Directory containing mongodump *.bson files")
    p.add_argument("--pg-url", default=None, help="Target PostgreSQL 17 connection URL (required unless --dry-run)")
    p.add_argument(
        "--schema",
        default="public",
        help="Target PostgreSQL schema identifier (^[a-z0-9_]{1,63}$, default: public)",
    )
    p.add_argument(
        "--schema-sql",
        default=str(default_schema_sql_path()),
        help="Path to 0001_initial.sql (default: crates/db/migrations/0001_initial.sql)",
    )
    p.add_argument("--apply-schema", action="store_true", help="Apply 0001_initial.sql + fleet meta tables before loading")
    p.add_argument("--truncate-first", action="store_true", help="TRUNCATE each target table before COPY (clean re-run)")

    mode_group = p.add_mutually_exclusive_group()
    mode_group.add_argument("--dry-run", action="store_true", help="Decode, transform, and validate every row without connecting to PG")
    mode_group.add_argument("--migrate", action="store_true", help="Run full atomic migration without verification (default mode)")
    mode_group.add_argument("--verify", action="store_true", help="Run hard cutover gate (0 PK diff + full-column SHA-256 checksums)")
    mode_group.add_argument("--migrate-and-verify", action="store_true", help="Run full atomic migration followed immediately by --verify")

    p.add_argument("--logs-days", type=int, default=3, help="Retention cutoff in days for agent_logs (default: 3)")
    p.add_argument("--stats-days", type=int, default=7, help="Retention cutoff in days for raw stats_* tables (default: 7)")
    p.add_argument("--audit-days", type=int, default=14, help="Retention cutoff in days for peer_relay_audit (default: 14)")
    p.add_argument(
        "--telemetry-days",
        default=None,
        help="Shorthand override: single integer (e.g. 7) or 'logs=3,stats=7,audit=14'",
    )
    p.add_argument("--no-prune", action="store_true", help="Disable telemetry retention pruning (migrate all rows)")
    p.add_argument(
        "--cutoff-utc",
        default=None,
        help="Pinned ISO-8601 UTC cutoff timestamp for retention pruning & verification (default: current UTC time)",
    )
    p.add_argument(
        "--reference-time",
        default=None,
        help="Alias for --cutoff-utc (ISO-8601 UTC timestamp)",
    )
    p.add_argument(
        "--manifest",
        default=None,
        help="Manifest JSON path: written by migrate/dry-run with pinned cutoff_utc & schema, read by --verify if --cutoff-utc is omitted",
    )
    p.add_argument("--tables", default=None, help="Comma-separated subset of tables to migrate/verify")
    p.add_argument("--allow-unknown-collections", action="store_true", help="Skip unknown .bson files instead of failing")
    p.add_argument(
        "--allow-empty-core",
        action="store_true",
        help="Permit missing or 0-row core collections (users/tenants/agents) for intentionally empty deployments",
    )
    p.add_argument("--json-report", default=None, help="Optional path to write JSON report")
    p.add_argument("--json-only", action="store_true", help="Print only JSON output to stdout")

    args = p.parse_args(argv)

    # Validate --schema before opening any DB connection (P0-5)
    try:
        validate_schema_ident(args.schema)
    except ValueError as e:
        p.error(str(e))

    # Reject incompatible destructive flags with non-mutating modes before touching DB (P0-4)
    if args.dry_run and (args.truncate_first or args.apply_schema):
        p.error("--dry-run cannot be combined with --truncate-first or --apply-schema")
    if args.verify and (args.truncate_first or args.apply_schema):
        p.error("--verify cannot be combined with --truncate-first or --apply-schema")

    if args.cutoff_utc and args.reference_time and args.cutoff_utc.strip() != args.reference_time.strip():
        p.error("Conflicting --cutoff-utc and --reference-time values")

    return args


def _print_summary(report: Dict[str, Any]) -> None:
    mode = report.get("mode")
    target = report.get("target") or {}
    print("=" * 78)
    print(
        f"MeshHarbor Mongo->PG17 ETL | mode={mode} | verdict={report.get('verdict')} | "
        f"schema={target.get('schema')} | db={target.get('database')} | elapsed={report.get('elapsed_secs')}s"
    )
    print("=" * 78)
    if mode in ("migrate", "dry_run"):
        coercions = (report.get("lossy_coercions") or {}).get("total", 0)
        print(
            f"Schema tables: {report['tables_in_schema']} | "
            f"Loaded rows: {report['total_loaded_rows']} | "
            f"Pruned expired telemetry: {report['total_pruned_rows']} | "
            f"Lossy coercions: {coercions} | "
            f"Retired skipped: {len(report['skipped_retired_collections'])}"
        )
        non_empty = [
            (t, s) for t, s in report["tables"].items() if s.get("loaded_rows", 0) > 0 or s.get("pruned_docs", 0) > 0
        ]
        for t, s in non_empty:
            print(
                f"  - {t:<34} loaded={s['loaded_rows']:>8}  pruned={s.get('pruned_docs', 0):>8}  "
                f"src={s.get('source_docs', 0):>8}"
            )
    elif mode == "verify":
        cp = report["control_plane"]
        passed = sum(1 for v in cp.values() if v["pass"])
        print(f"Control-plane/non-telemetry tables verified: {passed}/{len(cp)}")
        for err in report.get("errors") or []:
            print(f"  [ERROR] {err}")
        for t, r in cp.items():
            if r["mongo_count"] > 0 or r["pg_count"] > 0 or not r["pass"]:
                st = "PASS" if r["pass"] else "FAIL"
                print(
                    f"  [{st}] {t:<30} mongo={r['mongo_count']:>6} pg={r['pg_count']:>6} "
                    f"cols={len(r['checksum_fields']):>2} sha256={r['pg_sha256'][:12]}"
                )
                if not r["pass"]:
                    print(
                        f"         missing_in_pg={r['missing_in_pg_sample']} extra_in_pg={r['extra_in_pg_sample']} "
                        f"first_diff={r['first_diff']}"
                    )
        tel = report.get("telemetry", {})
        if tel:
            print("Telemetry retention count + full-column SHA-256 checks:")
            for t, r in tel.items():
                if r["mongo_total"] > 0 or r["pg_count"] > 0 or not r["pass"]:
                    st = "PASS" if r["pass"] else "FAIL"
                    print(
                        f"  [{st}] {t:<30} total={r['mongo_total']:>8} pruned={r['mongo_pruned']:>8} "
                        f"retained={r['mongo_retained']:>8} pg={r['pg_count']:>8} sha256={r['pg_sha256'][:12]}"
                    )
    print("=" * 78)


def _write_manifest(manifest_path: Path, mig_rep: Dict[str, Any]) -> None:
    manifest = {
        "cutoff_utc": mig_rep["cutoff_utc"],
        "target": mig_rep["target"],
        "dump_dir": mig_rep["dump_dir"],
        "retention": mig_rep["retention"],
        "lossy_coercions": mig_rep["lossy_coercions"],
        "total_loaded_rows": mig_rep["total_loaded_rows"],
        "total_pruned_rows": mig_rep["total_pruned_rows"],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    schema_path = Path(args.schema_sql)
    if not schema_path.is_file():
        print(f"ERROR: schema SQL file not found: {schema_path}", file=sys.stderr)
        return 2
    schema_sql_text = schema_path.read_text(encoding="utf-8")
    schema = parse_schema_sql(schema_sql_text)

    logs_d, stats_d, audit_d = parse_telemetry_days(
        args.telemetry_days, args.logs_days, args.stats_days, args.audit_days
    )
    no_prune = args.no_prune
    cutoff_arg = args.cutoff_utc or args.reference_time
    pg_schema = args.schema

    # In standalone --verify mode, reuse pinned cutoff_utc & retention from --manifest if provided (P2-1)
    if args.verify and args.manifest:
        mpath = Path(args.manifest)
        if not mpath.is_file():
            print(f"ERROR: manifest file not found: {mpath}", file=sys.stderr)
            return 2
        mdata = json.loads(mpath.read_text(encoding="utf-8"))
        m_schema = (mdata.get("target") or {}).get("schema")
        if m_schema and m_schema != pg_schema:
            print(
                f"ERROR: --schema {pg_schema!r} disagrees with manifest target.schema {m_schema!r}",
                file=sys.stderr,
            )
            return 2
        if cutoff_arg is None:
            cutoff_arg = mdata.get("cutoff_utc") or (mdata.get("retention") or {}).get("reference_time_utc")
        m_ret = mdata.get("retention") or {}
        if args.telemetry_days is None:
            logs_d = int(m_ret.get("logs_days", logs_d))
            stats_d = int(m_ret.get("stats_days", stats_d))
            audit_d = int(m_ret.get("audit_days", audit_d))
        if not args.no_prune and m_ret.get("no_prune"):
            no_prune = True

    retention = RetentionConfig(
        logs_days=logs_d,
        stats_days=stats_d,
        audit_days=audit_d,
        no_prune=no_prune,
        ref_now_ms=parse_reference_time_ms(cutoff_arg),
    )

    only_tables: Optional[Set[str]] = None
    if args.tables is not None:
        only_tables = {t.strip() for t in args.tables.split(",") if t.strip()}
        try:
            expand_table_closure(only_tables, schema)
        except ValueError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 2

    dump_dir = Path(args.dump_dir)

    if not args.dry_run and not args.pg_url:
        print("ERROR: --pg-url is required unless --dry-run is specified", file=sys.stderr)
        return 2

    if args.migrate_and_verify:
        mig_rep = run_migration(
            dump_dir=dump_dir,
            pg_url=args.pg_url,
            schema=schema,
            schema_sql_text=schema_sql_text,
            retention=retention,
            apply_schema=args.apply_schema,
            truncate_first=args.truncate_first,
            dry_run=False,
            only_tables=only_tables,
            allow_unknown=args.allow_unknown_collections,
            pg_schema=pg_schema,
            allow_empty_core=args.allow_empty_core,
        )
        if args.manifest:
            _write_manifest(Path(args.manifest), mig_rep)
        ver_rep = run_verify(
            dump_dir=dump_dir,
            pg_url=args.pg_url,
            schema=schema,
            retention=retention,
            only_tables=only_tables,
            pg_schema=pg_schema,
            allow_empty_core=args.allow_empty_core,
        )
        combined = {
            "mode": "migrate_and_verify",
            "target": ver_rep["target"],
            "cutoff_utc": mig_rep["cutoff_utc"],
            "migration": mig_rep,
            "verification": ver_rep,
            "verdict": ver_rep["verdict"],
        }
        if args.json_report:
            Path(args.json_report).write_text(json.dumps(combined, indent=2) + "\n", encoding="utf-8")
        if args.json_only:
            print(json.dumps(combined, indent=2))
        else:
            _print_summary(mig_rep)
            _print_summary(ver_rep)
        return 0 if ver_rep["verdict"] == "PASS" else 1

    if args.verify:
        rep = run_verify(
            dump_dir=dump_dir,
            pg_url=args.pg_url,
            schema=schema,
            retention=retention,
            only_tables=only_tables,
            pg_schema=pg_schema,
            allow_empty_core=args.allow_empty_core,
        )
    else:
        rep = run_migration(
            dump_dir=dump_dir,
            pg_url=args.pg_url,
            schema=schema,
            schema_sql_text=schema_sql_text,
            retention=retention,
            apply_schema=args.apply_schema,
            truncate_first=args.truncate_first,
            dry_run=args.dry_run,
            only_tables=only_tables,
            allow_unknown=args.allow_unknown_collections,
            pg_schema=pg_schema,
            allow_empty_core=args.allow_empty_core,
        )
        if args.manifest:
            _write_manifest(Path(args.manifest), rep)

    if args.json_report:
        Path(args.json_report).write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    if args.json_only:
        print(json.dumps(rep, indent=2))
    else:
        _print_summary(rep)
    return 0 if rep.get("verdict") == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
