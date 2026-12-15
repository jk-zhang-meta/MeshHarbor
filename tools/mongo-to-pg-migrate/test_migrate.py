#!/usr/bin/env python3
"""
End-to-end self-test for `tools/mongo-to-pg-migrate/migrate.py` against a real
ephemeral local PostgreSQL 17.12 cluster in `/root/.agent-work/runtime/pg-etl-test/`.

Covers:
  - All BSON wire types (ObjectId, DateTime, Binary/BYTEA, Document, Array,
    Int32, Int64, Double, Boolean, Null, Regex, Timestamp) + NUL-byte stripping
  - All critical control-plane tables & invariants (users email_identity + NULL
    security_rev, tenants null billing, agents name_sync & tombstones,
    overlay_nodes node_ref + retired_wg_keys child rows, rc_resume_scope
    (kind='all', target_id=NULL), business_device_roles, device_share_grants,
    device_invites + feature_meta, VPN tables, remote_sessions permissions +
    transfer_totals, hybrid JSONB audit/policy/stats_machine_1h tables)
  - High-volume telemetry retention pruning (agent_logs >3d, stats_* >7d,
    peer_relay_audit >14d) while preserving 100% of control-plane & tombstones
  - Idempotent re-run (ON CONFLICT) AND clean --truncate-first re-run
  - Hard cutover gate (`--verify`): PASS on exact match, FAIL (exit 1) on
    1-bit field tamper OR 1 missing PK!
  - Clean teardown of temporary PostgreSQL 17 daemon on exit.
"""

from __future__ import annotations

import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import migrate  # noqa: E402
from migrate import (  # noqa: E402
    BsonBinary,
    BsonDateTime,
    BsonObjectId,
    BsonRegex,
    BsonTimestamp,
    ColumnSpec,
    TableSpec,
    decode_bson_document,
    encode_bson_document,
    load_table_via_copy,
    run_psql_sql,
)

PG17_BIN = Path("/usr/lib/postgresql/17/bin")
RUNTIME_DIR = Path("/root/.agent-work/runtime/pg-etl-test")


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _oid(n: int) -> BsonObjectId:
    return BsonObjectId(f"6b10000000000000{n:08x}")


def _write_bson_coll(dump_dir: Path, name: str, docs: list[dict]) -> None:
    path = dump_dir / f"{name}.bson"
    with open(path, "wb") as f:
        for d in docs:
            f.write(encode_bson_document(d))


class EphemeralPg17:
    """Starts and cleanly stops an isolated PostgreSQL 17.12 cluster."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir
        self.run_as_postgres = (os.geteuid() == 0)
        # PostgreSQL refuses to run as root; when we drop to `postgres`, `/root` is 0700
        # so pgdata/sock must live under a postgres-traversable temp dir (`/tmp/...`).
        self.pg_work_dir = (
            Path(f"/tmp/mh-pg-etl-test-{os.getpid()}") if self.run_as_postgres else base_dir
        )
        self.pgdata = self.pg_work_dir / "pgdata"
        self.sockdir = self.pg_work_dir / "sock"
        self.logfile = self.pg_work_dir / "postgres.log"
        self.port = _find_free_port()
        self.started = False

    @property
    def pg_url(self) -> str:
        user = "postgres" if self.run_as_postgres else pwd.getpwuid(os.getuid()).pw_name
        return f"postgresql://{user}@127.0.0.1:{self.port}/meshharbor_etl_test"

    def _run_pg_cmd(self, argv: list[str], check: bool = True) -> subprocess.CompletedProcess:
        if self.run_as_postgres:
            cmd = ["su", "-", "postgres", "-s", "/bin/sh", "-c", " ".join(subprocess.list2cmdline([a]) for a in argv)]
        else:
            cmd = argv
        return subprocess.run(cmd, capture_output=True, text=True, check=check)

    def start(self) -> None:
        self.base_dir.mkdir(parents=True, exist_ok=True)
        if self.pg_work_dir.exists():
            shutil.rmtree(self.pg_work_dir)
        self.pgdata.mkdir(parents=True, exist_ok=True)
        self.sockdir.mkdir(parents=True, exist_ok=True)
        if self.run_as_postgres:
            pw = pwd.getpwnam("postgres")
            os.chown(self.pg_work_dir, pw.pw_uid, pw.pw_gid)
            os.chmod(self.pg_work_dir, 0o700)
            for p in (self.pgdata, self.sockdir):
                os.chown(p, pw.pw_uid, pw.pw_gid)
                os.chmod(p, 0o700)

        initdb = str(PG17_BIN / "initdb")
        pg_ctl = str(PG17_BIN / "pg_ctl")
        createdb = str(PG17_BIN / "createdb")

        r = self._run_pg_cmd([initdb, "-D", str(self.pgdata), "--encoding=UTF8", "--locale=C", "--auth=trust"], check=False)
        if r.returncode != 0:
            raise RuntimeError(f"initdb failed: {r.stderr or r.stdout}")

        opts = f"-h 127.0.0.1 -p {self.port} -k {self.sockdir} -c fsync=off -c synchronous_commit=off"
        r = self._run_pg_cmd([pg_ctl, "-D", str(self.pgdata), "-l", str(self.logfile), "-o", opts, "start"], check=False)
        if r.returncode != 0:
            log_txt = self.logfile.read_text(errors="replace") if self.logfile.exists() else ""
            raise RuntimeError(f"pg_ctl start failed: {r.stderr}\n{log_txt}")
        self.started = True

        r = self._run_pg_cmd([createdb, "-h", "127.0.0.1", "-p", str(self.port), "meshharbor_etl_test"], check=False)
        if r.returncode != 0:
            raise RuntimeError(f"createdb failed: {r.stderr or r.stdout}")

    def stop(self) -> None:
        if self.started:
            pg_ctl = str(PG17_BIN / "pg_ctl")
            self._run_pg_cmd([pg_ctl, "-D", str(self.pgdata), "-m", "immediate", "stop"], check=False)
            self.started = False
        if self.pg_work_dir.exists():
            shutil.rmtree(self.pg_work_dir, ignore_errors=True)
        if self.base_dir.exists():
            shutil.rmtree(self.base_dir, ignore_errors=True)


def test_bson_codec_all_types() -> None:
    sample = {
        "_id": _oid(1),
        "dt": BsonDateTime(1797335927952),
        "bin": BsonBinary(0, b"\x00\x01\xfe\xffhello"),
        "i32": 42,
        "i64": 9_000_000_000_001,
        "dbl": 3.14159,
        "flag": True,
        "nothing": None,
        "regex": BsonRegex("^foo.*$", "i"),
        "ts": BsonTimestamp(7, 1797335927),
        "nested": {"a": [1, "two", _oid(2), BsonDateTime(1700000000123)]},
        "unicode": "🚀 节点选择 — café",
    }
    raw = encode_bson_document(sample)
    decoded, consumed = decode_bson_document(raw, 0)
    assert consumed == len(raw)
    assert decoded == sample, f"BSON roundtrip mismatch: {decoded} != {sample}"


def build_synthetic_dump(dump_dir: Path, ref_ms: int) -> dict[str, BsonObjectId]:
    day_ms = 86_400_000
    now = BsonDateTime(ref_ms)
    old_2d = BsonDateTime(ref_ms - 2 * day_ms)
    old_5d = BsonDateTime(ref_ms - 5 * day_ms)
    old_10d = BsonDateTime(ref_ms - 10 * day_ms)
    old_20d = BsonDateTime(ref_ms - 20 * day_ms)
    later = BsonDateTime(ref_ms + 7 * day_ms)

    ids = {
        "u1": _oid(101),
        "u2": _oid(102),
        "pec_req": _oid(103),
        "t1": _oid(201),
        "tm1": _oid(202),
        "r1": _oid(203),
        "a1": _oid(301),
        "a2_tomb": _oid(302),
        "net1": _oid(401),
        "blk1": _oid(402),
        "n1": _oid(501),
        "n2_tomb": _oid(502),
        "pol1": _oid(503),
        "tpol1": _oid(504),
        "share1": _oid(601),
        "inv1": _oid(602),
        "ek1": _oid(603),
        "vpn_g1": _oid(701),
        "vpn_p1": _oid(702),
        "vpn_tp1": _oid(703),
        "vpn_gw1": _oid(704),
        "vpn_tpl1": _oid(705),
        "rc_all": _oid(801),
        "rc_org": _oid(802),
        "rs1": _oid(803),
        "fwd1": _oid(804),
        "tc1": _oid(805),
        "notif1": _oid(806),
        "notif2_legacy": _oid(807),
        "osvc1": _oid(808),
        "raud1": _oid(809),
    }

    _write_bson_coll(
        dump_dir,
        "users",
        [
            {
                "_id": ids["u1"],
                "security_rev": 3,
                "email": "  Alice.Admin@Example.COM ",
                "username": "alice_admin",
                "display_name": "Alice Admin",
                "password_hash": "$argon2id$v=19$m=19456,t=2,p=1$salt$hashvalue1",
                "status": {"text": "on call"},
                "presence": "online",
                "locale": "en-US",
                "timezone": "UTC",
                "is_verified": True,
                "account_approval": {"state": "approved", "revision": 2},
                "is_mfa_enabled": True,
                "oauth_providers": [{"provider": "github", "provider_id": "gh-1"}],
                "notification_preferences": {"email": True},
                "tutorial": {"completed": ["welcome"]},
                "pending_email_change": {
                    "request_id": ids["pec_req"],
                    "email": "alice2@example.com",
                    "token_hash": "deadbeef",
                    "expires_at": later,
                },
                "created_at": old_20d,
                "updated_at": now,
                "deleted_at": None,
            },
            {
                # User intentionally MISSING `security_rev` (like 15/23 real prod users!)
                "_id": ids["u2"],
                "email": "bob@example.com",
                "username": "bob",
                "display_name": "Bob",
                "password_hash": "$argon2id$v=19$m=19456,t=2,p=1$salt$hashvalue2",
                "presence": "offline",
                "is_verified": True,
                "is_mfa_enabled": False,
                "created_at": old_20d,
                "updated_at": old_10d,
            },
        ],
    )

    _write_bson_coll(
        dump_dir,
        "tenants",
        [
            {
                "_id": ids["t1"],
                "name": "Acme Mesh",
                "slug": "acme-mesh",
                "owner_id": ids["u1"],
                # missing security_rev -> preserved as NULL
                "plan": "business",
                "features": ["gpu", "vpn"],
                "settings": {"remote_exec_enabled": True},
                "billing": None,  # Mongo null -> PG {} NOT NULL
                "is_archived": False,
                "created_at": old_20d,
                "updated_at": now,
                "deleted_at": None,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "tenant_members",
        [
            {
                "_id": ids["tm1"],
                "tenant_id": ids["t1"],
                "user_id": ids["u1"],
                "security_rev": 2,
                "role_ids": [ids["r1"]],
                "joined_at": old_20d,
                "is_pending": False,
                "is_muted": False,
                "created_at": old_20d,
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "roles",
        [
            {
                "_id": ids["r1"],
                "tenant_id": ids["t1"],
                "name": "Owner",
                "description": "Full org control",
                "color": 0x336699,
                "position": 100,
                "permissions": 0x7FFF_FFFF,
                "is_default": False,
                "is_managed": True,
                "created_at": old_20d,
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "agents",
        [
            {
                "_id": ids["a1"],
                "tenant_id": ids["t1"],
                "owner_user_id": ids["u1"],
                "personal_access_owner_id": ids["u1"],
                "enrolled_by": ids["u1"],
                "machine_id": "mach-001",
                "name": "gpu-box-1",
                "display_name": "GPU Box 1",
                "name_admin_set": True,
                "name_sync": {"revision": 4, "event_seq": 9, "acked_revision": 4},
                "tags": ["gpu", "cn-mainland"],
                "ephemeral": False,
                "os": "linux",
                "arch": "x86_64",
                "agent_version": "7.0.0",
                "ssh_host_pubkey": "ssh-ed25519 AAAAC3test",
                "peer_auth_key": "pak-1",
                "agent_token_hash": "sha256-live-agent-token-hash-001",
                "token_gen": 2,
                "access_policy_rev": 5,
                "peer_relay_revision": 3,
                "status": "online",
                "last_seen_at": now,
                "pinned_zone_id": "cn-mainland",
                "gpu_server": True,
                "gpu_inventory": {"gpus": [{"uuid": "GPU-1", "mem_total_mb": 24576}]},
                "routes": ["10.0.0.0/24"],
                "advertised_routes": ["10.0.0.0/24"],
                # Legacy fields not in PG schema (must be ignored cleanly)
                "conn_id": "legacy-conn-1",
                "vault_key": "legacy-vk",
                "created_at": old_20d,
                "updated_at": now,
                "deleted_at": None,
            },
            {
                # Tombstone agent — MUST be preserved!
                "_id": ids["a2_tomb"],
                "tenant_id": ids["t1"],
                "owner_user_id": ids["u1"],
                "machine_id": "mach-tomb-002",
                "name": "old-laptop",
                "os": "macos",
                "agent_version": "0.7.2",
                "agent_token_hash": "sha256-tomb-hash-002",
                "connect_code": "123-456-789",
                "status": "unenrolled",
                "last_seen_at": old_20d,
                "created_at": old_20d,
                "updated_at": old_10d,
                "deleted_at": old_10d,
            },
        ],
    )

    _write_bson_coll(
        dump_dir,
        "overlay_networks",
        [
            {
                "_id": ids["net1"],
                "tenant_id": ids["t1"],
                "cidr": "100.64.0.0/16",
                "next_host": 12,
                "free_hosts": [2, 5, 9],
                "mtu": 1280,
                "acl_mode": "enforce",
                "peer_relay_mode": "on",
                "server_links": [],
                "auth_revision": 7,
                "zones": [{"id": "cn-mainland", "cross_zone_mode": "router_only"}],
                "zone_revision": 3,
                "vpn_auth_secret": "vpn-secret-hex-001",
                "vpn_revision": 4,
                "created_at": old_20d,
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "overlay_blocks",
        [
            {
                "_id": ids["blk1"],
                "slot": 0,
                "slots": 1,
                "end_slot": 1,
                "cidr": "100.64.0.0/20",
                "seq": 0,
                "tenant_id": ids["t1"],
                "network_id": ids["net1"],
                "state": "assigned",
                "created_at": old_20d,
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "overlay_nodes",
        [
            {
                "_id": ids["n1"],
                "tenant_id": ids["t1"],
                "network_id": ids["net1"],
                "node_ref": {"kind": "agent", "id": ids["a1"]},
                "machine_id": "mach-001",
                "name": "gpu-box-1",
                "overlay_ip": "100.64.0.1",
                "wg_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "key_epoch": 2,
                "retired_wg_keys": [
                    {
                        "public_key": "OLDKEY0000000000000000000000000000000000000=",
                        "key_epoch": 0,
                        "retired_at": old_10d,
                        "reason": "manual",
                    },
                    {
                        "public_key": "OLDKEY1111111111111111111111111111111111111=",
                        "key_epoch": 1,
                        "retired_at": old_5d,
                        "reason": "auto_ttl",
                    },
                ],
                "applied_auth_revision": 7,
                "applied_netmap_epoch": 15,
                "access_connection_id": "conn-abc",
                "access_applied_auth_revision": 7,
                "endpoints": ["1.2.3.4:51820"],
                "lan_endpoints": ["192.168.1.10:51820"],
                "srflx_endpoints": [],
                "supports_derp": True,
                "supports_relay_denied": True,
                "personal_access_owner_id": ids["u1"],
                "vpn_role": "exit",
                "vpn_traffic_multiplier": 1.5,
                "status": "online",
                "last_seen_at": now,
                "created_at": old_20d,
                "updated_at": now,
                "deleted_at": None,
            },
            {
                # Tombstone overlay_node (deleted_at != NULL)
                "_id": ids["n2_tomb"],
                "tenant_id": ids["t1"],
                "network_id": ids["net1"],
                "node_ref": {"kind": "agent", "id": ids["a2_tomb"]},
                "machine_id": "mach-tomb-002",
                "name": "old-laptop",
                "overlay_ip": "100.64.0.2",
                "wg_public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                "key_epoch": 0,
                "status": "unenrolled",
                "last_seen_at": old_10d,
                "created_at": old_20d,
                "updated_at": old_10d,
                "deleted_at": old_10d,
            },
        ],
    )

    _write_bson_coll(
        dump_dir,
        "overlay_policies",
        [
            {
                "_id": ids["pol1"],
                "tenant_id": ids["t1"],
                "name": "allow-ssh",
                "enabled": True,
                "sources": [{"kind": "node_id", "id": ids["n1"]}],
                "via": [],
                "destinations": [{"cidr": "100.64.0.1/32", "proto": "tcp"}],
                "created_at": old_10d,
                "updated_at": now,
                "deleted_at": None,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "tunnel_policies",
        [
            {
                "_id": ids["tpol1"],
                "tenant_id": ids["t1"],
                "name": "default-tunnel",
                "subjects": [{"kind": "all_users"}],
                "targets": [{"kind": "all_agents"}],
                "allowlist": [{"proto": "tcp"}],
                "max_concurrent_flows": 16,
                "max_bytes_per_session": None,
                "created_at": old_10d,
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "device_share_grants",
        [
            {
                "_id": ids["share1"],
                "device_id": ids["a1"],
                "tenant_id": ids["t1"],
                "owner_user_id": ids["u1"],
                "recipient_user_id": ids["u2"],
                "permissions": {"ssh": True, "remote_desktop": False},
                "tcp_ports": [22, 8080],
                "created_at": old_5d,
                "expires_at": later,
                "revoked_at": None,
                "revision": 2,
                "ssh_account": "ubuntu",
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "device_invites",
        [
            {
                "_id": ids["inv1"],
                "tenant_id": ids["t1"],
                "inviter_user_id": ids["u1"],
                "label": "guest-gpu-box",
                "allow_role_ids": [ids["r1"]],
                "features": {"ssh": True, "remote_desktop": True},
                "features_revision": 3,
                "revocation_pending": False,
                "activation_pending": False,
                "code_hash": "sha256-invite-code-hash",
                "state": "enrolled",
                "access_until": later,
                "created_at": old_5d,
                "redeemed_at": old_2d,
                "agent_id": ids["a1"],
                "renewals": [],
                "hosts": [{"agent_id": ids["a1"], "tenant_id": ids["t1"]}],
                "gpu_server": True,
                # Feature-revocation metadata -> derived `device_invite_feature_meta` row
                "features_updated_at": old_2d,
                "revocation_closed_revision": 2,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "enrollment_keys",
        [
            {
                "_id": ids["ek1"],
                "tenant_id": ids["t1"],
                "jti": "ek-jti-001",
                "label": "ci-key",
                "created_by": ids["u1"],
                "max_uses": 10,
                "uses": 2,
                "expires_at": later,
                "gpu_server": False,
                "created_at": old_10d,
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "rc_resume_scope",
        [
            {
                "_id": ids["rc_all"],
                "kind": "all",
                "id": None,  # MUST become target_id = NULL!
                "note": "global resume enabled",
                "by": ids["u1"],
                "at": old_2d,
            },
            {
                "_id": ids["rc_org"],
                "kind": "org",
                "id": ids["t1"],
                "note": "org scope",
                "by": ids["u1"],
                "at": old_2d,
            },
        ],
    )

    _write_bson_coll(
        dump_dir,
        "business_device_roles",
        [
            {
                "_id": f"agent:{ids['t1'].hex_str}:{ids['a1'].hex_str}",
                "approved_at": old_5d,
                "approved_by": ids["u1"],
                "identity": {
                    "kind": "agent",
                    "tenant_id": ids["t1"],
                    "device_id": ids["a1"],
                    "machine_id": "mach-001",
                    "token_generation": 2,
                },
                "reason": "verified server",
                "revision": 1,
                "revoked": False,
                "role": "server",
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "vpn_user_grants",
        [
            {
                "_id": ids["vpn_g1"],
                "tenant_id": ids["t1"],
                "user_id": ids["u1"],
                "allowed_exit_node_ids": [ids["n1"]],
                "allowed_entry_node_ids": [],
                "allow_direct_exit": True,
                "credential_rev": 2,
                "speed_limit_mbps": 500,
                "traffic_quota_bytes": 100_000_000_000,
                "traffic_used_bytes": 123456,
                "suspended": False,
                "updated_by": ids["u1"],
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "vpn_user_profiles",
        [
            {
                "_id": ids["vpn_p1"],
                "tenant_id": ids["t1"],
                "user_id": ids["u1"],
                "route_mode": "rule",
                "template_preset": "full",
                "group_selections": {"🚀 节点选择": "♻️ 自动选择", "OpenAI · ChatGPT": "🚀 节点选择"},
                "custom_rules": ["DOMAIN-SUFFIX,example.org,DIRECT"],
                "adblock_enabled": False,
                "cn_bypass": True,
                "ipv6_policy": "prefer_ipv4",
                "revision": 1,
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "vpn_transit_policies",
        [
            {
                "_id": ids["vpn_tp1"],
                "tenant_id": ids["t1"],
                "target_exit_node_id": None,
                "target_user_id": None,
                "mode": "auto",
                "pinned_entry_node_ids": [],
                "protocol_order": ["hy2", "reality"],
                "forbid_direct_udp": False,
                "transit_chains": [],
                "fallback_to_auto": True,
                "revision": 1,
                "updated_by": ids["u1"],
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "vpn_gateway_configs",
        [
            {
                "_id": ids["vpn_gw1"],
                "tenant_id": ids["t1"],
                "agent_id": ids["a1"],
                "desired_rev": 3,
                "enabled": True,
                "gateway_mode": "tun",
                "route_mode": "rule",
                "template_preset": "xboard",
                "entitlement_user_id": ids["u1"],
                "applied_rev": 3,
                "apply_state": "applied",
                "updated_by": ids["u1"],
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "vpn_templates",
        [
            {
                "_id": ids["vpn_tpl1"],
                "tenant_id": ids["t1"],
                "template_id": "tpl-custom-1",
                "name": "Custom",
                "description": "Test YAML",
                "raw_yaml": "rules:\n  - MATCH,DIRECT\n",
                "sha256": "abc123",
                "group_count": 1,
                "rule_count": 1,
                "updated_by": ids["u1"],
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "remote_sessions",
        [
            {
                "_id": ids["rs1"],
                "agent_id": ids["a1"],
                "tenant_id": ids["t1"],
                "controller_user_id": ids["u1"],
                "watchers": [],
                "permissions": "VIEW | INPUT | FILES",
                "phase": "closed",
                "created_at": old_2d,
                "started_at": old_2d,
                "ended_at": old_2d,
                "end_reason": "controller_hangup",
                "stats": {"bytes_sent": 100, "bytes_recv": 200},
                "transfer_totals": {"clipboard_to_host": {"count": 2, "bytes": 64}},
                "updated_at": old_2d,  # extra Mongo field ignored cleanly
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "managed_forwards",
        [
            {
                "_id": ids["fwd1"],
                "tenant_id": ids["t1"],
                "revision": 1,
                "spec": {"ingress_agent_id": ids["a1"], "listen_port": 8443},
                "created_by": ids["u1"],
                "created_at": old_5d,
                "updated_at": now,
            }
        ],
    )

    _write_bson_coll(
        dump_dir,
        "tunnel_clients",
        [
            {
                "_id": ids["tc1"],
                "tenant_id": ids["t1"],
                "owner_user_id": ids["u1"],
                "name": "macbook-cli",
                "machine_id": "tc-mach-1",
                "os": "macos",
                "client_version": "7.0.0",
                "status": "offline",
                "last_seen_at": old_2d,
                "created_at": old_10d,
                "updated_at": old_2d,
                "token_gen": 1,
            }
        ],
    )

    # Notifications (one full source + one legacy missing source -> DDL default), GPU snapshot, overlay_services, remote_audit, stats_meta
    _write_bson_coll(
        dump_dir,
        "notifications",
        [
            {
                "_id": ids["notif1"],
                "tenant_id": ids["t1"],
                "user_id": ids["u1"],
                "notification_type": "invite",
                "title": "Device invited",
                "body": "gpu-box-1 joined",
                "link": "/devices",
                "source": {
                    "entity_type": "agent",
                    "entity_id": ids["a1"],
                    "actor_id": ids["u1"],
                },
                "is_read": False,
                "read_at": None,
                "created_at": old_2d,
            },
            {
                "_id": ids["notif2_legacy"],
                "tenant_id": ids["t1"],
                "user_id": ids["u1"],
                "notification_type": "message",
                "title": "Legacy notification",
                "body": "No source field in legacy Mongo doc",
                "is_read": True,
                "read_at": old_2d,
                "created_at": old_5d,
            },
        ],
    )
    _write_bson_coll(
        dump_dir,
        "gpu_snapshot",
        [
            {
                "_id": ids["a1"],
                "tenant_id": ids["t1"],
                "received_at": now,
                "report": {"gpus": [{"uuid": "GPU-1", "util_pct": 42, "mem_used_mb": 4096}]},
                "offline_alerted_at": None,
            }
        ],
    )
    _write_bson_coll(
        dump_dir,
        "overlay_services",
        [
            {
                "_id": ids["osvc1"],
                "tenant_id": ids["t1"],
                "network_id": ids["net1"],
                "name": "metrics",
                "vip_v4": "100.64.250.1",
                "listen_port": 9090,
                "proto": "tcp",
                "backends": [{"node_id": ids["n1"], "target_port": 9090}],
                "revision": 1,
                "created_at": old_5d,
                "updated_at": now,
            }
        ],
    )
    _write_bson_coll(
        dump_dir,
        "remote_audit",
        [
            {
                "_id": ids["raud1"],
                "session_id": ids["rs1"],
                "agent_id": ids["a1"],
                "tenant_id": ids["t1"],
                "at": old_2d,
                "event": {"kind": "session_started"},
            }
        ],
    )
    _write_bson_coll(
        dump_dir,
        "stats_meta",
        [
            {
                "_id": "usage:1h",
                "watermark_ms": ref_ms - 3_600_000,
                "updated_at": now,
            }
        ],
    )

    # Hybrid JSONB audit/crash/stats tables (matching Rust struct contracts — P1-3)
    _write_bson_coll(
        dump_dir,
        "agent_crashes",
        [
            {
                "_id": _oid(901),
                "tenant_id": ids["t1"],
                "agent_id": ids["a1"],
                "reported_at": old_2d,
                "crashedAtUnix": 1794911528,
                "reason": "watchdog_stall",
                "summary": "stalled",
                "logTail": "line1\x00with-nul\nline2",
                "agentVersion": "7.0.0",
                "os": "linux",
                "hostname": "gpu-box-1",
                "pid": 1234,
            }
        ],
    )
    _write_bson_coll(
        dump_dir,
        "device_move_audit",
        [
            {
                "_id": _oid(902),
                "tenant_id": ids["t1"],
                "agent_id": ids["a1"],
                "created_at": old_2d,
                "decision": "moved",
                "machine_name": "gpu-box-1",
                "reason": "moved_to_other_org",
            }
        ],
    )
    _write_bson_coll(
        dump_dir,
        "exec_audit",
        [
            {
                "_id": _oid(903),
                "tenant_id": ids["t1"],
                "agent_id": ids["a1"],
                "user_id": ids["u1"],
                "request_id": "req-001",
                "source": "cli",
                "shell": "bash",
                "at": old_2d,
                "command": "nvidia-smi",
                "exit_code": 0,
                "output_sample": "OK\x00clean",
            }
        ],
    )
    _write_bson_coll(
        dump_dir,
        "stats_machine_1h",
        [
            {
                "_id": f"{ids['a1'].hex_str}:1792656000",
                "tenant_id": ids["t1"],
                "agent_id": ids["a1"],
                "ts": old_2d,
                "sample_count": 60,
                "online_minutes": 60,
                "active_sessions_max": 1,
                "cpu_pct": 12.5,
                "rss_mb": 88.2,
                "peer_rtt_ms": None,
            }
        ],
    )
    _write_bson_coll(
        dump_dir,
        "stats_machine_1d",
        [
            {
                "_id": f"{ids['a1'].hex_str}:1792627200",
                "tenant_id": ids["t1"],
                "agent_id": ids["a1"],
                "ts": old_2d,
                "sample_count": 1440,
                "online_minutes": 1440,
                "active_sessions_max": 2,
                "cpu_pct": 15.0,
            }
        ],
    )

    # Telemetry tables with BOTH fresh and expired rows (retention pruning test)
    _write_bson_coll(
        dump_dir,
        "agent_logs",
        [
            {
                "_id": _oid(910),
                "tenant_id": ids["t1"],
                "source": "agent",
                "agent_id": ids["a1"],
                "line_count": 1,
                "created_at": now,
                "lines": [{"ts": now, "level": "INFO", "target": "meshharbord::peer", "msg": "fresh log\x00stripped"}],
            },
            {
                "_id": _oid(911),
                "tenant_id": ids["t1"],
                "source": "agent",
                "agent_id": ids["a1"],
                "line_count": 1,
                "created_at": old_2d,
                "lines": [{"ts": old_2d, "level": "INFO", "target": "meshharbord::peer", "msg": "still within 3d"}],
            },
            {
                "_id": _oid(912),
                "tenant_id": ids["t1"],
                "source": "agent",
                "agent_id": ids["a1"],
                "line_count": 1,
                "created_at": old_5d,  # EXPIRED (> 3d)
                "lines": [{"ts": old_5d, "level": "WARN", "target": "meshharbord::peer", "msg": "should be pruned"}],
            },
        ],
    )
    _write_bson_coll(
        dump_dir,
        "stats_gpu",
        [
            {"_id": _oid(920), "tenant_id": ids["t1"], "agent_id": ids["a1"], "uuid": "GPU-1", "ts": old_2d, "samples": 12},
            {"_id": _oid(921), "tenant_id": ids["t1"], "agent_id": ids["a1"], "uuid": "GPU-1", "ts": old_10d, "samples": 12},  # EXPIRED (> 7d)
        ],
    )
    _write_bson_coll(
        dump_dir,
        "stats_machine",
        [
            {"_id": "m-fresh", "tenant_id": ids["t1"], "agent_id": ids["a1"], "ts": old_2d, "online": True, "active_sessions": 0},
            {"_id": "m-old", "tenant_id": ids["t1"], "agent_id": ids["a1"], "ts": old_10d, "online": True, "active_sessions": 0},  # EXPIRED (> 7d)
        ],
    )
    _write_bson_coll(
        dump_dir,
        "peer_relay_audit",
        [
            {"_id": _oid(930), "tenant_id": ids["t1"], "agent_id": ids["a1"], "user_id": ids["u1"], "at": old_10d, "action": "approve"},
            {"_id": _oid(931), "tenant_id": ids["t1"], "agent_id": ids["a1"], "user_id": ids["u1"], "at": old_20d, "action": "approve"},  # EXPIRED (> 14d)
        ],
    )

    # Retired collection (must be skipped cleanly)
    _write_bson_coll(dump_dir, "growth_daily", [{"_id": "legacy:1", "day": "2026-12-01", "value": 42}])

    return ids


def main() -> int:
    test_bson_codec_all_types()
    print("[OK] BSON codec round-trip (all wire types)")

    ref_iso = "2026-12-15T12:00:00Z"
    ref_ms = migrate.parse_reference_time_ms(ref_iso)

    pg = EphemeralPg17(RUNTIME_DIR)
    try:
        pg.start()
        print(f"[OK] Ephemeral PostgreSQL 17.12 started at {pg.pg_url}")

        with tempfile.TemporaryDirectory(prefix="mh_etl_dump_") as td:
            dump_dir = Path(td)
            ids = build_synthetic_dump(dump_dir, ref_ms)

            # 0. P0-4: CLI mode exclusivity & strict zero-DB-write guarantee for --dry-run
            for bad_argv in (
                ["--dump-dir", str(dump_dir), "--pg-url", pg.pg_url, "--dry-run", "--migrate-and-verify"],
                ["--dump-dir", str(dump_dir), "--pg-url", pg.pg_url, "--dry-run", "--truncate-first"],
                ["--dump-dir", str(dump_dir), "--pg-url", pg.pg_url, "--dry-run", "--apply-schema"],
                ["--dump-dir", str(dump_dir), "--pg-url", pg.pg_url, "--verify", "--truncate-first"],
                ["--dump-dir", str(dump_dir), "--pg-url", pg.pg_url, "--schema", "Bad;Drop"],
            ):
                threw = False
                try:
                    migrate.parse_args(bad_argv)
                except SystemExit as exc:
                    threw = (exc.code != 0)
                assert threw, f"Expected parse_args to reject {bad_argv!r}"

            orig_run = migrate.subprocess.run
            orig_popen = migrate.subprocess.Popen
            def _forbid_db(*_a, **_kw):
                raise AssertionError("DB subprocess must NEVER be invoked during --dry-run!")
            migrate.subprocess.run = _forbid_db  # type: ignore[assignment]
            migrate.subprocess.Popen = _forbid_db  # type: ignore[assignment]
            try:
                rc = migrate.main([
                    "--dump-dir", str(dump_dir),
                    "--pg-url", pg.pg_url,
                    "--dry-run",
                    "--cutoff-utc", ref_iso,
                ])
                assert rc == 0, f"dry-run failed: rc={rc}"
            finally:
                migrate.subprocess.run = orig_run  # type: ignore[assignment]
                migrate.subprocess.Popen = orig_popen  # type: ignore[assignment]
            print("[OK] P0-4: mutually exclusive modes + zero DB writes on --dry-run verified")

            # 1. P0-1: Fail-closed checks (empty dump dir, unknown --tables)
            with tempfile.TemporaryDirectory(prefix="mh_etl_empty_") as empty_td:
                empty_dir = Path(empty_td)
                failed_empty = False
                try:
                    migrate.main(["--dump-dir", str(empty_dir), "--dry-run", "--cutoff-utc", ref_iso])
                except ValueError as exc:
                    failed_empty = "Required core collection" in str(exc)
                assert failed_empty, "Expected empty dump dir to fail closed without --allow-empty-core"
                assert migrate.main([
                    "--dump-dir", str(empty_dir),
                    "--dry-run",
                    "--allow-empty-core",
                    "--cutoff-utc", ref_iso,
                ]) == 0, "Expected --allow-empty-core to allow empty dry-run"

            rc_unk = migrate.main([
                "--dump-dir", str(dump_dir),
                "--dry-run",
                "--tables", "no_such_table",
                "--cutoff-utc", ref_iso,
            ])
            assert rc_unk == 2, f"Expected unknown --tables to exit 2, got {rc_unk}"
            print("[OK] P0-1: empty dump dir & unknown --tables fail closed")

            # 2. Full migrate + verify + pinned manifest (P0-5, P1-2, P2-1)
            rep_path = dump_dir / "report.json"
            manifest_path = dump_dir / "manifest.json"
            rc = migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--apply-schema",
                "--migrate-and-verify",
                "--cutoff-utc", ref_iso,
                "--manifest", str(manifest_path),
                "--json-report", str(rep_path),
            ])
            assert rc == 0, f"migrate-and-verify failed: rc={rc}"
            rep = json.loads(rep_path.read_text())
            assert rep["verdict"] == "PASS"
            assert rep["target"] == {"database": "meshharbor_etl_test", "schema": "public"}
            assert rep["migration"]["lossy_coercions"]["by_kind"].get("nul_stripped", 0) >= 3
            assert rep["verification"]["verified_table_count"] == 94, (
                f"Expected all 94 schema tables verified, got {rep['verification']['verified_table_count']}"
            )
            assert len(rep["verification"]["control_plane"]["agents"]["checksum_fields"]) >= 60

            # Standalone --verify using ONLY --manifest (no --cutoff-utc passed!) — P2-1
            rc_manifest_ver = migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--verify",
                "--manifest", str(manifest_path),
                "--json-only",
            ])
            assert rc_manifest_ver == 0, "Standalone --verify --manifest failed"
            print("[OK] P2-1: standalone --verify reused pinned cutoff_utc from manifest")

            # Verify --tables stats_meta actually runs a comparison & detects tamper (P0-1)
            assert migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--verify",
                "--tables", "stats_meta",
                "--cutoff-utc", ref_iso,
                "--json-only",
            ]) == 0
            run_psql_sql(pg.pg_url, "UPDATE stats_meta SET watermark_ms = 1 WHERE id = 'usage:1h';")
            assert migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--verify",
                "--tables", "stats_meta",
                "--cutoff-utc", ref_iso,
                "--json-only",
            ]) != 0, "Expected --verify --tables stats_meta to catch tamper!"
            run_psql_sql(pg.pg_url, f"UPDATE stats_meta SET watermark_ms = {ref_ms - 3_600_000} WHERE id = 'usage:1h';")
            print("[OK] P0-1: --verify --tables stats_meta verified and caught tamper")

            # Verify critical PG invariants directly via psql
            u1_row = run_psql_sql(
                pg.pg_url,
                f"SELECT email_identity, security_rev, pending_email_change_request_id FROM users WHERE id = '{ids['u1']}';",
                fetch_rows=True,
            ).strip()
            assert u1_row == f"alice.admin@example.com\t3\t{ids['pec_req']}", f"Unexpected u1_row: {u1_row!r}"

            u2_srev = run_psql_sql(
                pg.pg_url,
                f"SELECT security_rev IS NULL FROM users WHERE id = '{ids['u2']}';",
                fetch_rows=True,
            ).strip()
            assert u2_srev == "t", f"Expected missing security_rev to remain NULL, got {u2_srev!r}"

            rc_all_null = run_psql_sql(
                pg.pg_url,
                f"SELECT kind, target_id IS NULL FROM rc_resume_scope WHERE id = '{ids['rc_all']}';",
                fetch_rows=True,
            ).strip()
            assert rc_all_null == "all\tt", f"Unexpected rc_resume_scope all row: {rc_all_null!r}"

            retired_cnt = run_psql_sql(
                pg.pg_url,
                f"SELECT COUNT(*) FROM overlay_node_retired_keys WHERE node_id = '{ids['n1']}';",
                fetch_rows=True,
            ).strip()
            assert retired_cnt == "2", f"Expected 2 derived retired keys, got {retired_cnt!r}"

            meta_rev = run_psql_sql(
                pg.pg_url,
                f"SELECT revocation_closed_revision FROM device_invite_feature_meta WHERE invite_id = '{ids['inv1']}';",
                fetch_rows=True,
            ).strip()
            assert meta_rev == "2", f"Expected derived device_invite_feature_meta rev=2, got {meta_rev!r}"

            rs_totals = run_psql_sql(
                pg.pg_url,
                f"SELECT stats->'transfer_totals'->'clipboard_to_host'->>'bytes' FROM remote_sessions WHERE id = '{ids['rs1']}';",
                fetch_rows=True,
            ).strip()
            assert rs_totals == "64", f"Expected transfer_totals merged in remote_sessions.stats, got {rs_totals!r}"

            # Check retention pruning counts
            assert rep["verification"]["telemetry"]["agent_logs"]["pg_count"] == 2
            assert rep["verification"]["telemetry"]["agent_logs"]["mongo_pruned"] == 1
            assert rep["verification"]["telemetry"]["stats_gpu"]["pg_count"] == 1
            assert rep["verification"]["telemetry"]["stats_machine"]["pg_count"] == 1
            assert rep["verification"]["telemetry"]["peer_relay_audit"]["pg_count"] == 1
            print("[OK] Initial --apply-schema --migrate-and-verify passed all SQL & retention assertions")

            # 3. Idempotent re-run WITHOUT --truncate-first
            rc = migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--migrate-and-verify",
                "--reference-time", ref_iso,
                "--json-only",
            ])
            assert rc == 0, "Idempotent re-run failed"
            print("[OK] Idempotent ON CONFLICT re-run passed")

            # 4. Clean re-run WITH --truncate-first
            rc = migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--truncate-first",
                "--migrate-and-verify",
                "--reference-time", ref_iso,
                "--json-only",
            ])
            assert rc == 0, "--truncate-first re-run failed"
            print("[OK] --truncate-first re-run passed")

            # 5. BYTEA hex (\x...) COPY round-trip verification
            run_psql_sql(pg.pg_url, "CREATE TABLE _bytea_test (id TEXT PRIMARY KEY, raw BYTEA NOT NULL);")
            bspec = TableSpec(
                name="_bytea_test",
                columns=(
                    ColumnSpec("id", "TEXT", True, None),
                    ColumnSpec("raw", "BYTEA", True, None),
                ),
                pk_columns=("id",),
            )
            load_table_via_copy(pg.pg_url, bspec, [{"id": "b1", "raw": BsonBinary(0, b"\x00\xde\xad\xbe\xef\xff")}])
            got_hex = run_psql_sql(pg.pg_url, "SELECT encode(raw, 'hex') FROM _bytea_test WHERE id = 'b1';", fetch_rows=True).strip()
            assert got_hex == "00deadbeefff", f"BYTEA mismatch: {got_hex!r}"
            print("[OK] BYTEA hex (\\x...) COPY round-trip verified")

            # 6. Negative tamper tests (proving --verify is a real hard cutover gate!)
            run_psql_sql(
                pg.pg_url,
                f"UPDATE agents SET agent_token_hash = 'tampered-hash' WHERE id = '{ids['a1']}';",
            )
            tamper_rep_path = dump_dir / "tamper.json"
            rc_tamper = migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--verify",
                "--reference-time", ref_iso,
                "--json-report", str(tamper_rep_path),
                "--json-only",
            ])
            assert rc_tamper != 0, "Expected --verify to FAIL on tampered agent_token_hash!"
            tamper_rep = json.loads(tamper_rep_path.read_text())
            assert tamper_rep["control_plane"]["agents"]["pass"] is False
            assert tamper_rep["control_plane"]["agents"]["first_diff"]["fields"][0]["field"] == "agent_token_hash"
            print("[OK] --verify caught 1-field tamper in agents.agent_token_hash (exit non-zero)")

            # Restore agent_token_hash, delete one row in rc_resume_scope -> verify PK-diff failure
            run_psql_sql(
                pg.pg_url,
                f"UPDATE agents SET agent_token_hash = 'sha256-live-agent-token-hash-001' WHERE id = '{ids['a1']}';"
                f"DELETE FROM rc_resume_scope WHERE id = '{ids['rc_all']}';",
            )
            rc_missing = migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--verify",
                "--reference-time", ref_iso,
                "--json-report", str(tamper_rep_path),
                "--json-only",
            ])
            assert rc_missing != 0, "Expected --verify to FAIL on missing rc_resume_scope row!"
            miss_rep = json.loads(tamper_rep_path.read_text())
            assert miss_rep["control_plane"]["rc_resume_scope"]["missing_in_pg_count"] == 1
            print("[OK] --verify caught missing PK in rc_resume_scope (exit non-zero)")

            # Restore rc_resume_scope cleanly via --truncate-first
            assert migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--truncate-first",
                "--migrate-and-verify",
                "--cutoff-utc", ref_iso,
                "--json-only",
            ]) == 0

            # 7. P0-2: Full-column SHA-256 tamper detection on previously UNCHECKED fields & tables
            tamper_cases = [
                (
                    "agents.gpu_inventory",
                    f"UPDATE agents SET gpu_inventory = '{{\"gpus\":[]}}'::jsonb WHERE id = '{ids['a1']}';",
                    "control_plane",
                    "agents",
                    "gpu_inventory",
                ),
                (
                    "overlay_networks.mtu",
                    f"UPDATE overlay_networks SET mtu = 1400 WHERE id = '{ids['net1']}';",
                    "control_plane",
                    "overlay_networks",
                    "mtu",
                ),
                (
                    "notifications.title",
                    f"UPDATE notifications SET title = 'tampered' WHERE id = '{ids['notif1']}';",
                    "control_plane",
                    "notifications",
                    "title",
                ),
                (
                    "device_invite_feature_meta.revocation_closed_revision",
                    f"UPDATE device_invite_feature_meta SET revocation_closed_revision = 99 WHERE invite_id = '{ids['inv1']}';",
                    "control_plane",
                    "device_invite_feature_meta",
                    "revocation_closed_revision",
                ),
                (
                    "stats_machine_1h.metrics",
                    "UPDATE stats_machine_1h SET metrics = '{\"cpu_pct\":99.9}'::jsonb;",
                    "control_plane",
                    "stats_machine_1h",
                    "metrics",
                ),
                (
                    "agent_logs.lines (telemetry full-column SHA-256)",
                    f"UPDATE agent_logs SET lines = '[]'::jsonb WHERE id = '{_oid(910)}';",
                    "telemetry",
                    "agent_logs",
                    "lines",
                ),
            ]
            for label, tamper_sql, section, tbl, expected_col in tamper_cases:
                run_psql_sql(pg.pg_url, tamper_sql)
                rc_t = migrate.main([
                    "--dump-dir", str(dump_dir),
                    "--pg-url", pg.pg_url,
                    "--verify",
                    "--cutoff-utc", ref_iso,
                    "--json-report", str(tamper_rep_path),
                    "--json-only",
                ])
                assert rc_t != 0, f"Expected --verify to FAIL on tampered {label}"
                trep = json.loads(tamper_rep_path.read_text())
                assert trep[section][tbl]["pass"] is False, f"Expected {section}.{tbl} to fail for {label}"
                diff_fields = [f["field"] for f in trep[section][tbl]["first_diff"]["fields"]]
                assert expected_col in diff_fields, f"Expected {expected_col} in {diff_fields} for {label}"
                # Restore via idempotent rerun
                assert migrate.main([
                    "--dump-dir", str(dump_dir),
                    "--pg-url", pg.pg_url,
                    "--migrate-and-verify",
                    "--cutoff-utc", ref_iso,
                    "--json-only",
                ]) == 0
            print("[OK] P0-2: full-column SHA-256 caught tampers across agents.gpu_inventory, overlay_networks.mtu, notifications, device_invite_feature_meta, stats_machine_1h, and agent_logs")

            # 8. P1-1: Derived child table reconciliation (0 child rows + parent-only --tables closure)
            _write_bson_coll(
                dump_dir,
                "device_invites",
                [
                    {
                        "_id": ids["inv1"],
                        "tenant_id": ids["t1"],
                        "inviter_user_id": ids["u1"],
                        "label": "guest-gpu-box",
                        "allow_role_ids": [ids["r1"]],
                        "features": {"ssh": True, "remote_desktop": True},
                        "features_revision": 3,
                        "revocation_pending": False,
                        "activation_pending": False,
                        "code_hash": "sha256-invite-code-hash",
                        "state": "enrolled",
                        "access_until": BsonDateTime(ref_ms + 7 * 86_400_000),
                        "created_at": BsonDateTime(ref_ms - 5 * 86_400_000),
                        "redeemed_at": BsonDateTime(ref_ms - 2 * 86_400_000),
                        "agent_id": ids["a1"],
                        "renewals": [],
                        "hosts": [{"agent_id": ids["a1"], "tenant_id": ids["t1"]}],
                        "gpu_server": True,
                        # Feature-meta fields intentionally removed!
                    }
                ],
            )
            assert migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--truncate-first",
                "--migrate-and-verify",
                "--tables", "device_invites",
                "--cutoff-utc", ref_iso,
                "--json-only",
            ]) == 0, "Expected --truncate-first on device_invites to truncate stale device_invite_feature_meta"
            meta_after_trunc = run_psql_sql(
                pg.pg_url, "SELECT COUNT(*) FROM device_invite_feature_meta;", fetch_rows=True
            ).strip()
            assert meta_after_trunc == "0", f"Expected 0 child rows after truncate-first, got {meta_after_trunc!r}"

            # Insert stale child row and confirm non-truncate rerun ALSO reconciles it away
            run_psql_sql(
                pg.pg_url,
                f"INSERT INTO device_invite_feature_meta (invite_id, revocation_closed_revision) VALUES ('{ids['inv1']}', 7);",
            )
            assert migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--migrate-and-verify",
                "--tables", "device_invites",
                "--cutoff-utc", ref_iso,
                "--json-only",
            ]) == 0, "Expected non-truncate rerun to reconcile stale device_invite_feature_meta"
            meta_after_reconcile = run_psql_sql(
                pg.pg_url, "SELECT COUNT(*) FROM device_invite_feature_meta;", fetch_rows=True
            ).strip()
            assert meta_after_reconcile == "0", f"Expected 0 child rows after reconcile, got {meta_after_reconcile!r}"

            # Parent-only --tables overlay_nodes must auto-include overlay_node_retired_keys
            ov_rep_path = dump_dir / "ov_rep.json"
            assert migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--truncate-first",
                "--migrate-and-verify",
                "--tables", "overlay_nodes",
                "--cutoff-utc", ref_iso,
                "--json-report", str(ov_rep_path),
                "--json-only",
            ]) == 0
            ov_rep = json.loads(ov_rep_path.read_text())
            assert "overlay_node_retired_keys" in ov_rep["verification"]["control_plane"]
            assert ov_rep["verification"]["control_plane"]["overlay_node_retired_keys"]["pg_count"] == 2
            print("[OK] P1-1: derived child tables truncated, reconciled, and auto-included in closure")

            # 9. P0-5: Explicit custom --schema isolation & manifest schema guard
            custom_rep_path = dump_dir / "custom_schema_rep.json"
            assert migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--schema", "mh_custom_etl",
                "--apply-schema",
                "--migrate-and-verify",
                "--cutoff-utc", ref_iso,
                "--json-report", str(custom_rep_path),
                "--json-only",
            ]) == 0
            crep = json.loads(custom_rep_path.read_text())
            assert crep["target"] == {"database": "meshharbor_etl_test", "schema": "mh_custom_etl"}
            custom_u_cnt = run_psql_sql(
                pg.pg_url, "SELECT COUNT(*) FROM users;", fetch_rows=True, pg_schema="mh_custom_etl"
            ).strip()
            assert custom_u_cnt == "2"
            # Manifest written for public must reject --schema mh_custom_etl
            assert migrate.main([
                "--dump-dir", str(dump_dir),
                "--pg-url", pg.pg_url,
                "--schema", "mh_custom_etl",
                "--verify",
                "--manifest", str(manifest_path),
                "--json-only",
            ]) == 2
            print("[OK] P0-5: custom --schema isolation & target DB/schema verification passed")

            # 10. P0-6 + P1-2: Strict ObjectId validation, range checks & cross-table atomic rollback
            with tempfile.TemporaryDirectory(prefix="mh_etl_bad_") as bad_td:
                bad_dir = Path(bad_td)
                build_synthetic_dump(bad_dir, ref_ms)
                # Corrupt agents._id with non-24-hex ObjectId so users loads first, then agents fails!
                _write_bson_coll(
                    bad_dir,
                    "agents",
                    [
                        {
                            "_id": "not-a-valid-24-hex-oid",
                            "tenant_id": ids["t1"],
                            "owner_user_id": ids["u1"],
                            "machine_id": "m-bad",
                            "name": "bad",
                            "os": "linux",
                            "agent_version": "7.0.0",
                            "agent_token_hash": "h",
                            "status": "online",
                            "last_seen_at": BsonDateTime(ref_ms),
                            "created_at": BsonDateTime(ref_ms),
                            "updated_at": BsonDateTime(ref_ms),
                        }
                    ],
                )
                # Pre-create schema with empty tables so we can inspect rollback after failure
                schema_sql = migrate.default_schema_sql_path().read_text(encoding="utf-8")
                run_psql_sql(
                    pg.pg_url,
                    schema_sql + "\n" + migrate.AUXILIARY_META_DDL,
                    pg_schema="mh_atomic_rb",
                    create_schema=True,
                )
                threw_oid = False
                try:
                    migrate.main([
                        "--dump-dir", str(bad_dir),
                        "--pg-url", pg.pg_url,
                        "--schema", "mh_atomic_rb",
                        "--migrate",
                        "--cutoff-utc", ref_iso,
                    ])
                except ValueError as exc:
                    threw_oid = "Malformed 24-hex ObjectId" in str(exc)
                assert threw_oid, "Expected malformed ObjectId in agents.id to raise ValueError"
                rb_users = run_psql_sql(
                    pg.pg_url, "SELECT COUNT(*) FROM users;", fetch_rows=True, pg_schema="mh_atomic_rb"
                ).strip()
                assert rb_users == "0", f"Expected cross-table rollback (0 users), got {rb_users!r}"

            # Out-of-range SMALLINT must raise ValueError instead of silently clamping (P1-2)
            smallint_col = ColumnSpec("temp_max", "SMALLINT", False, None)
            threw_range = False
            try:
                migrate.coerce_to_pg_value(999_999, smallint_col, ref_ms, "stats_gpu")
            except ValueError:
                threw_range = True
            assert threw_range, "Expected out-of-range SMALLINT to raise ValueError"
            print("[OK] P0-6 + P1-2: malformed ObjectId rejected, out-of-range int rejected, cross-table rollback confirmed")

        print("\nALL PG 17 ETL SELF-TESTS PASSED!")
        return 0
    finally:
        pg.stop()
        print("[OK] Ephemeral PostgreSQL 17.12 cleaned up")


if __name__ == "__main__":
    sys.exit(main())
