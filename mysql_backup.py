"""Optional MySQL backup adapter for PyMonitor's existing SQLite database.

SQLite remains the application's primary database. This module only writes
snapshots to a remote MySQL-compatible service and reads them for restoration.
"""
from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any

log = logging.getLogger("pymonitor.mysql_backup")

# Historical probe results are intentionally excluded to keep cloud backups small.
# Current monitor configuration and incident records are retained.
TABLES = (
    "users", "groups", "monitors", "incidents", "app_settings", "region_agents",
)
LEGACY_HISTORY_TABLES = {"checks", "region_checks"}
REQUIRED_COLUMNS = {
    "users": {"id", "username", "password_hash", "created_at"},
    "groups": {"id", "name", "sort_order", "created_at"},
    "monitors": {"id", "name", "url", "monitor_type", "interval_seconds", "timeout_seconds", "timezone", "enabled", "created_at", "group_id"},
    "incidents": {"id", "monitor_id", "started_at", "ended_at", "status", "reason"},
    "app_settings": {"key", "value"},
    "region_agents": {"region", "last_seen", "agent_version"},
}


def _normalized_config(config: dict[str, Any]) -> dict[str, Any]:
    cfg = dict(config or {})
    cfg["host"] = str(cfg.get("host", "")).strip()
    cfg["port"] = int(cfg.get("port") or 3306)
    cfg["database"] = str(cfg.get("database", "")).strip()
    cfg["username"] = str(cfg.get("username", "")).strip()
    cfg["password"] = str(cfg.get("password", ""))
    cfg["tls_mode"] = str(cfg.get("tls_mode", "required")).lower()
    cfg["ca_cert"] = str(cfg.get("ca_cert", "")).strip()
    cfg["username_suffix"] = bool(cfg.get("username_suffix", False))
    cfg["driver"] = str(cfg.get("driver", "auto")).lower()
    cfg["connect_timeout"] = max(3, min(int(cfg.get("connect_timeout") or 10), 60))
    if not cfg["host"] or not cfg["database"] or not cfg["username"] or not cfg["password"]:
        raise ValueError("请完整填写 MySQL 主机、数据库、用户名和密码")
    if not (1 <= cfg["port"] <= 65535):
        raise ValueError("MySQL 端口必须在 1-65535 之间")
    if cfg["tls_mode"] not in {"required", "verify_ca", "verify_identity", "disabled"}:
        raise ValueError("不支持的 TLS 模式")
    if cfg["tls_mode"] in {"verify_ca", "verify_identity"} and not cfg["ca_cert"]:
        raise ValueError("当前 TLS 模式需要填写 CA 证书 PEM 内容")
    if cfg["driver"] not in {"auto", "pymysql", "mysql_connector"}:
        raise ValueError("不支持的 MySQL 驱动")
    if cfg["username_suffix"]:
        label = cfg["host"].split(".", 1)[0]
        if label and not cfg["username"].endswith("." + label):
            cfg["username"] = cfg["username"] + "." + label
    return cfg


def _connect_pymysql(cfg):
    import pymysql
    kwargs = dict(
        host=cfg["host"], port=cfg["port"], user=cfg["username"],
        password=cfg["password"], database=cfg["database"],
        charset="utf8mb4", connect_timeout=cfg["connect_timeout"],
        read_timeout=max(30, cfg["connect_timeout"]),
        write_timeout=max(30, cfg["connect_timeout"]), autocommit=False,
    )
    mode = cfg["tls_mode"]
    if mode == "disabled":
        kwargs["ssl_disabled"] = True
    elif mode == "required":
        # TLS encryption without custom CA pinning; SNI is derived from the
        # complete hostname by the driver during TLS negotiation.
        kwargs["ssl"] = {}
    else:
        import ssl
        context = ssl.create_default_context(cadata=cfg["ca_cert"])
        context.check_hostname = mode == "verify_identity"
        context.verify_mode = ssl.CERT_REQUIRED
        kwargs["ssl"] = context
    return pymysql.connect(**kwargs), "PyMySQL"


def _connect_mysql_connector(cfg):
    import mysql.connector
    mode = cfg["tls_mode"]
    kwargs = dict(
        host=cfg["host"], port=cfg["port"], user=cfg["username"],
        password=cfg["password"], database=cfg["database"],
        connection_timeout=cfg["connect_timeout"], autocommit=False,
        charset="utf8mb4", use_unicode=True,
    )
    if mode == "disabled":
        kwargs["ssl_disabled"] = True
    elif mode == "required":
        kwargs["ssl_disabled"] = False
    else:
        import tempfile, os
        # Connector/Python accepts a CA file path. Materialize the configured
        # PEM only for the duration of this connection.
        fd, ca_path = tempfile.mkstemp(prefix="pymonitor-mysql-ca-", suffix=".pem")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(cfg["ca_cert"])
            kwargs["ssl_ca"] = ca_path
            kwargs["ssl_verify_cert"] = True
            kwargs["ssl_verify_identity"] = mode == "verify_identity"
            conn = mysql.connector.connect(**kwargs)
        finally:
            try: os.unlink(ca_path)
            except OSError: pass
        return conn, "MySQL Connector/Python"
    return mysql.connector.connect(**kwargs), "MySQL Connector/Python"


def connect(config):
    cfg = _normalized_config(config)
    driver = cfg["driver"]
    attempts = [driver] if driver != "auto" else ["pymysql", "mysql_connector"]
    errors = []
    for item in attempts:
        try:
            if item == "pymysql":
                return _connect_pymysql(cfg)
            return _connect_mysql_connector(cfg)
        except ImportError:
            errors.append(f"{item}: 未安装驱动")
        except Exception as exc:
            errors.append(f"{item}: {str(exc)[:240]}")
            if driver != "auto":
                raise RuntimeError("MySQL 连接失败：" + "；".join(errors)) from exc
    raise RuntimeError("MySQL 驱动连接尝试失败：" + "；".join(errors) + "。可在设置中手动切换驱动。")


def _execute(cursor, sql, params=None):
    cursor.execute(sql, params or ())


def _dict_rows(cursor, rows):
    if rows and isinstance(rows[0], dict):
        return rows
    names = [d[0] for d in (cursor.description or [])]
    return [dict(zip(names, row)) for row in rows]


def test_connection(config):
    conn, driver = connect(config)
    try:
        cur = conn.cursor()
        _execute(cur, "SELECT VERSION()")
        row = cur.fetchone()
        version = next(iter(row.values())) if isinstance(row, dict) else row[0]
        conn.rollback()
        return {"driver": driver, "version": str(version)}
    finally:
        conn.close()


def ensure_backup_tables(conn):
    cur = conn.cursor()
    _execute(cur, """CREATE TABLE IF NOT EXISTS pymonitor_backup_sets (
        backup_id VARCHAR(36) NOT NULL PRIMARY KEY,
        created_at BIGINT NOT NULL,
        source_version VARCHAR(32) NOT NULL,
        row_counts LONGTEXT NOT NULL,
        note VARCHAR(255) NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'completed',
        progress_json LONGTEXT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    _execute(cur, """CREATE TABLE IF NOT EXISTS pymonitor_backup_rows (
        backup_id VARCHAR(36) NOT NULL,
        table_name VARCHAR(64) NOT NULL,
        row_no BIGINT NOT NULL,
        payload LONGTEXT NOT NULL,
        PRIMARY KEY (backup_id, table_name, row_no),
        INDEX idx_pymonitor_backup_rows_id (backup_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    # Upgrade backup metadata tables created by earlier PyMonitor builds.
    _execute(cur, "SHOW COLUMNS FROM pymonitor_backup_sets")
    columns = {row[0] if not isinstance(row, dict) else row.get("Field") for row in cur.fetchall()}
    if "status" not in columns:
        _execute(cur, "ALTER TABLE pymonitor_backup_sets ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'completed'")
    if "progress_json" not in columns:
        _execute(cur, "ALTER TABLE pymonitor_backup_sets ADD COLUMN progress_json LONGTEXT NULL")


def _scalar(cur, sql, params=()):
    _execute(cur, sql, params)
    row = cur.fetchone()
    if isinstance(row, dict):
        return next(iter(row.values()))
    return row[0] if row else 0


def create_backup(config, sqlite_conn, retention=14, batch_size=100):
    """Create or resume a backup, committing each bounded batch to MySQL."""
    if not sqlite_conn.in_transaction:
        sqlite_conn.execute("BEGIN")
    conn, driver = connect(config)
    now = int(time.time())
    batch_size = max(20, min(int(batch_size), 500))
    try:
        ensure_backup_tables(conn)
        cur = conn.cursor()
        _execute(cur, "SELECT backup_id,created_at,row_counts,progress_json FROM pymonitor_backup_sets WHERE status='running' ORDER BY created_at DESC LIMIT 1")
        pending = cur.fetchone()
        if pending:
            if isinstance(pending, dict):
                backup_id = pending["backup_id"]
                created_at = int(pending["created_at"])
                counts = json.loads(pending.get("row_counts") or "{}")
                progress = json.loads(pending.get("progress_json") or "{}")
            else:
                backup_id, created_at, raw_counts, raw_progress = pending
                counts = json.loads(raw_counts or "{}")
                progress = json.loads(raw_progress or "{}")
        else:
            backup_id = str(uuid.uuid4())
            created_at = now
            counts, progress = {}, {}
            _execute(cur, "INSERT INTO pymonitor_backup_sets(backup_id,created_at,source_version,row_counts,note,status,progress_json) VALUES(%s,%s,%s,%s,%s,%s,%s)",
                     (backup_id, now, "4.1", "{}", "分批备份（不含历史检测记录）", "running", "{}"))
            conn.commit()

        for table in TABLES:
            # Existing row count is the durable checkpoint for this table.
            completed = int(progress.get(table, 0))
            src = sqlite_conn.execute(f"SELECT * FROM {table}")
            columns = [d[0] for d in src.description]
            skipped = 0
            while skipped < completed:
                old_batch = src.fetchmany(min(batch_size, completed - skipped))
                if not old_batch:
                    raise RuntimeError(f"本地数据表 {table} 在断点续传时发生变化，请重新发起备份")
                skipped += len(old_batch)
            row_no = completed
            while True:
                rows = src.fetchmany(batch_size)
                if not rows:
                    break
                batch = []
                for row in rows:
                    payload = {key: row[key] for key in columns}
                    batch.append((backup_id, table, row_no, json.dumps(payload, ensure_ascii=False, separators=(",", ":"))))
                    row_no += 1
                cur.executemany("INSERT INTO pymonitor_backup_rows(backup_id,table_name,row_no,payload) VALUES(%s,%s,%s,%s)", batch)
                progress[table] = row_no
                counts[table] = row_no
                _execute(cur, "UPDATE pymonitor_backup_sets SET row_counts=%s,progress_json=%s WHERE backup_id=%s",
                         (json.dumps(counts, ensure_ascii=False), json.dumps(progress, ensure_ascii=False), backup_id))
                conn.commit()  # durable checkpoint after every batch
            progress[table] = row_no
            counts[table] = row_no
            _execute(cur, "UPDATE pymonitor_backup_sets SET row_counts=%s,progress_json=%s WHERE backup_id=%s",
                     (json.dumps(counts, ensure_ascii=False), json.dumps(progress, ensure_ascii=False), backup_id))
            conn.commit()

        _execute(cur, "UPDATE pymonitor_backup_sets SET status='completed',note=%s,row_counts=%s,progress_json=%s WHERE backup_id=%s",
                 ("已完成；不含 checks / region_checks 历史检测记录", json.dumps(counts, ensure_ascii=False), json.dumps(progress, ensure_ascii=False), backup_id))
        conn.commit()
        try:
            retention = max(1, min(int(retention), 365))
            _execute(cur, "SELECT backup_id FROM pymonitor_backup_sets WHERE status='completed' ORDER BY created_at DESC")
            ids = cur.fetchall()
            ids = [r[0] if not isinstance(r, dict) else r["backup_id"] for r in ids]
            for old_id in ids[retention:]:
                _execute(cur, "DELETE FROM pymonitor_backup_rows WHERE backup_id=%s", (old_id,))
                _execute(cur, "DELETE FROM pymonitor_backup_sets WHERE backup_id=%s", (old_id,))
            conn.commit()
        except Exception:
            conn.rollback()
            log.exception("MySQL backup retention cleanup failed")
        return {"backup_id": backup_id, "created_at": created_at, "counts": counts, "driver": driver, "resumed": bool(pending)}
    except Exception:
        conn.rollback()
        log.exception("MySQL backup paused; next run will resume from the last committed batch")
        raise
    finally:
        conn.close()

def list_backups(config, limit=20):
    conn, _ = connect(config)
    try:
        ensure_backup_tables(conn)
        conn.commit()
        cur = conn.cursor()
        _execute(cur, "SELECT backup_id,created_at,source_version,row_counts,note FROM pymonitor_backup_sets ORDER BY created_at DESC LIMIT %s", (max(1, min(int(limit), 100)),))
        rows = cur.fetchall()
        if rows and not isinstance(rows[0], dict):
            rows = _dict_rows(cur, rows)
        result = []
        for row in rows:
            counts = row.get("row_counts") or "{}"
            try: counts = json.loads(counts)
            except Exception: counts = {}
            result.append({"backup_id": row["backup_id"], "created_at": int(row["created_at"]),
                           "source_version": row.get("source_version", "4.1"), "counts": counts,
                           "total_rows": sum(int(v) for v in counts.values()), "note": row.get("note")})
        return result
    finally:
        conn.close()


def restore_backup(config, sqlite_conn, backup_id, safety_path):
    conn, _ = connect(config)
    try:
        cur = conn.cursor()
        _execute(cur, "SELECT backup_id FROM pymonitor_backup_sets WHERE backup_id=%s", (backup_id,))
        if not cur.fetchone():
            raise ValueError("找不到所选 MySQL 备份记录")
        _execute(cur, "SELECT table_name,row_no,payload FROM pymonitor_backup_rows WHERE backup_id=%s ORDER BY table_name,row_no", (backup_id,))
        rows = cur.fetchall()
        if rows and isinstance(rows[0], dict):
            records = rows
        else:
            records = [dict(zip([d[0] for d in cur.description], row)) for row in rows]
        grouped = {name: [] for name in TABLES}
        for item in records:
            table = item["table_name"]
            if table in LEGACY_HISTORY_TABLES:
                # Older backups may contain these large tables; deliberately skip them.
                continue
            if table not in grouped:
                raise ValueError("备份中存在未知数据表")
            data = json.loads(item["payload"])
            if not isinstance(data, dict) or not set(data).issubset(REQUIRED_COLUMNS[table]):
                raise ValueError("备份字段校验失败：" + table)
            if not REQUIRED_COLUMNS[table].issubset(data):
                raise ValueError("备份字段不完整：" + table)
            grouped[table].append(data)
        if any(name not in grouped for name in TABLES) or not grouped["users"]:
            raise ValueError("备份内容不完整或缺少管理员数据")
        # Make a separate SQLite rollback snapshot before touching live data.
        import sqlite3
        with sqlite3.connect(safety_path) as safety:
            sqlite_conn.backup(safety)
        sqlite_conn.execute("PRAGMA foreign_keys=OFF")
        try:
            sqlite_conn.execute("BEGIN IMMEDIATE")
            # Clear history tables too, so restoring a history-free backup cannot leave stale local history.
            for table in ("region_checks", "checks", "incidents", "monitors", "groups", "users", "app_settings", "region_agents"):
                sqlite_conn.execute(f"DELETE FROM {table}")
            for table in ("users", "groups", "monitors", "incidents", "app_settings", "region_agents"):
                for item in grouped[table]:
                    cols = list(item.keys())
                    placeholders = ",".join("?" for _ in cols)
                    sqlite_conn.execute(f"INSERT INTO {table} ({','.join(cols)}) VALUES ({placeholders})", [item[c] for c in cols])
            sqlite_conn.commit()
        except Exception:
            sqlite_conn.rollback()
            raise
        finally:
            sqlite_conn.execute("PRAGMA foreign_keys=ON")
        return {"backup_id": backup_id, "counts": {k: len(v) for k, v in grouped.items()}}
    finally:
        conn.close()
