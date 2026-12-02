"""行级争用锁（审定发证互斥）。

seedtrial-12 并发段（占位键「只读写证互斥」）配套加固：

* acquire/release 的角色核验从「只信令牌 role 角标」升级为
  ``authz_gate.resolve_actor``：同一事务连接内回查 users.role 并与令牌声明
  双写核对，只读/错位令牌不得抢锁或放锁（禁旁门）；
* 抢键改为 ``INSERT ... ON CONFLICT DO NOTHING`` + 回读持有者的原子序列，
  消除旧 check-then-upsert 在并发下两路都 200、后者覆盖持有者的竞态；
  同持有者重入仍续约（兼容既有 ``cert:demo`` 同用户重复获取用例）；
* 败方保持既有「争用失败」审计痕（审计读侧裁决为 contention/warn）。
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from auth import AuthHeader, require_user
from audit_svc import write_authz_trace
from authz_gate import DENY_ACTION, resolve_actor
from db import connect, now_iso, write_audit

router = APIRouter(tags=["locks"])


class LockIn(BaseModel):
    lock_key: str
    ttl_seconds: int = 300


@router.get("/api/locks")
def list_locks(authorization: AuthHeader):
    require_user(authorization)
    with connect() as conn:
        rows = conn.execute(
            "SELECT lock_key,holder,acquired_at,ttl_seconds FROM row_locks ORDER BY acquired_at DESC"
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/api/locks/acquire")
def acquire(body: LockIn, authorization: AuthHeader):
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")  # 原子抢键：开局取写锁，两路并发在此排队
        verdict = resolve_actor(conn, authorization)
        if not verdict["authorized"]:
            write_authz_trace(
                conn,
                verdict["username"],
                DENY_ACTION,
                "locks:acquire",
                {"endpoint": "/api/locks/acquire", "lock_key": body.lock_key,
                 "token_role": verdict["claim_role"], "db_role": verdict["db_role"],
                 "reason": verdict["reason"]},
            )
            conn.commit()
            raise HTTPException(403, "只读角色或角色声明与在册角色不符，不可获取争用锁")
        user = verdict["username"]

        # 原子抢键：冲突时不覆盖，再回读持有者判定胜败。
        conn.execute(
            """INSERT INTO row_locks(lock_key,holder,acquired_at,ttl_seconds)
               VALUES (?,?,?,?)
               ON CONFLICT(lock_key) DO NOTHING""",
            (body.lock_key, user, now_iso(), body.ttl_seconds),
        )
        row = conn.execute(
            "SELECT holder FROM row_locks WHERE lock_key=?", (body.lock_key,)
        ).fetchone()
        if row is not None and row["holder"] != user:
            write_audit(
                conn, user, "争用失败", body.lock_key,
                {"holder": row["holder"], "lock_key": body.lock_key},
            )
            conn.commit()  # 败方争用痕必须留存，再返回 409
            raise HTTPException(409, "资源已被占用")

        if row is not None and row["holder"] == user:
            # 同持有者重入：续约获取时刻与 TTL。
            conn.execute(
                "UPDATE row_locks SET acquired_at=?, ttl_seconds=? WHERE lock_key=?",
                (now_iso(), body.ttl_seconds, body.lock_key),
            )
        write_audit(conn, user, "获取锁", body.lock_key, {"lock_key": body.lock_key})
        conn.commit()
    return {"lock_key": body.lock_key, "holder": user}


@router.post("/api/locks/release")
def release(body: LockIn, authorization: AuthHeader):
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        verdict = resolve_actor(conn, authorization)
        if not verdict["authorized"]:
            write_authz_trace(
                conn,
                verdict["username"],
                DENY_ACTION,
                "locks:release",
                {"endpoint": "/api/locks/release", "lock_key": body.lock_key,
                 "token_role": verdict["claim_role"], "db_role": verdict["db_role"],
                 "reason": verdict["reason"]},
            )
            conn.commit()
            raise HTTPException(403, "只读角色或角色声明与在册角色不符，不可释放争用锁")
        user = verdict["username"]
        row = conn.execute(
            "SELECT holder FROM row_locks WHERE lock_key=?", (body.lock_key,)
        ).fetchone()
        if not row:
            return {"released": False}
        if row["holder"] != user:
            raise HTTPException(403, "非锁持有人不可释放")
        conn.execute("DELETE FROM row_locks WHERE lock_key=?", (body.lock_key,))
        write_audit(conn, user, "释放锁", body.lock_key, {"lock_key": body.lock_key})
        conn.commit()
    return {"released": True}
