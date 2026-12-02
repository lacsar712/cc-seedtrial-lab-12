"""审计与变更历史。

seedtrial-12 联改的第二处鉴权闸（与 certificate_svc 的发证闸成对）：

1. ``record_authz_trace``：证书服务/锁服务在拒写时调用，以**独立连接、独立
   事务**落「鉴权驳回 / 鉴权争用」痕，不随发证事务回滚——甲路径下发证事务
   失败、正式证表零增，而驳回/争用痕必须在操作审计页留得住；
2. 审计读口给每条流水补 ``actor_role / verdict / tone / verdict_label``：
   只读主体却留下「正式审定发证 / 草案升正」成功痕时裁决为 ``spoofed/bad``
   （盯审定证书页的假绿根因），驳回判 ``denied/bad``，争用判
   ``contention/warn``；
3. 新增 ``GET /api/audit/authz_traces`` 专读口，只回鉴权驳回与互斥争用痕，
   供操作审计页「鉴权闸痕迹」面板渲染。

审计读口本身维持 ``require_user``：只读角色仍可翻看审计（只读职责所需），
鉴权闸守的是**写正式证册**的口，不是审计读口。
"""
from __future__ import annotations

from fastapi import APIRouter, Query

from auth import AuthHeader, require_user
from authz_gate import (
    CERT_FORMAL_WRITE_ACTIONS,
    CONTENTION_ACTION,
    DENY_ACTION,
    LOCK_CONTENTION_ACTION,
    DISPATCHER_ROLES,
    VERDICT_LABELS,
    actor_role_map,
)
from db import connect, write_audit

router = APIRouter(tags=["audit"])

#: 鉴权闸专读口覆盖的动作（角色驳回 + 两类争用痕）。
AUTHZ_TRACE_ACTIONS: tuple[str, ...] = (DENY_ACTION, CONTENTION_ACTION, LOCK_CONTENTION_ACTION)
_BAD_ACTIONS = frozenset({DENY_ACTION})
_WARN_ACTIONS = frozenset({CONTENTION_ACTION, LOCK_CONTENTION_ACTION})


def write_authz_trace(conn, actor: str, action: str, target: str, detail: dict) -> None:
    """在调用方事务连接内写鉴权闸痕迹（与闸裁决同事务）。

    拒写分支须由调用方显式 ``conn.commit()`` 留存痕迹后再抛 HTTPException；
    这样甲路径的发证事务虽不产生任何正式证行，驳回/争用痕仍在审计流水里。
    """
    write_audit(conn, actor, action, target, detail)


def record_authz_trace(actor: str, action: str, target: str, detail: dict) -> None:
    """独立连接、独立事务写鉴权闸痕迹（供没有外层事务的调用方）。"""
    with connect() as conn:
        write_audit(conn, actor, action, target, detail)
        conn.commit()


def decorate_audit_row(row: dict, role_map: dict[str, str]) -> dict:
    """给审计流水补服务端鉴权裁决，前端只许按 tone/verdict 渲染红黄绿。"""
    out = dict(row)
    actor = out.get("actor")
    out["actor_role"] = role_map.get(actor) if actor and actor != "system" else None

    action = out.get("action", "")
    if action in _BAD_ACTIONS:
        verdict, tone = "denied", "bad"
    elif action in _WARN_ACTIONS:
        verdict, tone = "contention", "warn"
    elif action in CERT_FORMAL_WRITE_ACTIONS and out["actor_role"] not in DISPATCHER_ROLES:
        # 错位令牌事故的审计侧镜像：observer 主体留下 formal 成功痕 = 假绿，必须染红。
        verdict, tone = "spoofed", "bad"
    else:
        verdict, tone = "ok", "ok"

    out["verdict"] = verdict
    out["tone"] = tone
    out["verdict_label"] = VERDICT_LABELS.get(verdict, verdict)
    return out


@router.get("/api/audit/logs")
def audit_logs(
    authorization: AuthHeader,
    limit: int = Query(80, ge=1, le=300),
    action: str | None = None,
):
    require_user(authorization)
    clauses = ["1=1"]
    params: list = []
    if action:
        clauses.append("action=?")
        params.append(action)
    sql = "SELECT * FROM audit_logs WHERE " + " AND ".join(clauses) + " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with connect() as conn:
        rows = conn.execute(sql, params).fetchall()
        role_map = actor_role_map(conn)
    return {"items": [decorate_audit_row(dict(r), role_map) for r in rows]}


@router.get("/api/audit/authz_traces")
def authz_traces(
    authorization: AuthHeader,
    limit: int = Query(200, ge=1, le=300),
):
    """鉴权闸痕迹专读口：鉴权驳回 + 「只读写证互斥」争用 + 锁争用失败。"""
    require_user(authorization)
    placeholders = ",".join("?" for _ in AUTHZ_TRACE_ACTIONS)
    sql = (
        "SELECT * FROM audit_logs WHERE action IN (" + placeholders + ") "
        "ORDER BY id DESC LIMIT ?"
    )
    with connect() as conn:
        rows = conn.execute(sql, [*AUTHZ_TRACE_ACTIONS, limit]).fetchall()
        role_map = actor_role_map(conn)
    return {
        "items": [decorate_audit_row(dict(r), role_map) for r in rows],
        "actions": list(AUTHZ_TRACE_ACTIONS),
    }


@router.get("/api/audit/history")
def change_history(authorization: AuthHeader, table: str | None = None, limit: int = 80):
    require_user(authorization)
    with connect() as conn:
        if table:
            rows = conn.execute(
                "SELECT * FROM change_history WHERE table_name=? ORDER BY id DESC LIMIT ?",
                (table, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM change_history ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
    return {"items": [dict(r) for r in rows]}
