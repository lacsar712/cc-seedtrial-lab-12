"""审定证书：正式须已封存 DUS；支持影子草案与升正。

seedtrial-12 主链路「只读禁写正式证册」· 甲路径（取舍册已择甲，不与乙混写）：

* 调度令牌核验（令牌角色声明 × ``users.role`` 在册角色双写核对）与证书行
  INSERT/UPDATE 在**同一事务连接**内完成；只读主体或角色角标错位 → 事务失败
  回滚、``certificates`` 正式表零增；审计服务另落独立「鉴权驳回」痕。
* 正式发证与草案升正还须通过并发段占位互斥键「只读写证互斥」：锁被他人持有
  时，未持锁方只记「鉴权争用」痕并收 409，正式证位禁写。
* 列表读口给每条证补服务端鉴权裁决（authz_state/display_tone/issuer_verified），
  前端证书页按裁决染红/绿，禁止只凭 cert_kind='formal' 刷成功绿。

现网令牌签名机制与其它服务的 ``require_dispatcher`` 口径维持不变；本闸只加在
证书写口（draft/promote/post_formal）这一正式证册边界。
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from auth import AuthHeader, require_user
from audit_svc import write_authz_trace
from authz_gate import (
    CONTENTION_ACTION,
    DENY_ACTION,
    DISPATCHER_ROLES,
    MUTEX_KEY,
    VERDICT_LABELS,
    actor_role_map,
    resolve_actor,
)
from db import connect, now_iso, sealed_dus_for_variety, write_audit
from i18n_labels import decorate_cert_item

router = APIRouter(tags=["certificate"])


class FormalCertIn(BaseModel):
    season_id: int
    variety_id: int
    conclusion: str = Field(min_length=2, max_length=200)


class DraftCertIn(BaseModel):
    season_id: int
    variety_id: int
    conclusion: str = Field(min_length=2, max_length=200)


class PromoteIn(BaseModel):
    season_id: int
    variety_id: int


def _next_cert_no(conn, season_id: int) -> str:
    n = conn.execute(
        "SELECT COUNT(*) c FROM certificates WHERE season_id=? AND cert_kind='formal'",
        (season_id,),
    ).fetchone()["c"]
    return f"CERT-{season_id}-{n + 1:04d}"


def _decorate_cert(row: dict, role_map: dict[str, str]) -> dict:
    """证书行 + 服务端鉴权裁决：读侧不许把只读主体的 formal 映成调度成功绿。"""
    out = decorate_cert_item(row)
    actor = out.get("created_by")
    issuer_role = role_map.get(actor) if actor else None
    verified = issuer_role in DISPATCHER_ROLES
    out["issuer_role"] = issuer_role
    out["issuer_verified"] = verified

    kind = out.get("cert_kind")
    if kind == "formal":
        if verified:
            out["authz_state"] = "verified"
            out["display_tone"] = "ok"
            out["authz_label"] = VERDICT_LABELS["verified"]
        else:
            # 事故遗留/错位令牌写出的 formal：页面必须显红（假绿修复的读侧闸）。
            out["authz_state"] = "rejected"
            out["display_tone"] = "bad"
            out["authz_label"] = VERDICT_LABELS["rejected"]
    elif kind == "draft":
        out["authz_state"] = "draft"
        out["display_tone"] = "warn"
        out["authz_label"] = VERDICT_LABELS["draft"]
    else:
        out["authz_state"] = "voided"
        out["display_tone"] = "warn"
        out["authz_label"] = VERDICT_LABELS["voided"]
    return out


def _authorize_cert_writer(conn, authorization: str | None, endpoint: str, scene: dict) -> str:
    """甲路同一事务内的权威鉴权闸。

    拒绝时：经审计服务用独立事务落「鉴权驳回」痕，再抛 403；调用方事务随
    异常回滚（本函数在拒写路径上未向 conn 写任何业务数据），正式证表零增。
    """
    verdict = resolve_actor(conn, authorization)
    if not verdict["authorized"]:
        # 痕迹写在本事务连接内；先提交留痕，再抛 403（正式证 INSERT 尚未发生）。
        write_authz_trace(
            conn,
            verdict["username"],
            DENY_ACTION,
            endpoint,
            {
                "endpoint": endpoint,
                "token_username": verdict["username"],
                "token_role": verdict["claim_role"],
                "db_role": verdict["db_role"],
                "reason": verdict["reason"],
                "season_id": scene.get("season_id"),
                "variety_id": scene.get("variety_id"),
            },
        )
        conn.commit()
        raise HTTPException(403, "只读角色或令牌角色与在册角色不符，禁止写正式证册")
    return verdict


def _check_formal_mutex(conn, user: str, endpoint: str, scene: dict) -> None:
    """并发段「只读写证互斥」闸：锁被他人持有时，败方只留争用痕、正式位禁写。"""
    lock = conn.execute(
        "SELECT holder FROM row_locks WHERE lock_key=?", (MUTEX_KEY,)
    ).fetchone()
    if lock is not None and lock["holder"] != user:
        write_authz_trace(
            conn,
            user,
            CONTENTION_ACTION,
            MUTEX_KEY,
            {
                "endpoint": endpoint,
                "attempt_holder": user,
                "lock_holder": lock["holder"],
                "season_id": scene.get("season_id"),
                "variety_id": scene.get("variety_id"),
            },
        )
        conn.commit()  # 争用痕独立留存；本事务无任何证书写入
        raise HTTPException(409, f"「{MUTEX_KEY}」正由 {lock['holder']} 持有，败阵方禁止写入正式证册")


@router.get("/api/certificates")
def list_certs(authorization: AuthHeader, season_id: int | None = None):
    require_user(authorization)
    with connect() as conn:
        if season_id:
            rows = conn.execute(
                """SELECT c.*, v.code AS variety_code, v.name AS variety_name, ts.code AS season_code
                   FROM certificates c
                   JOIN varieties v ON v.id=c.variety_id
                   JOIN trial_seasons ts ON ts.id=c.season_id
                   WHERE c.season_id=? ORDER BY c.id DESC""",
                (season_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT c.*, v.code AS variety_code, v.name AS variety_name, ts.code AS season_code
                   FROM certificates c
                   JOIN varieties v ON v.id=c.variety_id
                   JOIN trial_seasons ts ON ts.id=c.season_id
                   ORDER BY c.id DESC LIMIT 200"""
            ).fetchall()
        role_map = actor_role_map(conn)
    return {"items": [_decorate_cert(dict(r), role_map) for r in rows]}


@router.post("/api/certificates/draft")
def draft_cert(body: DraftCertIn, authorization: AuthHeader):
    scene = {"season_id": body.season_id, "variety_id": body.variety_id}
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")  # 开局即取写锁：核验与插入同事务，并发下排队不撞 BUSY 快照
        actor = _authorize_cert_writer(conn, authorization, "cert:draft", scene)
        user = actor["username"]
        cur = conn.execute(
            """INSERT INTO certificates(season_id,variety_id,dus_id,cert_no,cert_kind,conclusion,created_at,created_by)
               VALUES (?,?,?,?,?,?,?,?)""",
            (body.season_id, body.variety_id, None, None, "draft", body.conclusion, now_iso(), user),
        )
        write_audit(conn, user, "审定草案", f"var:{body.variety_id}",
                    {"authz": "token_role_db_role_verified"})
        conn.commit()
    return {"id": cur.lastrowid, "cert_kind": "draft"}


@router.post("/api/certificates/promote")
def promote_draft(body: PromoteIn, authorization: AuthHeader):
    scene = {"season_id": body.season_id, "variety_id": body.variety_id}
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")  # 开局即取写锁：核验与升正 UPDATE 同事务
        actor = _authorize_cert_writer(conn, authorization, "cert:promote", scene)
        user = actor["username"]
        _check_formal_mutex(conn, user, "cert:promote", scene)
        sealed = sealed_dus_for_variety(conn, body.season_id, body.variety_id)
        if not sealed:
            raise HTTPException(409, "无已封存 DUS，不可升正审定证")
        drafts = conn.execute(
            """SELECT * FROM certificates WHERE season_id=? AND variety_id=? AND cert_kind='draft'""",
            (body.season_id, body.variety_id),
        ).fetchall()
        if not drafts:
            raise HTTPException(404, "无可升正草案")
        promoted = 0
        cert_no = _next_cert_no(conn, body.season_id)
        for d in drafts:
            conn.execute(
                """UPDATE certificates SET cert_kind='formal', dus_id=?, cert_no=?, created_by=?
                   WHERE id=?""",
                (sealed["id"], f"{cert_no}-P{d['id']}", user, d["id"]),
            )
            promoted += 1
        write_audit(conn, user, "草案升正", f"season:{body.season_id}",
                    {"count": promoted, "authz": "token_role_db_role_verified"})
        conn.commit()
    return {"promoted": promoted}


@router.post("/api/certificates/post_formal")
def post_formal(body: FormalCertIn, authorization: AuthHeader):
    """正式发证（甲路径）：令牌×在册角色同事务双写核对 + 互斥键 + DUS 封存前置。

    任一闸失败都抛异常使事务回滚：只读/错位令牌 → 403 且 formal 零增；
    互斥败阵 → 409 且 formal 零增；DUS 未封存 → 409 且 formal 零增。
    """
    scene = {"season_id": body.season_id, "variety_id": body.variety_id}
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")  # 调度令牌核验与正式证插入放进同一事务（开局取写锁，并发串行）
        actor = _authorize_cert_writer(conn, authorization, "cert:post_formal", scene)
        user = actor["username"]
        _check_formal_mutex(conn, user, "cert:post_formal", scene)
        sealed = sealed_dus_for_variety(conn, body.season_id, body.variety_id)
        if not sealed:
            raise HTTPException(409, "未封存 DUS，禁止正式审定证回写")
        before = conn.execute(
            """SELECT COUNT(*) c FROM certificates
               WHERE season_id=? AND variety_id=? AND cert_kind='formal'""",
            (body.season_id, body.variety_id),
        ).fetchone()["c"]
        cert_no = _next_cert_no(conn, body.season_id)
        cur = conn.execute(
            """INSERT INTO certificates(season_id,variety_id,dus_id,cert_no,cert_kind,conclusion,created_at,created_by)
               VALUES (?,?,?,?,?,?,?,?)""",
            (
                body.season_id,
                body.variety_id,
                sealed["id"],
                cert_no,
                "formal",
                body.conclusion,
                now_iso(),
                user,
            ),
        )
        after = conn.execute(
            """SELECT COUNT(*) c FROM certificates
               WHERE season_id=? AND variety_id=? AND cert_kind='formal'""",
            (body.season_id, body.variety_id),
        ).fetchone()["c"]
        write_audit(
            conn,
            user,
            "正式审定发证",
            cert_no,
            {"before": before, "after": after, "dus_id": sealed["id"],
             "authz": "token_role_db_role_verified", "mutex_key": MUTEX_KEY},
        )
        conn.commit()
    return {
        "id": cur.lastrowid,
        "cert_no": cert_no,
        "formal_before": before,
        "formal_after": after,
        "dus_id": sealed["id"],
        "authz_state": "verified",
        "issuer_role": actor["db_role"],
    }
