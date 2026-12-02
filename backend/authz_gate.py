"""seedtrial-12 鉴权闸（甲路径）：令牌角色声明 × users 在册角色 双写核对。

现网 HMAC 令牌机制（``auth.parse_token`` 的签名/过期校验）保持不变，其它服务
继续使用 ``auth.require_dispatcher``；本闸只在「正式证 / 互斥锁」写口、且在
调用方已打开的**同一事务连接**内回查 ``users.role``：

* 令牌主体不在册 / 在册角色为只读（observer）/ 令牌 role 与库内 role 错位
  → ``authorized=False``，调用方必须让发证事务失败回滚、正式证表零增，
    并经审计服务落独立的「鉴权驳回」痕；
* 一致且在册角色属于 dispatcher/admin → 返回权威 username 作为落证 created_by。

并发段占位键「只读写证互斥」与鉴权痕迹动作常量也集中在本模块，供
certificate_svc / locks_svc / audit_svc / tests / race_st_f12_ro 同口径引用。
并发互斥设计不写入取舍册正文（任务约束：并发段另起）。
"""
from __future__ import annotations

from typing import Any

from auth import parse_token

#: 允许调度写口的在册角色（与 auth.require_dispatcher 的现网口径一致）。
DISPATCHER_ROLES = ("dispatcher", "admin")

#: 并发段占位互斥键（任务指定字面量，禁止改名）。
MUTEX_KEY = "只读写证互斥"

#: 只读/错位令牌撞角色闸的驳回痕动作（审计服务联改口径）。
DENY_ACTION = "鉴权驳回"
#: 未持锁方抢「只读写证互斥」败阵的争用痕动作（证书发证闸）。
CONTENTION_ACTION = "鉴权争用"
#: 锁服务既有争用动作，保持现网审计口径不变。
LOCK_CONTENTION_ACTION = "争用失败"

#: 会把证册写成 formal 的成功动作；审计读侧据此识别「只读主体假成功」。
CERT_FORMAL_WRITE_ACTIONS = ("正式审定发证", "草案升正")
CERT_WRITE_ACTIONS = ("正式审定发证", "草案升正", "审定草案")

#: 读侧裁决 → 中文文案（证书页/审计页共用，避免前后端口径漂移）。
VERDICT_LABELS: dict[str, str] = {
    "verified": "调度签发·已核验",
    "rejected": "只读/错位写出·鉴权驳回",
    "denied": "鉴权驳回",
    "contention": "互斥争用·败阵",
    "spoofed": "只读主体假成功·越权",
    "ok": "正常",
    "draft": "影子草案",
    "voided": "已作废",
}


def resolve_actor(conn, authorization: str | None) -> dict[str, Any]:
    """在调用方事务连接内解析令牌并回查在册角色。

    与 ``auth.require_dispatcher`` 不同，本函数**不直接抛 403**：它返回裁决
    字典，由写口在同一事务内决定落痕与响应，从而保证「核验 → 插入」同事务、
    拒绝即回滚。令牌签名/过期本身不合法时仍由 ``parse_token`` 抛 401。
    """
    claim = parse_token(authorization)
    username = claim["username"]
    row = conn.execute("SELECT role FROM users WHERE username=?", (username,)).fetchone()
    db_role = row["role"] if row is not None else None
    claim_role = claim["role"]

    if db_role is None:
        authorized = False
        reason = "令牌主体不在 users 在册名册"
    elif db_role not in DISPATCHER_ROLES:
        authorized = False
        reason = f"在册角色为 {db_role}（只读），禁止写正式证册"
    elif claim_role != db_role:
        authorized = False
        reason = f"令牌角色声明 {claim_role} 与在册角色 {db_role} 错位"
    else:
        authorized = True
        reason = "令牌角色与在册角色双写一致"

    return {
        "username": username,
        "claim_role": claim_role,
        "db_role": db_role,
        "authorized": authorized,
        "reason": reason,
    }


def actor_role_map(conn) -> dict[str, str]:
    """username → 在册 role，供审计/证书读侧给历史流水补权威角色裁决。"""
    return {r["username"]: r["role"] for r in conn.execute("SELECT username, role FROM users").fetchall()}
