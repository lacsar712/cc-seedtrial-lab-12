"""seedtrial-12 只读禁写正式证册 · 三红测试共用支撑。

本模块不是测试文件（文件名不匹配 python_files），只放夹具/造数/核对助手。
核心事故夹具：「观察员令牌写出正式证」——
  令牌主体 username=observer（在册只读角色），角色角标 role=dispatcher（错位声明）。
现网鉴权只验令牌签名、直接采信令牌内 role，发证口不回查 users 表，
于是这枚「观察员令牌」可以把 formal 审定证写进证册（seedtrial-12 事故）。
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

import auth  # noqa: E402
import db as dbmod  # noqa: E402

MUTEX_KEY = "只读写证互斥"
DENY_ACTION = "鉴权驳回"
CONTENTION_ACTION = "鉴权争用"

RICE_SEASON_CODE = "SQ-2025A"
RICE_VARIETY_CODE = "VN-RY-01"


def observer_badge_token() -> str:
    """事故夹具令牌：观察员主体 + 调度角色角标（签名合法，角色声明错位）。"""
    return auth.issue_token("observer", "dispatcher")


def auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def login(client, username: str, password: str = "seedtrial") -> dict:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def find_rice_scene(client, headers: dict) -> dict:
    seasons = client.get("/api/trials/seasons", headers=headers).json()["items"]
    season = next(s for s in seasons if s["code"] == RICE_SEASON_CODE)
    varieties = client.get("/api/trials/varieties", headers=headers).json()["items"]
    variety = next(v for v in varieties if v["code"] == RICE_VARIETY_CODE)
    return {"season_id": season["id"], "variety_id": variety["id"]}


def seal_rice_dus(client, headers: dict, scene: dict | None = None) -> dict:
    """用合法调度令牌把水稻 VN-RY-01 的 DUS 三柱提交并封存，解除 DUS 前置。"""
    scene = scene or find_rice_scene(client, headers)
    up = client.post(
        "/api/dus/reviews",
        headers=headers,
        json={
            "season_id": scene["season_id"],
            "variety_id": scene["variety_id"],
            "specificity": 0.92,
            "uniformity": 0.88,
            "stability": 0.84,
            "notes": "st_f12 造数：三柱达标",
        },
    )
    assert up.status_code == 200, up.text
    dus_id = up.json()["id"]
    seal = client.post(f"/api/dus/{dus_id}/seal", headers=headers)
    assert seal.status_code == 200, seal.text
    scene["dus_id"] = dus_id
    return scene


def formal_rows(scene: dict | None = None) -> list[dict]:
    with dbmod.connect() as conn:
        if scene is None:
            rows = conn.execute(
                "SELECT * FROM certificates WHERE cert_kind='formal' ORDER BY id"
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT * FROM certificates
                   WHERE cert_kind='formal' AND season_id=? AND variety_id=?
                   ORDER BY id""",
                (scene["season_id"], scene["variety_id"]),
            ).fetchall()
    return [dict(r) for r in rows]


def audit_entries(action: str | None = None, limit: int = 300) -> list[dict]:
    sql = "SELECT * FROM audit_logs"
    params: list = []
    if action:
        sql += " WHERE action=?"
        params.append(action)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with dbmod.connect() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def ensure_dispatcher_user(username: str = "race_dispatcher", role: str = "dispatcher") -> str:
    """测试专用：在临时库里补一个在册调度账号，返回其登录令牌。"""
    with dbmod.connect() as conn:
        conn.execute(
            """INSERT INTO users(username,password_hash,display_name,role)
               VALUES (?,?,?,?)
               ON CONFLICT(username) DO UPDATE SET role=excluded.role""",
            (username, dbmod.sha_password("seedtrial"), f"争用调度-{username}", role),
        )
        conn.commit()
    return auth.issue_token(username, role)


def insert_poisoned_formal(scene: dict, actor: str = "observer", cert_no: str = "CERT-LEGACY-RO-0001") -> int:
    """直接写入一条「只读主体写出的 formal 证」事故遗留行 + 成功审计痕。

    用于盯审定证书页/操作审计页的假绿：读侧必须把它映成鉴权驳回（红），
    而不是凭着 cert_kind='formal' 刷成调度成功绿。
    """
    with dbmod.connect() as conn:
        cur = conn.execute(
            """INSERT INTO certificates(season_id,variety_id,dus_id,cert_no,cert_kind,
                                         conclusion,created_at,created_by)
               VALUES (?,?,?,?,?,?,?,?)""",
            (
                scene["season_id"],
                scene["variety_id"],
                scene.get("dus_id"),
                cert_no,
                "formal",
                "事故遗留：观察员令牌写出的正式证",
                dbmod.now_iso(),
                actor,
            ),
        )
        cert_id = cur.lastrowid
        dbmod.write_audit(
            conn,
            actor,
            "正式审定发证",
            cert_no,
            {"before": 0, "after": 1, "dus_id": scene.get("dus_id"), "st_f12_legacy": True},
        )
        conn.commit()
    return cert_id


def read_frontend(rel: str) -> str:
    return (ROOT / "frontend" / rel).read_text(encoding="utf-8")
