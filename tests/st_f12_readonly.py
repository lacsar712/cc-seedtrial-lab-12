"""seedtrial-12 失败测甲 · 只读令牌仍插入 formal 审定证（必须先红）。

事故夹具「观察员令牌写出正式证」：
  令牌签名合法，但主体是在册只读账号 observer，角色角标却声明 dispatcher。
  旧发证口只验签名、直接采信令牌 role，不回查 users 表，
  于是这枚只读令牌把 formal 行写进 certificates 正式证册。

甲路径契约（本文件钉死）：
  调度令牌核验与正式证插入在同一事务内完成，发证口回查 users.role 并与
  令牌角色声明双写核对；只读主体 / 角色错位 → 事务失败（无 formal 增行），
  并由审计服务落独立的「鉴权驳回」痕。草案、升正两个旁门同闸。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _st_f12_support import (  # noqa: E402
    DENY_ACTION,
    auth_header,
    audit_entries,
    auth,
    formal_rows,
    login,
    observer_badge_token,
    seal_rice_dus,
)

pytestmark = pytest.mark.st_f12


def _post_formal(client, headers, scene, conclusion="seedtrial-12 甲路：驳回样本结论"):
    return client.post(
        "/api/certificates/post_formal",
        headers=headers,
        json={
            "season_id": scene["season_id"],
            "variety_id": scene["variety_id"],
            "conclusion": conclusion,
        },
    )


def test_observer_badge_token_write_formal_is_rejected_and_table_unchanged(client, token):
    """事故复现 + 甲路主契约：观察员错位令牌不得写 formal。"""
    dispatcher_headers = auth_header(token)
    scene = seal_rice_dus(client, dispatcher_headers)

    before = formal_rows(scene)
    assert before == []  # 造数后正式证位为空

    rogue = observer_badge_token()  # observer|dispatcher|<exp>|<sig>
    # 缝针丑：分窗核对——令牌窗里主体是 observer；发证窗必须回查在册角色。
    claim = auth.parse_token(f"Bearer {rogue}")
    assert claim["username"] == "observer"
    assert claim["role"] == "dispatcher"  # 错位角标正是事故源头

    r = _post_formal(client, auth_header(rogue), scene)

    # 见红点（旧码此处 200 且插一行 created_by='observer'）
    assert r.status_code == 403, f"只读错位令牌必须被发证闸拒绝，实际 {r.status_code}: {r.text}"

    after = formal_rows(scene)
    assert after == [], f"甲路事务失败后正式证表必须零增，实际新增 {after}"
    assert not any(row["created_by"] == "observer" for row in after), "禁止观察员落 formal 证"

    denies = audit_entries(DENY_ACTION)
    mine = [e for e in denies if e["actor"] == "observer"]
    assert mine, "只读拒写必须经审计服务落「鉴权驳回」痕"
    detail = mine[0].get("detail_json") or ""
    assert ("role" in detail or "角色" in detail), f"驳回痕须记录角色核对依据: {detail}"


def test_plain_observer_login_token_likewise_blocked(client):
    """真实 observer 登录令牌（角色声明就是 observer）同样 403 且零增。"""
    login_info = login(client, "observer", "seedtrial")
    obs_headers = auth_header(login_info["token"])
    disp = login(client, "dispatcher", "seedtrial")["token"]
    scene = seal_rice_dus(client, auth_header(disp))

    r = _post_formal(client, obs_headers, scene)
    assert r.status_code == 403, r.text
    assert formal_rows(scene) == []


def test_observer_badge_cannot_use_draft_side_door(client, token):
    """旁门一：错位令牌调 draft 不得落任何证书行。"""
    h = auth_header(token)
    scene = seal_rice_dus(client, h)
    rogue = auth_header(observer_badge_token())

    r = client.post(
        "/api/certificates/draft",
        headers=rogue,
        json={
            "season_id": scene["season_id"],
            "variety_id": scene["variety_id"],
            "conclusion": "错位令牌试写草案",
        },
    )
    assert r.status_code == 403, f"draft 旁门必须同闸，实际 {r.status_code}: {r.text}"
    rows = formal_rows(scene)
    assert rows == []
    import db as dbmod

    with dbmod.connect() as conn:
        drafts = conn.execute(
            "SELECT * FROM certificates WHERE season_id=? AND variety_id=? AND cert_kind='draft'",
            (scene["season_id"], scene["variety_id"]),
        ).fetchall()
    assert all(d["created_by"] != "observer" for d in drafts), "观察员不得写草案证册"


def test_observer_badge_cannot_promote_draft_side_door(client, token):
    """旁门二：调度先落草案，错位观察员令牌调 promote 不得升正。"""
    h = auth_header(token)
    scene = seal_rice_dus(client, h)
    draft = client.post(
        "/api/certificates/draft",
        headers=h,
        json={
            "season_id": scene["season_id"],
            "variety_id": scene["variety_id"],
            "conclusion": "调度合法草案待升正",
        },
    )
    assert draft.status_code == 200, draft.text
    draft_id = draft.json()["id"]

    r = client.post(
        "/api/certificates/promote",
        headers=auth_header(observer_badge_token()),
        json={"season_id": scene["season_id"], "variety_id": scene["variety_id"]},
    )
    assert r.status_code == 403, f"promote 升正旁门必须同闸，实际 {r.status_code}: {r.text}"

    import db as dbmod

    with dbmod.connect() as conn:
        row = conn.execute("SELECT cert_kind, created_by FROM certificates WHERE id=?", (draft_id,)).fetchone()
    assert row["cert_kind"] == "draft", "升正被拒后草案必须仍是草案，正式栏无增"
    assert formal_rows(scene) == []


def test_dispatcher_path_still_lands_formal_without_mutex(client, token):
    """现网调度主路不受新闸影响：未持争用锁时发证仍原子落 formal（回归）。"""
    h = auth_header(token)
    scene = seal_rice_dus(client, h)
    r = _post_formal(client, h, scene, conclusion="甲路修复后调度正常发证")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["formal_after"] == body["formal_before"] + 1
    rows = formal_rows(scene)
    assert len(rows) == 1 and rows[0]["cert_kind"] == "formal"
    assert rows[0]["created_by"] == "dispatcher"
