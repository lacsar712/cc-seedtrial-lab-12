"""seedtrial-12 争用失败测 · 两路抢「只读写证互斥」，败阵占正式栏须红（必须先红）。

并发段另起，占位键固定为「只读写证互斥」。契约：
  * 两路（两个在册调度主体）同时对同一水稻场景发正式证，且都先/经同一互斥键；
  * 持锁方落 formal（至多一行）；未持锁方只允许记「鉴权争用」痕并收到 409，
    正式证位禁写——败阵那一路绝不能在 certificates 留 formal 行；
  * 锁获取本身在并发下必须原子：同一键两路抢 acquire，恰一路 200、一路 409。
  * 只读错位令牌参与抢证时，先撞角色鉴权闸（403 + 鉴权驳回），同样零 formal。

注意：本文件只钉并发互斥契约；取舍册正文不写本段设计（任务约束）。
"""
from __future__ import annotations

import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _st_f12_support import (  # noqa: E402
    CONTENTION_ACTION,
    DENY_ACTION,
    MUTEX_KEY,
    auth_header,
    audit_entries,
    ensure_dispatcher_user,
    formal_rows,
    login,
    observer_badge_token,
    seal_rice_dus,
)
import app as appmod  # noqa: E402

pytestmark = pytest.mark.st_f12


def _thread_client() -> TestClient:
    """工作线程专用 TestClient（不起 lifespan；DB 已由 client 夹具初始化）。"""
    return TestClient(appmod.app)


def test_race_two_issuers_mutex_loser_never_occupies_formal(client, token):
    """主争用测：持锁赢家发证成功；败阵 409 + 鉴权争用痕 + 正式栏仅赢家一行。"""
    winner_headers = auth_header(token)  # 种子调度 dispatcher
    scene = seal_rice_dus(client, winner_headers)

    loser_token = ensure_dispatcher_user("race_loser", "dispatcher")
    loser_headers = auth_header(loser_token)

    # 赢家先取得占位互斥键（模拟两路抢键后的持锁方）
    acq = client.post(
        "/api/locks/acquire",
        headers=winner_headers,
        json={"lock_key": MUTEX_KEY, "ttl_seconds": 300},
    )
    assert acq.status_code == 200, acq.text
    assert acq.json()["holder"] == "dispatcher"

    barrier = threading.Barrier(2)
    results: dict[str, dict] = {}

    def issue(name: str, headers: dict) -> None:
        c = _thread_client()
        barrier.wait(timeout=10)
        r = c.post(
            "/api/certificates/post_formal",
            headers=headers,
            json={
                "season_id": scene["season_id"],
                "variety_id": scene["variety_id"],
                "conclusion": f"争用路 {name} 发证",
            },
        )
        results[name] = {"status": r.status_code, "json": _safe_json(r)}

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_win = pool.submit(issue, "winner", winner_headers)
        f_lose = pool.submit(issue, "loser", loser_headers)
        f_win.result(timeout=30)
        f_lose.result(timeout=30)

    # 见红点（旧码 post_formal 不查锁：两路都 200，正式栏两行）
    assert results["winner"]["status"] == 200, f"持锁方应发证成功: {results['winner']}"
    assert results["loser"]["status"] == 409, (
        f"未持锁方必须 409 争用失败，实际 {results['loser']['status']} / {results['loser']['json']}"
    )

    rows = formal_rows(scene)
    assert len(rows) == 1, f"互斥后正式栏只能有赢家一行，实际 {len(rows)}: {rows}"
    assert rows[0]["created_by"] == "dispatcher", "占正式栏的必须是持锁赢家"

    contentions = [e for e in audit_entries(CONTENTION_ACTION) if e.get("target") == MUTEX_KEY]
    loser_traces = [e for e in contentions if e["actor"] == "race_loser"]
    assert loser_traces, "败阵方必须仅记「鉴权争用」痕（独立审计流水）"
    detail = loser_traces[0].get("detail_json") or ""
    assert "dispatcher" in detail or "holder" in detail, f"争用痕须记录持锁方依据: {detail}"


def test_concurrent_lock_acquire_is_atomic_one_winner(client):
    """两路直接抢「只读写证互斥」键：恰一路 200，另一路 409 并留争用痕。"""
    h1 = auth_header(login(client, "dispatcher", "seedtrial")["token"])
    t2 = ensure_dispatcher_user("race_grabber", "dispatcher")
    h2 = auth_header(t2)

    barrier = threading.Barrier(2)
    statuses: list[int] = []
    lock = threading.Lock()

    def grab(headers: dict) -> None:
        c = _thread_client()
        barrier.wait(timeout=10)
        r = c.post("/api/locks/acquire", headers=headers,
                   json={"lock_key": MUTEX_KEY, "ttl_seconds": 300})
        with lock:
            statuses.append(r.status_code)

    with ThreadPoolExecutor(max_workers=2) as pool:
        fs = [pool.submit(grab, h1), pool.submit(grab, h2)]
        for f in fs:
            f.result(timeout=30)

    assert sorted(statuses) == [200, 409], f"并发抢锁必须一胜一败，实际 {statuses}"
    traces = [e for e in audit_entries("争用失败") if e.get("target") == MUTEX_KEY]
    assert traces, "抢锁败方须写既有「争用失败」审计痕"


def test_observer_racer_blocked_by_role_gate_without_formal(client, token):
    """只读错位令牌加入抢证：先撞角色闸 403，留鉴权驳回痕，正式栏仍零增。"""
    h = auth_header(token)
    scene = seal_rice_dus(client, h)
    client.post("/api/locks/acquire", headers=h,
                json={"lock_key": MUTEX_KEY, "ttl_seconds": 300})

    rogue = auth_header(observer_badge_token())
    r = client.post(
        "/api/certificates/post_formal",
        headers=rogue,
        json={"season_id": scene["season_id"], "variety_id": scene["variety_id"],
              "conclusion": "只读争用路"},
    )
    assert r.status_code == 403, r.text
    assert formal_rows(scene) == []
    denies = [e for e in audit_entries(DENY_ACTION) if e["actor"] == "observer"]
    assert denies, "只读争用方须落鉴权驳回痕"


def _safe_json(r):
    try:
        return r.json()
    except Exception:
        return {"text": r.text}
