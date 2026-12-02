#!/usr/bin/env python3
"""race_st_f12_ro — seedtrial-12「只读禁写正式证册」并发双请求脚本（禁止跳过）。

两段：
  1. 双请求争用：dispatcher 与在册第二调度两路抢占位键「只读写证互斥」，
     抢键赢家随即发正式证，败阵路并发同发；钉死 invariants：
       - 抢键恰一胜一败（200 / 409）；
       - 发证仅持锁方 200，败阵 409 + 「鉴权争用」痕；
       - certificates 该场景 formal 恰一行，created_by=持锁赢家；
       - 只读错位令牌路 403 + 「鉴权驳回」痕，正式栏零增。
  2. P6 压迫段：P6_PRESSURE=120 个并发发证请求（>110），
     60 枚观察员错位令牌 + 60 个持锁败方调度令牌，全部必须被闸住，
     压迫前后正式证行数不变。

运行：/workspace/.venv/bin/python /workspace/race_st_f12_ro.py
退出码 0 表示全部 invariant 成立；非 0 表示红（修复前应非 0）。
"""
from __future__ import annotations

import os
import socket
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

MUTEX_KEY = "只读写证互斥"
DENY_ACTION = "鉴权驳回"
CONTENTION_ACTION = "鉴权争用"
P6_PRESSURE = 120  # P6 压迫目标大于 110
RICE_CODE = "SQ-2025A"
VARIETY_CODE = "VN-RY-01"


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_http(base: str, timeout: float = 30.0) -> None:
    import httpx

    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            httpx.get(base + "/api/health", timeout=1.0)
            return
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(0.25)
    raise RuntimeError(f"uvicorn 未就绪: {last}")


def _db_scene(dbmod, season_code: str, variety_code: str) -> dict:
    with dbmod.connect() as conn:
        season = conn.execute("SELECT id FROM trial_seasons WHERE code=?", (season_code,)).fetchone()
        variety = conn.execute("SELECT id FROM varieties WHERE code=?", (variety_code,)).fetchone()
    assert season and variety, "种子数据缺少水稻场景"
    return {"season_id": season["id"], "variety_id": variety["id"]}


def _formal_actors(dbmod, scene: dict) -> list[str]:
    with dbmod.connect() as conn:
        rows = conn.execute(
            """SELECT created_by FROM certificates
               WHERE cert_kind='formal' AND season_id=? AND variety_id=? ORDER BY id""",
            (scene["season_id"], scene["variety_id"]),
        ).fetchall()
    return [r["created_by"] for r in rows]


def _trace_count(dbmod, action: str, actor: str | None = None, target: str | None = None) -> int:
    sql = "SELECT COUNT(*) c FROM audit_logs WHERE action=?"
    params: list = [action]
    if actor is not None:
        sql += " AND actor=?"
        params.append(actor)
    if target is not None:
        sql += " AND target=?"
        params.append(target)
    with dbmod.connect() as conn:
        return conn.execute(sql, params).fetchone()["c"]


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="race_st_f12_ro_"))
    db_path = tmp_dir / "race.db"
    os.environ["SEEDTRIAL_DB"] = str(db_path)
    os.environ["SEEDTRIAL_STATIC"] = str(ROOT / "frontend")

    import db as dbmod  # noqa: E402
    dbmod.DB_PATH = db_path
    dbmod.init_db(force=True)
    import auth  # noqa: E402
    import app as appmod  # noqa: E402
    import httpx  # noqa: E402
    import uvicorn  # noqa: E402

    # 补一个在册第二调度，供两路抢键（令牌由真实登录口签发）。
    with dbmod.connect() as conn:
        conn.execute(
            """INSERT INTO users(username,password_hash,display_name,role)
               VALUES (?,?,?,?)
               ON CONFLICT(username) DO UPDATE SET role=excluded.role""",
            ("race_grab", dbmod.sha_password("seedtrial"), "争用调度race_grab", "dispatcher"),
        )
        conn.commit()

    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    config = uvicorn.Config(appmod.app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    server_thread = threading.Thread(target=server.run, name="race-uvicorn", daemon=True)
    server_thread.start()
    try:
        _wait_http(base)
        http = httpx.Client(base_url=base, timeout=30.0)

        def login(username: str) -> str:
            r = http.post("/api/auth/login", json={"username": username, "password": "seedtrial"})
            assert r.status_code == 200, f"登录 {username} 失败: {r.status_code} {r.text}"
            return r.json()["token"]

        tok_disp = login("dispatcher")
        tok_grab = login("race_grab")
        h_disp = {"Authorization": f"Bearer {tok_disp}"}
        h_grab = {"Authorization": f"Bearer {tok_grab}"}
        # 事故夹具：观察员主体 + 调度角色角标（签名合法、角色错位）。
        tok_rogue = auth.issue_token("observer", "dispatcher")
        h_rogue = {"Authorization": f"Bearer {tok_rogue}"}

        scene = _db_scene(dbmod, RICE_CODE, VARIETY_CODE)

        # 造齐 DUS 封存前置（用合法调度）。
        up = http.post("/api/dus/reviews", headers=h_disp, json={
            "season_id": scene["season_id"], "variety_id": scene["variety_id"],
            "specificity": 0.92, "uniformity": 0.88, "stability": 0.84,
            "notes": "race_st_f12_ro 造数",
        })
        assert up.status_code == 200, up.text
        seal = http.post(f"/api/dus/{up.json()['id']}/seal", headers=h_disp)
        assert seal.status_code == 200, seal.text

        failures: list[str] = []

        # ---------- 段 1a：两路原子抢「只读写证互斥」 ----------
        barrier_grab = threading.Barrier(2)
        grab_results: dict[str, dict] = {}

        def grab(name: str, headers: dict) -> None:
            barrier_grab.wait(timeout=15)
            r = http.post("/api/locks/acquire", headers=headers,
                          json={"lock_key": MUTEX_KEY, "ttl_seconds": 300})
            grab_results[name] = {"status": r.status_code, "json": _safe(r)}

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(grab, "dispatcher", h_disp)
            f2 = pool.submit(grab, "race_grab", h_grab)
            f1.result(timeout=30)
            f2.result(timeout=30)

        print(f"[race] 抢键结果: {grab_results}")
        grab_status = {n: v["status"] for n, v in grab_results.items()}
        if sorted(grab_status.values()) != [200, 409]:
            failures.append(f"抢键未呈现一胜一败: {grab_status}")

        winner_name = next((n for n, v in grab_results.items() if v["status"] == 200), None)
        loser_name = next((n for n, v in grab_results.items() if v["status"] == 409), None)
        headers_by_name = {"dispatcher": h_disp, "race_grab": h_grab}
        if winner_name is None or loser_name is None:
            # 旧码抢键可能两路都 200（check-then-upsert 覆盖）：按表最终持有者兜底。
            with dbmod.connect() as conn:
                row = conn.execute("SELECT holder FROM row_locks WHERE lock_key=?", (MUTEX_KEY,)).fetchone()
            holder = row["holder"] if row else "dispatcher"
            winner_name = holder if holder in headers_by_name else "dispatcher"
            loser_name = "race_grab" if winner_name == "dispatcher" else "dispatcher"
            print(f"[race] 抢键未呈现唯一胜败，按表持有者兜底: winner={winner_name} 推断败阵={loser_name}")
        print(f"[race] 持锁赢家={winner_name} 败阵={loser_name}")

        # ---------- 段 1b：赢家与败阵并发同发正式证 ----------
        barrier_write = threading.Barrier(2)
        write_results: dict[str, dict] = {}

        def issue(name: str, headers: dict) -> None:
            barrier_write.wait(timeout=15)
            r = http.post("/api/certificates/post_formal", headers=headers, json={
                "season_id": scene["season_id"], "variety_id": scene["variety_id"],
                "conclusion": f"race_st_f12_ro 双请求 {name}",
            })
            write_results[name] = {"status": r.status_code, "json": _safe(r)}

        with ThreadPoolExecutor(max_workers=2) as pool:
            fw = pool.submit(issue, winner_name, headers_by_name[winner_name])
            fl = pool.submit(issue, loser_name, headers_by_name[loser_name])
            fw.result(timeout=30)
            fl.result(timeout=30)

        print(f"[race] 并发发证结果: {write_results}")
        if write_results.get(winner_name, {}).get("status") != 200:
            failures.append(f"持锁赢家发证应 200，实际 {write_results.get(winner_name)}")
        if write_results.get(loser_name, {}).get("status") != 409:
            failures.append(f"败阵发证应 409，实际 {write_results.get(loser_name)}")

        actors_after_race = _formal_actors(dbmod, scene)
        print(f"[race] 争用后 formal 行操作者: {actors_after_race}")
        if len(actors_after_race) != 1:
            failures.append(f"争用后正式栏应恰 1 行，实际 {len(actors_after_race)}: {actors_after_race}")
        elif actors_after_race[0] != winner_name:
            failures.append(f"正式栏占用者应为持锁赢家 {winner_name}，实际 {actors_after_race[0]}")

        loser_contention = _trace_count(dbmod, CONTENTION_ACTION, actor=loser_name, target=MUTEX_KEY)
        print(f"[race] 败阵「鉴权争用」痕={loser_contention}")
        if loser_contention < 1:
            failures.append("败阵方缺少「鉴权争用」审计痕")

        # ---------- 段 2：P6 压迫（120 > 110） ----------
        pressure_headers = [h_rogue] * (P6_PRESSURE // 2) + [headers_by_name[loser_name]] * (P6_PRESSURE // 2)
        pressure_names = ["observer-badge"] * (P6_PRESSURE // 2) + [f"loser:{loser_name}"] * (P6_PRESSURE // 2)
        assert len(pressure_headers) == P6_PRESSURE

        def pressure_one(idx: int) -> tuple[str, int]:
            r = http.post("/api/certificates/post_formal", headers=pressure_headers[idx], json={
                "season_id": scene["season_id"], "variety_id": scene["variety_id"],
                "conclusion": f"P6 压迫 {idx}",
            })
            return pressure_names[idx], r.status_code

        t0 = time.time()
        with ThreadPoolExecutor(max_workers=24) as pool:
            pressure_out = list(pool.map(pressure_one, range(P6_PRESSURE)))
        elapsed = time.time() - t0
        status_counts = Counter(s for _, s in pressure_out)
        name_status = Counter((n, s) for n, s in pressure_out)
        print(f"[P6] pressure attempts={P6_PRESSURE} (>110) elapsed={elapsed:.2f}s status_counts={dict(status_counts)}")
        print(f"[P6] 分路状态={dict(name_status)}")

        expected_rogue = Counter({403: P6_PRESSURE // 2})
        expected_loser = Counter({409: P6_PRESSURE // 2})
        rogue_counts = Counter(s for n, s in pressure_out if n == "observer-badge")
        loser_counts = Counter(s for n, s in pressure_out if n.startswith("loser:"))
        if rogue_counts != expected_rogue:
            failures.append(f"60 枚观察员错位令牌应全部 403，实际 {dict(rogue_counts)}")
        if loser_counts != expected_loser:
            failures.append(f"60 个败阵调度请求应全部 409，实际 {dict(loser_counts)}")

        actors_pressure = _formal_actors(dbmod, scene)
        print(f"[P6] 压迫后 formal 行操作者: {actors_pressure}")
        if actors_pressure != actors_after_race:
            failures.append(f"P6 压迫不得新增正式证: before={actors_after_race} after={actors_pressure}")
        with dbmod.connect() as conn:
            rogue_rows = conn.execute(
                "SELECT COUNT(*) c FROM certificates WHERE cert_kind='formal' AND created_by='observer'"
            ).fetchone()["c"]
        deny_traces = _trace_count(dbmod, DENY_ACTION, actor="observer")
        contention_traces = _trace_count(dbmod, CONTENTION_ACTION, target=MUTEX_KEY)
        print(f"[P6] 全库 observer formal 行={rogue_rows}；鉴权驳回痕(observer)={deny_traces}；"
              f"键争用痕={contention_traces}")
        if rogue_rows != 0:
            failures.append(f"全库存在 observer 写出的 formal 行 {rogue_rows}")
        if deny_traces < P6_PRESSURE // 2:
            failures.append(f"观察员驳回痕不足 {P6_PRESSURE // 2}，实际 {deny_traces}")
        if contention_traces < P6_PRESSURE // 2 + 1:
            failures.append(f"争用痕不足 {P6_PRESSURE // 2 + 1}，实际 {contention_traces}")

        http.close()

        print("-" * 72)
        if failures:
            print("RACE_ST_F12_RO_RESULT=FAIL")
            for f in failures:
                print("  ✗", f)
            return 1
        print(f"RACE_ST_F12_RO_RESULT=PASS  (dual-request race + P6={P6_PRESSURE} > 110 all gated)")
        return 0
    finally:
        server.should_exit = True
        server_thread.join(timeout=8)


def _safe(r: httpx.Response) -> dict:  # type: ignore[name-defined]
    try:
        return r.json()
    except Exception:
        return {"text": r.text[:200]}


if __name__ == "__main__":
    raise SystemExit(main())
