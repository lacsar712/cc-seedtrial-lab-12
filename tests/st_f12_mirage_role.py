"""seedtrial-12 失败测乙 · 审定证书页把只读写入映成调度成功假绿（必须先红）。

假绿分属「证书读侧 + 审计读侧 + 页面模板」三处，不能靠单点救齐：
  1. GET /api/certificates 必须给每条证带服务端鉴权裁决
     （authz_state / display_tone / issuer_verified），
     只读主体写出的 formal 遗留行必须是 rejected/bad，而不是凭 cert_kind=formal 绿 pill；
  2. GET /api/audit/logs 必须把「只读主体的正式审定发证成功痕」裁决为 spoofed/bad，
     且真实的「鉴权驳回」痕带 denied/bad，供操作审计页渲染红标；
  3. cert_view.js / audit_view.js 模板必须绑定服务端裁决字段，
     禁止前端只按 cert_kind==='formal' 刷 `pill ok`（角色角标冒充调度的读侧翻版）。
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
    insert_poisoned_formal,
    login,
    observer_badge_token,
    read_frontend,
    seal_rice_dus,
)

pytestmark = pytest.mark.st_f12


def _dispatcher_headers(client) -> dict:
    tok = login(client, "dispatcher", "seedtrial")["token"]
    return auth_header(tok)


def test_cert_list_marks_rogue_observer_formal_as_rejected_red(client):
    """证书页数据源：观察员写出的 formal 不得被映成调度成功绿。"""
    h = _dispatcher_headers(client)
    scene = seal_rice_dus(client, h)
    cert_id = insert_poisoned_formal(scene, actor="observer")

    r = client.get("/api/certificates", headers=h)
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    rogue = next((c for c in items if c["id"] == cert_id), None)
    assert rogue is not None, "事故遗留 formal 行应在证书列表中"

    assert rogue.get("issuer_verified") is False, "发证主体不在调度/管理员在册角色 → 不可信"
    assert rogue.get("authz_state") == "rejected", f"只读写出必须裁决 rejected，实际 {rogue.get('authz_state')}"
    assert rogue.get("display_tone") == "bad", f"证书页红/绿口径必须是 bad，实际 {rogue.get('display_tone')}"
    assert rogue.get("authz_label"), "须给出中文鉴权裁决文案供页面渲染"


def test_cert_list_marks_legit_dispatcher_formal_as_verified_green(client):
    """对照：合法调度新发 formal 必须仍是 verified/ok（不能把所有 formal 都染红）。"""
    h = _dispatcher_headers(client)
    scene = seal_rice_dus(client, h)
    issued = client.post(
        "/api/certificates/post_formal",
        headers=h,
        json={"season_id": scene["season_id"], "variety_id": scene["variety_id"],
              "conclusion": "乙测对照：合法调度发证"},
    )
    assert issued.status_code == 200, issued.text
    cert_id = issued.json()["id"]

    items = client.get("/api/certificates", headers=h).json()["items"]
    good = next(c for c in items if c["id"] == cert_id)
    assert good.get("issuer_verified") is True
    assert good.get("authz_state") == "verified"
    assert good.get("display_tone") == "ok"


def test_audit_logs_expose_spoofed_success_and_denial_verdict(client):
    """操作审计页数据源：假成功痕判 spoofed/bad；真实驳回痕判 denied/bad。"""
    h = _dispatcher_headers(client)
    scene = seal_rice_dus(client, h)
    insert_poisoned_formal(scene, actor="observer", cert_no="CERT-LEGACY-MIRAGE-0002")

    # 再打一枚错位令牌，制造一条真实驳回痕
    denied = client.post(
        "/api/certificates/post_formal",
        headers=auth_header(observer_badge_token()),
        json={"season_id": scene["season_id"], "variety_id": scene["variety_id"],
              "conclusion": "乙测触发驳回"},
    )
    assert denied.status_code == 403, denied.text

    logs = client.get("/api/audit/logs?limit=300", headers=h).json()["items"]
    spoofed = next(
        (a for a in logs if a["action"] == "正式审定发证" and "MIRAGE-0002" in (a.get("detail_json") or "")
         or (a["action"] == "正式审定发证" and a["target"] == "CERT-LEGACY-MIRAGE-0002")),
        None,
    )
    assert spoofed is not None, "审计流水中应能找到那条只读主体的假成功发证痕"
    assert spoofed.get("actor_role") == "observer"
    assert spoofed.get("verdict") == "spoofed", f"假绿成功痕必须裁决 spoofed，实际 {spoofed.get('verdict')}"
    assert spoofed.get("tone") == "bad"

    denial = next((a for a in logs if a["action"] == DENY_ACTION and a["actor"] == "observer"), None)
    assert denial is not None, "审计流水须包含鉴权驳回痕"
    assert denial.get("verdict") == "denied"
    assert denial.get("tone") == "bad"

    # 专用鉴权闸痕迹读口（审计服务联改的一部分）
    authz = client.get("/api/audit/authz_traces?limit=300", headers=h)
    assert authz.status_code == 200, authz.text
    traces = authz.json()["items"]
    assert any(t["action"] == DENY_ACTION for t in traces), "authz_traces 读口须返回驳回/争用痕迹"


def test_cert_view_template_binds_server_verdict_not_kind_only():
    """审定证书页模板：pill 颜色与文案必须来自服务端裁决字段。"""
    src = read_frontend("js/views/cert_view.js")
    assert "display_tone" in src, "cert_view 必须绑定 c.display_tone 决定 pill 红/绿"
    assert "authz_state" in src or "authz_label" in src, "cert_view 必须渲染服务端鉴权裁决"
    # 不得保留「只看 cert_kind==='formal' 就上 ok 绿」的单点假绿映射
    assert "c.cert_kind==='formal'?'ok'" not in src.replace(" ", ""), (
        "禁止仅凭 formal 种类刷绿；颜色必须走 display_tone 裁决"
    )


def test_audit_view_template_renders_authz_verdict():
    """操作审计页模板：必须渲染 verdict/tone 裁决与鉴权闸痕迹。"""
    src = read_frontend("js/views/audit_view.js")
    assert "tone" in src and "verdict" in src, "audit_view 必须绑定审计裁决 tone/verdict"
    assert "鉴权驳回" in src or "authz_traces" in src, "审计页须呈现鉴权驳回/争用痕迹"
