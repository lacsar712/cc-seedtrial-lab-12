# 取舍册 · seedtrial-12「只读令牌想写证」

- 编号：seedtrial-12
- 领域：其它垂类 · 种业审定田间试验
- 子案：只读角色与正式证册
- 主链路（钉死）：**只读禁写正式证册**
- 择路结论：**甲路径**（调度令牌核验与正式证插入放进同一事务；只读令牌则事务失败、正式证表无增）。
  乙路径（独立影子驳回痕 + 升正前正式表零写入 + 调度令牌到位后服务端原子落证）**不采用、不混写**；
  代码中没有引入影子受理队列或延迟升正机制。

## 1. 事故复现（见红在先）

事故夹具「观察员令牌写出正式证」：

- 现网令牌为自包含 HMAC 签名串 `username|role|exp|sig`，签名密钥硬编码在仓库内；
  `auth.require_dispatcher` 验签、验过期后**直接采信令牌内 `role` 声明**，发证口不回查 `users.role`。
- 用仓库内公开密钥为在册只读账号 `observer` 签发一枚角色角标为 `dispatcher` 的合法签名令牌
  （`observer|dispatcher|…|<sig>`），对已封存 DUS 的 `SQ-2025A / VN-RY-01` 调
  `POST /api/certificates/post_formal`：
  - 修复前实测 **HTTP 200**，返回 `CERT-1-0001`，`certificates` 插入
    `('formal','CERT-1-0001','observer')`，审计留 `('observer','正式审定发证','CERT-1-0001')`。
- 三个红测先于改码运行：`tests/st_f12_readonly.py`、`tests/st_f12_mirage_role.py`、
  `tests/st_f12_race_role.py` 首次运行 **10 failed / 3 passed**，红因与上述事故一致
  （错位令牌 200 落 formal、证书/审计读侧无裁决字段、并发两路同写各插一行）。
  并发脚本 `race_st_f12_ro.py` 修复前运行结果 `RACE_ST_F12_RO_RESULT=FAIL`，
  P6 压迫段出现 47 条 observer formal 行与 `database is locked` 500。

## 2. 甲路径落地（改码在后）

### 2.1 令牌与发证口双写核对（核心闸）

新增 `backend/authz_gate.py`：`resolve_actor(conn, authorization)` 在调用方传入的
**同一事务连接**内 `parse_token`（签名/过期机制与现网完全一致，`auth.py` 未改、其它服务仍用
`auth.require_dispatcher`，审定鉴权维持现网），再 `SELECT role FROM users WHERE username=?`，
要求同时满足：

1. 令牌主体在 `users` 在册；
2. 在册角色 ∈ (`dispatcher`,`admin`)；
3. 令牌角色声明 == 在册角色（双写核对，角色角标不得冒充调度）。

任一不满足即裁决 `authorized=False` 并给出原因（不在册 / 只读角色 / 声明错位）。

### 2.2 同一事务、失败零增（`backend/certificate_svc.py`）

`draft` / `promote` / `post_formal` 三个证书写口统一改为
`with connect() as conn: conn.execute("BEGIN IMMEDIATE")` 开局取写锁，
随后在**同一连接/同一事务**内先过 `_authorize_cert_writer`，再做 DUS 封存校验、
互斥键校验与 `certificates` 写入；成功才 `commit`。

- 只读/错位令牌：鉴权闸在任何证书 INSERT 之前拒绝 → 写一条「鉴权驳回」审计痕
  （同事务连接写入并显式提交留痕）后抛 **403**；证书事务不产生 formal 行，
  `certificates` 正式表零增（测试按场景计数钉死）。
- DUS 未封存仍 409 且零增（既有契约不变，`tests/test_formal_needs_dus.py` 保持绿）。
- 合法调度主路（登录令牌角色与库内一致、无互斥锁）行为不变，
  `tests/test_dus_seal_and_cert.py` 与新增回归测均绿。
- `draft`、`promote` 两个旁门同闸：错位令牌写草案 / 升正均 403，草案不得被观察员写入、
  草案不得被错位令牌升正。

### 2.3 审计服务联改（第二处鉴权闸，`backend/audit_svc.py`）

- 新增 `write_authz_trace(conn, …)` / `record_authz_trace(…)`：鉴权驳回与争用痕迹的
  统一落痕入口，动作词与 `authz_gate` 常量同口径（`鉴权驳回`、`鉴权争用`）。
- `GET /api/audit/logs` 每条流水补 `actor_role / verdict / tone / verdict_label`：
  只读主体留下的「正式审定发证 / 草案升正」成功痕裁决为 `spoofed/bad`（假绿根因），
  「鉴权驳回」为 `denied/bad`，争用类为 `contention/warn`。
- 新增 `GET /api/audit/authz_traces` 专读口，只返回鉴权驳回与争用痕迹。

### 2.4 读侧假绿修复（证书页 / 审计页，非角标冒充）

- `GET /api/certificates` 每条证补 `issuer_role / issuer_verified / authz_state /
  display_tone / authz_label`：formal 行开立人在册角色非调度/管理员 → `rejected/bad`
  （事故遗留行在证书页显红），合法调度签发 → `verified/ok`。
- `frontend/js/views/cert_view.js`：性质 pill 与新增「鉴权裁决」列一律绑定
  `c.display_tone / c.authz_label`，删除「只凭 `cert_kind==='formal'` 就上 ok 绿」的映射；
  对 `!canDispatch` 增加只读声明横幅（按钮隐藏只是界面约束，安全在服务端闸）。
- `frontend/js/views/audit_view.js`：日志表增加裁决 pill（`a.tone / a.verdict_label`），
  新增「鉴权闸痕迹」面板绑定 `authzTraces`；`frontend/js/app.js` 刷新时拉取
  `/api/audit/authz_traces`，发证被拒后即时刷新审计裁决。
- 角色角标/按钮显隐（`canDispatch`）**从未作为修复手段**；它只是既有界面便利。

### 2.5 连接层

`backend/db.py` 的 `connect()` 增加 `timeout=30` 与 `PRAGMA busy_timeout=30000`；
`init_db` 启用 `journal_mode=WAL` 与 `synchronous=NORMAL`，使并发写者排队而非
`database is locked`（P6 压迫段修复前的 15 次 500 由此消除）。

## 3. 验证结果（改后）

- `pytest -q`：**21 passed**（既有 8 个测试全绿 + 新增 13 个 seedtrial-12 测试）；
  `tests/st_f12_race_role.py` 连跑 5 轮无 flake。
- `race_st_f12_ro.py`：`RACE_ST_F12_RO_RESULT=PASS`，退出码 0；
  双请求抢键一胜一败、败阵 409 + 争用痕且正式栏仅赢家一行；
  P6 压迫 **120** 次（>110）并发请求 = 60×403（观察员错位令牌）+ 60×409（持锁败方），
  压迫前后 formal 行不变，全库 observer formal 行 0，驳回痕 60、争用痕 61。
- 修改的前端 JS 模块经 `node --check` 全部语法通过。

## 4. 边界与不改项

- 令牌签发/签名/过期机制、`auth.require_dispatcher` 及其它服务（试验季、小区、性状、
  DUS、报表、空桩等）的鉴权一律维持现网，未做全局性鉴权重构。
- 未提交 git（按约定等用户明确指令再 commit）。
- 并发互斥段（占位键「只读写证互斥」的抢键/败阵口径与压力指标）**另起 Track**，
  设计与实现细节见 `tests/st_f12_race_role.py`、`race_st_f12_ro.py` 与
  `backend/locks_svc.py` / `backend/certificate_svc.py` 中互斥闸注释，不写入本册正文。
