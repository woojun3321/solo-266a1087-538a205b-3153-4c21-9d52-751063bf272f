# 双向 TLS 换根演练台（Flask + Docker Compose）

值班场景：两台**代理**（`proxy-a`、`proxy-b`）与两台**网关**（`gw-x`、`gw-y`）之间存在现有调用关系，同时启用了 **OLD CA** 与 **NEW CA** 两套根。换根要求：

- 值班员在页面上勾选现存调用关系，并填写**任意时刻允许同时信任新旧 CA 的节点数上限 K**；
- 系统搜索并生成逐步迁移计划：**每一步只重载一个节点**，一次重载可以同时更换该节点的证书（旧 CA→新 CA）与信任根（仅旧→双根→仅新）；
- 每步重载后，对**每条选定链路**发起一条**全新的双向 TLS 连接**实测（真实 OpenSSL 握手 + 证书链/主机名校验 + HTTP ping）；
- 最终 4 台节点全部出示 NEW CA 证书、信任束只剩 NEW CA；
- 约束无解时给出确切原因与最低双根峰值；
- 可注入“重载失败”：节点回滚到上一步配置，计划停在原步骤，可反复重试。

`docker compose up --build` 后打开 <http://localhost:8000> 即可演练。

---

## 1. 状态模型与计划算法

每台节点在任意时刻处于 4 个状态之一：

| 状态 | 出示证书 | 信任根 | 双根计数 |
|---|---|---|---|
| **A** | OLD CA 签发 | 仅 OLD | 0 |
| **B** | OLD CA 签发 | OLD + NEW | **1（双根）** |
| **C** | NEW CA 签发 | OLD + NEW | **1（双根）** |
| **D** | NEW CA 签发 | 仅 NEW | 0（目标） |

一条有向链路 `S → T` 能建立 mTLS，当且仅当两个方向的链校验都通过：

```
S 证书的签发 CA ∈ T 的信任束   且   T 证书的签发 CA ∈ S 的信任束
```

由此得到状态兼容矩阵（行=本端状态，列=对端状态）：

```
     A  B  C  D
A    ✓  ✓  ✗  ✗
B    ✓  ✓  ✓  ✗
C    ✗  ✓  ✓  ✓
D    ✗  ✗  ✓  ✓
```

计划器在全部 `4^4 = 256` 个全局状态上做 **BFS**：

- 一条 BFS 边 = 重载**恰好一个**节点到任意目标状态（因此“一次重载同时换证书+换根”是一等动作）；
- 每个后继状态必须让所有勾选链路的无向依赖边落在兼容矩阵 `✓` 上；
- 每个后继状态的 B/C 节点数必须 `≤ K`；
- BFS 深度即**最少重载次数**，路径上双根计数的最大值即**双根并存峰值**。

若 K 下不可达，再对 `K = 0..4` 各跑一次 BFS，求出该调用图**理论最低双根峰值** `required_cap`，并给出见证峰值状态中同时双根的节点名单，用于页面上的“无解原因”诊断和“一键把 K 改为最小值”。

### 默认勾选（4 条 代理→网关，K2,2 环）的最优计划（K=4，8 次重载，峰值 4）

| # | 节点 | 状态变化 | 动作 | 步后双根数 |
|---|---|---|---|---|
| 1 | 代理 A | A→B | 仅扩信任根为双根 | 1 |
| 2 | 代理 B | A→B | 仅扩信任根为双根 | 2 |
| 3 | 网关 X | A→C | 一次重载换 New 证书 + 双根 | 3 |
| 4 | 网关 Y | A→C | 一次重载换 New 证书 + 双根 | 4 |
| 5 | 代理 A | B→D | 一次重载换 New 证书 + 仅新根 | 3 |
| 6 | 代理 B | B→D | 一次重载换 New 证书 + 仅新根 | 2 |
| 7 | 网关 X | C→D | 仅摘除旧根 | 1 |
| 8 | 网关 Y | C→D | 仅摘除旧根 | 0 |

注意：默认 K2,2 图在 K=1/2/3 时**无解**（BFS 穷举证明最低峰值为 4），页面默认 K=4 直接给出上述 8 步计划；把 K 改成 1–3 可看到完整的无解诊断。单条链路最低只需 K=2、该计划 6 次重载（含两台无关节点的直接切根）。

---

## 2. 真实 mTLS 运行时

- `drill/pki.py` 用 `cryptography` 现场生成 **DRILL-OLD-CA**、**DRILL-NEW-CA**（RSA-2048，CA 基本约束）及每节点、每代 CA 的叶子证书（SAN 含节点 ID、`localhost`、`127.0.0.1`，EKU 含 clientAuth+serverAuth），PEM 落盘到 `DRILL_DATA_DIR/pki/`。
- `drill/nodes.py` 中 4 个节点各是一个**真实的 `ThreadingHTTPServer` + `ssl.SSLContext`（`CERT_REQUIRED`）**，监听 `127.0.0.1` 临时端口；服务端强制校验客户端证书链。
- 重载 = 停止该节点监听 → 重写 `runtime/<node>/live/{cert,key,trust}.pem` → 用新上下文在同地址重新监听（`SO_REUSEADDR`）。
- 链路实测 `probe_link` 用源节点当前的 cert/key/trust 建客户端上下文（`check_hostname=True`，`server_hostname=目标节点ID`），与目标节点完成真实 TLS 1.2+/1.3 握手并发送 `GET /ping`，回收双方看到的签发 CA、TLS 版本与密码套件。**每次探测都是新连接**。
- 失败注入：重载时先停旧监听，随后抛出模拟的 `NodeReloadError`；`finally` 中用**未改动的上一版 PEM** 把监听重新拉起（真实回滚），引擎记录回滚自检（节点自连接 mTLS）并对全部选定链路做回滚后复测，游标不前进，会话进入 `failed`。

---

## 3. 目录结构

```
/workspace
├── Dockerfile              # python:3.11-slim + Flask/cryptography，CMD python -m drill.web
├── docker-compose.yml      # 单服务编排，发布 8000，命名卷持久化 /data/drill
├── requirements.txt        # Flask==3.1.3, cryptography==51.0.1
├── .dockerignore / .gitignore
├── drill/
│   ├── __init__.py
│   ├── topology.py         # 4 节点、12 条候选调用、A/B/C/D 状态与兼容矩阵
│   ├── planner.py          # BFS 最优计划 + 无解诊断（最低 K）
│   ├── pki.py              # 新旧 CA 与节点证书签发
│   ├── nodes.py            # 真实 mTLS 节点服务器、链路探测、回滚
│   ├── engine.py           # 会话状态机：逐步提交、失败停留、重试、事件日志
│   ├── web.py              # Flask 页面与 /api/* JSON 接口
│   ├── templates/index.html
│   └── static/app.js, styles.css
├── tests/selftest.py       # 22 项 unittest（规划性质 + 真实 TLS 全流程 + API + Compose 校验 + JS 语法）
└── scripts/
    ├── selftest.sh         # 语法检查 + 全套自测
    └── http_smoke.py       # 对运行中的服务器跑完整 HTTP 流程（含故障注入/重试/无解）
```

---

## 4. 启动方式

### 方式 A：Docker Compose（交付要求）

```bash
docker compose up --build
# 浏览器打开 http://localhost:8000
# 停止：docker compose down
# 查看日志：docker compose logs -f mtls-drill
```

容器内 `DRILL_DATA_DIR=/data/drill`，命名卷 `mtls-drill-data` 保存 CA 与各节点当前 PEM，可 `docker compose exec mtls-drill ls -R /data/drill` 检查。镜像内置 `HEALTHCHECK` 调用 `/api/healthz`。

> 本交付环境（构建沙箱）没有 Docker 引擎/CLI，因此 Compose 未在此处实际构建运行；应用入口与全部行为已用与容器相同的 `python -m drill.web` 方式在本机验证（见第 6 节）。

### 方式 B：本机直接运行（已在此环境验证）

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
DRILL_DATA_DIR=./.drill-data PORT=8000 python -m drill.web
```

---

## 5. 页面操作与 API

页面分四区：节点实时状态卡（证书代际/信任根/监听端口）→ ①勾选调用关系（12 条候选，默认勾选 4 条代理→网关）与 K 上限 → ②计划摘要（链路数、**重载次数**、**双根并存峰值**、K 余量）与逐步动作表 → ③执行控制台（逐步执行、故障注入复选框、失败后“重试本步/再次模拟失败”、事件日志与每步探测明细）；侧栏为选定链路实时实测表、兼容矩阵和演练说明。

主要 API：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | 演练页 |
| GET | `/api/healthz` | 健康检查 + 节点状态/端口 |
| GET | `/api/topology` | 节点、候选链路、状态字典、实时状态 |
| GET | `/api/state` | 当前会话与实时状态（刷新页面可恢复） |
| POST | `/api/plan` | `{links: ["proxy-a->gw-x", ...], cap: 4}` → 计划（无解时 `plan.feasible=false` + `reason` + `required_cap`），并把环境重置到基线 A |
| POST | `/api/step` | `{inject_failure: bool}` 执行下一个未提交步骤；返回会话、事件、探测结果与实时状态 |
| POST | `/api/probe` | `{links?: [...]}` 不改变计划，立即实测链路 |
| POST | `/api/reset` | 清空会话并把 4 节点重置为 A |

---

## 6. 自测与验证结果（交付前已执行）

运行 `scripts/selftest.sh`（本机因系统 Python 无 pip，依赖装在 `/tmp/pylibs`，脚本会自动加入 `PYTHONPATH`；标准环境中先 `pip install -r requirements.txt` 即可）：

```
== syntax check ==
app.js syntax OK
== self-test suite ==
Ran 22 tests in 4.7s
OK
```

覆盖内容（`tests/selftest.py`，全部通过）：

1. **规划器**：默认 K2,2 图 K=4 得到 8 步/峰值 4 的最优计划且每步后状态满足矩阵与 K 约束；K=0..3 均无解且 `required_cap=4`、原因含节点名单；单条边 K=2 可行（峰值 2）、K=1 无解；空链路 K=0 可 4 次直切；12 条全选 K=4 可行（归并 6 条无向边）、K=3 无解；**80 组随机链路子集 × 随机 K** 的一致性/见证可行性；非法链路报错。
2. **真实 mTLS 运行时**：基线 4 条链路握手成功且双方签发 CA 均为 `DRILL-OLD-CA`；按默认计划逐步执行，**8 个成功事件 each 携带 4 条通过的探测**，每步签发 CA 随计划正确切换；终态 4 节点均为 D；终态探测双方均识别 `DRILL-NEW-CA`；磁盘 `trust.pem` 与 NEW CA PEM 逐字节相同、叶子证书 issuer CN=`DRILL-NEW-CA`、subject CN=节点 ID；对 4 个终态节点用**独立 OLD CA 客户端证书**发起连接均被服务端以 `TLSV1_ALERT_UNKNOWN_CA` 拒绝（证明只信新根）。
3. **失败重试**：第 0 步注入失败 → 会话 `failed`、游标仍为 0、回滚自检通过、回滚后 4 条链路复测全绿、实时状态等于计划 `states_path[0]`；重试成功后跑完全程；第 4 步（index 3）中途注入同样回滚停留；**连续两次注入失败**均停在同一步且尝试序号累计，随后正常重试完成；单链路计划全流程。
4. **Flask API**：`test_client` 验证页面/静态资源、healthz/topology、API 全流程（注入失败→409 拒绝执行无解计划等）、参数校验（K=9、空 links、未知链路、非整数 cap 均 400）、probe 与 reset。
5. **打包一致性**：`docker-compose.yml` 可被 YAML 解析且服务/端口/构建引用完整；Dockerfile 含 `/api/healthz` 健康检查与 `drill.web` 入口；`node --check` 校验 `app.js` 语法（无 node 时该测试自动跳过）。

另外做了两项脚本外验证：

- **真实 HTTP 服务冒烟**：以 Docker 同款入口 `DRILL_DATA_DIR=/tmp/... PORT=18001 python3 -m drill.web` 启动，运行 `scripts/http_smoke.py`，输出 `HTTP SMOKE OK`（计划 8 步 → 注入失败回滚 → 重试 → 8/8 完成 → 终态 NEW/NEW → 页面与静态资源 200 → K=2 无解诊断）。
- **jsdom 浏览器级走查**：用 jsdom 加载真实 `/` 与 `/static/app.js` 并注入 fetch 桥接，模拟值班员完整操作：初始渲染（4 节点/12 勾选/4 默认）→ 生成计划（统计值 `[4,8,4,4]`）→ 执行第 1 步 4/4 绿 → 勾选故障注入执行第 2 步（失败面板、游标停留 1/8、失败行/事件渲染、复选框一次性复位）→ 点“重试本步”→ 连续执行至 8/8（4 张节点卡均为 `D · 新证书 · 仅新根`，侧栏 4/4 绿）→ 手动实测 → K=1 无解诊断 → “改为 4 并重新生成” → 重置回 A，全程无 window/jsdom 错误，输出 `DOM SMOKE OK`。

---

## 7. 已实现 / 已验证 / 未完成项

**已实现**

- Flask 中文演练页（无外部 CDN/构建步骤，原生 JS + Jinja + 本地 CSS），含调用勾选、K 输入、计划摘要、逐步执行、故障注入/重试、事件日志、每链路 mTLS 实测明细、节点实时状态、兼容矩阵、无解诊断与一键改 K。
- 两台代理 + 两台网关 + 新旧 CA 的完整 PKI 与 4 个真实 mTLS TLS 节点（强制客户端证书、完整链与主机名校验），重载真实重建监听并替换证书/信任束。
- 256 状态 BFS 最优计划器（最少重载次数、峰值统计、K 硬约束、无解时精确最低 K 与原因）。
- 事务式失败注入与回滚（恢复上一版 PEM 并重启监听 + 自检验证 + 全链路复测证据），游标不前进、可重试、可重复失败。
- Dockerfile + docker-compose.yml（端口 8000、数据卷、健康检查）、requirements、`.dockerignore`/`.gitignore`、22 项自动化自测与 HTTP 冒烟脚本。

**已验证（本环境实际执行）**

- 22/22 自动化测试通过；真实 Flask 进程 HTTP 冒烟通过；jsdom 全 UI 交互走查通过。
- 换根全流程的每一步每条选定链路均为真实成功的双向 TLS；终态新证书/仅新根经证书解析、信任束字节比对和 OLD 客户端负向握手三重确认。
- 失败注入后的回滚、停留、重试、重复失败路径均有断言证据。

**未完成 / 限制（如实说明）**

- 构建沙箱内**没有 Docker CLI 与 Docker 引擎**，因此 `docker compose build/up` 未在本机实际执行；Compose/Dockerfile 仅做了 YAML/结构与入口一致性校验。镜像内依赖版本与本机验证所用 `Flask 3.1.3`、`cryptography 51.0.1` 相同，且应用以与镜像相同的 `python -m drill.web` 入口验证过；在装有 Docker 的环境执行 `docker compose up --build` 应可直接启动（若基础镜像标签 `python:3.11-slim` 未来滚动更新，建议以 `scripts/selftest.sh` 在容器内复跑）。
- 4 个节点是同一 Flask 进程内的真实 TLS 监听（`127.0.0.1` 临时端口），而非 4 个独立容器/主机；这是为了让演练在单 Compose 服务内可复现、可自测。mTLS 握手、证书链、信任根、重载与回滚都是真实的，仅网络拓扑被收敛到本机回环。
- 使用 Flask 内置 threaded 开发服务器（演练/教学用途足够；多用户生产化需换 gunicorn 等 WSGI 服务器，并把节点运行时改为独立进程/容器与控制面 API）。
- 故障注入是编排层的确定性模拟（在重载切换点失败并回滚），不是真实节点进程崩溃/网络分区；代码已预留 `NodeReloadError` 与每步事件结构，可扩展更多故障相位。
