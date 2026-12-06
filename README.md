# 双向 TLS 换根演练台（Flask + Docker Compose）

值班场景：两台**代理**（`proxy-a`、`proxy-b`）与两台**网关**（`gw-x`、`gw-y`）之间存在现有调用关系，同时启用了 **OLD CA** 与 **NEW CA** 两套根。换根要求：

- 值班员在页面上勾选现存调用关系，并填写**任意时刻允许同时信任新旧 CA 的节点数上限 K**；
- 系统搜索并生成逐步迁移计划：**每一步只重载一个节点**，一次重载可以同时更换该节点的证书（旧 CA→新 CA）与信任根（仅旧→双根→仅新）；
- 每步重载后，对**每条选定链路**发起一条**全新的双向 TLS 连接**实测（真实 OpenSSL 握手 + 证书链/主机名校验 + HTTP ping）；
- 最终 4 台节点全部出示 NEW CA 证书、信任束只剩 NEW CA；
- 约束无解时给出确切原因与最低双根峰值；
- 可注入“重载失败”：节点回滚到上一步配置，计划停在原步骤，可反复重试。

`docker compose up --build` 后打开 <http://localhost:8000> 即可演练。

**保留数据卷重建容器的身份延续（本轮增强）**：`docker compose down` 后重新 `up --build`（或直接 `up --build` 重建容器）时，命名卷 `mtls-drill-data` 中的**两代 CA 与各节点叶证书会被校验后沿用**，CA 的 SHA-256 指纹跨重建保持不变，值班员可在页面「CA 指纹核对与证书复用台账」上用原指纹核对身份；每次启动 4 个节点都从旧根状态 **A** 开始新一轮演练。空卷照常首次初始化；卷内任一代 CA 缺件、损坏或证书与私钥不配对时，服务**报出是哪一代并停止启动、保留原文件**；单份叶证书异常只补签该节点该代这一份。详见第 3 节。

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

- `drill/pki.py` 用 `cryptography` 维护 **DRILL-OLD-CA**、**DRILL-NEW-CA**（RSA-2048，CA 基本约束）及每节点、每代 CA 的叶子证书（SAN 含节点 ID、`localhost`、`127.0.0.1`，EKU 含 clientAuth+serverAuth）。CA 与叶证书全部 PEM 落盘到 `DRILL_DATA_DIR/pki/`，启动时按第 3 节的规则**加载校验并复用/补签**，不再每次启动重新生成 CA。
- `drill/nodes.py` 中 4 个节点各是一个**真实的 `ThreadingHTTPServer` + `ssl.SSLContext`（`CERT_REQUIRED`）**，监听 `127.0.0.1` 临时端口；服务端强制校验客户端证书链。
- 重载 = 停止该节点监听 → 重写 `runtime/<node>/live/{cert,key,trust}.pem` → 用新上下文在同地址重新监听（`SO_REUSEADDR`）。
- 链路实测 `probe_link` 用源节点当前的 cert/key/trust 建客户端上下文（`check_hostname=True`，`server_hostname=目标节点ID`），与目标节点完成真实 TLS 1.2+/1.3 握手并发送 `GET /ping`，回收双方看到的签发 CA、TLS 版本与密码套件。**每次探测都是新连接**。
- 失败注入：重载时先停旧监听，随后抛出模拟的 `NodeReloadError`；`finally` 中用**未改动的上一版 PEM** 把监听重新拉起（真实回滚），引擎记录回滚自检（节点自连接 mTLS）并对全部选定链路做回滚后复测，游标不前进，会话进入 `failed`。

---

## 3. 数据卷持久化、CA 指纹与启动核对

目标场景：重建容器但保留命名卷后，值班员要用**原来的两代 CA 指纹**核对身份，并从旧根状态开始新一轮演练。

### 3.1 卷内布局

```
/data/drill/                            # DRILL_DATA_DIR（Docker 命名卷 mtls-drill-data）
├── pki/
│   ├── old/ca.cert.pem, ca.key.pem        # OLD CA（DRILL-OLD-CA），跨重建沿用
│   ├── new/ca.cert.pem, ca.key.pem        # NEW CA（DRILL-NEW-CA），跨重建沿用
│   └── leaves/<node>/<old|new>/{cert,key}.pem   # 4 节点 × 2 代叶证书库
└── runtime/<node>/live/{cert,key,trust}.pem,state.json  # 节点监听直接加载的在用束
```

所有写盘均为「同目录临时文件 + `os.replace`」原子替换；CA 文件在任何校验失败路径上都不会被写入。

### 3.2 启动核对顺序（全部完成后才创建节点监听）

1. **判定空卷/既有卷**：`pki/` 或 `runtime/` 下存在任意文件即视为既有材料；两者都没有（新命名卷首次挂载时，Docker 只会把镜像里空的 `/data/drill` 拷入）按空卷处理，首次生成两代 CA 与 8 份叶证书。
2. **两代 CA 逐个加载校验**：PEM 可解析、私钥可加载、证书与私钥公钥一致、CA 自签名通过。**任一代** CA 缺件（`ca.cert.pem`/`ca.key.pem` 缺失）、损坏（PEM/解析失败）或证书与私钥不配对，即抛 `VolumeMaterialError`；`python -m drill.web` 捕获后向 stderr 打印含 `OLD CA`/`NEW CA`、`generation=old|new`、绝对路径与具体原因的中文公告，并以**退出码 2 停止启动**。失败路径不创建、不覆盖、不移动任何卷内文件（自测逐一校验文件哈希不变），`docker compose logs` 可直接看到代别；`restart: unless-stopped` 下容器会重试并重复同一明确报错，不会带着新 CA 静默替换身份。
3. **逐节点 × 逐代别核对叶证书槽位**：
   - 槽位材料完整且通过全部校验（PEM 完好；证书与私钥公钥配对；证书 CN 等于节点 ID；签发者等于该代 CA 主体且 `verify_directly_issued_by` 签名通过）→ 状态 **`reused`（卷内复用）**；
   - 叶库槽位不可用，但 `runtime/<node>/live/` 中恰有**同一代**的有效叶 → 采用该证书/私钥、原子写入叶库，状态 **`adopted`（上轮材料沿用）**。这覆盖旧版数据卷：旧版本只把当前在用束写在 `runtime/<node>/live/`，一轮演练跑完时 4 个节点 live 中正是**上一轮结束时仍在使用的 NEW 证书**；
   - 两处都没有有效材料 → 在对应代 CA 下**只补签该节点该代这一份**并落盘：空卷首建记 **`issued`（空卷首次签发）**；既有卷中的缺损/错配槽位记 **`reissued`（缺损补签）**，原因进入 `pki.repairs` 与页面启动横幅。
4. 4 个节点随后一律以基线状态 **A**（复用/补签得到的 OLD 叶 + 仅 OLD 信任束）安装 live 材料并启动真实 mTLS 监听——即「从旧根状态开始新一轮演练」；而两代 CA 与所有可复用叶的身份在重建前后保持一致。

> **旧版数据卷可直接使用**：旧代码每次启动都重新生成并覆盖 CA 文件，所以旧卷 `pki/<gen>/` 里的 CA 就是上一次容器运行实际使用的 CA；新代码原样加载，页面指纹即值班员要核对的原身份。旧卷没有叶库时，上一轮终态的 NEW 叶经步骤 3 沿用，新基线所需的 OLD 叶在同一 OLD CA 下补签——演练链路与指纹核对都不受影响（见第 7 节 C 组实测）。

### 3.3 指纹核对与页面/API

- 页面新增 **「CA 指纹核对与证书复用台账」** 卡片（Jinja 服务端直出，`app.js` 再经 `GET /api/pki` 刷新）：两代 CA 的中文代别、CN、OpenSSL 格式 SHA-256 冒号指纹（如 `D4:32:D8:…:44`）、来源（数据卷沿用 / 空卷首次生成）、有效期与卷内路径，支持单条复制与「复制两代指纹」；台账表按 4 节点 × OLD/NEW 两列展示每份叶证的状态徽章（卷内复用 ✓ / 上轮材料沿用 ⇪ / 空卷首次签发 ✦ / 缺损补签 ↻）、短指纹与具体原因；节点卡片新增「当前叶证」徽章与短指纹；顶栏两枚 CA 徽章也显示短指纹，悬停可见完整值。
- 值班员核对方式：重建后页面指纹应与上一轮记录完全一致；也可在宿主机对卷文件执行
  `openssl x509 -noout -fingerprint -sha256 -in <卷挂载点>/pki/old/ca.cert.pem`
  （NEW 同理），或用 `docker compose exec mtls-drill python -c "…"` 读取。
- `GET /api/pki` 返回 `volume_mode`、两代 CA 信息（含完整指纹）、`leaves[node][gen]` 台账、`repairs` 事件与计数；`GET /api/healthz` 额外返回 `volume_mode` 与 `ca_fingerprints`。
- 生命周期：`docker compose down`（不带 `-v`）保留卷；`docker compose down -v` 删除命名卷，下次启动等同空卷初始化并产生新指纹。

---

## 4. 目录结构

```
/workspace
├── Dockerfile              # python:3.11-slim + Flask/cryptography，CMD python -m drill.web
├── docker-compose.yml      # 单服务编排，发布 8000，命名卷 mtls-drill-data 持久化 /data/drill
├── requirements.txt        # Flask==3.1.3, cryptography==51.0.1
├── .dockerignore / .gitignore
├── drill/
│   ├── __init__.py
│   ├── topology.py         # 4 节点、12 条候选调用、A/B/C/D 状态与兼容矩阵
│   ├── planner.py          # BFS 最优计划 + 无解诊断（最低 K）
│   ├── pki.py              # 两代 CA 持久化加载/校验、叶库复用/沿用/补签、SHA-256 指纹
│   ├── nodes.py            # 真实 mTLS 节点服务器、链路探测、回滚
│   ├── engine.py           # 会话状态机：逐步提交、失败停留、重试、事件日志
│   ├── web.py              # Flask 页面与 /api/* JSON 接口（含 /api/pki、启动失败退出码 2）
│   ├── templates/index.html
│   └── static/app.js, styles.css
├── tests/selftest.py       # 34 项 unittest（规划性质 + 真实 TLS 全流程 + 卷重建/损坏 + API + Compose 校验 + JS 语法）
└── scripts/
    ├── selftest.sh              # 语法检查 + 34 项自测 + 卷重建检查（一键全跑）
    ├── volume_rebuild_check.py  # 真实子进程模拟带卷重建：A 空卷首轮 / B 同卷重建 / C 旧卷迁移 / D CA 损坏 / E 单叶补签（33 断言）
    ├── volume_rebuild.sh        # 上述检查的入口脚本（自动接入 /tmp/pylibs 引导）
    ├── dom_walk.js              # 可选 jsdom 浏览器级 UI 走查（需自行 npm i jsdom）
    └── http_smoke.py            # 对运行中的服务器跑完整 HTTP 流程（含 /api/pki、故障注入/重试/无解）
```

---

## 5. 启动方式

### 方式 A：Docker Compose（交付要求）

```bash
docker compose up --build
# 浏览器打开 http://localhost:8000
# 停止（保留数据卷，下次启动沿用两代 CA 与叶证书）：
docker compose down
# 查看日志（含 PKI 启动核对摘要；CA 损坏时这里会出现代别明确的失败公告）：
docker compose logs -f mtls-drill
# 确认指纹：打开页面台账，或在容器内直接计算（python:3.11-slim 无 openssl CLI）
docker compose exec mtls-drill python -c "from cryptography import x509; from cryptography.hazmat.primitives import hashes; c=x509.load_pem_x509_certificate(open('/data/drill/pki/old/ca.cert.pem','rb').read()); print(':'.join(f'{b:02X}' for b in c.fingerprint(hashes.SHA256())))"
# NEW CA 把路径中的 old 换成 new 即可
# 彻底清空 PKI（删除命名卷，下次空卷初始化、产生新指纹）：
docker compose down -v
```

容器内 `DRILL_DATA_DIR=/data/drill`，命名卷 `mtls-drill-data` 保存 CA、叶库与各节点当前 PEM，可 `docker compose exec mtls-drill ls -R /data/drill` 检查。镜像内置 `HEALTHCHECK` 调用 `/api/healthz`；启动时 PKI 核对失败会以退出码 2 退出并在日志报明代别。

> 本交付环境（构建沙箱）没有 Docker CLI 与 Docker 引擎（无 `docker` 二进制、无 `/var/run/docker.sock`、无 root），因此 Compose 未在此处实际 `build/up`。第 7 节的卷重建检查以**与镜像完全相同的入口** `python -m drill.web` 作为真实子进程、用宿主目录模拟命名卷完成了多轮重建/损坏实测；Compose/Dockerfile 仍由 `tests/selftest.py::ComposeFileTests` 做 YAML 与入口一致性校验。在装有 Docker 的环境执行上述命令应可直接启动。

### 方式 B：本机直接运行（已在此环境验证）

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
DRILL_DATA_DIR=./.drill-data PORT=8000 python -m drill.web
```

一键自测（含卷重建与材料损坏子进程检查）：

```bash
scripts/selftest.sh            # 语法 + 34 项 unittest + volume_rebuild_check（33 断言）
scripts/volume_rebuild.sh      # 只跑带卷重建/损坏检查，可加 --keep 保留现场
python3 scripts/http_smoke.py  # 另起一个服务后跑完整 HTTP 冒烟
```

---

## 6. 页面操作与 API

页面分五区：**CA 指纹核对与证书复用台账**（两代 CA SHA-256 指纹、来源、复制按钮；4 节点 × 2 代叶证的复用/沿用/签发/补签状态与短指纹；启动核对横幅）→ 节点实时状态卡（证书代际/信任根/当前叶证复用状态/监听端口）→ ①勾选调用关系（12 条候选，默认勾选 4 条代理→网关）与 K 上限 → ②计划摘要（链路数、**重载次数**、**双根并存峰值**、K 余量）与逐步动作表 → ③执行控制台（逐步执行、故障注入复选框、失败后“重试本步/再次模拟失败”、事件日志与每步探测明细）；侧栏为选定链路实时实测表、兼容矩阵和演练说明。

主要 API：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | 演练页（服务端直出 CA 指纹与叶证台账初值） |
| GET | `/api/healthz` | 健康检查 + 节点状态/端口 + `volume_mode` + 两代 CA 指纹 |
| GET | `/api/pki` | 两代 CA 指纹/来源/有效期、4×2 叶证台账（状态/原因/指纹）、`repairs` 事件与计数 |
| GET | `/api/topology` | 节点、候选链路、状态字典、实时状态 |
| GET | `/api/state` | 当前会话与实时状态（刷新页面可恢复） |
| POST | `/api/plan` | `{links: ["proxy-a->gw-x", ...], cap: 4}` → 计划（无解时 `plan.feasible=false` + `reason` + `required_cap`），并把环境重置到基线 A |
| POST | `/api/step` | `{inject_failure: bool}` 执行下一个未提交步骤；返回会话、事件、探测结果与实时状态 |
| POST | `/api/probe` | `{links?: [...]}` 不改变计划，立即实测链路 |
| POST | `/api/reset` | 清空会话并把 4 节点重置为 A（复用卷内叶证书） |

---

## 7. 自测与验证结果（交付前已执行）

本沙箱系统 Python 3.11 无 pip/venv，已把 `requirements.txt` 同版本依赖（Flask 3.1.3、cryptography 51.0.1，另装 PyYAML 供 Compose 测试）引导到 `/tmp/pylibs`，`scripts/selftest.sh` 会自动加入 `PYTHONPATH`；标准环境中先 `pip install -r requirements.txt` 即可。本轮交付前实际执行 `bash scripts/selftest.sh`（退出码 0）：

```
== syntax check ==
app.js syntax OK
== self-test suite ==
Ran 34 tests in 19.8s
OK
== volume rebuild / material corruption end-to-end ==
VOLUME REBUILD CHECK OK (33 assertions)
```

**A. 单元/集成自测 `tests/selftest.py`：34/34 通过**（原 22 项 + 新增 `VolumePersistenceTests` 12 项）。原有用例继续覆盖：

1. **规划器**：默认 K2,2 图 K=4 得到 8 步/峰值 4 的最优计划且每步后状态满足矩阵与 K 约束；K=0..3 均无解且 `required_cap=4`、原因含节点名单；单条边 K=2 可行（峰值 2）、K=1 无解；空链路 K=0 可 4 次直切；12 条全选 K=4 可行（归并 6 条无向边）、K=3 无解；**80 组随机链路子集 × 随机 K** 的一致性/见证可行性；非法链路报错。
2. **真实 mTLS 运行时**：基线 4 条链路握手成功且双方签发 CA 均为 `DRILL-OLD-CA`；按默认计划逐步执行，**8 个成功事件 each 携带 4 条通过的探测**，每步签发 CA 随计划正确切换；终态 4 节点均为 D；终态探测双方均识别 `DRILL-NEW-CA`；磁盘 `trust.pem` 与 NEW CA PEM 逐字节相同、叶子证书 issuer CN=`DRILL-NEW-CA`、subject CN=节点 ID；对 4 个终态节点用**独立 OLD CA 客户端证书**发起连接均被服务端以 `TLSV1_ALERT_UNKNOWN_CA` 拒绝（证明只信新根）。
3. **失败重试**：第 0 步注入失败 → 会话 `failed`、游标仍为 0、回滚自检通过、回滚后 4 条链路复测全绿、实时状态等于计划 `states_path[0]`；重试成功后跑完全程；第 4 步（index 3）中途注入同样回滚停留；**连续两次注入失败**均停在同一步且尝试序号累计，随后正常重试完成；单链路计划全流程。
4. **Flask API**：`test_client` 验证页面/静态资源、healthz/topology、API 全流程（注入失败→409 拒绝执行无解计划等）、参数校验（K=9、空 links、未知链路、非整数 cap 均 400）、probe 与 reset。
5. **打包一致性**：`docker-compose.yml` 可被 YAML 解析且服务/端口/构建引用完整；Dockerfile 含 `/api/healthz` 健康检查与 `drill.web` 入口；`node --check` 校验 `app.js` 语法（无 node 时该测试自动跳过）；`/api/pki` 指纹正则、台账 4×2 与页面直出指纹有 API 断言。
6. **卷持久化与损坏（本轮新增 12 项）**：空卷生成 2 CA + 8 叶且指纹格式合法；同目录二次构造 `Pki`/`DrillWorld` 时两代 CA 指纹与 8 份叶 PEM 逐字节不变、状态全 `reused`，重启后节点一律处于 A 且默认 4 链路真实 mTLS 全部以 `DRILL-OLD-CA` 双向通过；完整跑完一轮（终态 D）后删除 `pki/leaves` 模拟旧版卷，重启后两代 CA 指纹不变、4 份终态 NEW 叶从 `runtime/live` **adopted** 且与 live 证书字节一致、4 份 OLD 槽位 reissued，真实世界启动后 A 态链路全绿；另覆盖旧卷停在基线 A 的形态：删除叶库后 4 份 OLD live 叶被 **adopted**、NEW 槽 reissued 且 mTLS 全绿；三种 CA 损坏（NEW 证书写垃圾、删 OLD 私钥、OLD/NEW 私钥互换）均抛 `VolumeMaterialError` 且 `generation` 正确、消息含中文代别与原因、失败前后卷内文件哈希清单不变，`DrillWorld` 构造同样拒绝；叶证书垃圾化、OLD 槽植入整套 NEW 叶（验签发根不匹配）、叶私钥换成外来密钥（验不配对）、删除叶私钥四类场景均只重签该槽、其余文件哈希不变，修复后的叶证书 CN/签发者/密钥配对正确且 `DrillWorld` 下真实 mTLS 通过；`repairs` 事件与计数正确。

**B. 带卷重建与材料损坏的真实子进程检查 `scripts/volume_rebuild_check.py`：33/33 断言通过**（`scripts/selftest.sh` 末尾自动执行；本次日志见运行输出，工作目录可用 `--keep` 保留）。检查器以**镜像同款入口** `python -m drill.web` 拉起真实服务子进程、用宿主目录模拟命名卷，端口递增、日志落盘，覆盖五组场景：

- **A 空卷首轮**：首启 `volume_mode=empty`、2 CA `generated` + 8 叶 `issued`、指纹为合法 SHA-256 冒号格式；经 HTTP 跑完默认 8 步计划（每步 4 条真实探测全绿），终态 4 节点 D、终测双方签发 `DRILL-NEW-CA`。
- **B 同卷重建**：停服后以同一目录第二次启动（等同 `down` 后 `up --build` 保留卷）——`volume_mode=existing`；两代 CA 指纹与首轮**完全相同**、来源 `volume`；8 份叶指纹逐一相同且状态全 `reused`；启动实时状态全 A；默认 4 链路全新 mTLS 全部以 `DRILL-OLD-CA` 双向通过；首页 HTML 含台账卡片与两代完整指纹。
- **C 旧版卷迁移**：复制首轮终态卷并删除 `pki/leaves`（复刻旧版本只有 `pki/<gen>/ca.*` 与 `runtime/<node>/live` 的布局）——CA 指纹不变；4 份终态 NEW 叶状态 `adopted` 且指纹/字节与 live 证书一致；4 份 OLD 槽 `reissued`；服务正常启动、A 态 4 链路 mTLS 全绿。
- **D CA 损坏即停**：NEW 证书写垃圾、删除 OLD 私钥、OLD 私钥覆盖 NEW 私钥三种变体下，服务进程均在启动核对阶段以 **returncode=2** 退出；日志分别包含 `PKI 启动失败` + `NEW CA`/`损坏`、`OLD CA`/`ca.key.pem`/`缺少`、`NEW CA`/`不配对`；被改文件在失败启动前后字节一致（原文件保留）。
- **E 单叶补签**：把 `pki/leaves/gw-x/new/cert.pem` 写坏（此时该卷 live 束是 B 轮启动写入的 OLD 材料，无法误沿用）→ 服务照常启动，该槽 `reissued`（缺陷为 PEM 解析失败），其余 7 份叶指纹与两代 CA 不变；启动前后卷清单比对证明**除该叶 cert/key 两文件外没有任何文件被改动**；随后跑 `proxy-a->gw-x` 单链路 6 步计划，补签后的 gw-x NEW 叶在真实 NEW/NEW mTLS 中实测通过。

**C. 真实 HTTP 服务冒烟**：以 Docker 同款入口启动服务，运行扩展后的 `scripts/http_smoke.py`，输出 `HTTP SMOKE OK`：新增 `[2b]` 校验 `/api/pki`（模式、两代指纹正则、4×2 台账状态/指纹）与首页直出指纹；原有流程（8 步计划 → 注入失败回滚 → 重试 → 8/8 完成 → 终态 NEW/NEW → 页面与静态资源 200 → K=2 无解诊断）全部通过。

**D. jsdom 浏览器级走查 `scripts/dom_walk.js`**：在隔离目录安装 jsdom@26，加载真实 `/` 与 `/static/app.js` 并注入 fetch 桥接，本轮 13 项断言全部通过且无页面脚本错误：服务端直出横幅（空卷提示）、两代完整指纹面板、8 枚「空卷首次签发」徽章、顶栏短指纹、4 张节点卡的当前叶证徽章；复制按钮反馈「已复制 ✓」；生成 8 行计划并执行第 1 步（4 条绿色探测）；刷新台账仍为 4 行；勾选故障注入执行第 2 步后出现失败停留面板与「重试本步」按钮。（完整 8 步 UI 交互在改造前的同型走查中已验证，本轮计划/执行/事件渲染路径由上述走查与 34 项后端测试共同覆盖。）

---

## 8. 已实现 / 已验证 / 未完成项

**本轮新增（数据卷延续与指纹核对）已实现**

- `drill/pki.py` 重写为**持久化、带校验的 PKI 库**：CA 从 `pki/<gen>/ca.{cert,key}.pem` 加载并校验（解析、私钥加载、证书/私钥公钥配对、自签名），空卷才生成；`VolumeMaterialError` 携带 `generation` 与原因，`drill/web.py` 主入口捕获后打印代别明确的中文公告并以退出码 2 停止，失败路径零写入、原文件保留。
- 叶证书按 **节点 × 签发代** 持久化到 `pki/leaves/<node>/<gen>/{cert,key}.pem`；启动时在节点监听创建前完成核对：有效即复用（`reused`）；叶库损坏/缺失时先从旧版 `runtime/<node>/live` 同代束沿用（`adopted`，覆盖上一轮终态仍在使用的 NEW 证书与旧版数据卷迁移）；仍不可用则**只补签这一份**（`issued`/`reissued`），原子落盘并记录 `repairs`。
- 每次启动 4 节点固定从旧根状态 A 拉起新一轮演练；`POST /api/reset` 与新建计划仍回到 A，且全程使用卷内同一批 CA/叶身份。
- 新增 `GET /api/pki` 台账接口；`/api/healthz` 增加 `volume_mode` 与两代 CA 指纹；首页 Jinja 服务端直出「CA 指纹核对与证书复用台账」（两代 SHA-256 指纹、来源、有效期、路径、复制；4×2 叶证状态/短指纹/原因、启动横幅），`app.js` 提供动态刷新、复制（含剪贴板降级）、顶栏短指纹与节点卡当前叶证徽章。
- 新增 `scripts/volume_rebuild_check.py` + `scripts/volume_rebuild.sh`（五组场景 33 断言的真实子进程卷重建/损坏检查）、`scripts/dom_walk.js`（可选 jsdom 走查）；`scripts/selftest.sh` 一键串联语法、34 项 unittest 与卷重建检查；`scripts/http_smoke.py` 增加 `/api/pki` 与首页指纹断言；`tests/selftest.py` 新增 12 项卷持久化测试（共 34 项）。
- Docker Compose 编排（命名卷 `mtls-drill-data` 挂 `/data/drill`、8000 端口、健康检查、固定入口 `python -m drill.web`）无需结构性改动即承载新持久化语义；`.dockerignore` 不把 `tests/scripts` 打入镜像，检查脚本在宿主/CI 侧运行。

**基线已有且本轮保持**

- Flask 中文演练页（无外部 CDN/构建步骤，原生 JS + Jinja + 本地 CSS）：调用勾选、K 输入、BFS 计划摘要与逐步表、执行控制台、故障注入/重试、事件日志与每步 mTLS 明细、兼容矩阵、无解诊断与一键改 K。
- 两台代理 + 两台网关 + 新旧 CA 的完整 PKI 与 4 个真实 mTLS TLS 节点（强制客户端证书、完整链与主机名校验），重载真实重建监听并替换证书/信任束；256 状态 BFS 最优计划器；事务式失败注入与回滚。

**已验证（本环境实际执行，证据见第 7 节）**

- `scripts/selftest.sh` 全绿：`py_compile` + `node --check` 通过；**34/34** unittest 通过（含 12 项卷/损坏新测试，覆盖终态 NEW 沿用与基线 OLD 沿用两种旧卷形态）；卷重建检查 **33/33** 断言通过，覆盖同卷二次启动指纹/叶身份逐字节稳定、旧版卷 NEW 叶沿用、三种 CA 损坏退出码 2 且日志报代别且文件不变、单叶补签且仅该槽变化并经真实 mTLS 计划验证。
- 扩展后的 `scripts/http_smoke.py` 对真实 Flask 进程输出 `HTTP SMOKE OK`（含新 `/api/pki` 断言与原故障回滚/全流程）。
- jsdom 13 项 UI 断言通过、无页面脚本错误；所有 mTLS 结论均来自 OpenSSL 真实握手（TLS 1.3、签发 CA CN 双方回显、`UNKNOWN_CA` 负向拒绝等既有断言继续通过）。
- 依赖版本与 `requirements.txt` 完全一致（Flask 3.1.3 / cryptography 51.0.1）。

**未完成 / 限制（如实说明）**

- 本沙箱**没有 Docker CLI 与 Docker 引擎**（无 `docker` 二进制、无 socket、无 root/守护进程），因此 `docker compose build/up` 未在本机实际运行；Compose/Dockerfile 仅做了 YAML/结构与入口一致性校验（`ComposeFileTests`）。卷重建语义是用**同一入口 `python -m drill.web` 的真实子进程 + 宿主目录模拟命名卷**验证的，与容器内仅差“Docker 挂载命名卷”这一层；在有 Docker 的环境应直接 `docker compose up --build` 复验，并可在容器内/宿主上重跑 `scripts/selftest.sh`（需先 `pip install -r requirements.txt` 或在镜像内执行 `python -m unittest`）。
- 4 个节点仍是同一 Flask 进程内的真实 TLS 监听（`127.0.0.1` 临时端口），而非 4 个独立容器/主机；mTLS 握手、链校验、持久化、重载与回滚均为真实行为，仅网络拓扑收敛到回环。
- 使用 Flask 内置 threaded 开发服务器（演练/教学足够；生产化需换 gunicorn 等 WSGI，并把节点运行时拆为独立进程/容器与控制面 API）。
- CA 损坏时容器会因 `restart: unless-stopped` 反复重启并在日志重复同一明确报错；这是“停止启动 + 报明代别 + 保留文件”的预期表现，运维需按日志修复卷或 `docker compose down -v` 重建（应用本身永不自动清空卷）。
- 指纹核对目前在页面与 API 展示 SHA-256（OpenSSL 冒号格式）；未实现“值班员把上一轮指纹录入后自动比对并在不一致时阻断启动”的带外确认流程——当前设计选择是**加载卷内原 CA 即保证指纹延续**，页面指纹供人工/脚本核对。
- 故障注入仍是编排层确定性模拟，不是真实节点进程崩溃/网络分区。
