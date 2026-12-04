# 事件钩子与控制通道（可选）

本文件定义 **gemini-bridge 对外提供**的两条可选通道，用于让**使用者自己实现的**权限服务接管审批。

> 本项目**不提供**权限服务。这里只定义传输契约；接不接、怎么接，由使用者决定。
> 两条通道默认全部关闭；不配置时行为与旧版本完全一致。

| 方向 | 通道 | 默认 | 用途 |
|---|---|---|---|
| 出（服务 → 你的服务） | Webhook | 关闭 | 审批产生/决策、工具执行、策略变更 |
| 入（你的服务 → 服务） | 本地控制通道 | 关闭 | 查询、批准/拒绝、改策略 |

SQLite 始终是唯一真源：无论是否开启 webhook，`activity` / `approvals` 都照旧写入。

---

## 1. 配置文件

路径：`<state>/hooks.json`（与 `control.sqlite3` 同目录），权限 `600`。

```json
{
  "webhook": {
    "enabled": true,
    "url": "http://127.0.0.1:10170/api/agent/v2/gemini-bridge/events",
    "secret": "换成随机串",
    "timeout": 5
  },
  "jsonl": { "enabled": false, "path": "hooks.jsonl" },
  "controlSocket": { "enabled": true },
  "maxAttempts": 8
}
```

环境变量可覆盖，便于容器/临时调试：

| 变量 | 覆盖项 |
|---|---|
| `GEMINI_BRIDGE_WEBHOOK_URL` | `webhook.url` |
| `GEMINI_BRIDGE_WEBHOOK_SECRET` | `webhook.secret` |
| `GEMINI_BRIDGE_CONTROL_SOCKET` | `controlSocket.enabled`（`1/true/yes`） |

`jsonl` 是排障用的本地副本，开启后每条事件同时追加到文件。

---

## 2. 事件（webhook 出站）

### 2.1 请求

```http
POST <webhook.url> HTTP/1.1
Content-Type: application/json
X-GB-Signature: sha256=<hex>
```

Body：

```json
{
  "v": 1,
  "seq": 1287,
  "kind": "approval.created",
  "instance": "https://gb.example.com",
  "ts": "2026-12-05T01:02:03.123+00:00",
  "data": {
    "approvalId": "9ebb01a1e7bc4979b17e348d245aece4",
    "connectionId": "link-...",
    "source": "Gemini · 1a2b3c4d",
    "projectId": "demo",
    "action": "run_command",
    "status": "pending",
    "summary": "run_command · /srv/demo",
    "log": null,
    "targets": ["/srv/demo"],
    "impact": "run_command · /srv/demo",
    "expiresAt": "2026-12-05T01:12:03+00:00",
    "diff": null,
    "command": "echo hello"
  }
}
```

`kind` 取值：

| kind | 触发 |
|---|---|
| `approval.created` | `ask` 模式生成审批（TTL 600 秒） |
| `approval.decided` | 被批准 / 拒绝 / 过期 / 取消 / 失效 |
| `tool.finished` | 任意工具调用结束（含 `allow` 直接执行的） |
| `policy.saved` | 项目权限被修改 |
| `hook.test` | `gemini-bridge hooks test` 发出 |

### 2.2 签名

```text
X-GB-Signature = "sha256=" + hex(HMAC-SHA256(secret, raw_body_bytes))
```

接收方必须用**原始字节**重新计算后再比对（不要先解析 JSON 再序列化）。

### 2.3 语义

| 项 | 约定 |
|---|---|
| 投递 | 至少一次（at-least-once），可能重复、可能乱序 |
| 顺序 | `seq` 单调递增，按它排序/去重 |
| 重试 | 失败后 `2^n` 秒退避，上限 300 秒，共 `maxAttempts` 次 |
| 死信 | 超过次数标记 `delivered=-1` 并记日志，不再重试 |
| 阻塞 | 不阻塞工具执行：独立线程 + 有界批量；队列不丢数据（SQLite 落盘） |
| 接收方 | 返回 2xx 视为成功；4xx/5xx/超时都会重试 |

**幂等责任在接收方**：按 `seq` 建唯一键即可。

---

## 3. 控制通道（入站决策）

### 3.1 位置与权限

| 平台 | 地址 | 认证 |
|---|---|---|
| Linux / macOS | `<state>/control.sock` | 文件权限 `0600` + 目录 `0700` |
| Windows | 命名管道 `\\.\pipe\gemini-bridge-<hash>` | 默认用户 ACL |

**不监听网络端口**：设计上审批决策永不暴露到网络。跨机请自行通过 SSH 转发或 VPN 解决。

### 3.2 协议

与 `docs/PROTOCOL.md` 的 Native Messaging v1 **完全一致**：4 字节小端长度 + UTF-8 JSON。

```json
{"v": 1, "op": "approvals.list"}
```

支持的操作（与扩展完全相同）：

| op | 作用 |
|---|---|
| `dashboard.get` | 服务状态、项目、连接、策略 |
| `approvals.list` | 待审批列表 |
| `approvals.decide` | `{"id": "...", "decision": "allow_once\|allow_similar\|allow_all\|deny\|cancel"}` |
| `policy.save` | 修改项目权限（需要当前 `revision`） |
| `activity.list` | 审计流水（可选 `cursor`） |
| `calls.stop` | 停止正在运行的命令 |

示例（Python，零依赖）：

```python
import json, socket, struct

path = "/home/me/.local/state/gemini-bridge/control.sock"
request = {"v": 1, "op": "approvals.decide", "id": "9ebb...", "decision": "allow_once"}
body = json.dumps(request).encode()
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.connect(path)
    s.sendall(struct.pack("=I", len(body)) + body)
    header = s.recv(4)
    size = struct.unpack("=I", header)[0]
    print(json.loads(s.recv(size)))
```

命令行等价物：

```bash
gemini-bridge ctl approvals.list
gemini-bridge ctl approvals.decide --json '{"id":"9ebb...","decision":"allow_once"}'
```

---

## 4. 排障

```bash
gemini-bridge hooks show     # 配置 + outbox 计数（pending/delivered/dead）
gemini-bridge hooks test     # 发一条 hook.test 到你配的端点
gemini-bridge hooks drain    # 立即投递，打印本次统计
```

| 现象 | 检查 |
|---|---|
| `hooks show` 里 pending 只增不减 | 端点不可达或返回非 2xx；看服务日志里的 retry 行 |
| dead 增长 | 端点持续失败超过 `maxAttempts`，修好后可手动重置：`UPDATE hook_outbox SET delivered=0,attempts=0,next_at=0 WHERE delivered=-1` |
| `ctl` 报连接失败 | `controlSocket.enabled` 是否 true，且服务已重启 |
| 收到事件但审批没变化 | 决策要走控制通道回写；webhook 只负责通知 |

---

## 5. 安全边界

1. **决策即权限**：能连上控制通道的本地进程 = 能批准本机写/删/执行。通道权限靠文件 ACL，不靠网络隔离。
2. **webhook 只出站**：不引入任何入站端口；接收端建议绑 `127.0.0.1` 或 tailnet。
3. **密钥**：`hooks.json` 必须 `600`；不要提交进仓库，不要放进同步盘。
4. **fail closed**：控制通道不可用或你的服务不回决策时，`ask` 会在 600 秒后过期失败，不会默认放行。
