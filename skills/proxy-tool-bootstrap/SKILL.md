---
name: proxy-tool-bootstrap
description: 授权测试中被 403/429/超时/WAF 拦住、目标环境缺少 nmap/dirsearch/ffuf/sqlmap 等工具、需要自造字典或需要 OOB 反连确认盲漏洞时调用。给出按序换路（地域 SOCKS5 → HTTP → Tor）的选择规则、代理与目标响应混淆的鉴别方法、缺工具时的 Python 自举路径，以及 OOB 基础设施搭建与证据落库要求。
compatibility: 需要 Python 3.8+ 与 curl；Tor/代理池均为可选。仅限明确授权的测试范围。
---

# 代理换路 + 工具自举 + OOB 基础设施

被拒绝、被限流、被超时**不是重试的理由，而是换路径的理由**。同理，环境里没有某个工具，不等于做不了事——先用现有能力做等价实现，并在结论里标明"用替代方法取得"。本 skill 适用于**已授权**的测试任务，不改变授权范围。

---

## 边界与禁止（Agent 必读 · 违反即越界）

| 项 | 允许 | 禁止 |
|---|---|---|
| **目标范围** | 对任务已授权的主机/端口换出口 IP 后继续测 | 借代理访问授权范围外的目标、跳到第三方站点 |
| **系统代理** | 单条命令的 `--proxy` / `--socks5` 参数，或单次子进程的 `HTTP_PROXY` 环境变量 | 改全局 `http_proxy`/`gsettings`/注册表/系统 DNS/路由、安装全局代理守护进程 |
| **凭据穿越** | 匿名、无状态的请求走公共代理 | 把目标账号 Cookie、Token、Authorization、内网凭据经**公共免费代理**发送 |
| **工具安装** | 用目标机**已存在**的工具；任务明确授权时在 venv 内装依赖 | 未经授权 `apt/pip/npm install` 动系统环境、覆盖已有版本 |
| **字典/爆破** | 授权范围内的低速率、可中断尝试 | 高并发撞库、忽略锁定策略、对他人口令库批量喷洒 |
| **OOB** | 自有 VPS 或任务认可的 interactsh 域名 | 用公共 OOB 服务回传目标业务数据、文件内容、内部地址以外的敏感信息 |

- 公共免费代理节点是**不可信的第三方**：它能看见你发出的明文内容，也能篡改响应。只把它当作"换出口 IP"，不要把它当作隐私手段。
- 换出口 IP 只改变**源地址**，不改变**授权边界**，也不改变"不得发起破坏性请求"这条红线。
- 任何时候只要判断继续请求会触发封禁、锁号、告警或影响业务，就停下来记录现状，而不是换代理加大力度。

---

## 1. 先判断"被拦"的真实原因

换路之前，先用最小成本排除与封锁无关的可能：

| 现象 | 常见真实原因 | 先做 |
|---|---|---|
| 403 但首页正常 | WAF 规则命中 URL/UA/载荷 | 换 UA、去掉可疑参数、改用 GET；不要盲目换 IP |
| 429 | 速率限制 | 降速、加间隔（2–5s 随机）；换 IP 是第二步 |
| 连接超时/重置 | 地域封禁、路由黑洞、出网被限 | 本机 `curl -v` 看卡在哪一步；再判断是否换路 |
| 全部路径同响应 | 通配/SPA 兜底 | 先建随机路径基线（见 `web-content-discovery`） |
| 证书错误 | 自签/中间人 | 记录，不自动 `-k` 掩盖问题 |

只有"目标侧对该出口 IP 做了限制、且换出口可解"时，才进入换路流程。

## 2. 换路序列（按序，前一步失败才下一步）

```bash
# ① 探目标所在地区（仅用于选节点，不用于推断业务归属）
curl -s --connect-timeout 8 "http://ip-api.com/json/${TARGET_IP}"

# ② 取该地区的 SOCKS5 候选（公共池，质量参差，必须逐个验证）
curl -s --connect-timeout 10 \
  "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&country=${CC}&timeout=5000" \
  | head -20

# ③ 逐个验证：能否到达目标、返回什么状态
curl --socks5 "${PROXY_IP}:${PORT}" --connect-timeout 8 -s -o /dev/null \
  -w "%{http_code}\n" "${TARGET_URL}"

# ④ 200/3xx/403 且响应体符合目标特征 = 该代理可用，立即用它重放被拦请求
#    非预期状态 = 换下一个候选，不要把代理的状态码当成目标的结论

# ⑤ SOCKS5 全失败 → HTTP 代理（仅用于已确认可达目标的匿名访问）
curl -s --connect-timeout 10 \
  "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&country=${CC}&timeout=5000" | head -20

# ⑥ Tor（存在才用；出口 IP 常被大面积封禁，成功率最低）
curl --socks5 127.0.0.1:9050 --connect-timeout 15 -s -o /dev/null -w "%{http_code}\n" "${TARGET_URL}"
```

各工具加代理的方式：

```bash
curl   --socks5  IP:PORT  --connect-timeout 8 "$URL"
nmap   --proxies socks5://IP:PORT ...        # 需代理支持 CONNECT
nuclei -proxy    socks5://IP:PORT ...
ffuf   -x        socks5://IP:PORT ...
sqlmap --proxy=socks5://IP:PORT ...
python3 -c 'import requests;s=requests.Session();s.proxies={"https":"socks5h://IP:PORT"}'
```

`requests` 走 SOCKS 需要 `requests[socks]`（PySocks）。目标机没有时不要悄悄 `pip install`，先确认是否已授权装依赖；未授权就用 `curl` 或标准库实现。

轮换策略：429/403 立即换下一个节点；连续成功也建议每 20 个请求主动换一次，避免把新出口也打成黑名单。Cloudflare 类防护换 IP 收益有限，优先降速与调整请求特征。

## 3. HTTP 代理 ≠ SOCKS5（取证红线）

HTTP 代理会**插入自己的错误页**（502、"无法显示此页"、代理厂商广告页）。这会让"目标返回了什么"和"代理没连上"无法区分。

- 需要判断目标真实响应、需要留存可上交的流量证据时，**必须用 SOCKS5**（`curl --socks5`）。
- 代理返回的 502/超时/HTML 错误页**不能**作为目标行为的证据，更不能据此写漏洞。
- 如果异常响应来自代理而不是目标，记录"经代理未取得目标响应"，换节点重试；仍然失败则标注该路径未验证。

## 4. 没有工具就自举

先确认工具真的不存在，不要凭印象跳过：

```bash
for t in nmap dirsearch ffuf sqlmap nuclei hydra whatweb jq python3; do
  printf '%-12s %s\n' "$t" "$(command -v "$t" || echo MISSING)"
done
```

缺失时的等价实现（用任务目录内的临时脚本，不写进 Skill 目录）：

| 缺失 | 替代 | 局限（必须写进结论） |
|---|---|---|
| nmap | `socket` + 并发 connect 扫端口；`ssl` 取证书；读 banner | 无 OS 指纹、无 NSE、无 SYN 半开 |
| dirsearch/ffuf | `requests`/`http.client` 低速枚举 + 基线比对 | 无插件规则、易被 WAF 识别 |
| sqlmap | 手工布尔/时间盲注 payload 与差分验证 | 覆盖窄，必须人工判定 |
| hydra | 授权范围内的低速口令尝试（含锁定判断） | 有锁号与告警风险 |
| nuclei | 按已知指纹手写验证请求，逐条复现 | 无模板库 |
| hashid/hashcat | `hashlib` 计算与比对；仅离线可得的哈希 | 不做在线破解 |

脚本要求：放任务 `OUTDIR`、可中断、有超时与重试上限、输出结构化结果（JSON/TSV），并记录工具版本或"自写脚本"事实。Python 需兼容 3.8：

```python
with open(path, "w", encoding="utf-8", newline="\n") as f:   # 不要用 Path.write_text(newline=)
    f.write(data)
```

## 5. 字典自生成

- **路径/文件字典**：优先用 `web-content-discovery` 的 `top1000_file.txt` 及过滤脚本，不要另造一套重复词表。
- **口令字典**：仅在被授权做口令测试时生成，基于目标公开信息（域名、公司名、产品名）+ 年份/季节/常见分隔符 + 服务默认凭据；先确认锁定策略与尝试上限。
- **用户名/参数名候选**：从页面、JS bundle、报错信息、历史响应中提取真实出现过的标识，优先于凭空猜测。
- 生成结果落盘为词表文件并记录来源与规模；不要为了"覆盖全"而无限扩张候选。

## 6. OOB 基础设施（盲漏洞的唯一确认手段）

盲注、盲 SSRF、盲 XXE、盲命令执行都靠**反连**确认，不靠响应猜测。

```bash
# interactsh 客户端（存在则用）
interactsh-client -v                      # 取得 oast 域名，保持前台运行并观察回连
# 自有 VPS 观察点
python3 -m http.server 8080               # 只看有没有请求进来，不看内容
nc -lvnp 4444                              # 只确认连通性，不做交互式会话
cloudflared tunnel --url http://127.0.0.1:8080   # 需要公网入口时
```

要求：

- 先确认**观察点自身**可达（用另一出口访问一次），否则"没回连"没有意义。
- 回连里只提取**证明漏洞所需的最小信息**（时间戳、来源 IP、请求行、载荷标识）。不要把目标业务数据、文件内容、凭据经公共 OOB 服务回传或留存。
- 同一载荷带唯一标识，便于对应到具体请求；记录发送时间、载荷、回连时间三者的对应关系。
- `interactsh` 公共实例的域名和回连内容对第三方可见，涉及敏感目标时用自有 VPS。

## 7. 结果落库（ARTEX）

- **换了路、验证过什么**：用 `record_fact` 记一条事实，写清目标、原现象（403/429/超时）、采取的动作（换 SOCKS5 / 降速 / 自写脚本）、最终结果；否定结论（"换 5 个出口仍被拦，未取得响应"）同样要记。
- **核实过的资产/端点**：用 `insert_assets` 只写入真正取到响应的，注明来源是直连还是经代理。
- **漏洞**：只有**经 SOCKS5 或其他可复现路径**观察到目标自身行为，才 `report_finding`。`evidence` 里必须包含：目标、请求方法、状态码/长度/哈希、与基线的差异、使用的出口方式（直连/代理类型，不写代理 IP 凭据）、时间。
- **代理错误、代理超时、代理插入的页面**：不是漏洞，最多作为"该路径未验证"的局限写入事实。
- **自写脚本的结果**：说明是替代实现，附脚本路径与关键输出，不要伪装成标准工具结论。
- 独立平台对话没有任务上下文时，用 `add_task_hint` 交接给对应任务，由任务 Agent 用当前 `intent_id` 登记；已核实的流量可经 `traffic_refs` 交接，不猜 ID。

## 8. 完成标准

- [ ] 换路前已排除与封锁无关的原因（WAF 规则、速率、通配响应、证书）
- [ ] 全程未修改系统级代理/DNS/路由，未把凭据经公共代理发送
- [ ] 需要取证时使用 SOCKS5，未把代理错误页当成目标响应
- [ ] 缺失工具用的是"已存在工具或自写等价实现"，并记录了局限
- [ ] 字典来源与规模已记录，未超授权范围做口令尝试
- [ ] OOB 回连已确认观察点可达，回连信息最小化并留档
- [ ] 换路过程与否定结论已 `record_fact`，漏洞有可复现证据并完成复测
- [ ] 收尾：结束后台进程与隧道，删除临时脚本/词表外的中间产物，确认没有遗留系统级改动
