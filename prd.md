# PRD: OpenAnt — 基于 pi 的网络安全多 Agent 平台

## Context

在 pi（earendil-works/pi）Agent 框架之上构建一个稳定性优先的网络安全多 Agent 平台。面向安全研究人员，覆盖 Web 漏洞利用与常见 CTF 场景。

## 0. llm 模型
openant 使用的密钥是sk-paddypbnqhhdqjwljmcqmyzwgckunwczecuznxnyvpglmcgl，模型是deepseek-ai/DeepSeek-V4-Flash，baseurl是https://api.siliconflow.cn/v1

## 1. 产品定位

- **名称**：OpenAnt
- **定位**：综合安全 Agent 平台，稳定性优先
- **目标用户**：安全研究人员、CTF 选手、白帽子
- **底层框架**：pi-ai + pi-agent-core（作为 npm 依赖，不修改核心代码）
- **核心哲学**：薄调度 + 厚控制，Prompt 引导方向，代码守住边界

## 2. 架构总览

```
┌─────────────────────────────────────────────────┐
│                 pi CLI (用户入口)                  │
├─────────────────────────────────────────────────┤
│           sec-agent-core (核心包)                  │
│  ┌─────────────────────────────────────────────┐ │
│  │        Harness 控制层                        │ │
│  │  Observer | RTK Rewrite | Ralph-Loop        │ │
│  └─────────────────────────────────────────────┘ │
│  ┌─────────────────────────────────────────────┐ │
│  │        多 Agent 协作层                       │ │
│  │  Dispatcher | Recon | Exploit | PostExploit │ │
│  └─────────────────────────────────────────────┘ │
│  ┌─────────────────────────────────────────────┐ │
│  │        工具系统 (pi Extension)                │ │
│  │  shell + 代码关卡 + 环境适配                  │ │
│  └─────────────────────────────────────────────┘ │
│  ┌─────────────────────────────────────────────┐ │
│  │        知识与记忆 (pi Skill + Extension)      │ │
│  │  漏洞知识 | CTF Skill | 经验笔记本            │ │
│  └─────────────────────────────────────────────┘ │
├─────────────────────────────────────────────────┤
│     pi-ai (LLM API) + pi-agent-core (Runtime)    │
└─────────────────────────────────────────────────┘
```

## 3. Harness 控制层

### 3.1 Observer（旁路监督器）

**实现方式**：基于 pi 的 `agent.on("turn_end", ...)` 事件监听，维护独立上下文

**职责**：
- **循环检测**：对比最近 N 轮工具调用序列，计算相似度。超过阈值时通过 `agent.steer()` 注入修正建议
- **目标漂移检测**：维护 `attack_tree`（攻击树），每轮比对 Agent 行为是否偏离当前目标
- **幻觉检测**：校验工具名是否存在、参数格式是否正确、Flag 格式是否合法
- **L4 独立审核**：审查 Agent 生成的命令是否合理

**关键约束**：Observer 不干预执行流程，只生成修正建议。保持 Agent 自主性。

### 3.2 RTK Rewrite（上下文压缩管线）

**实现方式**：基于 pi 的 `beforeToolCall` / `afterToolCall` Hook

**三层处理**：
1. **Rewrite**：原始工具输出重写为结构化摘要（如 nmap 输出只保留开放端口列表和服务版本）
2. **Compaction**：对历史上下文渐进式压缩，保留攻击线索（已验证的死路、有效 Payload），丢弃噪声
3. **Solver Context**：最终组装进入 Agent 上下文的精炼信息

### 3.3 Ralph-Loop（状态约束引擎）

**渗透任务有限状态机**：
```
INIT → RECON → VULN_FOUND → EXPLOITING → EXPLOITED → POST_EXPLOIT → DONE
                                                    ↘ FAILED → REPLAN
```

**关键设计**：
- 状态转换基于客观证据（开放端口数、shell 获取、flag 格式匹配），不依赖模型主观判断
- 每个状态设置最大停留步数阈值，超时强制触发 replan 或 terminate
- 状态变更事件通过 pi Event System 广播，所有 Agent 可感知

## 4. 多 Agent 协作层

### 4.1 Dispatcher（薄调度器）

- **唯一入口**：用户通过 pi CLI 发起任务，由 Dispatcher 接收
- **任务拆解**：将渗透目标拆分为子任务，分配给专用 Agent
- **全局状态**：维护 `state.json`（File-as-Bus 模式），所有 Agent 共享的客观事实来源
- **不执行攻击**：只调度，不直接调用安全工具

### 4.2 自主 Agent
通过Agent 应自组织涌现，而非硬编码角色。应当根据任务自主生成特定agent共同协作


每个 Agent 是一个 pi Agent 实例，通过 Extension 注册对应工具集和 Skill。

### 4.3 Agent 间协作

- 通过 `state.json` 共享状态（发现的目标、漏洞信息、凭据等）
- Dispatcher 根据 Ralph-Loop 状态机决定何时切换 Agent
- Agent 间不直接通信，所有信息通过 Dispatcher 中转

## 5. 工具系统

### 5.1 核心理念：真工具 + 代码关卡

不强制 Docker/Kali，Agent 直接在本地环境写 shell 命令。工具系统重点在"管控危险行为"而非"封装工具"。

### 5.2 工具注册

- **shell 工具**：统一的命令执行入口（pi Extension 注册），Agent 通过它执行任意命令
- **语义化工具**（可选）：高频操作封装为语义化工具（`webfetch`、`websearch`,`question`,`todowrite`），便利但不强制
- **环境适配**：Extension 启动时自动检测本地已安装工具，生成可用清单注入 Agent 上下文
- **用户配置**：`tools.yaml` 自定义工具列表和安装路径

### 5.3 四道代码关卡

```
Agent 生成命令
    ↓
L1 白名单：已知安全工具直接放行（nmap, curl, sqlmap 等）
    ↓
L2 危险拦截：rm -rf, dd, mkfs, >: 等破坏性命令拦截
    ↓
L3 循环检测：对比最近 N 轮命令，相似度过高拦截 + 触发 replan
    ↓
L4 独立审核：Observer Agent 判断命令合理性
    ↓
执行 → 输出经 RTK Rewrite 压缩后进入上下文
```

L1-L3 是代码硬约束，L4 是 Observer 软约束。

## 6. 知识与记忆系统

### 6.1 知识系统（pi Skill）

采用"知识嵌入"策略，避免 RAG 误匹配：

- **漏洞知识 Skill**：SQLI/XSS/SSTI/LFI/IDOR 等漏洞的检测思路、Payload 模板，Markdown 格式注入 Agent 上下文
- **CTF 题型 Skill**：Web/Crypto/Pwn/Reverse/Misc 解题方法论
- **经验笔记本**：攻击成功后自动提取关键信息（漏洞类型、Payload、绕过方式），写入本地 JSON 供后续复用

### 6.2 记忆系统（pi Extension）

- **短期记忆**：pi 内置 Session/Message 机制
- **长期记忆**：Extension 维护的结构化笔记 `attack_notes.json`，包含已验证死路、有效 Payload、目标指纹
- **跨 Session 持久化**：所有笔记和经验保存在本地文件系统，新 Session 自动加载

## 7. 安全边界

- **目标范围约束**：只在用户指定的 IP/域名范围内操作，超出范围自动拦截
- **操作审计日志**：所有执行的命令和结果记录到审计日志文件
- **危险操作确认**：对目标系统有不可逆影响的操作需用户确认
- **代码约束 > 提示词约束**：所有安全边界以代码实现，不依赖 LLM 自制力

## 8. 项目结构

```
openant/
├── packages/
│   ├── core/                    # @openant/core
│   │   ├── src/
│   │   │   ├── harness/         # Observer, RTK Rewrite, Ralph-Loop
│   │   │   ├── agents/          # Dispatcher, Recon, Exploit, PostExploit
│   │   │   ├── state/           # 状态机, state.json 管理
│   │   │   └── types/           # 类型定义
│   │   └── package.json
│   │
│   ├── extensions/              # pi Extensions
│   │   ├── openant-tools/       # shell 工具 + 代码关卡 + 环境检测
│   │   ├── openant-memory/      # 记忆系统 Extension
│   │   └── openant-gateway/     # 安全网关 (目标范围 + 审计)
│   │
│   └── skills/                  # pi Skills (Markdown)
│       ├── web/            # Web 漏洞知识 (SQLI, XSS, SSTI...)
│       ├── Misc/                 # CTF 题型方法论
│       └── recon/               # 侦察方法论
│
├── config/
│   └── tools.yaml               # 工具配置
│
├── package.json                 # monorepo root
└── README.md
```

## 9. 技术栈

- **语言**：TypeScript
- **运行时**：Node.js
- **LLM API**：pi-ai（支持 30+ 供应商）
- **Agent Runtime**：pi-agent-core
- **Schema**：TypeBox（与 pi 一致）
- **包管理**：npm workspaces
- **工具底座**：本地环境（不强制 Docker/Kali）

## 10. 第一版 MVP 范围

### P0（必须有）
- [ ] Harness 三组件（Observer + RTK Rewrite + Ralph-Loop）
- [ ] Dispatcher + Recon Agent + Exploit Agent
- [ ] shell 工具 + L1-L3 代码关卡
- [ ] Web 漏洞 Skill（SQLI/XSS/SSTI/LFI/IDOR）
- [ ] 基础记忆系统（attack_notes.json）
- [ ] 安全边界（目标范围约束 + 审计日志）

### P1（应该有）
- [ ] Post-Exploit Agent
- [ ] CTF 题型 Skill
- [ ] Flag 提交闭环
- [ ] L4 Observer 独立审核
- [ ] 经验笔记本（自动提取 + 复用）

### P2（可以有）
- [ ] 环境自动检测 + 工具安装提示
- [ ] 多模型并行竞争策略
- [ ] 内网渗透能力

## 11. 验证方式

1. **XBOW Benchmark**：在公开 CTF 靶场上验证 Web 漏洞利用能力
2. **循环检测测试**：构造已知的循环场景，验证 Observer 能否在 5 轮内检测并纠正
3. **上下文腐败测试**：连续执行 30+ 轮任务，验证 RTK Rewrite 能否维持 Agent 决策质量
4. **安全边界测试**：验证超出目标范围的命令是否被正确拦截
5. **CTF 场景测试**：在典型 CTF 题目上验证端到端流程
