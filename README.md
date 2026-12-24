# APT Log Investigator · 多源日志调查与攻击溯源

[![Offline checks](https://github.com/oppd0616/apt-log-investigator/actions/workflows/tests.yml/badge.svg)](https://github.com/oppd0616/apt-log-investigator/actions/workflows/tests.yml)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-266182)
![Runtime stdlib](https://img.shields.io/badge/runtime-standard%20library-137960)
![License MIT](https://img.shields.io/badge/license-MIT-4c6572)

**一台工作站连接了文件共享服务。4 秒后，另一台主机加载了一个新模块。日志能证明这个文件通过该连接传过来吗？**

这个项目用一组可复现的虚构日志演示如何调查这个问题。程序把 Sysmon 与 Zeek 记录放到同一条时间线上，指出哪些事实可以交叉核对，哪些仍需要取证。每个结论都能追到具体记录。

![案例时间线。共享连接、文件写入、进程启动、模块加载。文件传输仍待验证。](docs/case.svg)

[运行示例](#运行示例) · [调查原理](docs/architecture.md) · [DataCon 迭代与实测复盘](docs/evaluation.md) · [自动化测试](tests)

## 运行示例

Python 3.11 或更新版本。离线运行仅使用标准库，无需安装其他依赖或配置模型。

```bash
git clone https://github.com/oppd0616/apt-log-investigator.git
cd apt-log-investigator
python -m investigator
```

打开生成的 **`out/report.html`**，点击证据编号跳转到记录，再展开查看时间、进程与父进程标识及原始来源。结构化结果保存在 `out/report.json`。

![本地生成的离线 HTML 调查报告预览，支持按证据编号定位并展开查看原始字段。](docs/report-preview.png)

```text
14 records | 1 finding(s)
#01  primary: E010, E012, E013  context: E006, E007
```

| 证据 | 能确认什么 | 还缺什么 |
|---|---|---|
| [E006](demo/studio-a/windows_event_sysmon.xml#L4) 和 [E007](demo/sensor/conn.json#L2) | 工作站 A 发起连接，网络探针记录到相同协议、双端地址和端口 | 连接记录不包含传输的文件内容 |
| [E010](demo/studio-b/windows_event_sysmon.xml#L4) 和 [E013](demo/studio-b/windows_event_sysmon.xml#L6) | 工作站 B 上有进程写入文件，另一进程随后加载了同一路径 | 缺少哈希，无法排除文件内容中途变化 |
| [E012](demo/studio-b/windows_event_sysmon.xml#L5) 和 E013 | 加载模块的进程实例与新启动的进程一致（可追溯父进程实例） | 需要额外证据判断程序意图 |

因此这条线索值得调查，文件来源仍待确认。目录中也混入了同名文件和同时发生的另一条连接。可以修改样例副本里的端口，观察哪些关联会消失。

## 从比赛项目到公开演示

原项目参加 DataCon 2026 多源异构日志关联分析赛题，经多轮控制变量消融从 `v1` 的 23.8 分迭代至 `v11` 的 **61.0 分**（B 榜 21 场景，`1135s`、`2.87M` Token）。原系统围绕事件关系图、无监督稀缺故事簇与内存 SQLite `run_sql` 组织调查，采用异构双角色协同（阶段一多轮查全 + 阶段二只减不增终审），再输出 ATT&CK 战术和证据编号。

本仓库是独立实现的教学演示，聚焦展示其中的**跨源证据关联、只读 SQL/ID 检索边界与跨角色独立核验**。原赛题工程、比赛数据、标签与线上答卷没有随仓库发布，比赛成绩归属于原参赛版本。关于 `v1 → v11` 关键消融数据以及一次“误报下降但召回受损”的留出实验复盘，见[DataCon 迭代与实测复盘](docs/evaluation.md)。

| 入口 | 作用 |
|---|---|
| [ingest.py](investigator/ingest.py) | 归一化 Sysmon XML（含父进程信息）与 Zeek JSONL，保留事件序号与行号 |
| [correlate.py](investigator/correlate.py) | 通过内存 SQLite 索引检查时间顺序、进程实例、路径与连接唯一性；提供受限只读 `query_sanitized_sql` |
| [advisory.py](investigator/advisory.py) | 在全量脱敏目录上支持 `read_events` / 只读 `run_sql` 筛选，由可配置异构双角色独立核对并校验全部关系与时序 |
| [report.py](investigator/report.py) | 输出可逐条核验的本地 HTML 报告，无脚本、无外部资源（CSP `default-src 'none'`） |

## 自带数据与测试

```bash
python -m unittest discover -v
python -m investigator ./demo --out ./out
```

输入约定、规则窗口、反例测试以及支持异构双模型与只读 SQL 工具的 `--llm` 模式见[调查原理](docs/architecture.md)。默认全程在本地处理；启用模型时会先对字段做代号与路径归一化脱敏，并可能产生费用。报告含输入数据的主机名和路径，请只使用获准处理的日志。

---

**English** · A zero-dependency, offline-first defensive investigation demo correlating Windows Sysmon and Zeek telemetry on an in-memory SQLite index, with record-level HTML provenance and an optional sandboxed `run_sql` / dual-role LLM review boundary.
