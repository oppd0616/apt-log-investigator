# APT Log Investigator · 多源日志调查与攻击溯源

[![Offline checks](https://github.com/oppd0616/apt-log-investigator/actions/workflows/tests.yml/badge.svg)](https://github.com/oppd0616/apt-log-investigator/actions/workflows/tests.yml)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-266182)
![Runtime stdlib](https://img.shields.io/badge/runtime-standard%20library-137960)

**一台工作站连接了文件共享服务。4 秒后，另一台主机加载了一个新模块。日志能证明这个文件通过该连接传过来吗？**

这个项目用一组可复现的虚构日志演示如何调查这个问题。程序把 Sysmon 与 Zeek 记录放到同一条时间线上，指出哪些事实可以交叉核对，哪些仍需要取证。每个结论都能追到具体记录。

![案例时间线。共享连接、文件写入、进程启动、模块加载。文件传输仍待验证。](docs/case.svg)

[运行示例](#运行示例) · [调查原理](docs/architecture.md) · [DataCon 项目与实测复盘](docs/evaluation.md) · [自动化测试](tests)

## 运行示例

Python 3.11 或更新版本。离线运行使用标准库，无需安装其他依赖或配置模型。

```bash
git clone https://github.com/oppd0616/apt-log-investigator.git
cd apt-log-investigator
python -m investigator
```

打开生成的 **`out/report.html`**，点击证据编号跳转到记录，再展开查看时间、进程标识和来源。结构化结果保存在 `out/report.json`。

```text
14 records | 1 finding(s)
#01  primary: E010, E012, E013  context: E006, E007
```

| 证据 | 能确认什么 | 还缺什么 |
|---|---|---|
| [E006](demo/studio-a/windows_event_sysmon.xml#L4) 和 [E007](demo/sensor/conn.json#L2) | 工作站 A 发起连接，网络探针记录到相同协议、双端地址和端口 | 连接记录不包含传输的文件内容 |
| [E010](demo/studio-b/windows_event_sysmon.xml#L4) 和 [E013](demo/studio-b/windows_event_sysmon.xml#L6) | 工作站 B 上有进程写入文件，另一进程随后加载了同一路径 | 缺少哈希，无法排除文件内容中途变化 |
| [E012](demo/studio-b/windows_event_sysmon.xml#L5) 和 E013 | 加载模块的进程实例与新启动的进程一致 | 需要额外证据判断程序意图 |

因此这条线索值得调查，文件来源仍待确认。目录中也混入了同名文件和同时发生的另一条连接。可以修改样例副本里的端口，观察哪些关联会消失。

## 从比赛项目到公开演示

原项目参加 DataCon 2026 多源异构日志关联分析赛题，v11 的 B 榜记录为 **61.0 分**。原系统围绕事件关系图组织调查，用 SQLite 查询上下文，让调查员与复核员分别判断，再输出 ATT&CK 战术和证据编号。

本仓库是独立实现的教学演示，展示其中的证据关联和双角色核验。原赛题工程、比赛数据、标签与线上答卷没有随仓库发布。比赛成绩归属于原参赛版本。关于一次误报减少但召回受损的实验，见[两组留出数据、三轮在线对照](docs/evaluation.md)。

| 入口 | 作用 |
|---|---|
| [ingest.py](investigator/ingest.py) | 将指定格式的 Sysmon XML、Zeek JSON Lines 归一化，保留事件序号与行号 |
| [correlate.py](investigator/correlate.py) | 通过内存 SQLite 索引检查时间顺序、进程实例、文件路径与连接唯一性 |
| [advisory.py](investigator/advisory.py) | 两个模型角色根据同一批获准记录独立核对，拒绝不存在或未读取的编号 |
| [report.py](investigator/report.py) | 输出可逐条核验的本地报告，页面不加载外部资源 |

## 自带数据与测试

```bash
python -m unittest discover -v
python -m investigator ./demo --out ./out
```

输入约定、规则窗口、反例测试和可选的 `--llm` 模式见[调查原理](docs/architecture.md)。默认全程在本地处理。启用模型会发送处理过的事件属性，并可能产生费用。报告含输入数据的主机名和路径，请只使用获准处理的日志。

---

**English** · A runnable defensive investigation of a file write followed by a module load. Correlate Windows Sysmon and Zeek telemetry, inspect record-level provenance, and optionally compare two model judgments. The synthetic case runs entirely offline by default.
