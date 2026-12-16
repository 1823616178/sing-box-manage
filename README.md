# singbox-manage

用于管理 sing-box 节点、系统代理/TUN 模式、节点并发测速、配置健康诊断和 IP 栈的 Textual 3D 赛博控制台（TUI/CLI），适用于 Linux/systemd 环境。

## 特性亮点

- **3D 全息动效中枢 (`HoloStage3D`)**：内置基于 Unicode Braille 子像素（2×4 点阵）与 Z-Buffer 深度着色的实时 3D 透视渲染引擎，支持 **7 种全息几何模型** 实时旋转与双向循环切换（按 `v / V` 键切换）：
  1. **3D 赛博超立方 (`tesseract`)**：4D 投影超立方体与内嵌脉冲八面体核心及对角联结筋
  2. **3D 全球节点星环 (`globe`)**：多维经纬球体骨架与倾斜轨道卫星公转星环
  3. **3D 量子隧道流 (`helix`)**：双螺旋量子流隧道与动态梯级阶梯
  4. **3D 拓扑环面流 (`torus`)**：双轴旋转的参数化赛博环面与多向拓扑流动
  5. **3D 赛博能量曲面 (`wave_grid`)**：动态起伏的实时三维地形波网格，模拟网络流量脉冲
  6. **3D 全息能量晶体 (`crystal`)**：黄金比例二十面体外壳与脉冲能量奇点核心
  7. **3D 节点空间雷达 (`radar`)**：空间立体锥形雷达扫描波束、同心测距环与代理节点实时 3D 信标
- **极速动效与时空穿梭特效 (`HYPER` Mode)**：
  - 支持按 `b` 键手动开关，或在测速/切节点等后台操作期间自动触发 **HYPER 极速推进**：3D 线框加速旋转，背景粒子由宁静星云瞬间拉伸为超空间曲率光束（`━─·`），动态频谱跳跃爆发。手动开关不会被动效定时器覆盖，后台操作结束后自动恢复为手动选择的状态。
  - 多维深度渐变与链路状态联动色谱：TUN 模式专属翡翠霓虹、警报模式专属激光猩红、极速模式专属黄金紫霞。
- **多维节点矩阵与并发测速**：自动解析 `tuic`、`hysteria2`、`vless`、`naive`、`anytls` 等协议参数、传输层（`h3`/`ws`/`obfs`）、拥塞控制（`bbr`）与服务器端点；支持按 `p` 键并发测试全部节点 TCP 握手延迟，或按 `f` 键一键优选最快节点。没有服务器端点的内置出站（`direct`/`selector`/`block` 等）不参与探测，延迟列显示 `— 无端点` 而不是误报超时。
- **节点检索**：按 `/` 聚焦搜索框，可按节点名称、协议、服务器域名、TLS SNI 或中转（`detour`）标签即时过滤。
- **纯 TUN 与自定义路由表无损兼容**：完美兼容仅配置 `tun-in`（如 `tun0` + 自定义 `iproute2_table_index`）的新版配置，按需自动补充 `mixed-in` 入站，保留用户原有的 `strict_route: false` / `auto_redirect: false` 设置。
- **配置静态健康诊断 (`--doctor`)**：自动检测 `dns.strategy` 与 `tun.address` 双栈状态不一致、未引用的冗余 `rule_set`、明文 HTTP 规则链接等潜在问题。

## 安装

需要 Python 3.12 或更高版本：

```bash
python -m venv .venv
.venv/bin/pip install -e .
```

## 使用

启动 3D 交互式 TUI：

```bash
sudo .venv/bin/singbox-tui --config /etc/sing-box/config.json
```

命令行切换 IP 栈、静态诊断与并发测速：

```bash
sudo .venv/bin/singbox-tui --config /etc/sing-box/config.json --ip-stack ipv4
sudo .venv/bin/singbox-tui --config /etc/sing-box/config.json --ip-stack dual
.venv/bin/singbox-tui --config /etc/sing-box/config.json --doctor
.venv/bin/singbox-tui --config /etc/sing-box/config.json --ping
```

`--ip-stack`、`--doctor`、`--ping` 三个非交互操作互斥，同时给出时会直接报错退出，而不是按隐含优先级静默执行其中之一。

工具会在实际配置文件旁创建 `config.json.singbox-tui-state.json`，用于保存暂时禁用的自定义 IPv4/IPv6 地址和排除路由，来回切换不会丢失配置。配置路径为符号链接时，保存、备份和状态文件都使用链接指向的实际路径。

## 开发

```bash
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy
```
