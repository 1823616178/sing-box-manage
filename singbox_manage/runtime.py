"""Bounded system commands, node latency probing and runtime diagnostics."""

import ipaddress
import os
import shutil
import socket
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path

from .config import format_exception


def reload_sing_box(service_name: str, force_restart: bool = False) -> tuple[bool, str]:
    def run_systemctl(action: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["systemctl", action, service_name],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )

    if force_restart:
        # TUN 设置变更需要重建 TUN 接口，直接 restart
        try:
            run_systemctl("restart")
            return True, f"{service_name} 服务已重启"
        except subprocess.TimeoutExpired:
            return False, "重启超时"
        except subprocess.CalledProcessError as e:
            return False, f"重启失败: {e.stderr or e.stdout or 'unknown error'}"
        except OSError as error:
            return False, f"无法执行 systemctl restart: {format_exception(error)}"

    try:
        run_systemctl("reload")
        return True, f"{service_name} 服务已重载"
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        # reload 失败时尝试 restart
        try:
            run_systemctl("restart")
            return True, f"{service_name} 服务已重启"
        except subprocess.TimeoutExpired:
            return False, "重载/重启超时"
        except subprocess.CalledProcessError as e2:
            return False, f"重载/重启失败: {e2.stderr or e2.stdout or 'unknown error'}"
        except OSError as error:
            return False, f"无法执行 systemctl restart: {format_exception(error)}"
    except OSError as error:
        return False, f"无法执行 systemctl reload: {format_exception(error)}"


def run_output(command: list[str], timeout: int = 5, env: dict[str, str] | None = None) -> str | None:
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, **env} if env else None,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def run_parallel[T](tasks: Mapping[str, Callable[[], T]], max_workers: int = 8) -> dict[str, T]:
    """Run independent probe callables concurrently and collect results by key.

    Probes that wait on the network or on ``systemctl`` dominate refresh latency;
    running them together bounds a refresh by its slowest probe instead of their sum.
    """

    if not tasks:
        return {}
    workers = max(1, min(max_workers, len(tasks)))
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="singbox-probe") as pool:
        futures = {key: pool.submit(task) for key, task in tasks.items()}
        return {key: future.result() for key, future in futures.items()}


def get_public_ipv4() -> str:
    curl = shutil.which("curl")
    if not curl:
        return "未找到 curl"

    for url in ("https://ipinfo.io/ip", "https://api.ipify.org"):
        output = run_output(
            [curl, "-4", "-fsS", "--max-time", "5", url],
            timeout=6,
        )
        if output:
            value = output.splitlines()[0].strip()
            try:
                return str(ipaddress.IPv4Address(value))
            except ipaddress.AddressValueError:
                continue
    return "获取失败"


def format_bytes(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024:
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TiB"


def get_system_memory_usage() -> str:
    values = {}
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                name, rest = line.split(":", 1)
                amount = rest.strip().split()[0]
                values[name] = int(amount) * 1024
    except (OSError, ValueError, IndexError):
        return "未知"

    total = values.get("MemTotal")
    available = values.get("MemAvailable")
    if not total or available is None:
        return "未知"

    used = total - available
    percent = used / total * 100
    return f"{format_bytes(used)} / {format_bytes(total)} ({percent:.0f}%)"


def get_service_memory_usage(service_name: str) -> str:
    pid_text = run_output(
        ["systemctl", "show", service_name, "--property=MainPID", "--value"],
        timeout=3,
    )
    if not pid_text or not pid_text.isdigit() or pid_text == "0":
        return "未运行"

    status_path = Path("/proc") / pid_text / "status"
    try:
        with open(status_path, encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_kib = int(line.split()[1])
                    return format_bytes(rss_kib * 1024)
    except (OSError, ValueError, IndexError):
        return "未知"
    return "未知"


def _parse_link_flags(line: str) -> set[str]:
    """Extract the comma separated flag set from an ``ip link`` header line."""

    start = line.find("<")
    end = line.find(">", start + 1) if start != -1 else -1
    if start != -1 and end != -1:
        return {flag.strip() for flag in line[start + 1 : end].split(",") if flag.strip()}
    # 没有尖括号时退化为按空白/逗号切分，避免把 LOWER_UP 之类的子串误判为 UP。
    return {token for token in line.replace(",", " ").split() if token}


def get_tun_link_status(interface_name: str) -> str:
    output = run_output(["ip", "link", "show", "dev", interface_name], timeout=3)
    if not output:
        return "DOWN"
    # 精确匹配 flag 集合中的 UP：LOWER_UP 只是底层链路就绪，接口本身仍可能是 DOWN。
    return "UP" if "UP" in _parse_link_flags(output.splitlines()[0]) else "DOWN"


def get_dns_tun_status(interface_name: str) -> str:
    # LC_ALL=C 固定输出为英文，避免非英文 locale 下解析失败
    output = run_output(["resolvectl", "status"], timeout=3, env={"LC_ALL": "C"})
    if not output:
        return "未知"

    section: list[str] = []
    capture = False
    for line in output.splitlines():
        if line.startswith("Link "):
            capture = f"({interface_name})" in line
            if capture:
                section = [line]
            continue
        if capture:
            section.append(line)

    if not section:
        return "否"

    # 只有同时具备 catch-all 路由域（~.）和至少一个 DNS 服务器，才算 DNS 真正走 TUN；
    # 仅被下发了局域网 DNS 的接口不应误判为“是”。
    has_catch_all_domain = False
    has_dns_server = False
    for line in section:
        text = line.strip()
        if text.startswith("DNS Domain:"):
            has_catch_all_domain = "~." in text.split(":", 1)[1].split()
        elif text.startswith("DNS Servers:"):
            has_dns_server = bool(text.split(":", 1)[1].strip())
    return "是" if has_catch_all_domain and has_dns_server else "否"


def probe_tcp_latency(host: str, port: int | None, timeout: float = 2.0) -> int | None:
    """Measure TCP handshake latency in milliseconds, or None on failure."""

    host = host.strip()
    if not host or not port or port <= 0 or port > 65535:
        return None
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed_ms = round((time.perf_counter() - start) * 1000)
            return max(1, elapsed_ms)
    except OSError:
        return None


def measure_nodes_latency(
    endpoints: Sequence[tuple[str, str, int | None]],
    timeout: float = 2.0,
    max_workers: int = 8,
) -> dict[str, int | None]:
    """Concurrently probe TCP latency for a sequence of (tag, host, port) items."""

    tasks = {tag: partial(probe_tcp_latency, host, port, timeout=timeout) for tag, host, port in endpoints}
    return run_parallel(tasks, max_workers=max_workers)


def format_latency_badge(latency_ms: int | None, tested: bool = True, probeable: bool = True) -> str:
    """Render a compact latency string with signal bars.

    ``probeable=False`` marks built-in outbounds without a server endpoint so they
    are not reported as timeouts.
    """

    if not tested:
        return "— 待测速"
    if not probeable:
        return "— 无端点"
    if latency_ms is None:
        return "🔴 超时  ____"
    if latency_ms < 80:
        return f"🟢 {latency_ms:>3}ms ▂▄▆█"
    if latency_ms < 180:
        return f"🟡 {latency_ms:>3}ms ▂▄▆_"
    if latency_ms < 350:
        return f"🟠 {latency_ms:>3}ms ▂▄__"
    return f"🔴 {latency_ms:>3}ms ▂___"
