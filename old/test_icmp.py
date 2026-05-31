#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
测试 IPv6 ICMP 探测
对比：
  1. app.icmp_ping（基于 ping3 库）
  2. 直接调用 ping3.ping
  3. 直接调用系统 ping 命令（subprocess）
"""
import sys
import time
import subprocess
import re
import platform
from concurrent.futures import ThreadPoolExecutor, as_completed

# 导入 app 中的 icmp_ping 函数
sys.path.insert(0, '.')
from app import icmp_ping

import ping3

# 待测试的 IPv6 地址
TARGETS = [
    '2400:3200:baba::1',
    '2001:4860:4860::8844',
    '2606:4700:4700::1111',
]

def test_icmp_ping(host, timeout=5):
    """调用 app.icmp_ping（基于 ping3 库）"""
    start = time.time()
    ok, lat, err = icmp_ping(host, timeout=timeout)
    elapsed = time.time() - start
    return host, ok, lat, err, elapsed

def test_ping3_direct(host, timeout=5):
    """直接调用 ping3.ping"""
    start = time.time()
    try:
        delay = ping3.ping(host, timeout=timeout)
        elapsed = time.time() - start
        if delay is not None:
            return host, True, int(delay * 1000), None, elapsed
        else:
            return host, False, -1, "ping3 返回 None (超时)", elapsed
    except Exception as e:
        return host, False, -1, f"ping3 异常: {e}", elapsed

def test_system_ping(host, timeout=5):
    """直接调用系统 ping 命令，解析延迟"""
    is_windows = platform.system().lower() == 'windows'
    start = time.time()
    try:
        if is_windows:
            # Windows: ping -n 1 -w timeout_ms host
            timeout_ms = int(timeout * 1000)
            cmd = ['ping', '-n', '1', '-w', str(timeout_ms), host]
        else:
            # Linux/macOS: ping -c 1 -W timeout host
            cmd = ['ping', '-c', '1', '-W', str(int(timeout)), host]
        
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout+1)
        elapsed = time.time() - start
        if proc.returncode == 0:
            output = proc.stdout
            if is_windows:
                # 匹配 "时间=21ms" 或 "时间<1ms"
                match = re.search(r'时间[=:](\d+)ms', output, re.IGNORECASE)
                if match:
                    latency_ms = int(match.group(1))
                else:
                    latency_ms = int(elapsed * 1000)  # fallback
            else:
                match = re.search(r'time[= ](\d+(?:\.\d+)?) ?ms', output, re.IGNORECASE)
                if match:
                    latency_ms = int(float(match.group(1)))
                else:
                    latency_ms = int(elapsed * 1000)
            return host, True, latency_ms, None, elapsed
        else:
            # ping 失败
            error_output = proc.stderr or proc.stdout
            if "unreachable" in error_output.lower():
                return host, False, -1, "目标不可达", elapsed
            elif "timeout" in error_output.lower() or "timed out" in error_output.lower():
                return host, False, -1, f"超时 (>{timeout}s)", elapsed
            else:
                return host, False, -1, f"Ping 失败: {error_output.strip()}", elapsed
    except subprocess.TimeoutExpired:
        return host, False, -1, f"命令执行超时 (>{timeout+1}s)", elapsed
    except Exception as e:
        return host, False, -1, f"{type(e).__name__}: {e}", elapsed

def main():
    print("=" * 60)
    print("测试 1: app.icmp_ping（基于 ping3 库）")
    print("-" * 60)
    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = [ex.submit(test_icmp_ping, h) for h in TARGETS]
        for f in as_completed(futures):
            host, ok, lat, err, elapsed = f.result()
            if ok:
                print(f"✅ {host:<40} 延迟 {lat}ms (耗时 {elapsed:.2f}s)")
            else:
                print(f"❌ {host:<40} 失败: {err} (耗时 {elapsed:.2f}s)")

    print("\n" + "=" * 60)
    print("测试 2: 直接调用 ping3.ping")
    print("-" * 60)
    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = [ex.submit(test_ping3_direct, h) for h in TARGETS]
        for f in as_completed(futures):
            host, ok, lat, err, elapsed = f.result()
            if ok:
                print(f"✅ {host:<40} 延迟 {lat}ms (耗时 {elapsed:.2f}s)")
            else:
                print(f"❌ {host:<40} 失败: {err} (耗时 {elapsed:.2f}s)")

    print("\n" + "=" * 60)
    print("测试 3: 直接调用系统 ping 命令（subprocess）")
    print("-" * 60)
    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = [ex.submit(test_system_ping, h) for h in TARGETS]
        for f in as_completed(futures):
            host, ok, lat, err, elapsed = f.result()
            if ok:
                print(f"✅ {host:<40} 延迟 {lat}ms (耗时 {elapsed:.2f}s)")
            else:
                print(f"❌ {host:<40} 失败: {err} (耗时 {elapsed:.2f}s)")

if __name__ == '__main__':
    main()