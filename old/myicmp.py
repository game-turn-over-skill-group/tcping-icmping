#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
纯 Python 实现的 ICMP Ping（支持 IPv4 和 IPv6）
使用原始套接字，不依赖外部命令或第三方库（仅标准库）
需要管理员/root 权限运行（Windows 以管理员身份，Linux 使用 sudo）
"""

import socket
import struct
import time
import threading
import random
import select
from concurrent.futures import ThreadPoolExecutor, as_completed

# 全局 ID 和序列号
_icmp_id = random.randint(0, 65535)
_icmp_seq = 0
_icmp_lock = threading.Lock()


def _icmp_checksum(data: bytes) -> int:
    """计算 ICMP 校验和（标准算法）"""
    s = 0
    n = len(data) - (len(data) % 2)
    for i in range(0, n, 2):
        s += (data[i] << 8) + data[i + 1]
    if n < len(data):
        s += data[-1] << 8
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def icmp_ping(host: str, timeout: float = 3, payload: bytes = b'\x00') -> tuple:
    """
    发送 ICMP Echo Request，返回 (成功: bool, 延迟毫秒: int, 错误信息: str)
    支持 IPv4 和 IPv6，使用原始套接字。
    """
    global _icmp_id, _icmp_seq

    sock = None
    try:
        # 1. 解析目标地址（获取地址族和 IP）
        addr_info = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_RAW)
        if not addr_info:
            return False, -1, f"无法解析主机: {host}"
        family, _, _, _, sockaddr = addr_info[0]
        target_ip = sockaddr[0]

        # 2. 根据地址族创建原始套接字
        if family == socket.AF_INET:
            # IPv4 ICMP
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            # 禁止内核自动填充 IP 头（我们手动构造 ICMP 头即可）
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 0)
            icmp_type = 8   # Echo Request
            icmp_code = 0
        elif family == socket.AF_INET6:
            # IPv6 ICMPv6
            sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
            icmp_type = 128  # Echo Request
            icmp_code = 0
        else:
            return False, -1, f"不支持的地址族: {family}"

        sock.settimeout(timeout)

        # 3. 构造 ICMP 包
        with _icmp_lock:
            seq = _icmp_seq
            _icmp_seq = (_icmp_seq + 1) & 0xFFFF

        # ICMP 头: type(1), code(1), checksum(2), id(2), seq(2)
        header = struct.pack('!BBHHH', icmp_type, icmp_code, 0, _icmp_id, seq)
        data = header + payload
        chksum = _icmp_checksum(data)
        data = header[:2] + struct.pack('!H', chksum) + header[4:] + payload

        # 4. 发送
        start = time.perf_counter()
        if family == socket.AF_INET:
            sock.sendto(data, (target_ip, 0))
        else:
            # IPv6 需要 flowinfo 和 scopeid（全球单播地址 scopeid=0）
            sock.sendto(data, (target_ip, 0, 0, 0))

        # 5. 接收回包（匹配 id 和 seq）
        while True:
            try:
                recv_data, _ = sock.recvfrom(1024)
            except socket.timeout:
                return False, -1, f"超时 (>{timeout}s)"

            # 根据协议剥离 IP 头
            if family == socket.AF_INET:
                # IPv4 头长度 = (首字节 & 0x0F) * 4
                ip_header_len = (recv_data[0] & 0x0F) * 4
                icmp_data = recv_data[ip_header_len:]
            else:
                # IPv6 固定 40 字节头
                icmp_data = recv_data[40:]

            if len(icmp_data) < 8:
                continue
            recv_type, recv_code, recv_chk, recv_id, recv_seq = struct.unpack('!BBHHH', icmp_data[:8])
            if family == socket.AF_INET and recv_type == 0:   # Echo Reply
                if recv_id == _icmp_id and recv_seq == seq:
                    lat = int((time.perf_counter() - start) * 1000)
                    return True, lat, None
            elif family == socket.AF_INET6 and recv_type == 129:  # Echo Reply
                if recv_id == _icmp_id and recv_seq == seq:
                    lat = int((time.perf_counter() - start) * 1000)
                    return True, lat, None
            # 其他包（如不可达）继续等待

    except PermissionError:
        return False, -1, "权限不足，请以管理员/root 身份运行"
    except Exception as e:
        return False, -1, f"{type(e).__name__}: {e}"
    finally:
        if sock:
            try:
                sock.close()
            except:
                pass
    return False, -1, "未知错误"


def test_concurrent():
    """并发测试多个 IPv6 地址"""
    targets = [
        '2400:3200:baba::1',
        '2001:4860:4860::8844',
        '2606:4700:4700::1111',
    ]
    timeout = 5

    print("开始并发测试 IPv6 ICMP Ping（纯 Python 实现）")
    print("-" * 60)

    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = {executor.submit(icmp_ping, host, timeout): host for host in targets}
        for future in as_completed(futures):
            host = futures[future]
            ok, lat, err = future.result()
            if ok:
                print(f"✅ {host:<40} 延迟 {lat}ms")
            else:
                print(f"❌ {host:<40} 失败: {err}")


if __name__ == '__main__':
    print("请确保以管理员/root 权限运行此脚本，否则原始套接字会被拒绝。\n")
    test_concurrent()