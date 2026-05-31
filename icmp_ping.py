#!/usr/bin/env python3
"""
ICMP原生Ping探测 - Windows兼容修复版
- 非阻塞IO + select，避免SO_RCVTIMEO问题
- 每个目标独立线程、独立随机ID
- 输出仅 IP 延迟/超时
- 需管理员权限
"""

import socket
import struct
import time
import select
import threading
import random
import os

TARGETS = [
    "2001:4860:4860::8844",
    "2606:4700:4700::1111",
    "2400:3200:baba::1",
    "8.8.4.4",
    "1.1.1.1",
    "223.6.6.6",
]

INTERVAL = 1.0
PAYLOAD_SIZE = 1

def checksum(data):
    if len(data) % 2:
        data += b'\x00'
    s = 0
    for i in range(0, len(data), 2):
        w = (data[i] << 8) + data[i+1]
        s += w
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF

def create_icmp4(ident, seq):
    header = struct.pack('!BBHHH', 8, 0, 0, ident, seq)
    payload = b'\x00' * PAYLOAD_SIZE
    cksum = checksum(header + payload)
    header = struct.pack('!BBHHH', 8, 0, cksum, ident, seq)
    return header + payload

def create_icmp6(ident, seq):
    header = struct.pack('!BBHHH', 128, 0, 0, ident, seq)
    return header + b'\x00' * PAYLOAD_SIZE

def resolve(target):
    info = socket.getaddrinfo(target, 0)
    return info[0][0], info[0][4]

def worker(target):
    try:
        family, dest = resolve(target)
    except Exception:
        return

    ident = random.randint(0, 0xFFFF)
    seq = 0

    if family == socket.AF_INET:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    else:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    sock.setblocking(False)

    while True:
        cycle_start = time.time()

        # 发送
        if family == socket.AF_INET:
            packet = create_icmp4(ident, seq)
        else:
            packet = create_icmp6(ident, seq)

        try:
            sock.sendto(packet, dest)
            send_time = time.time()
        except OSError:
            time.sleep(INTERVAL)
            continue

        # 接收（最多等待1秒）
        rtt = None
        deadline = time.time() + 1.0
        while time.time() < deadline:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            try:
                ready, _, _ = select.select([sock], [], [], remaining)
                if not ready:
                    break
                data, addr = sock.recvfrom(1024)
                recv_time = time.time()

                # 提取ICMP头部并校验
                if family == socket.AF_INET:
                    if len(data) < 28:
                        continue
                    icmp = data[20:28]
                    itype, icode, _, rid, rseq = struct.unpack('!BBHHH', icmp)
                    if itype == 0 and rid == ident and rseq == seq:
                        rtt = (recv_time - send_time) * 1000
                        break
                else:  # IPv6
                    if len(data) < 8:
                        continue
                    itype, icode, _, rid, rseq = struct.unpack('!BBHHH', data[:8])
                    if itype == 129 and rid == ident and rseq == seq:
                        rtt = (recv_time - send_time) * 1000
                        break
            except:
                pass

        if rtt is not None:
            print(f"{target} {rtt:.1f}ms")
        else:
            print(f"{target} 超时")

        seq = (seq + 1) & 0xFFFF
        elapsed = time.time() - cycle_start
        time.sleep(max(0, INTERVAL - elapsed))

def main():
    print("ICMP Ping探测启动 (需要管理员权限)")
    threads = []
    for t in TARGETS:
        th = threading.Thread(target=worker, args=(t,), daemon=True)
        th.start()
        threads.append(th)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n退出")

if __name__ == "__main__":
    main()