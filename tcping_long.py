#!/usr/bin/env python3
"""
TCP长连接健康探测 (tcping) - 修复版
- 维持TCP连接到目标53端口，每秒发送最小DNS查询并测量RTT
- 输出格式：仅显示 IP 延迟/超时
"""

import socket
import struct
import time
import select
import threading

# 目标列表
TARGETS = [
    "2001:4860:4860::8844",
    "2606:4700:4700::1111",
    "2400:3200:baba::1",
    "8.8.4.4",
    "1.1.1.1",
    "223.6.6.6",
]

INTERVAL = 1.0
CONNECT_TIMEOUT = 5
RECV_TIMEOUT = 1.0  # 接收超时

def build_dns_query():
    """构建DNS查询：根域 '.' NS类型，最小报文"""
    # Header: ID=0x0001, Standard query, RD=1
    header = struct.pack('!HHHHHH', 0x0001, 0x0100, 1, 0, 0, 0)
    # Question: 根域编码为 0x00，查询类型 NS (2)，类 IN (1)
    question = b'\x00' + struct.pack('!HH', 2, 1)
    return header + question

DNS_QUERY = build_dns_query()

def connect_target(target):
    """创建非阻塞TCP连接到53端口，返回socket或None"""
    try:
        addrs = socket.getaddrinfo(target, 53, proto=socket.IPPROTO_TCP)
        for fam, stype, proto, _, addr in addrs:
            sock = socket.socket(fam, stype, proto)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            sock.settimeout(CONNECT_TIMEOUT)
            sock.connect(addr)
            sock.setblocking(False)
            return sock
    except Exception as e:
        pass
    return None

def recv_exact(sock, n, timeout=RECV_TIMEOUT):
    """从非阻塞socket精确接收n字节，超时返回None"""
    data = b''
    deadline = time.time() + timeout
    while len(data) < n:
        remaining = deadline - time.time()
        if remaining <= 0:
            return None
        try:
            ready = select.select([sock], [], [], remaining)
            if not ready[0]:
                return None
            chunk = sock.recv(n - len(data))
            if not chunk:
                return None
            data += chunk
        except (socket.error, ConnectionResetError, BrokenPipeError):
            return None
    return data

def probe_once(sock):
    """发送DNS查询并接收响应，返回RTT(秒) 或 None(超时/失败)"""
    try:
        # TCP DNS：2字节长度 + 报文
        msg = struct.pack('!H', len(DNS_QUERY)) + DNS_QUERY
        sock.sendall(msg)
        send_time = time.time()

        # 先读2字节长度
        len_data = recv_exact(sock, 2)
        if len_data is None:
            return None
        pkt_len = struct.unpack('!H', len_data)[0]
        if pkt_len < 12:  # DNS头部至少12字节
            return None
        # 读取剩余报文
        pkt = recv_exact(sock, pkt_len)
        if pkt is None:
            return None
        rtt = time.time() - send_time
        return rtt
    except Exception:
        return None

def worker(target):
    """每个目标的探测线程"""
    sock = None
    while True:
        cycle_start = time.time()
        if sock is None:
            sock = connect_target(target)
            if sock is None:
                print(f"{target} 连接失败")
                time.sleep(5)  # 避免频繁重试
                continue

        rtt = probe_once(sock)
        if rtt is not None:
            print(f"{target} {rtt*1000:.1f}ms")
        else:
            print(f"{target} 超时")
            # 超时或失败，关闭连接并重连
            try:
                sock.close()
            except:
                pass
            sock = None
            continue

        elapsed = time.time() - cycle_start
        sleep_time = max(0, INTERVAL - elapsed)
        time.sleep(sleep_time)

def main():
    print("TCP长连接探测启动")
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