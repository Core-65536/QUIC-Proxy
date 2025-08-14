import socket
import struct
import random

# --- 配置 ---
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 1080
DNS_SERVER_IP = "114.114.114.114"
DNS_SERVER_PORT = 53
DOMAIN_TO_QUERY = "www.bing.com.cn"


def build_dns_query(domain_name):
    """构造一个简单的DNS A记录查询包"""
    # 事务ID (随机)
    transaction_id = random.randint(0, 65535)

    # DNS头部 (标准查询)
    # Flags: 0x0100 (Recursion Desired)
    # Questions: 1, Answer RRs: 0, Authority RRs: 0, Additional RRs: 0
    header = struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)

    # DNS问题部分
    # 将域名转换为标签格式, e.g., www.google.com -> 3www6google3com0
    qname = b""
    for part in domain_name.split("."):
        qname += struct.pack("B", len(part)) + part.encode("ascii")
    qname += b"\x00"  # 域名结束

    # Type: A (1), Class: IN (1)
    qtype_qclass = struct.pack("!HH", 1, 1)

    return header + qname + qtype_qclass


def parse_dns_response(data):
    """简单地解析DNS响应以提取IP地址"""
    # 跳过头部和问题部分 (非常简化的解析)
    # 查找第一个答案记录
    try:
        # DNS响应中，答案部分的指针通常是 0xc00c
        answer_start = data.find(b"\xc0\x0c")
        if answer_start == -1:
            print("  [!] 无法在响应中找到答案指针")
            return None

        # 确保有足够的数据来解析A记录
        if (
            len(data) < answer_start + 16
        ):  # 至少需要16字节: pointer(2) + type(2) + class(2) + ttl(4) + datalen(2) + ip(4)
            print(
                f"  [!] DNS响应数据不足，需要至少{answer_start + 16}字节，实际{len(data)}字节"
            )
            return None

        # A记录的结构: Pointer(2), Type(2), Class(2), TTL(4), DataLen(2), Address(4)
        # 从指针位置开始解析
        offset = answer_start + 2  # 跳过指针

        # 解析类型、类别、TTL和数据长度
        type_val, class_val, ttl, data_len = struct.unpack(
            "!HHIH", data[offset : offset + 10]
        )
        offset += 10

        print(
            f"  [+] DNS记录类型: {type_val}, 类别: {class_val}, TTL: {ttl}, 数据长度: {data_len}"
        )

        if type_val == 1 and data_len == 4:  # A record with 4-byte IP
            if len(data) < offset + 4:
                print("  [!] IP地址数据不足")
                return None

            addr_bytes = data[offset : offset + 4]
            ip_addr = socket.inet_ntoa(addr_bytes)
            print(f"  [+] 解析到的IP地址: {ip_addr}")
            return ip_addr
        elif type_val == 5:  # CNAME record
            print("  [+] 这是一个CNAME记录，不是A记录")
            return None
        else:
            print(
                f"  [+] 不是A记录或数据长度不正确: type={type_val}, data_len={data_len}"
            )
            return None

    except Exception as e:
        print(f"  [!] 解析DNS响应失败: {e}")
        import traceback

        traceback.print_exc()
    return None


def main():
    # --- 阶段一: TCP控制连接和UDP ASSOCIATE ---
    print(f"[*] 1. 连接到SOCKS5代理 {PROXY_HOST}:{PROXY_PORT} (TCP)...")
    # 使用with语句确保socket被关闭
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_sock:
        tcp_sock.connect((PROXY_HOST, PROXY_PORT))

        # SOCKS5 认证握手 (无认证)
        # VER=5, NMETHODS=1, METHODS=[0] (No Auth)
        tcp_sock.sendall(b"\x05\x01\x00")
        auth_response = tcp_sock.recv(2)
        if auth_response != b"\x05\x00":
            print(f"[!] 代理认证失败，收到: {auth_response.hex()}")
            return
        print("[*] 2. SOCKS5 认证成功 (无认证)")

        # 发送UDP ASSOCIATE请求
        # VER=5, CMD=3 (UDP), RSV=0, ATYP=1 (IPv4), DST.ADDR=0, DST.PORT=0
        addr_to_bind = socket.inet_aton("114.114.114.114")
        port_to_bind = struct.pack("!H", 0)
        udp_associate_req = b"\x05\x03\x00\x01" + addr_to_bind + port_to_bind
        tcp_sock.sendall(udp_associate_req)

        # 接收UDP ASSOCIATE响应
        response = tcp_sock.recv(1024)  # 缓冲区足够大
        ver, rep, rsv, atyp = response[:4]

        if rep != 0x00:
            print(f"[!] UDP ASSOCIATE 请求失败，状态码: {rep}")
            return

        # 解析代理返回的UDP中继地址和端口
        bnd_addr = socket.inet_ntoa(response[4:8])
        bnd_port = struct.unpack("!H", response[8:10])[0]

        # 如果返回的地址是0.0.0.0，应使用代理的地址
        if bnd_addr == "0.0.0.0":
            bnd_addr = PROXY_HOST

        print(f"[*] 3. UDP ASSOCIATE 成功，代理分配的中继地址为: {bnd_addr}:{bnd_port}")

        # --- 阶段二: 通过代理发送和接收UDP数据 ---
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
            # 构造DNS查询包
            dns_query = build_dns_query(DOMAIN_TO_QUERY)
            print(f"[*] 4. 构造DNS查询请求: 查询 {DOMAIN_TO_QUERY}")

            # 构造SOCKS5 UDP请求头
            # RSV=0, FRAG=0, ATYP=1 (IPv4), DST.ADDR=DNS_SERVER_IP, DST.PORT=DNS_SERVER_PORT
            target_addr_bytes = socket.inet_aton(DNS_SERVER_IP)
            target_port_bytes = struct.pack("!H", DNS_SERVER_PORT)
            socks5_udp_header = (
                b"\x00\x00\x00\x01" + target_addr_bytes + target_port_bytes
            )

            # 将SOCKS5头和DNS查询包组合
            packet_to_send = socks5_udp_header + dns_query

            # 发送数据到代理的中继端口
            print(f"[*] 5. 将封装后的UDP包发送到代理的中继端口 {bnd_addr}:{bnd_port}")
            udp_sock.sendto(packet_to_send, (bnd_addr, bnd_port))

            # 接收响应
            udp_sock.settimeout(5)  # 设置5秒超时
            try:
                response_data, from_addr = udp_sock.recvfrom(4096)
                print(f"[*] 6. 从代理 {from_addr} 收到UDP响应")

                # 解析SOCKS5 UDP响应头
                if len(response_data) < 4:
                    print("  [!] UDP响应太短，无法解析SOCKS5头部")
                    return

                # 解析SOCKS5 UDP头部：RSV(2) + FRAG(1) + ATYP(1) + 地址 + 端口
                offset = 0
                rsv = response_data[offset : offset + 2]  # RSV (2字节)
                offset += 2
                frag = response_data[offset]  # FRAG (1字节)
                offset += 1
                atyp = response_data[offset]  # ATYP (1字节)
                offset += 1

                # 根据地址类型解析地址长度
                if atyp == 0x01:  # IPv4
                    addr_len = 4
                elif atyp == 0x03:  # 域名
                    if len(response_data) <= offset:
                        print("  [!] 无法读取域名长度")
                        return
                    addr_len = response_data[offset] + 1  # 长度字节 + 域名
                elif atyp == 0x04:  # IPv6
                    addr_len = 16
                else:
                    print(f"  [!] 不支持的地址类型: {atyp}")
                    return

                # 跳过地址和端口
                total_header_len = 3 + addr_len + 2  # RSV+FRAG+ATYP + 地址 + 端口
                if len(response_data) < total_header_len:
                    print(
                        f"  [!] UDP响应长度不足，需要{total_header_len}字节，实际{len(response_data)}字节"
                    )
                    return

                dns_payload = response_data[total_header_len:]

                # 简单打印一下原始DNS响应
                print(f"  [+] SOCKS5头部长度: {total_header_len}字节")
                print(f"  [+] DNS响应载荷 (hex): {dns_payload.hex()}")
                parse_dns_response(dns_payload)

            except socket.timeout:
                print("[!] 等待UDP响应超时")

    print("[*] 7. 测试完成")


if __name__ == "__main__":
    main()
