#!/usr/bin/env python3
"""
Core-X 代理服务器实现
该服务器基于 Core-X.md 协议规范，使用 aioquic 库提供基于 QUIC 的安全代理功能。
主要功能包括：
- UUID 用户认证
- TCP 和 UDP 流量代理
- 动态目标地址解析（包括 IPv4, IPv6, 域名）
- 优化的数据转发逻辑
"""

# --- 核心依赖导入 ---
import asyncio
import socket
import struct
import uuid
import logging
import sys
from typing import Dict, Optional, Tuple

# --- QUIC 和网络库导入 ---
from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived, StreamReset, ProtocolNegotiated
import ipaddress

# --- 本地配置导入 ---
from core_x_config import SERVER_CONFIG

# --- 日志系统配置 ---
logging.basicConfig(
    level=logging.DEBUG, format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# --- Core-X 协议核心常量 ---
COREX_VERSION = "core-x/1"  # 协议版本，用于 ALPN 协商
COMMAND_TCP = 0x01  # 代理命令：TCP
COMMAND_UDP = 0x02  # 代理命令：UDP
ADDR_TYPE_IPV4 = 0x01  # 地址类型：IPv4
ADDR_TYPE_DOMAIN = 0x03  # 地址类型：域名
ADDR_TYPE_IPV6 = 0x04  # 地址类型：IPv6

# --- Core-X 自定义错误代码 ---
COREX_AUTH_FAILED = 0xC001  # 认证失败
COREX_INVALID_COMMAND = 0xC002  # 无效命令或请求格式错误
COREX_UNSUPPORTED_ADDR_TYPE = 0xC003  # 不支持的地址类型


class AuthenticatedStream:
    """
    用于存储已认证的代理流的状态信息。
    每个成功建立的代理连接都会对应一个此类的实例。
    """

    def __init__(self, user_id: bytes, stream_id: int):
        self.user_id: bytes = user_id  # 关联的用户ID (UUID的字节形式)
        self.stream_id: int = stream_id  # QUIC 流 ID
        self.target_socket = (
            None  # 连接到目标服务器的 socket 对象 (TCP writer 或 UDP socket)
        )
        self.target_address: Optional[Tuple[str, int]] = None  # 目标服务器地址和端口
        self.command: Optional[int] = None  # 当前流的代理命令 (TCP 或 UDP)


class CoreXServerProtocol(QuicConnectionProtocol):
    """
    Core-X 服务器协议的核心实现。
    此类继承自 aioquic 的 QuicConnectionProtocol，负责处理单个客户端连接的所有逻辑，
    包括 QUIC 事件处理、协议协商、用户认证、请求解析和数据转发。
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # --- 状态管理 ---
        self.authenticated_users: Dict[bytes, bool] = {}  # 存储此连接中已通过认证的用户
        self.active_streams: Dict[int, AuthenticatedStream] = {}  # 存储活跃的代理流信息
        self.valid_user_ids: set = set()  # 从主服务器加载的所有有效用户ID
        self.auth_stream_id: Optional[int] = None  # 标记用于认证的流ID
        self.closed_streams: set = set()  # 跟踪已关闭的流，避免重复关闭操作

    def set_valid_user_ids(self, user_ids: list):
        """
        从服务器主程序加载并设置所有有效的用户ID。
        在协议对象初始化时调用。
        """
        self.valid_user_ids = set(uuid.UUID(uid).bytes for uid in user_ids)
        logger.info(f"已加载 {len(self.valid_user_ids)} 个有效用户ID")

    def quic_event_received(self, event):
        """
        QUIC 事件接收和分发的主入口。
        所有来自 aioquic 核心的事件都在此被处理。
        """
        if isinstance(event, ProtocolNegotiated):
            # 处理协议协商成功事件
            self._handle_protocol_negotiated(event)
        elif isinstance(event, StreamDataReceived):
            # 处理流数据接收事件，这是最核心的逻辑
            self._handle_stream_data_received(event)
        elif isinstance(event, StreamReset):
            # 处理客户端发起的流重置事件
            self._handle_stream_reset(event)

    def _handle_protocol_negotiated(self, event):
        """处理协议协商事件，确保客户端使用了正确的 ALPN 协议。"""
        if event.alpn_protocol == COREX_VERSION:
            logger.info(f"客户端已成功协商使用 {COREX_VERSION} 协议")
        else:
            logger.warning(f"客户端使用了非预期的协议: {event.alpn_protocol}")

    def _handle_stream_data_received(self, event):
        """
        处理接收到的流数据，是整个协议逻辑的中枢。
        它负责判断数据流的类型（认证、新代理请求、数据转发）并调用相应的处理函数。
        """
        if not event.data:
            return

        stream_closed_by_inner_handler = False
        try:
            if event.stream_id not in self.active_streams:
                # 当流ID是新的，它可能是认证请求，也可能是第一个代理请求。
                # 通过检查数据包头部特征来区分。
                is_auth_stream = False
                if len(event.data) >= 16:
                    first_byte = event.data[0]
                    second_byte = event.data[1] if len(event.data) > 1 else 0
                    # 如果数据包不像一个合法的代理请求（命令和地址类型无效），则很可能是一个认证包。
                    if first_byte not in [
                        COMMAND_TCP,
                        COMMAND_UDP,
                    ] or second_byte not in [
                        ADDR_TYPE_IPV4,
                        ADDR_TYPE_DOMAIN,
                        ADDR_TYPE_IPV6,
                    ]:
                        is_auth_stream = True

                if is_auth_stream or (
                    self.auth_stream_id is None and not self.authenticated_users
                ):
                    # 如果判断为认证流，或当前连接尚未有任何用户认证，则处理认证。
                    self._handle_authentication(event)
                else:
                    # 否则，视为一个新的代理请求。
                    self._handle_new_proxy_request(event, end_stream=event.end_stream)
            else:
                # 如果流ID已存在于活跃流列表中，则直接转发数据。
                self._handle_data_forwarding(event, end_stream=event.end_stream)
        except Exception as e:
            # 异常处理，确保在发生错误时能正确关闭流。
            if (
                hasattr(e, "_stream_handled_and_closed")
                and e._stream_handled_and_closed
            ):
                stream_closed_by_inner_handler = True
            else:
                logger.error(f"处理流数据时发生错误 (流ID: {event.stream_id}): {e}")

            if not stream_closed_by_inner_handler:
                self._close_stream(event.stream_id, COREX_INVALID_COMMAND)

    def _handle_authentication(self, event):
        """
        处理客户端的认证请求。
        它会验证数据包中的 UUID 是否在有效用户列表中。
        """
        if len(event.data) < 16:
            logger.warning(f"认证数据长度不足 (流ID {event.stream_id})")
            self._close_stream(event.stream_id, COREX_AUTH_FAILED)
            return

        user_id = event.data[:16]

        # 简单的UUID有效性检查，排除全0或全FF等情况
        if user_id == b"\x00" * 16 or user_id == b"\xff" * 16:
            logger.warning(f"收到无效的UUID格式 (全0或全FF)，流ID {event.stream_id}")
            self._close_stream(event.stream_id, COREX_AUTH_FAILED)
            return

        if user_id in self.valid_user_ids:
            # 认证成功
            self.authenticated_users[user_id] = True
            self.auth_stream_id = event.stream_id
            logger.info(f"用户 {uuid.UUID(bytes=user_id)} 认证成功")

            # 发送认证成功响应 (0x00)
            self._quic.send_stream_data(event.stream_id, b"\x00")
            self.transmit()

            # 如果认证包后还附带了数据，则将其作为第一个代理请求处理
            if len(event.data) > 16:
                remaining_data = event.data[16:]
                proxy_event = type(
                    "Event",
                    (),
                    {
                        "stream_id": event.stream_id,
                        "data": remaining_data,
                        "end_stream": event.end_stream,
                    },
                )()
                self._handle_new_proxy_request(
                    proxy_event, authenticated_user_id=user_id
                )
        else:
            # 认证失败
            try:
                parsed_uuid = uuid.UUID(bytes=user_id)
                logger.warning(f"用户 {parsed_uuid} 认证失败 - UUID 不在有效列表中")
            except ValueError:
                logger.warning(
                    f"收到无效的UUID数据，流ID {event.stream_id}: {user_id.hex()}"
                )

            # 发送认证失败响应 (0x01)
            self._quic.send_stream_data(event.stream_id, b"\x01")
            self.transmit()
            self._close_stream(event.stream_id, COREX_AUTH_FAILED)

    def _handle_new_proxy_request(
        self, event, authenticated_user_id=None, end_stream=False
    ):
        """
        处理新的代理请求。
        此函数会解析请求头，获取目标地址，并创建一个异步任务来建立到目标的连接。
        """
        try:
            if not authenticated_user_id and not self.authenticated_users:
                logger.warning(f"在认证前收到代理请求 (流ID {event.stream_id})")
                self._close_stream(event.stream_id, COREX_AUTH_FAILED)
                err = Exception("Authentication failed, stream closed.")
                err._stream_handled_and_closed = True
                raise err

            command, addr_type, target_addr, target_port, _, header_len = (
                self._parse_request_header(event.data)
            )

            user_id = authenticated_user_id or next(
                iter(self.authenticated_users.keys())
            )
            stream_info = AuthenticatedStream(user_id, event.stream_id)
            stream_info.command = command
            stream_info.target_address = (str(target_addr), target_port)
            self.active_streams[event.stream_id] = stream_info

            logger.info(
                f"新代理请求 (来自 {uuid.UUID(bytes=user_id)}, 流 {event.stream_id}): 类型={command}, 目标={target_addr}:{target_port}"
            )

            # 提取请求头后的初始数据
            initial_data = (
                event.data[header_len:] if len(event.data) > header_len else None
            )

            # 创建一个新任务来建立与目标服务器的连接，避免阻塞事件循环
            asyncio.create_task(
                self._establish_target_connection(stream_info, initial_data)
            )

            if end_stream and not initial_data:
                logger.info(f"客户端在发送请求头后立即关闭了流 {event.stream_id}")

        except (ValueError, Exception) as e:
            logger.error(f"处理新代理请求失败 (流 {event.stream_id}): {e}")
            if not (
                hasattr(e, "_stream_handled_and_closed")
                and e._stream_handled_and_closed
            ):
                self._close_stream(event.stream_id, COREX_INVALID_COMMAND)
            new_err = Exception(f"Proxy request handling failed, stream closed: {e}")
            new_err._stream_handled_and_closed = True
            raise new_err

    async def _establish_target_connection(
        self, stream_info: AuthenticatedStream, initial_data: Optional[bytes] = None
    ):
        """
        建立到目标服务器的连接（TCP 或 UDP）。
        这是一个异步函数，包含了DNS解析、连接、超时和错误处理。
        """
        stream_id = stream_info.stream_id
        target_addr_str, target_port = stream_info.target_address
        closed_due_to_error = False
        try:
            if stream_info.command == COMMAND_TCP:
                # --- TCP 代理 ---
                try:
                    # 使用 asyncio.open_connection 并设置10秒连接超时
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(target_addr_str, target_port),
                        timeout=10.0,
                    )
                    logger.info(
                        f"流 {stream_id}: 成功建立到 {target_addr_str}:{target_port} 的TCP连接"
                    )
                except Exception as conn_error:
                    logger.error(
                        f"流 {stream_id}: 连接到 {target_addr_str}:{target_port} 失败: {conn_error}"
                    )
                    self._close_stream(stream_id, COREX_INVALID_COMMAND)
                    closed_due_to_error = True
                    return

                stream_info.target_socket = writer
                # 启动从目标到客户端的数据转发任务
                asyncio.create_task(
                    self._forward_from_target_tcp_optimized(stream_info, reader)
                )

                # 发送连接成功响应 (0x00)
                self._quic.send_stream_data(stream_id, b"\x00")
                self.transmit()

                # 如果有初始数据，立即发送
                if initial_data:
                    writer.write(initial_data)
                    await writer.drain()

            elif stream_info.command == COMMAND_UDP:
                # --- UDP 代理 ---
                udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp_socket.setblocking(False)
                # 绑定到随机可用端口
                udp_socket.bind(("0.0.0.0", 0))
                stream_info.target_socket = udp_socket

                # 启动从目标到客户端的数据转发任务
                asyncio.create_task(self._forward_from_target_udp(stream_info))

                # 发送连接成功响应 (0x00)
                self._quic.send_stream_data(stream_id, b"\x00")
                self.transmit()

                # 如果有初始数据，立即发送
                if initial_data:
                    await asyncio.get_event_loop().sock_sendto(
                        udp_socket, initial_data, (target_addr_str, target_port)
                    )
            else:
                logger.error(f"不支持的命令: {stream_info.command} (流 {stream_id})")
                self._close_stream(stream_id, COREX_UNSUPPORTED_ADDR_TYPE)
                closed_due_to_error = True
                return

        except Exception as e:
            logger.error(f"建立目标连接时发生未知错误 (流 {stream_id}): {e}")
            self._close_stream(stream_id, COREX_INVALID_COMMAND)
            closed_due_to_error = True

        if closed_due_to_error:
            err = Exception("Failed to establish target connection, stream closed.")
            err._stream_handled_and_closed = True
            raise err

    def _parse_request_header(
        self, data: bytes
    ) -> Tuple[int, int, object, int, int, int]:
        """
        解析 Core-X 协议的请求头。
        请求头格式: [CMD(1)][ATYP(1)][DST.ADDR(Variable)][DST.PORT(2)][PADDING_LEN(1)]
        返回一个元组，包含解析出的所有字段。
        """
        header_len_min = 2 + 1 + 2 + 1
        if len(data) < header_len_min:
            raise ValueError(f"请求头长度不足 ({len(data)} 字节)")

        command = data[0]
        addr_type = data[1]
        offset = 2

        if command not in [COMMAND_TCP, COMMAND_UDP]:
            raise ValueError(f"无效的命令: {command}")

        if addr_type == ADDR_TYPE_IPV4:
            if len(data) < offset + 4 + 2:
                raise ValueError("IPv4地址数据不足")
            target_addr = ipaddress.IPv4Address(data[offset : offset + 4])
            offset += 4
        elif addr_type == ADDR_TYPE_DOMAIN:
            domain_length = data[offset]
            offset += 1
            if len(data) < offset + domain_length + 2:
                raise ValueError("域名数据不足")
            target_addr = data[offset : offset + domain_length].decode("utf-8")
            offset += domain_length
        elif addr_type == ADDR_TYPE_IPV6:
            if len(data) < offset + 16 + 2:
                raise ValueError("IPv6地址数据不足")
            target_addr = ipaddress.IPv6Address(data[offset : offset + 16])
            offset += 16
        else:
            raise ValueError(f"不支持的地址类型: {addr_type}")

        target_port = struct.unpack("!H", data[offset : offset + 2])[0]
        offset += 2

        padding_len = data[offset] if len(data) > offset else 0
        offset += 1  # 计入 padding 长度字段本身

        parsed_header_length = offset

        return (
            command,
            addr_type,
            target_addr,
            target_port,
            padding_len,
            parsed_header_length,
        )

    def _handle_data_forwarding(self, event, end_stream: bool):
        """
        处理已建立连接的数据转发（从客户端到目标）。
        """
        stream_info = self.active_streams.get(event.stream_id)
        if not stream_info:
            return

        if not stream_info.target_socket:
            if end_stream:
                self._close_stream(event.stream_id)
            return

        try:
            if stream_info.command == COMMAND_TCP:
                if event.data:
                    stream_info.target_socket.write(event.data)
                    asyncio.create_task(self._drain_target_socket_async(stream_info))
                if end_stream:
                    # 如果客户端关闭了写入流，则也关闭到目标服务器的写入方向
                    if (
                        hasattr(stream_info.target_socket, "get_extra_info")
                        and stream_info.target_socket.get_extra_info("socket")
                        is not None
                    ):
                        try:
                            stream_info.target_socket.transport.shutdown(socket.SHUT_WR)
                        except:
                            pass

            elif stream_info.command == COMMAND_UDP:
                if event.data:
                    asyncio.create_task(
                        self._send_udp_to_target(stream_info, event.data)
                    )
                if end_stream:
                    self._close_stream(event.stream_id)

        except Exception as e:
            logger.error(f"数据转发失败 (流 {event.stream_id}): {e}")
            self._close_stream(event.stream_id, COREX_INVALID_COMMAND)

    async def _drain_target_socket_async(self, stream_info: AuthenticatedStream):
        """异步地确保TCP写入缓冲区的数据被完全发送，带重试机制。"""
        for attempt in range(3):
            try:
                if stream_info.target_socket and hasattr(
                    stream_info.target_socket, "drain"
                ):
                    await stream_info.target_socket.drain()
                    return
            except (ConnectionResetError, BrokenPipeError):
                self._close_stream(stream_info.stream_id)
                return
            except Exception as e:
                if attempt < 2:
                    await asyncio.sleep(0.01)
                else:
                    logger.warning(
                        f"排空目标套接字最终失败 (流 {stream_info.stream_id}): {e}"
                    )

    async def _send_udp_to_target(self, stream_info: AuthenticatedStream, data: bytes):
        """
        异步发送UDP数据到目标服务器。
        它首先需要解析客户端发来的 SOCKS5 UDP 请求头以确定真正的目标地址。
        """
        try:
            target_address, payload = self._parse_socks5_udp_packet(data)
            if target_address is None:
                return

            await asyncio.get_event_loop().sock_sendto(
                stream_info.target_socket, payload, target_address
            )
        except Exception as e:
            logger.error(f"发送UDP数据到目标失败 (流 {stream_info.stream_id}): {e}")
            self._close_stream(stream_info.stream_id, COREX_INVALID_COMMAND)

    def _parse_socks5_udp_packet(self, data: bytes) -> tuple:
        """
        解析 SOCKS5 UDP 数据包头部，提取目标地址和实际数据。
        SOCKS5 UDP 格式: [RSV(2)][FRAG(1)][ATYP(1)][DST.ADDR(Var)][DST.PORT(2)][DATA(Var)]
        """
        try:
            offset = 3  # 跳过 RSV 和 FRAG
            atyp = data[offset]
            offset += 1
            if atyp == 0x01:  # IPv4
                addr = socket.inet_ntoa(data[offset : offset + 4])
                offset += 4
            elif atyp == 0x03:  # 域名
                addr_len = data[offset]
                offset += 1
                addr = data[offset : offset + addr_len].decode("utf-8")
                offset += addr_len
            elif atyp == 0x04:  # IPv6
                addr = socket.inet_ntop(socket.AF_INET6, data[offset : offset + 16])
                offset += 16
            else:
                return None, None

            port = struct.unpack("!H", data[offset : offset + 2])[0]
            offset += 2
            payload = data[offset:]
            return (addr, port), payload
        except Exception as e:
            logger.error(f"解析SOCKS5 UDP包失败: {e}")
            return None, None

    def _build_socks5_udp_packet(self, source_addr: tuple, payload: bytes) -> bytes:
        """
        构建 SOCKS5 UDP 回复包，将从目标收到的数据封装后发回给客户端。
        """
        try:
            packet = bytearray(b"\x00\x00\x00")  # RSV + FRAG
            host, port = source_addr
            try:
                addr_bytes = socket.inet_aton(host)
                packet.append(0x01)  # ATYP: IPv4
                packet.extend(addr_bytes)
            except socket.error:
                try:
                    addr_bytes = socket.inet_pton(socket.AF_INET6, host)
                    packet.append(0x04)  # ATYP: IPv6
                    packet.extend(addr_bytes)
                except socket.error:
                    host_bytes = host.encode("utf-8")
                    packet.append(0x03)  # ATYP: 域名
                    packet.append(len(host_bytes))
                    packet.extend(host_bytes)

            packet.extend(struct.pack("!H", port))
            packet.extend(payload)
            return bytes(packet)
        except Exception as e:
            logger.error(f"构建SOCKS5 UDP包失败: {e}")
            return payload

    async def _forward_from_target_udp(self, stream_info: AuthenticatedStream):
        """
        从目标UDP服务器接收数据并转发回客户端。
        这是一个持续运行的循环，直到流被关闭。
        """
        stream_id = stream_info.stream_id
        udp_socket = stream_info.target_socket
        try:
            while stream_id in self.active_streams:
                try:
                    data, addr = await asyncio.wait_for(
                        asyncio.get_event_loop().sock_recvfrom(udp_socket, 65536),
                        timeout=60.0,
                    )
                    if not data:
                        break

                    socks5_udp_packet = self._build_socks5_udp_packet(addr, data)
                    self._quic.send_stream_data(stream_id, socks5_udp_packet)
                    self.transmit()
                except asyncio.TimeoutError:
                    continue  # UDP 空闲超时是正常的，继续等待
                except Exception as e:
                    logger.error(f"从UDP目标接收数据失败 (流 {stream_id}): {e}")
                    break
        finally:
            if udp_socket and not udp_socket._closed:
                udp_socket.close()
            if stream_id in self.active_streams:
                self._quic.send_stream_data(stream_id, b"", end_stream=True)
                self.transmit()
                self.active_streams.pop(stream_id, None)

    async def _forward_from_target_tcp_optimized(
        self, stream_info: AuthenticatedStream, reader
    ):
        """
        优化的从目标TCP服务器转发数据回客户端的函数。
        核心优化点：
        1. 使用大缓冲区从目标读取数据，减少 read 调用次数。
        2. 将读取到的大块数据切分成较小的 chunk 发送到 QUIC 流，避免触发流控。
        3. 在发送 chunk 之间加入微小的延时，进一步缓解 QUIC 背压。
        """
        stream_id = stream_info.stream_id
        total_forwarded = 0
        try:
            buffer_size = 16777216  # 16MB 读取缓冲区
            chunk_size = 1048576  # 1MB 发送块大小
            while True:
                try:
                    data = await asyncio.wait_for(
                        reader.read(buffer_size), timeout=60.0
                    )
                    if not data:
                        logger.info(f"流 {stream_id}: 目标服务器关闭连接 (EOF)")
                        break  # 目标连接已关闭

                    offset = 0
                    while offset < len(data):
                        if stream_id not in self.active_streams:
                            return  # 流已被关闭，停止转发

                        chunk = data[offset : min(offset + chunk_size, len(data))]
                        try:
                            self._quic.send_stream_data(stream_id, chunk)
                            self.transmit()
                            total_forwarded += len(chunk)
                            offset += len(chunk)
                            if len(chunk) == chunk_size:
                                await asyncio.sleep(0.002)  # 短暂延时以释放压力
                        except Exception as send_error:
                            logger.error(
                                f"发送数据块到QUIC流失败 (流 {stream_id}): {send_error}"
                            )
                            return  # 发送失败，终止转发

                except asyncio.TimeoutError:
                    logger.warning(f"从目标读取数据超时 (流 {stream_id})")
                    if total_forwarded > 0:
                        continue  # 如果已有数据传输，则超时可能是网络波动，继续等待
                    else:
                        break
                except Exception as read_error:
                    logger.error(f"从目标读取数据失败 (流 {stream_id}): {read_error}")
                    break
        finally:
            logger.info(
                f"转发完成 (流 {stream_id})，总计 {total_forwarded / (1024*1024):.2f} MB"
            )
            if stream_id in self.active_streams:
                # 确保向客户端发送流结束标志
                try:
                    self._quic.send_stream_data(stream_id, b"", end_stream=True)
                    self.transmit()
                except:
                    pass
                # 清理资源
                stream_info = self.active_streams.pop(stream_id, None)
                if stream_info and stream_info.target_socket:
                    try:
                        stream_info.target_socket.close()
                    except:
                        pass

    def _handle_stream_reset(self, event):
        """处理客户端发起的流重置事件，清理相关资源。"""
        if event.stream_id in self.active_streams:
            stream_info = self.active_streams.pop(event.stream_id)
            if stream_info.target_socket:
                try:
                    if hasattr(stream_info.target_socket, "close"):
                        if asyncio.iscoroutinefunction(stream_info.target_socket.close):
                            asyncio.create_task(stream_info.target_socket.close())
                        else:
                            stream_info.target_socket.close()
                except:
                    pass
            logger.info(f"流 {event.stream_id} 已被客户端重置")
        self.closed_streams.add(event.stream_id)

    def _close_stream(self, stream_id: int, error_code: int = None):
        """
        安全地关闭一个流，无论是正常关闭还是错误重置。
        此函数是幂等的，可以防止对同一个流进行重复关闭操作。
        """
        if stream_id in self.closed_streams:
            return
        self.closed_streams.add(stream_id)

        if error_code is not None:
            # 使用错误码重置流
            try:
                self._quic.reset_stream(stream_id, error_code)
            except:
                pass
        else:
            # 正常关闭流（发送FIN标志）
            try:
                self._quic.send_stream_data(stream_id, b"", end_stream=True)
            except:
                pass

        # 清理与该流相关的资源
        if stream_id in self.active_streams:
            stream_info = self.active_streams.pop(stream_id, None)
            if stream_info and stream_info.target_socket:
                try:
                    if hasattr(stream_info.target_socket, "close"):
                        if asyncio.iscoroutinefunction(stream_info.target_socket.close):
                            asyncio.create_task(stream_info.target_socket.close())
                        else:
                            stream_info.target_socket.close()
                except:
                    pass

        try:
            self.transmit()
        except:
            pass
        logger.info(f"流 {stream_id} 关闭完成 (错误码: {error_code})")


class CoreXServer:
    """
    Core-X 服务器主类。
    负责初始化服务器配置、加载证书、添加用户，并启动 aioquic 服务。
    """

    def __init__(
        self,
        host: str = SERVER_CONFIG["host"],
        port: int = SERVER_CONFIG["port"],
        cert_file: str = SERVER_CONFIG["cert_file"],
        key_file: str = SERVER_CONFIG["key_file"],
    ):
        self.host = host
        self.port = port
        self.cert_file = cert_file
        self.key_file = key_file
        self.valid_user_ids = []

    def add_user(self, user_id: str):
        """添加一个有效的用户ID (UUID字符串) 到服务器。"""
        try:
            uuid.UUID(user_id)
            self.valid_user_ids.append(user_id)
            logger.info(f"添加有效用户: {user_id}")
        except ValueError:
            logger.error(f"无效的UUID格式: {user_id}")

    async def start(self):
        """启动 QUIC 服务器并开始监听连接。"""
        # --- QUIC 服务器配置 ---
        # 可根据部署环境（开发/测试/生产）调整参数
        max_datagram_frame_size = 32768  # 数据报帧大小
        idle_timeout = 300  # 空闲超时时间（秒）

        configuration = QuicConfiguration(
            alpn_protocols=[COREX_VERSION, "h3"],
            is_client=False,
            max_datagram_frame_size=max_datagram_frame_size,
            idle_timeout=idle_timeout,
            # --- 性能优化参数 ---
            max_stream_data=67108864,  # 单个流的最大数据容量 (64MB)
            max_data=268435456,  # 整个连接的最大数据容量 (256MB)
            initial_rtt=0.05,  # 初始RTT估计 (50ms)
        )

        # 加载 TLS 证书和私钥
        try:
            configuration.load_cert_chain(self.cert_file, self.key_file)
            logger.info(f"成功加载证书: {self.cert_file}")
        except Exception as e:
            logger.error(f"加载证书失败: {e}. 请确保证书文件存在且路径正确。")
            return

        logger.info(f"Core-X 服务器准备在 {self.host}:{self.port} 启动")
        logger.info(
            f"当前配置: idle_timeout={idle_timeout}s, max_datagram_frame_size={max_datagram_frame_size}"
        )

        # 定义一个工厂函数，用于在每个新连接建立时创建 CoreXServerProtocol 实例
        def create_protocol(*args, **kwargs):
            protocol = CoreXServerProtocol(*args, **kwargs)
            protocol.set_valid_user_ids(self.valid_user_ids)  # 将用户列表注入协议实例
            return protocol

        # 启动 aioquic 服务器
        try:
            await serve(
                self.host,
                self.port,
                configuration=configuration,
                create_protocol=create_protocol,
            )
            logger.info(f"QUIC 服务器已在 {self.host}:{self.port} 上成功启动")
        except Exception as e:
            logger.error(f"启动QUIC服务器失败: {e}")
            return

        # 保持服务器持续运行
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            logger.info("服务器任务被取消")


async def main():
    """程序主入口函数。"""
    server = CoreXServer()

    # 从配置文件加载用户列表
    for user_id in SERVER_CONFIG.get("valid_user_ids", []):
        server.add_user(user_id)

    try:
        await server.start()
    except KeyboardInterrupt:
        logger.info("服务器已停止。")
    except Exception as e:
        logger.error(f"服务器运行时发生致命错误: {e}")


if __name__ == "__main__":
    # 运行主异步函数
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass  # 避免在Ctrl+C时显示不必要的Traceback
