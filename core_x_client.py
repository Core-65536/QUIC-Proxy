#!/usr/bin/env python3
"""
Core-X 代理客户端实现

本模块实现 Core-X 协议客户端，连接到 Core-X 服务器并提供 SOCKS5 代理服务。
通过 QUIC 协议处理 TCP 和 UDP 流量转发，提供增强的性能和安全性。

主要组件：
- CoreXClientProtocol: 处理 QUIC 连接和 Core-X 协议
- SOCKS5Handler: 处理 SOCKS5 客户端连接和数据转发
- CoreXClient: 协调所有组件的主要客户端类
"""

import asyncio
import socket
import struct
import uuid
import logging
import ipaddress
import sys
import time
from typing import Optional, Tuple
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived, ConnectionTerminated

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# Core-X 协议常量
COREX_VERSION = "core-x/1"
COMMAND_TCP = 0x01
COMMAND_UDP = 0x02
ADDR_TYPE_IPV4 = 0x01
ADDR_TYPE_DOMAIN = 0x03
ADDR_TYPE_IPV6 = 0x04

# SOCKS5 协议常量
SOCKS5_VERSION = 0x05
SOCKS5_CMD_CONNECT = 0x01
SOCKS5_CMD_UDP_ASSOCIATE = 0x03
SOCKS5_ATYP_IPV4 = 0x01
SOCKS5_ATYP_DOMAIN = 0x03
SOCKS5_ATYP_IPV6 = 0x04
SOCKS5_REP_SUCCESS = 0x00
SOCKS5_REP_GENERAL_FAILURE = 0x01
SOCKS5_REP_CONNECTION_NOT_ALLOWED = 0x02
SOCKS5_REP_NETWORK_UNREACHABLE = 0x03
SOCKS5_REP_HOST_UNREACHABLE = 0x04
SOCKS5_REP_CONNECTION_REFUSED = 0x05
SOCKS5_REP_TTL_EXPIRED = 0x06
SOCKS5_REP_COMMAND_NOT_SUPPORTED = 0x07
SOCKS5_REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08


class CoreXClientProtocol(QuicConnectionProtocol):
    """
    Core-X 客户端协议处理器

    管理与 Core-X 服务器的 QUIC 连接，处理身份验证、
    流创建以及根据 Core-X 协议进行数据转发。
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.authenticated = False
        self.stream_handlers = {}  # 映射 stream_id 到处理函数
        self.connection_ready = asyncio.Event()

    def quic_event_received(self, event):
        """
        处理传入的 QUIC 事件

        Args:
            event: QUIC 事件对象 (StreamDataReceived, ConnectionTerminated 等)
        """
        if isinstance(event, StreamDataReceived):
            self._handle_stream_data_received(event)
        elif isinstance(event, ConnectionTerminated):
            logger.info("与服务器的连接已终止")
            self.connection_ready.clear()

    def _handle_stream_data_received(self, event):
        """
        处理接收到的流数据

        Args:
            event: 包含 stream_id、data 和 end_stream 标志的 StreamDataReceived 事件
        """
        if event.stream_id in self.stream_handlers:
            handler = self.stream_handlers[event.stream_id]
            try:
                if asyncio.iscoroutinefunction(handler):
                    asyncio.create_task(handler(event.data, event.end_stream))
                else:
                    handler(event.data, event.end_stream)
            except Exception as e:
                logger.error(f"处理流数据时发生错误: {e}")

    async def authenticate(self, user_id: str):
        """
        向服务器发送身份验证信息

        Args:
            user_id: 用于用户识别的 UUID 字符串

        Raises:
            Exception: 如果身份验证失败或 UUID 无效
        """
        try:
            user_uuid = uuid.UUID(user_id)
            auth_data = user_uuid.bytes

            stream_id = self._quic.get_next_available_stream_id()
            self.auth_stream_id = stream_id

            self.stream_handlers[stream_id] = self._handle_auth_response
            self._quic.send_stream_data(stream_id, auth_data)
            self.transmit()

            logger.info(f"已发送用户身份验证: {user_id}")

        except Exception as e:
            logger.error(f"身份验证失败: {e}")
            raise

    async def _handle_auth_response(self, data: bytes, end_stream: bool):
        """
        处理服务器的身份验证响应

        Args:
            data: 服务器返回的响应数据
            end_stream: 是否为流的最终数据

        Raises:
            RuntimeError: 如果服务器拒绝身份验证
        """
        try:
            if len(data) == 1 and data[0] == 0x00:
                self.authenticated = True
                self.connection_ready.set()
                logger.info("身份验证成功")
            else:
                if len(data) >= 2:
                    error_code = struct.unpack("!H", data[:2])[0]
                    logger.error(f"身份验证失败，错误代码: 0x{error_code:04X}")
                else:
                    logger.error("身份验证失败，未知错误")
                raise RuntimeError("身份验证失败")
        except Exception as e:
            logger.error(f"处理身份验证响应时发生错误: {e}")
            raise

    async def create_proxy_stream(
        self, command: int, target_addr: str, target_port: int
    ) -> int:
        """
        为目标连接创建新的代理流

        Args:
            command: 协议命令 (COMMAND_TCP 或 COMMAND_UDP)
            target_addr: 目标地址 (IP 或域名)
            target_port: 目标端口号

        Returns:
            int: 创建的流 ID

        Raises:
            RuntimeError: 如果客户端未通过身份验证
        """
        if not self.authenticated:
            raise RuntimeError("客户端未通过身份验证")

        request_header = self._build_request_header(command, target_addr, target_port)
        stream_id = self._quic.get_next_available_stream_id()
        self._quic.send_stream_data(stream_id, request_header)
        self.transmit()

        logger.info(f"已创建代理流 {stream_id}: {target_addr}:{target_port}")
        return stream_id

    def _build_request_header(
        self, command: int, target_addr: str, target_port: int
    ) -> bytes:
        """
        构建 Core-X 协议请求头

        Args:
            command: 协议命令字节
            target_addr: 目标地址字符串
            target_port: 目标端口号

        Returns:
            bytes: 格式化的请求头
        """
        header = bytearray()
        header.append(command)

        try:
            # 尝试解析为 IPv4 地址
            ip = ipaddress.IPv4Address(target_addr)
            header.append(ADDR_TYPE_IPV4)
            header.extend(ip.packed)
        except ipaddress.AddressValueError:
            try:
                # 尝试解析为 IPv6 地址
                ip = ipaddress.IPv6Address(target_addr)
                header.append(ADDR_TYPE_IPV6)
                header.extend(ip.packed)
            except ipaddress.AddressValueError:
                # 作为域名处理
                header.append(ADDR_TYPE_DOMAIN)
                domain_bytes = target_addr.encode("utf-8")
                header.append(len(domain_bytes))
                header.extend(domain_bytes)

        # 以网络字节序添加端口
        header.extend(struct.pack("!H", target_port))
        # 添加填充长度（目前为0）
        header.append(0)

        return bytes(header)

    def send_stream_data(self, stream_id: int, data: bytes):
        """
        向指定流发送数据

        Args:
            stream_id: 目标流 ID
            data: 要发送的数据

        Raises:
            Exception: 如果发送失败
        """
        try:
            self._quic.send_stream_data(stream_id, data)
            self.transmit()
        except Exception as e:
            logger.error(f"发送流数据失败 (流 {stream_id}): {e}")
            raise

    def close_stream(self, stream_id: int):
        """
        关闭指定流

        Args:
            stream_id: 要关闭的流 ID
        """
        try:
            if stream_id in self.stream_handlers:
                self._quic.send_stream_data(stream_id, b"", end_stream=True)
                del self.stream_handlers[stream_id]
                self.transmit()
        except Exception as e:
            if "after FIN" not in str(e):
                logger.debug(f"关闭流 {stream_id} 时发生错误: {e}")
            # 即使出错也要确保从处理器中移除
            if stream_id in self.stream_handlers:
                del self.stream_handlers[stream_id]

    def set_stream_handler(self, stream_id: int, handler):
        """
        为指定流设置数据处理器

        Args:
            stream_id: 目标流 ID
            handler: 处理该流传入数据的函数
        """
        self.stream_handlers[stream_id] = handler


class SOCKS5Handler:
    """
    SOCKS5 协议处理器

    处理单个 SOCKS5 客户端连接，处理 SOCKS5 协议协商，
    并在 SOCKS5 客户端和 Core-X 服务器之间转发数据。
    """

    def __init__(
        self, client_socket, core_x_protocol: CoreXClientProtocol, socks5_host: str
    ):
        self.client_socket = client_socket
        self.core_x_protocol = core_x_protocol
        self.stream_id: Optional[int] = None
        self.target_addr: Optional[str] = None
        self.target_port: Optional[int] = None
        self.server_stream_closed_event = asyncio.Event()
        self.connection_established_event = asyncio.Event()
        self.socks5_host = socks5_host

    async def handle(self):
        """
        SOCKS5 连接生命周期的主处理器

        处理 SOCKS5 握手、连接请求和数据转发。
        """
        try:
            # 处理 SOCKS5 握手
            if not await self._handle_handshake():
                return

            # 处理连接请求
            if not await self._handle_request():
                return

            # 开始数据转发
            await self._start_forwarding()

        except Exception as e:
            logger.error(f"SOCKS5 处理器错误: {e}")
        finally:
            self._cleanup()

    async def _handle_handshake(self) -> bool:
        """
        处理 SOCKS5 方法选择握手

        Returns:
            bool: 握手成功返回 True，否则返回 False
        """
        try:
            # 接收方法选择请求
            data = await asyncio.get_event_loop().sock_recv(self.client_socket, 256)
            if len(data) < 3 or data[0] != SOCKS5_VERSION:
                return False

            # 回复不需要身份验证
            response = bytes([SOCKS5_VERSION, 0x00])
            await asyncio.get_event_loop().sock_sendall(self.client_socket, response)
            return True
        except Exception as e:
            logger.error(f"SOCKS5 握手失败: {e}")
            return False

    async def _handle_request(self) -> bool:
        """
        处理 SOCKS5 连接请求

        解析目标地址和端口，创建相应的代理连接。

        Returns:
            bool: 请求处理成功返回 True，否则返回 False
        """
        try:
            # 接收连接请求
            data = await asyncio.get_event_loop().sock_recv(self.client_socket, 256)
            if len(data) < 4 or data[0] != SOCKS5_VERSION:
                await self._send_response(SOCKS5_REP_GENERAL_FAILURE)
                return False

            cmd = data[1]
            atyp = data[3]

            # 解析目标地址
            offset = 4
            if atyp == SOCKS5_ATYP_IPV4:
                if len(data) < offset + 6:
                    await self._send_response(SOCKS5_REP_GENERAL_FAILURE)
                    return False
                self.target_addr = str(ipaddress.IPv4Address(data[offset : offset + 4]))
                offset += 4
            elif atyp == SOCKS5_ATYP_IPV6:
                if len(data) < offset + 18:
                    await self._send_response(SOCKS5_REP_GENERAL_FAILURE)
                    return False
                self.target_addr = str(
                    ipaddress.IPv6Address(data[offset : offset + 16])
                )
                offset += 16
            elif atyp == SOCKS5_ATYP_DOMAIN:
                if len(data) < offset + 1:
                    await self._send_response(SOCKS5_REP_GENERAL_FAILURE)
                    return False
                domain_len = data[offset]
                offset += 1
                if len(data) < offset + domain_len + 2:
                    await self._send_response(SOCKS5_REP_GENERAL_FAILURE)
                    return False
                self.target_addr = data[offset : offset + domain_len].decode("utf-8")
                offset += domain_len
            else:
                await self._send_response(SOCKS5_REP_ADDRESS_TYPE_NOT_SUPPORTED)
                return False

            # 解析目标端口
            self.target_port = struct.unpack("!H", data[offset : offset + 2])[0]

            # 记录代理请求日志
            try:
                client_peer = self.client_socket.getpeername()
                client_addr = f"{client_peer[0]}:{client_peer[1]}"
                proxy_type = "tcp" if cmd == SOCKS5_CMD_CONNECT else "udp"
                logger.info(
                    f"{client_addr} 接受 //{self.target_addr}:{self.target_port} [{proxy_type} -> 代理]"
                )
            except Exception:
                logger.info(
                    f"未知客户端 接受 //{self.target_addr}:{self.target_port} [{proxy_type} -> 代理]"
                )

            # 处理命令
            if cmd == SOCKS5_CMD_CONNECT:
                return await self._handle_connect()
            elif cmd == SOCKS5_CMD_UDP_ASSOCIATE:
                return await self._handle_udp_associate()
            else:
                await self._send_response(SOCKS5_REP_COMMAND_NOT_SUPPORTED)
                return False

        except Exception as e:
            logger.error(f"处理 SOCKS5 请求失败: {e}")
            await self._send_response(SOCKS5_REP_GENERAL_FAILURE)
            return False

    async def _handle_connect(self) -> bool:
        """
        处理 SOCKS5 TCP CONNECT 命令

        创建 TCP 代理流并等待连接确认。

        Returns:
            bool: 连接建立成功返回 True，否则返回 False
        """
        try:
            # 创建 Core-X 代理流
            self.stream_id = await self.core_x_protocol.create_proxy_stream(
                COMMAND_TCP, self.target_addr, self.target_port
            )

            # 设置流数据处理器
            self.core_x_protocol.set_stream_handler(
                self.stream_id, self._handle_server_data
            )

            # 等待服务器连接确认
            try:
                await asyncio.wait_for(
                    self.connection_established_event.wait(), timeout=10.0
                )
                logger.info(
                    f"收到服务器连接确认: {self.target_addr}:{self.target_port}"
                )
            except asyncio.TimeoutError:
                logger.error(
                    f"等待服务器连接确认超时: {self.target_addr}:{self.target_port}"
                )
                return False

            # 发送成功响应
            await self._send_response(SOCKS5_REP_SUCCESS)
            logger.info(f"TCP 连接已建立: {self.target_addr}:{self.target_port}")
            return True

        except Exception as e:
            logger.error(f"建立 TCP 连接失败: {e}")
            await self._send_response(SOCKS5_REP_CONNECTION_REFUSED)
            return False

    async def _handle_udp_associate(self) -> bool:
        """
        处理 SOCKS5 UDP ASSOCIATE 命令

        创建用于接收客户端数据的 UDP 套接字和 UDP 代理流。

        Returns:
            bool: UDP 关联建立成功返回 True，否则返回 False
        """
        try:
            # 创建用于接收客户端数据的 UDP 套接字
            udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_socket.bind((self.socks5_host, 0))  # 绑定到随机端口
            udp_port = udp_socket.getsockname()[1]

            # 存储 UDP 套接字和客户端地址信息
            self.udp_socket = udp_socket
            self.udp_client_addr = None  # 将在接收到第一个 UDP 包时设置

            # 为 UDP 创建 Core-X 代理流
            udp_target_addr = self.target_addr
            udp_target_port = self.target_port

            self.stream_id = await self.core_x_protocol.create_proxy_stream(
                COMMAND_UDP, udp_target_addr, udp_target_port
            )

            # 设置流数据处理器
            self.core_x_protocol.set_stream_handler(
                self.stream_id, self._handle_udp_server_data
            )

            # 发送成功响应和 UDP 端口
            await self._send_response(SOCKS5_REP_SUCCESS, udp_port)

            # 启动 UDP 数据转发任务
            asyncio.create_task(self._forward_udp_data(udp_socket))

            logger.info(f"UDP 关联已建立: {self.target_addr}:{self.target_port}")
            return True

        except Exception as e:
            logger.error(f"建立 UDP 关联失败: {e}")
            await self._send_response(SOCKS5_REP_CONNECTION_REFUSED)
            return False

    async def _forward_udp_data(self, udp_socket: socket.socket):
        """
        从客户端转发 UDP 数据到服务器

        监视 UDP 套接字的传入数据并通过 Core-X 流转发。
        实现空闲超时以进行资源清理。

        Args:
            udp_socket: 用于接收客户端数据的 UDP 套接字
        """
        try:
            logger.info(f"开始为流 {self.stream_id} 进行 UDP 数据转发")

            # UDP 连接活动跟踪
            last_activity_time = time.time()
            udp_idle_timeout = 500  # 5 分钟空闲超时
            timeout_check_interval = 5.0  # 每 5 秒检查一次
            consecutive_timeouts = 0
            max_consecutive_timeouts = udp_idle_timeout // timeout_check_interval

            while True:
                try:
                    # 从 SOCKS5 客户端接收 UDP 数据
                    data, addr = await asyncio.wait_for(
                        asyncio.get_event_loop().sock_recvfrom(udp_socket, 65536),
                        timeout=timeout_check_interval,
                    )

                    if data:
                        logger.debug(f"从 {addr} 收到 UDP 数据 {len(data)} 字节")

                        # 更新活动时间并重置超时计数器
                        last_activity_time = time.time()
                        consecutive_timeouts = 0

                        # 记录客户端地址用于回复
                        if self.udp_client_addr is None:
                            self.udp_client_addr = addr
                            logger.info(f"设置 UDP 客户端地址为: {addr}")

                        # 通过 Core-X 流转发数据
                        if self.stream_id and self.core_x_protocol:
                            self.core_x_protocol.send_stream_data(self.stream_id, data)
                            logger.debug(f"转发 UDP 数据 {len(data)} 字节到服务器")

                except asyncio.TimeoutError:
                    # 增加超时计数器
                    consecutive_timeouts += 1
                    current_time = time.time()

                    # 检查是否超过最大空闲时间
                    if consecutive_timeouts >= max_consecutive_timeouts:
                        idle_duration = current_time - last_activity_time
                        logger.info(
                            f"UDP 连接空闲 {idle_duration:.1f}秒，释放流 {self.stream_id} 的资源"
                        )
                        break

                    # 定期日志记录（每分钟一次）
                    if consecutive_timeouts % 12 == 0:
                        idle_duration = current_time - last_activity_time
                        remaining_time = udp_idle_timeout - idle_duration
                        logger.debug(
                            f"UDP 连接空闲 {idle_duration:.1f}秒，流 {self.stream_id} 还剩 {remaining_time:.1f}秒"
                        )

                    continue
                except OSError as e:
                    if e.winerror == 10022:  # WSAEINVAL - 套接字已关闭
                        logger.info(f"流 {self.stream_id} 的 UDP 套接字已关闭")
                        break
                    else:
                        logger.error(f"UDP 套接字错误: {e}")
                        break

        except Exception as e:
            logger.error(f"流 {self.stream_id} 的 UDP 转发任务异常: {e}")
        finally:
            logger.info(f"流 {self.stream_id} 的 UDP 转发任务结束")
            try:
                udp_socket.close()
            except:
                pass

    async def _send_response(self, rep: int, udp_port: int = 0):
        """
        向客户端发送 SOCKS5 响应

        Args:
            rep: SOCKS5 回复代码
            udp_port: UDP ASSOCIATE 响应的 UDP 端口（TCP 为 0）
        """
        try:
            # 构建响应包
            response = bytearray([SOCKS5_VERSION, rep, 0x00, SOCKS5_ATYP_IPV4])
            response.extend(b"\x00\x00\x00\x00")  # 绑定地址 0.0.0.0

            if udp_port != 0:
                # UDP ASSOCIATE 响应 - 返回 UDP 监听端口
                response.extend(struct.pack("!H", udp_port))
            else:
                # TCP CONNECT 响应 - 返回端口 0
                response.extend(struct.pack("!H", 0))

            await asyncio.get_event_loop().sock_sendall(
                self.client_socket, bytes(response)
            )

        except Exception as e:
            logger.error(f"发送 SOCKS5 响应失败: {e}")

    async def _start_forwarding(self):
        """
        在客户端和服务器之间开始双向数据转发

        为客户端到服务器的转发创建任务并等待流关闭。
        """
        if self.stream_id is None:
            return

        client_to_server_task = asyncio.create_task(self._forward_client_to_server())
        server_wait_task = asyncio.create_task(self.server_stream_closed_event.wait())

        done, pending = await asyncio.wait(
            [client_to_server_task, server_wait_task],
            return_when=asyncio.FIRST_COMPLETED,
        )

        # 取消待处理的任务
        for task in pending:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

        # 检查已完成任务中的异常
        for task in done:
            if not task.cancelled() and task.exception():
                if task is client_to_server_task:
                    logger.error(f"客户端到服务器转发任务失败: {task.exception()}")
                    raise task.exception()
                logger.info(f"流 {self.stream_id} 的数据转发完成或流已关闭")

    async def _forward_client_to_server(self):
        """
        从 SOCKS5 客户端转发数据到 Core-X 服务器

        从客户端套接字读取数据并通过 Core-X 流发送。
        处理连接关闭和错误条件。
        """
        try:
            buffer_size = 16777216  # 16MB 缓冲区以获得更好的性能
            consecutive_empty_reads = 0
            max_empty_reads = 3

            while True:
                try:
                    data = await asyncio.wait_for(
                        asyncio.get_event_loop().sock_recv(
                            self.client_socket, buffer_size
                        ),
                        timeout=5.0,
                    )

                    if not data:  # 客户端关闭连接
                        consecutive_empty_reads += 1
                        if consecutive_empty_reads >= max_empty_reads:
                            logger.debug(f"流 {self.stream_id} 的客户端套接字已关闭")
                            break
                        continue

                    consecutive_empty_reads = 0

                    if self.target_addr and self.target_port:
                        # 直接发送数据而不分块，以获得更好的性能
                        try:
                            self.core_x_protocol.send_stream_data(self.stream_id, data)
                        except Exception as e:
                            logger.error(f"发送数据失败 (流 {self.stream_id}): {e}")
                            raise

                except asyncio.TimeoutError:
                    # 超时不是错误，继续循环
                    continue
                except ConnectionResetError:
                    logger.info(f"客户端连接重置 (流 {self.stream_id})")
                    break
                except Exception as e:
                    logger.error(f"读取客户端数据时出错 (流 {self.stream_id}): {e}")
                    raise

        except ConnectionResetError:
            pass
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(f"客户端到服务器转发失败 (流 {self.stream_id}): {e}")
            self.server_stream_closed_event.set()
            raise
        finally:
            if self.stream_id and self.core_x_protocol:
                logger.debug(f"关闭上传流 {self.stream_id}")
                self.core_x_protocol.close_stream(self.stream_id)

    async def _handle_server_data(self, data: bytes, end_stream: bool):
        """
        处理从 Core-X 服务器接收的 TCP 数据

        处理连接确认并转发数据到 SOCKS5 客户端。

        Args:
            data: 从服务器接收的数据
            end_stream: 是否为流的最终数据
        """
        try:
            if data:
                # 检查连接确认响应
                if not self.connection_established_event.is_set() and len(data) >= 1:
                    if data[0] == 0x00:
                        # 连接成功确认
                        logger.info(f"收到流 {self.stream_id} 的连接成功确认")
                        self.connection_established_event.set()
                        # 转发剩余数据（如果有）
                        if len(data) > 1:
                            remaining_data = data[1:]
                            logger.info(f"转发确认后的数据: {len(remaining_data)} 字节")
                            await self._send_data_to_client(remaining_data)
                    else:
                        # 连接失败
                        logger.error(
                            f"服务器连接失败: 错误代码 0x{data[0]:02X} 流 {self.stream_id}"
                        )
                        self.connection_established_event.set()  # 避免无限等待
                        return
                else:
                    # 正常数据转发
                    logger.info(f"收到服务器数据: {len(data)} 字节 流 {self.stream_id}")
                    await self._send_data_to_client(data)

            if end_stream:
                logger.info(f"服务器关闭流 {self.stream_id} (收到 end_stream)")
                self.server_stream_closed_event.set()
                # 关闭 SOCKS5 客户端套接字的写入端
                if self.client_socket.fileno() != -1:
                    try:
                        self.client_socket.shutdown(socket.SHUT_WR)
                        logger.info(f"关闭流 {self.stream_id} 的客户端套接字写入端")
                    except OSError as e:
                        logger.debug(f"无法关闭 SOCKS5 客户端套接字的写入: {e}")

        except ConnectionResetError:
            logger.info(f"流 {self.stream_id} 处理服务器数据时 SOCKS5 客户端连接重置")
            self.server_stream_closed_event.set()
        except asyncio.CancelledError:
            logger.info(f"流 {self.stream_id} 的服务器到客户端转发已取消")
            self.server_stream_closed_event.set()
            raise
        except Exception as e:
            logger.error(f"转发流 {self.stream_id} 的服务器数据失败: {e}")
            if self.stream_id and self.core_x_protocol:
                self.core_x_protocol.close_stream(self.stream_id)
            self.server_stream_closed_event.set()

    async def _send_data_to_client(self, data: bytes):
        """
        分块发送数据到 SOCKS5 客户端以避免阻塞

        Args:
            data: 要发送到客户端的数据
        """
        chunk_size = 1048576  # 1MB 块以获得更好的性能
        total_sent = 0

        while total_sent < len(data):
            chunk = data[total_sent : total_sent + chunk_size]
            try:
                await asyncio.get_event_loop().sock_sendall(self.client_socket, chunk)
                total_sent += len(chunk)
                # 小延迟让接收端有机会处理数据
                if total_sent < len(data):
                    await asyncio.sleep(0.001)  # 1ms 延迟
            except Exception as e:
                logger.error(f"向流 {self.stream_id} 的客户端发送数据失败: {e}")
                logger.error(f"已发送 {total_sent}/{len(data)} 字节")
                raise

        logger.info(f"转发服务器数据到客户端: {len(data)} 字节 流 {self.stream_id}")

    async def _handle_udp_server_data(self, data: bytes, end_stream: bool):
        """
        处理从 Core-X 服务器接收的 UDP 数据

        处理连接确认并转发 UDP 数据到 SOCKS5 客户端。

        Args:
            data: 从服务器接收的数据
            end_stream: 是否为流的最终数据
        """
        try:
            if data:
                # 检查连接确认响应
                if not self.connection_established_event.is_set() and len(data) >= 1:
                    if data[0] == 0x00:
                        # UDP 连接成功确认
                        logger.info(f"收到流 {self.stream_id} 的 UDP 连接成功确认")
                        self.connection_established_event.set()
                    else:
                        # UDP 连接失败
                        logger.error(
                            f"UDP 服务器连接失败: 错误代码 0x{data[0]:02X} 流 {self.stream_id}"
                        )
                        self.connection_established_event.set()  # 避免无限等待
                        return
                else:
                    # 正常 UDP 数据处理
                    if (
                        hasattr(self, "udp_socket")
                        and hasattr(self, "udp_client_addr")
                        and self.udp_client_addr
                    ):
                        # 发送 SOCKS5 UDP 包格式数据到客户端
                        await asyncio.get_event_loop().sock_sendto(
                            self.udp_socket, data, self.udp_client_addr
                        )
                        logger.debug(
                            f"转发 UDP 回复到客户端: {len(data)} 字节到 {self.udp_client_addr} 流 {self.stream_id}"
                        )
                    else:
                        logger.warning(
                            f"UDP 套接字或客户端地址不可用，无法转发流 {self.stream_id} 的 UDP 回复"
                        )

            if end_stream:
                logger.info(f"服务器关闭 UDP 流 {self.stream_id} (收到 end_stream)")
                self.server_stream_closed_event.set()

        except ConnectionResetError:
            logger.info(
                f"流 {self.stream_id} 处理 UDP 服务器数据时 SOCKS5 客户端连接重置"
            )
            self.server_stream_closed_event.set()
        except asyncio.CancelledError:
            logger.info(f"流 {self.stream_id} 的 UDP 服务器到客户端转发已取消")
            self.server_stream_closed_event.set()
            raise
        except Exception as e:
            logger.error(f"转发流 {self.stream_id} 的 UDP 服务器数据失败: {e}")
            if self.stream_id and self.core_x_protocol:
                self.core_x_protocol.close_stream(self.stream_id)
            self.server_stream_closed_event.set()

    def _cleanup(self):
        """
        处理器完成时清理资源

        关闭 QUIC 流、客户端套接字并设置必要的事件。
        """
        try:
            # 设置事件以解除等待任务的阻塞
            self.server_stream_closed_event.set()

            if self.stream_id and self.core_x_protocol:
                logger.info(f"SOCKS5处理器: 清理 QUIC 流 {self.stream_id}")
                self.core_x_protocol.close_stream(self.stream_id)
            if self.client_socket:
                s_peer = "unknown"
                try:
                    if self.client_socket.fileno() != -1:
                        s_peer = str(self.client_socket.getpeername())
                except OSError:
                    s_peer = "already closed"
                logger.info(f"SOCKS5处理器: 关闭到 {s_peer} 的客户端套接字")
                self.client_socket.close()
        except Exception as e:
            logger.error(
                f"流 {self.stream_id if hasattr(self, 'stream_id') else 'unknown'} 的 SOCKS5 清理时出错: {e}"
            )
        finally:
            logger.info(
                f"流 {self.stream_id if hasattr(self, 'stream_id') else 'unknown'} 的 SOCKS5处理器清理完成"
            )
            # 确保退出时事件被设置
            self.server_stream_closed_event.set()


class CoreXClient:
    """
    Core-X 客户端主类

    协调到 Core-X 服务器的 QUIC 连接和 SOCKS5 代理服务。
    管理身份验证、连接生命周期和客户端配置。
    """

    def __init__(
        self,
        server_host: str,
        server_port: int,
        user_id: str,
        socks5_host: str = "127.0.0.1",
        socks5_port: int = 1080,
    ):
        self.server_host = server_host
        self.server_port = server_port
        self.user_id = user_id
        self.socks5_host = socks5_host
        self.socks5_port = socks5_port
        self.core_x_protocol: Optional[CoreXClientProtocol] = None
        self.socks5_server = None

    async def start(self):
        """
        启动 Core-X 客户端

        建立到服务器的 QUIC 连接，执行身份验证，
        并启动 SOCKS5 代理服务。
        """
        # =============================================================================
        # TLS 安全配置 - 当前使用测试模式 (自签名证书)
        # =============================================================================
        # 开发模式: 禁用证书验证，适合本地开发测试
        # 测试模式 (当前配置): 使用自签名证书，禁用证书验证但保持TLS加密
        # 生产模式: 完整证书验证，仅接受CA签发的证书
        #
        # 如需切换模式，修改以下配置：
        #
        # 开发模式 (基础开发):
        verify_mode = False
        server_name = None

        # 测试模式 (当前配置 - 自签名证书):
        # verify_mode = False
        # server_name = None

        # 生产模式 (正式环境 - CA签发证书):
        # verify_mode = True
        # server_name = self.server_host
        # =============================================================================

        configuration = QuicConfiguration(
            alpn_protocols=[COREX_VERSION, "h3"],  # 与服务器匹配的协议顺序
            is_client=True,
            verify_mode=verify_mode,  # 证书验证开关
            server_name=server_name,  # 服务器名称验证
            # 性能优化设置
            idle_timeout=300,  # 测试模式: 5分钟空闲超时
            max_stream_data=67108864,  # 每流最大 64MB 数据
            max_data=268435456,  # 连接最大 256MB 数据
            initial_rtt=0.05,  # 50ms 初始 RTT 估计
        )

        # 记录当前安全配置
        # 注意：测试模式和开发模式都使用verify_mode=False，但用途不同
        # 测试模式：使用TLS加密但接受自签名证书
        # 开发模式：基础配置，可能不使用TLS
        mode = "测试模式 (自签名证书TLS加密)"  # 当前配置
        logger.info(f"TLS安全模式: {mode}")
        logger.info(f"证书验证: {'启用' if verify_mode else '禁用 (允许自签名证书)'}")
        logger.info(f"TLS加密: 启用")
        if verify_mode:
            logger.info(f"服务器名称验证: {'启用' if server_name else '禁用'}")

        logger.info(f"连接到 Core-X 服务器: {self.server_host}:{self.server_port}")

        # 连接到 Core-X 服务器
        async with connect(
            self.server_host,
            self.server_port,
            configuration=configuration,
            create_protocol=CoreXClientProtocol,
        ) as protocol:
            self.core_x_protocol = protocol

            # 执行身份验证
            await protocol.authenticate(self.user_id)
            await protocol.connection_ready.wait()

            logger.info("Core-X 连接已建立，启动 SOCKS5 代理服务")

            # 启动 SOCKS5 代理服务器
            await self._start_socks5_server()

    async def _start_socks5_server(self):
        """
        启动 SOCKS5 代理服务器

        创建 TCP 服务器套接字并接受客户端连接。
        每个客户端连接在单独的任务中处理。
        """
        # 创建 TCP 服务器套接字
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.setblocking(False)

        try:
            server_socket.bind((self.socks5_host, self.socks5_port))
            server_socket.listen(128)

            logger.info(
                f"SOCKS5 代理服务器启动在 {self.socks5_host}:{self.socks5_port}"
            )

            while True:
                # 接受客户端连接
                client_socket, addr = await asyncio.get_event_loop().sock_accept(
                    server_socket
                )

                # 为每个客户端创建处理器任务
                handler = SOCKS5Handler(
                    client_socket, self.core_x_protocol, self.socks5_host
                )
                asyncio.create_task(handler.handle())

        except Exception as e:
            logger.error(f"SOCKS5 服务器错误: {e}")
        finally:
            server_socket.close()


async def main():
    """
    主函数

    配置客户端参数并启动 Core-X 客户端。
    在生产环境中，这些应从配置文件或命令行参数读取。
    """
    # 配置参数
    SERVER_HOST = "localhost"  # 让系统选择 IPv4 或 IPv6
    SERVER_PORT = 4444  # Core-X 服务器端口
    USER_ID = "550e8400-e29b-41d4-a716-446655440000"  # 用户 ID
    SOCKS5_HOST = "127.0.0.1"  # SOCKS5 代理监听地址
    SOCKS5_PORT = 1080  # SOCKS5 代理监听端口

    # 创建客户端实例
    client = CoreXClient(SERVER_HOST, SERVER_PORT, USER_ID, SOCKS5_HOST, SOCKS5_PORT)

    try:
        await client.start()
    except KeyboardInterrupt:
        logger.info("客户端已停止")
    except Exception as e:
        logger.error(f"客户端错误: {e}")


if __name__ == "__main__":
    asyncio.run(main())
