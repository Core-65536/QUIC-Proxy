#!/usr/bin/env python3
"""
Core-X 代理配置文件
"""

# 服务器配置
SERVER_CONFIG = {
    "host": "127.0.0.1",  # 使用IPv4地址，避免IPv6连接问题
    "port": 4444,  # 修改端口避免冲突
    "cert_file": "server.crt",
    "key_file": "server.key",
    "valid_user_ids": [
        "550e8400-e29b-41d4-a716-446655440000",
        "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        "f47ac10b-58cc-4372-a567-0e02b2c3d479",
    ],
}

# 客户端配置
CLIENT_CONFIG = {
    "server_host": "127.0.0.1",  # 让系统自动选择IPv4或IPv6
    "server_port": 4444,  # 同步修改端口
    "user_id": "550e8400-e29b-41d4-a716-446655440000",
    "socks5_host": "127.0.0.1",
    "socks5_port": 1080,
}

# 日志配置
LOGGING_CONFIG = {
    "level": "INFO",
    "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    "file": None,  # 设置为文件名以记录到文件
}

# Core-X 协议常量
PROTOCOL_CONFIG = {
    "version": "core-x/1",
    "alpn_protocols": ["h3", "core-x/1"],
    "max_padding_length": 255,
    "max_stream_data": 1048576,  # 1MB
    "connection_timeout": 30,
    "stream_timeout": 300,
}
