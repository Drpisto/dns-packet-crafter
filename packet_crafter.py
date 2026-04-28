"""Packet crafting utilities for manual IPv4 and UDP packet creation."""

from __future__ import annotations

import random
import socket
import struct


class PacketCrafter:
    """Builds raw IPv4 and UDP packets using manual header packing."""

    def __init__(self, source_ip: str, target_ip: str, ttl: int = 64) -> None:
        self._source_ip = source_ip
        self._target_ip = target_ip
        self._ttl = ttl

    def craft_packet(self, source_port: int, destination_port: int, domain: str) -> bytes:
        """Create a complete IPv4 packet containing a UDP datagram."""
        payload = self.dns_query(domain)
        udp_header = self._build_udp_header(source_port, destination_port, payload)
        ip_header = self._build_ipv4_header(len(udp_header) + len(payload))
        return ip_header + udp_header + payload

    def _build_ipv4_header(self, transport_length: int) -> bytes:
        version = 4
        ihl = 5
        version_ihl = (version << 4) + ihl
        tos = 0
        total_length = 20 + transport_length
        identification = random.randint(0, 0xFFFF)
        flags_fragment_offset = 0
        ttl = self._ttl
        protocol = socket.IPPROTO_UDP
        header_checksum = 0
        source_ip = socket.inet_aton(self._source_ip)
        target_ip = socket.inet_aton(self._target_ip)

        header_without_checksum = struct.pack(
            "!BBHHHBBH4s4s",
            version_ihl,
            tos,
            total_length,
            identification,
            flags_fragment_offset,
            ttl,
            protocol,
            header_checksum,
            source_ip,
            target_ip,
        )
        checksum = self._internet_checksum(header_without_checksum)

        return struct.pack(
            "!BBHHHBBH4s4s",
            version_ihl,
            tos,
            total_length,
            identification,
            flags_fragment_offset,
            ttl,
            protocol,
            checksum,
            source_ip,
            target_ip,
        )

    def _build_udp_header(self, source_port: int, destination_port: int, payload: bytes) -> bytes:
        udp_length = 8 + len(payload)
        checksum = 0

        header_without_checksum = struct.pack(
            "!HHHH",
            source_port,
            destination_port,
            udp_length,
            checksum,
        )
        checksum = self._udp_checksum(header_without_checksum, payload)

        return struct.pack(
            "!HHHH",
            source_port,
            destination_port,
            udp_length,
            checksum,
        )

    def _udp_checksum(self, udp_header: bytes, payload: bytes) -> int:
        source_ip = socket.inet_aton(self._source_ip)
        target_ip = socket.inet_aton(self._target_ip)
        udp_length = len(udp_header) + len(payload)

        pseudo_header = struct.pack(
            "!4s4sBBH",
            source_ip,
            target_ip,
            0,
            socket.IPPROTO_UDP,
            udp_length,
        )
        return self._internet_checksum(pseudo_header + udp_header + payload)

    @staticmethod
    def _internet_checksum(data: bytes) -> int:
        if len(data) % 2:
            data += b"\x00"

        checksum = 0
        for index in range(0, len(data), 2):
            word = (data[index] << 8) + data[index + 1]
            checksum += word
            checksum = (checksum & 0xFFFF) + (checksum >> 16)

        return (~checksum) & 0xFFFF
    
    def dns_query(self, domain: str) -> bytes:
        # HEADER
        header = struct.pack("!HHHHHH",
            random.randint(0, 0xFFFF),  # transaction_id
            0x0100,                     # flags
            1, 0, 0, 0                  # counts
        )

        # QNAME
        qname = b''
        for part in domain.split('.'):
            qname += bytes([len(part)]) + part.encode()
        qname += b'\x00'

        # QTYPE + QCLASS
        qtype = struct.pack("!H", 1)   # A = IPv4
        qclass = struct.pack("!H", 1)  # IN = Internet

        return header + qname + qtype + qclass
