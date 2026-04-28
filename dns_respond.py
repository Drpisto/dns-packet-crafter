"""DNS receiver used to capture UDP DNS responses."""

from __future__ import annotations

import select
import socket
import struct
from typing import Optional


class DnsRespond:
    """Receives DNS response packets from the configured local endpoint."""

    def __init__(
        self,
        server_ip: str,
        local_ip: str,
        domain: str,
        source_port: int,
    ) -> None:
        self.server_ip = server_ip
        self.local_ip = local_ip
        self.domain = domain
        self.source_port = source_port
        self._last_source_ip: Optional[str] = None
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        self._socket.bind((local_ip, source_port))

    def fileno(self) -> int:
        """Expose the underlying file descriptor for polling."""
        return self._socket.fileno()

    def receive(self, timeout: float = 5.0) -> Optional[bytes]:
        """Wait for a single DNS response packet."""
        ready, _, _ = select.select([self._socket], [], [], timeout)
        if not ready:
            return None

        packet, _ = self._socket.recvfrom(65535)
        
        return packet

    def analyze_response(self, packet: bytes) -> str:
        """Analyze the received DNS response packet."""
        if len(packet) < 12:
            return "Invalid DNS response: too short."

        _, flags = struct.unpack("!HH", packet[:4])
        if (flags & 0x8000) == 0:
            return "Not a DNS response packet."

        offset = 12
        while offset < len(packet) and packet[offset] != 0:
            offset += 1 + packet[offset]
        offset += 1

        if offset + 4 > len(packet):
            return "Invalid question section."
        offset += 4

        if offset >= len(packet):
            return "Invalid answer section."

        if packet[offset] & 0xC0 == 0xC0:
            offset += 2
        else:
            while offset < len(packet) and packet[offset] != 0:
                offset += 1 + packet[offset]
            offset += 1

        if offset + 10 > len(packet):
            return "Invalid answer section."

        rr_type, rr_class, _, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10

        if rr_type != 1 or rr_class != 1 or rdlength != 4:
            return "No A record answer."

        if offset + 4 > len(packet):
            return "Answer too short."

        return socket.inet_ntoa(packet[offset : offset + 4])

    def receive_and_analyze(self, timeout: float = 5.0) -> str:
        """Receive a DNS response and analyze it."""
        packet = self.receive(timeout)
        if packet is None:
            return "No response received within timeout."
        return self.analyze_response(packet)

    def close(self) -> None:
        """Close the receiver socket."""
        self._socket.close()