import socket


class DnsSender:
    def __init__(self, packet, server_ip) -> None:
        self.packet = packet
        self.server = server_ip
        self.s = None

    def send(self):
        if self.s is None:
            self.s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
            self.s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        self.s.sendto(self.packet, (self.server, 53))

    def close(self):
        if self.s is not None:
            self.s.close()
            self.s = None
