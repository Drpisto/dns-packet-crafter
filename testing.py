from dns_sender import DnsSender
from dns_respond import DnsRespond
from packet_crafter import PacketCrafter
import socket
ip = socket.gethostbyname(socket.gethostname())
print(ip)

packet = PacketCrafter(ip, "8.8.8.8")
the_packet = packet.craft_packet(12345, 53, "example.com")
sender = DnsSender(the_packet, "8.8.8.8")
resver = DnsRespond("8.8.8.8", ip, "example.com", 12345)
sender.send()
the_result = resver.receive_and_analyze()
print("Analysis:", the_result)


