# 🔍 DNS Packet Crafter

A low-level DNS query tool built in Python using raw sockets  crafts IPv4/UDP packets manually and analyzes DNS responses.

---

## 📁 Project Structure

```
├── packet_crafter.py   # Builds raw IPv4 + UDP packets with manual checksum
├── dns_sender.py       # Sends raw packets to a DNS server
├── dns_respond.py      # Listens for and analyzes DNS responses
└── testing.py          # Example usage
```

---

## ⚙️ How It Works

1. **PacketCrafter** builds a raw IPv4 packet containing a UDP DNS query
2. **DnsSender** sends the packet to the target DNS server via a raw socket
3. **DnsRespond** listens on the local port and parses the DNS response

---

## 🚀 Usage

```python
from packet_crafter import PacketCrafter
from dns_sender import DnsSender
from dns_respond import DnsRespond
import socket

ip = socket.gethostbyname(socket.gethostname())

packet = PacketCrafter(ip, "8.8.8.8")
raw_packet = packet.craft_packet(12345, 53, "example.com")

sender = DnsSender(raw_packet, "8.8.8.8")
receiver = DnsRespond("8.8.8.8", ip, "example.com", 12345)

sender.send()
result = receiver.receive_and_analyze()
print("Resolved IP:", result)
```

---

## ⚠️ Requirements

- Python 3.7+
- **Root / Administrator privileges** (raw sockets require elevated permissions)

```bash
sudo python testing.py
```

---

## 📌 Notes

- Tested on Linux
- Uses Google's public DNS (`8.8.8.8`) by default — you can change it
- Only handles **A records** (IPv4) currently


