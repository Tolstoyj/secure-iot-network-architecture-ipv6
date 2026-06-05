from scapy.all import wrpcap, IPv6, ICMPv6ND_NA, UDP
import os

class PacketCapture:
    """Simulates Wireshark packet capture to PCAP files."""
    def __init__(self, filename: str):
        self.filename = filename
        self.packets = []
        
        # Ensure dir exists
        os.makedirs(os.path.dirname(self.filename), exist_ok=True)
        
    def handle_packet(self, node, packet):
        """Callback to receive packets from a node/network."""
        # For simplicity, we just store it in memory then write at the end
        self.packets.append(packet)
        
    def save(self):
        """Write all captured packets to PCAP."""
        wrpcap(self.filename, self.packets)
        # print(f"Saved {len(self.packets)} packets to {self.filename}")
        
    def analyze_security(self) -> dict:
        """Programmatic analysis of the capture file for security metrics."""
        stats = {
            "total_packets": len(self.packets),
            "ipv6_packets": 0,
            "ipsec_esp_packets": 0,
            "udp_plaintext_packets": 0,
            "nd_na_packets": 0,
            "send_protected_na": 0
        }
        
        for pkt in self.packets:
            if pkt.haslayer(IPv6):
                stats["ipv6_packets"] += 1
                
                if pkt[IPv6].nh == 50: # ESP
                    stats["ipsec_esp_packets"] += 1
                    
                if pkt.haslayer(UDP):
                    stats["udp_plaintext_packets"] += 1
                    
                if pkt.haslayer(ICMPv6ND_NA):
                    stats["nd_na_packets"] += 1
                    from scapy.all import Raw
                    if pkt.haslayer(Raw):
                        # We use Raw payload to simulate SEND options in this prototype
                        stats["send_protected_na"] += 1
                        
        return stats
