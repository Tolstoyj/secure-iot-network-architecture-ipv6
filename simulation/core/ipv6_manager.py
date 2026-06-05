import random
from typing import Dict, Optional
from simulation.core.topology import Node

class IPv6Manager:
    """Manages IPv6 addressing and neighbor tables for nodes."""
    
    def __init__(self):
        # Global registry of IP to MAC just for the simulation verification
        # Actual nodes will use their own neighbor caches
        self.global_registry = {} 
        
    @staticmethod
    def generate_ula_prefix() -> str:
        """Generate a random ULA prefix (fd00::/8)"""
        # We'll just use a fixed one for the simulation to make testing easier
        return "fd00:1234:5678:9abc"
        
    @staticmethod
    def mac_to_eui64(mac: str) -> str:
        """Convert a MAC address to an IPv6 EUI-64 interface identifier."""
        parts = mac.split(":")
        # Invert the 7th bit of the first byte
        parts[0] = f"{int(parts[0], 16) ^ 0x02:02x}"
        # Insert fffe in the middle
        eui64_parts = parts[:3] + ["ff", "fe"] + parts[3:]
        # Group into 16-bit blocks
        blocks = []
        for i in range(0, 8, 2):
            blocks.append(f"{eui64_parts[i]}{eui64_parts[i+1]}")
        return ":".join(blocks)
        
    @staticmethod
    def generate_link_local(mac: str) -> str:
        """Generate an fe80:: link-local address from a MAC address."""
        eui64 = IPv6Manager.mac_to_eui64(mac)
        return f"fe80::{eui64}"
        
    @staticmethod
    def generate_ula(mac: str, prefix: str = "fd00") -> str:
        """Generate a ULA address using SLAAC-style EUI-64."""
        eui64 = IPv6Manager.mac_to_eui64(mac)
        return f"{prefix}::{eui64}"
        
    def configure_node(self, node: Node, prefix: str = "fd00"):
        """Assign standard IPv6 addresses to a node."""
        ll_addr = self.generate_link_local(node.mac)
        ula_addr = self.generate_ula(node.mac, prefix)
        
        # For simplicity in testing, let's also give them a simple manual IP based on the last byte of MAC
        last_byte = int(node.mac.split(":")[-1], 16)
        manual_addr = f"{prefix}::{last_byte:x}"
        
        node.add_ipv6_address(ll_addr)
        node.add_ipv6_address(manual_addr) # Use manual for easier routing in sim
        
        self.global_registry[ll_addr] = node.mac
        self.global_registry[manual_addr] = node.mac
        
        return manual_addr

def process_nd_packet(node: Node, packet):
    """
    Handler for IPv6 Neighbor Discovery packets (Scapy).
    Will update the node's neighbor cache.
    """
    from scapy.all import ICMPv6ND_NS, ICMPv6ND_NA, IPv6, Ether
    
    if not packet.haslayer(IPv6):
        return
        
    # Process Neighbor Advertisement
    if packet.haslayer(ICMPv6ND_NA):
        src_ip = packet[IPv6].src
        # ICMPv6NDOptDstLLAddr contains the MAC
        if packet.haslayer("ICMPv6 ND Opt Destination Link-Local Address"):
            mac = packet["ICMPv6 ND Opt Destination Link-Local Address"].lladdr
            node.neighbor_cache[src_ip] = mac
            # print(f"[{node.name}] ND Cache updated: {src_ip} -> {mac}")
            
    # Note: A real node would also process NS (Neighbor Solicitation) 
    # and send back an NA. We can implement that in the security/attacks modules.
