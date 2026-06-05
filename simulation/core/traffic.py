import time
import json
import random
import threading
from scapy.all import Ether, IPv6, UDP, Raw
from simulation.core.topology import Node

def generate_sensor_payload() -> bytes:
    """Generate mock IoT sensor data as JSON bytes."""
    data = {
        "temp_c": round(random.uniform(15.0, 30.0), 1),
        "humidity": round(random.uniform(30.0, 60.0), 1),
        "status": "ok"
    }
    return json.dumps(data).encode('utf-8')

def send_sensor_data(src_node: Node, dst_ip: str, dst_mac: str = None, count: int = 1, interval: float = 1.0):
    """
    Simulate an IoT node sending UDP sensor data to a destination.
    Uses Scapy to craft the packet and injects it into the node's network.
    """
    if not dst_mac:
        # Try to resolve from neighbor cache
        dst_mac = src_node.neighbor_cache.get(dst_ip, "ff:ff:ff:ff:ff:ff") # Default to broadcast if unknown
        
    src_ip = src_node.ipv6_addresses[1] if len(src_node.ipv6_addresses) > 1 else src_node.ipv6_addresses[0]
    
    for i in range(count):
        payload = generate_sensor_payload()
        
        # Craft IPv6 UDP packet
        pkt = (Ether(src=src_node.mac, dst=dst_mac) /
               IPv6(src=src_ip, dst=dst_ip) /
               UDP(sport=1024, dport=5683) / # CoAP port commonly used in IoT
               Raw(load=payload))
               
        src_node.send_packet(pkt)
        if count > 1 and i < count - 1:
            time.sleep(interval)

class TrafficGenerator:
    """Runs a background thread to generate continuous IoT traffic."""
    def __init__(self, src_node: Node, dst_ip: str, interval: float = 1.0):
        self.src_node = src_node
        self.dst_ip = dst_ip
        self.interval = interval
        self.is_running = False
        self._thread = None
        
    def start(self):
        self.is_running = True
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        
    def stop(self):
        self.is_running = False
        if self._thread:
            self._thread.join(timeout=2.0)
            
    def _run_loop(self):
        while self.is_running:
            send_sensor_data(self.src_node, self.dst_ip, count=1)
            time.sleep(self.interval)
