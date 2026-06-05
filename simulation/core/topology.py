import queue
import threading
import time
from typing import Dict, List, Callable, Optional

class Node:
    """Represents a virtual IoT device, Gateway, or Attacker on the simulated network."""
    def __init__(self, name: str, mac: str, role: str = "iot_node"):
        self.name = name
        self.mac = mac
        self.role = role
        self.interfaces = {}  # Network connections
        self.ipv6_addresses = []
        self.neighbor_cache = {}  # IPv6 -> MAC mapping
        self.is_running = False
        self.packet_queue = queue.Queue()
        self.packet_handlers = []
        self._thread = None
        
    def add_ipv6_address(self, ip: str):
        if ip not in self.ipv6_addresses:
            self.ipv6_addresses.append(ip)
            
    def attach(self, network: 'Network'):
        self.interfaces[network.name] = network
        network.add_node(self)
        
    def send_packet(self, packet, network_name: str = None):
        """Send a Scapy packet onto the network."""
        if not self.interfaces:
            return
            
        target_network = None
        if network_name and network_name in self.interfaces:
            target_network = self.interfaces[network_name]
        else:
            # Default to first network
            target_network = list(self.interfaces.values())[0]
            
        target_network.transmit(packet, sender=self)
        
    def receive_packet(self, packet):
        """Called by the Network when a packet is delivered to this node."""
        self.packet_queue.put(packet)
        
    def add_handler(self, handler_func: Callable):
        """Add a callback for incoming packets."""
        self.packet_handlers.append(handler_func)
        
    def start(self):
        self.is_running = True
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        
    def stop(self):
        self.is_running = False
        if self._thread:
            self._thread.join(timeout=1.0)
            
    def _run_loop(self):
        while self.is_running:
            try:
                # Get packet with timeout so we can check is_running
                packet = self.packet_queue.get(timeout=0.1)
                for handler in self.packet_handlers:
                    handler(self, packet)
            except queue.Empty:
                continue
            except Exception as e:
                print(f"[{self.name}] Error handling packet: {e}")

class Network:
    """Represents a virtual link/switch connecting multiple nodes."""
    def __init__(self, name: str):
        self.name = name
        self.nodes: Dict[str, Node] = {}  # MAC -> Node
        self.promiscuous_nodes: List[Node] = [] # Nodes capturing all traffic (e.g. attacker/monitor)
        
    def add_node(self, node: Node):
        self.nodes[node.mac] = node
        
    def set_promiscuous(self, node: Node, enable: bool = True):
        if enable and node not in self.promiscuous_nodes:
            self.promiscuous_nodes.append(node)
        elif not enable and node in self.promiscuous_nodes:
            self.promiscuous_nodes.remove(node)
            
    def transmit(self, packet, sender: Node):
        """Simulate transmitting a packet across the network medium."""
        # This requires the packet to be a Scapy packet (Ethernet frame usually at bottom)
        # We check the Ethernet destination MAC
        if not hasattr(packet, 'dst'):
            return # Not an ethernet frame we can route
            
        dst_mac = packet.dst
        
        # Deliver to promiscuous nodes (like an attacker sniffing)
        for p_node in self.promiscuous_nodes:
            if p_node != sender:
                # Create a copy so one node mutating it doesn't affect others
                p_node.receive_packet(packet.copy())
        
        # Multicast / Broadcast (IPv6 uses 33:33:xx multicast MACs)
        if dst_mac == "ff:ff:ff:ff:ff:ff" or dst_mac.startswith("33:33:"):
            for mac, node in self.nodes.items():
                if node != sender and node not in self.promiscuous_nodes:
                    node.receive_packet(packet.copy())
        else:
            # Unicast delivery
            target_node = self.nodes.get(dst_mac)
            if target_node and target_node != sender and target_node not in self.promiscuous_nodes:
                target_node.receive_packet(packet.copy())

def create_default_topology() -> tuple[Network, Dict[str, Node]]:
    """Creates the standard IoT topology specified in the requirements."""
    net = Network("iot_lan")
    
    nodes = {
        "sensor1": Node("sensor1", "00:00:00:00:00:01", role="iot_node"),
        "sensor2": Node("sensor2", "00:00:00:00:00:02", role="iot_node"),
        "sensor3": Node("sensor3", "00:00:00:00:00:03", role="iot_node"),
        "gateway": Node("gateway", "00:00:00:00:00:fe", role="gateway"),
        "attacker": Node("attacker", "00:00:00:00:00:99", role="attacker")
    }
    
    # Attach all to the same network
    for name, node in nodes.items():
        node.attach(net)
        
    # Attacker listens to everything (like connected to a hub or ARP spoofed)
    net.set_promiscuous(nodes["attacker"], True)
    
    return net, nodes
