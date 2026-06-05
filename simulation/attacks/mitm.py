from simulation.core.topology import Node
from scapy.all import IPv6, UDP, Raw
from simulation.attacks.nd_spoofing import NDSpoofer

class MITMAttack:
    """
    Simulates a Man-in-the-Middle (MITM) attack.
    Uses ND spoofing to intercept traffic between a sensor and the gateway.
    """
    def __init__(self, attacker_node: Node, target_sensor_ip: str, gateway_ip: str, cga_instance = None):
        self.attacker_node = attacker_node
        self.target_sensor_ip = target_sensor_ip
        self.gateway_ip = gateway_ip
        
        # Spoof the gateway to the sensor
        self.spoofer_to_sensor = NDSpoofer(attacker_node, gateway_ip, cga_instance=cga_instance)
        # Spoof the sensor to the gateway
        self.spoofer_to_gateway = NDSpoofer(attacker_node, target_sensor_ip, cga_instance=cga_instance)
        
        self.intercepted_data = []
        self.intercepted_encrypted = 0
        
        # Register a handler on the attacker node to process intercepted packets
        self.attacker_node.add_handler(self._intercept_handler)
        
    def start(self):
        self.spoofer_to_sensor.start()
        self.spoofer_to_gateway.start()
        
    def stop(self):
        self.spoofer_to_sensor.stop()
        self.spoofer_to_gateway.stop()
        
    def _intercept_handler(self, node: Node, packet):
        if not packet.haslayer(IPv6):
            return
            
        src = packet[IPv6].src
        dst = packet[IPv6].dst
        
        # Check if we intercepted traffic between sensor and gateway
        if (src == self.target_sensor_ip and dst == self.gateway_ip) or \
           (src == self.gateway_ip and dst == self.target_sensor_ip):
            
            # Is it IPsec ESP?
            if packet[IPv6].nh == 50:
                self.intercepted_encrypted += 1
                # Attacker cannot read this
            elif packet.haslayer(UDP) and packet.haslayer(Raw):
                # Unencrypted plaintext!
                try:
                    payload = packet[Raw].load.decode('utf-8')
                    self.intercepted_data.append(payload)
                except Exception:
                    pass
                    
            # In a full MITM, we would forward the packet to the real destination here
            # But for simulation validation, we just need to prove we received it.
