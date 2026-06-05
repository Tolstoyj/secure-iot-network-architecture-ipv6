import time
import os
import sys
import json

# Ensure Python can find the simulation package
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from simulation.core.topology import create_default_topology
from simulation.core.ipv6_manager import IPv6Manager, process_nd_packet
from simulation.core.traffic import TrafficGenerator
from simulation.security.ipsec import SimulatedIPsec
from simulation.security.cga import CGA
from simulation.security.send import SEND
from simulation.attacks.mitm import MITMAttack
from simulation.monitoring.capture import PacketCapture
from simulation.monitoring.metrics import PerformanceMonitor
from simulation.analysis.report_generator import ReportGenerator

def run_simulation(is_secured: bool, duration: int = 5):
    print(f"\n{'='*50}")
    print(f"Running {'SECURED (IPsec+SEND)' if is_secured else 'BASELINE (Unsecured)'} Simulation")
    print(f"{'='*50}")
    
    # 1. Setup Topology (TC1)
    net, nodes = create_default_topology()
    sensor1 = nodes["sensor1"]
    gateway = nodes["gateway"]
    attacker = nodes["attacker"]
    
    # 2. Setup IPv6 (TC1)
    ipv6_mgr = IPv6Manager()
    sensor_ip = ipv6_mgr.configure_node(sensor1)
    gateway_ip = ipv6_mgr.configure_node(gateway)
    ipv6_mgr.configure_node(attacker) # Attacker needs IP too
    
    print(f"[*] Assigned IPs: Sensor={sensor_ip}, Gateway={gateway_ip}")
    
    # Start nodes
    for node in nodes.values():
        node.start()
        
    # Setup Monitoring
    pcap_filename = f"simulation/results/pcap/{'secured' if is_secured else 'baseline'}.pcap"
    capture = PacketCapture(pcap_filename)
    metrics = PerformanceMonitor()
    
    # Attach capture to network promiscuous mode (simulating a tap)
    monitor_node = nodes["sensor2"] # Repurpose sensor2 as a silent monitor for tap
    net.set_promiscuous(monitor_node, True)
    monitor_node.add_handler(capture.handle_packet)
    
    # Core ND and Security Handlers
    cga = None
    ipsec = None
    if is_secured:
        print("[*] Initializing IPsec and SEND (CGA)...")
        cga = CGA()
        ipsec = SimulatedIPsec()
        
        # Override IP for sensor to be CGA based
        sensor_ip = cga.generate_address()
        sensor1.ipv6_addresses = [sensor_ip]
        # print(f"[*] Sensor CGA IP: {sensor_ip}")
        
    def sensor_handler(node, pkt):
        process_nd_packet(node, pkt)
    def gateway_handler(node, pkt):
        process_nd_packet(node, pkt)
        
        # Metrics tracking
        from scapy.all import IPv6, Raw
        if pkt.haslayer(IPv6):
            if is_secured and pkt[IPv6].nh == 50:
                pkt = ipsec.decapsulate(pkt)
            
            if pkt and pkt.haslayer(Raw):
                try:
                    payload_dict = json.loads(pkt[Raw].load.decode('utf-8'))
                    packet_id = payload_dict.get('packet_id')
                    if packet_id:
                        metrics.mark_received(packet_id, len(bytes(pkt)))
                except:
                    pass
                
    sensor1.add_handler(sensor_handler)
    gateway.add_handler(gateway_handler)
    
    # Start MITM Attack (TC5, TC6, TC7, TC8)
    mitm = MITMAttack(attacker, sensor_ip, gateway_ip, cga_instance=cga)
    mitm.start()
    print("[*] MITM Attack started (ND Spoofing)")
    
    # Generate Traffic (TC2, TC3)
    print(f"[*] Generating traffic for {duration} seconds...")
    from simulation.core.traffic import send_sensor_data
    
    for i in range(duration * 2): # 2 packets per sec
        packet_id = f"pkt_{'sec' if is_secured else 'base'}_{i}"
        metrics.mark_sent(packet_id)
        
        # Since we use send_sensor_data directly, we need to mock IPsec injection if secured
        from scapy.all import Ether, IPv6, UDP, Raw
        from simulation.core.traffic import generate_sensor_payload
        
        payload_bytes = generate_sensor_payload()
        payload_dict = json.loads(payload_bytes.decode('utf-8'))
        payload_dict['packet_id'] = packet_id
        payload_bytes = json.dumps(payload_dict).encode('utf-8')
        
        dst_mac = sensor1.neighbor_cache.get(gateway_ip, "ff:ff:ff:ff:ff:ff")
        pkt = (Ether(src=sensor1.mac, dst=dst_mac) /
               IPv6(src=sensor_ip, dst=gateway_ip) /
               UDP(sport=1024, dport=5683) /
               Raw(load=payload_bytes))
        
        if is_secured:
            pkt = ipsec.encapsulate(pkt)
            
        sensor1.send_packet(pkt)
        time.sleep(0.5)
        
    print("[*] Stopping simulation...")
    mitm.stop()
    for node in nodes.values():
        node.stop()
        
    capture.save()
    final_metrics = metrics.finalize()
    sec_stats = capture.analyze_security()
    
    print(f"[-] Packets intercepted by attacker: {len(mitm.intercepted_data)}")
    print(f"[-] Encrypted packets seen by attacker: {mitm.intercepted_encrypted}")
    
    return final_metrics, sec_stats, len(mitm.intercepted_data)

if __name__ == "__main__":
    # Create output dirs
    os.makedirs("simulation/results/pcap", exist_ok=True)
    os.makedirs("simulation/results/charts", exist_ok=True)
    
    # Run Baseline
    base_metrics, base_sec, base_stolen = run_simulation(is_secured=False, duration=5)
    
    # Run Secured
    sec_metrics, sec_sec, sec_stolen = run_simulation(is_secured=True, duration=5)
    
    print("\n" + "="*50)
    print("TEST RESULTS SUMMARY")
    print("="*50)
    print("1. Baseline (Unsecured)")
    print(f"   - Latency (mean): {base_metrics['latency_mean_ms']:.2f} ms")
    print(f"   - Throughput:     {base_metrics['throughput_kbps']:.2f} kbps")
    print(f"   - Packets Stolen: {base_stolen}")
    
    print("\n2. Secured (IPsec + SEND)")
    print(f"   - Latency (mean): {sec_metrics['latency_mean_ms']:.2f} ms")
    print(f"   - Throughput:     {sec_metrics['throughput_kbps']:.2f} kbps")
    print(f"   - Packets Stolen: {sec_stolen}")
    
    print("\nGenerating final report... (TC9, TC10, FR12)")
    reporter = ReportGenerator()
    reporter.plot_latency_comparison(base_metrics, sec_metrics)
    reporter.plot_throughput_comparison(base_metrics, sec_metrics)
    report_path = reporter.generate_html_report(base_metrics, sec_metrics, sec_sec)
    
    print(f"\n[SUCCESS] Simulation complete! Report saved to {report_path}")
    
    # Export JSON results for the Web UI
    results_data = {
        "baseline": {
            "latency": base_metrics['latency_mean_ms'],
            "throughput": base_metrics['throughput_kbps'],
            "packets_stolen": base_stolen
        },
        "secured": {
            "latency": sec_metrics['latency_mean_ms'],
            "throughput": sec_metrics['throughput_kbps'],
            "packets_stolen": sec_stolen
        },
        "charts": {
            "latency": "latency_comparison.png",
            "throughput": "throughput_comparison.png"
        }
    }
    with open("simulation/results/results.json", "w") as f:
        json.dump(results_data, f)

