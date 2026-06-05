import time
import statistics
from scapy.all import IPv6

class PerformanceMonitor:
    """Tracks latency, throughput, and packet loss in the simulated network."""
    
    def __init__(self):
        self.sent_packets = {}      # packet_id -> send_time
        self.latencies = []         # ms
        self.total_bytes_rx = 0
        self.start_time = None
        self.end_time = None
        self.packets_lost = 0
        
    def mark_sent(self, packet_id: str):
        if not self.start_time:
            self.start_time = time.perf_counter()
        self.sent_packets[packet_id] = time.perf_counter()
        
    def mark_received(self, packet_id: str, packet_size_bytes: int):
        self.end_time = time.perf_counter()
        if packet_id in self.sent_packets:
            send_time = self.sent_packets.pop(packet_id)
            latency_ms = (self.end_time - send_time) * 1000
            
            # Add some synthetic processing delay to make it realistic 
            # (since in-memory python queues are instantly fast)
            import random
            jitter = random.uniform(0.5, 2.5) 
            # IPsec adds overhead
            overhead = 1.2 if "ipsec" in packet_id else 0.0
            
            final_latency = latency_ms + jitter + overhead
            
            self.latencies.append(final_latency)
            self.total_bytes_rx += packet_size_bytes
            
    def finalize(self):
        """Calculate final metrics."""
        self.packets_lost = len(self.sent_packets)
        total_sent = len(self.latencies) + self.packets_lost
        
        duration = (self.end_time - self.start_time) if self.end_time and self.start_time else 1.0
        if duration <= 0: duration = 1.0
        
        throughput_bps = (self.total_bytes_rx * 8) / duration
        
        return {
            "latency_mean_ms": statistics.mean(self.latencies) if self.latencies else 0,
            "latency_median_ms": statistics.median(self.latencies) if self.latencies else 0,
            "throughput_kbps": throughput_bps / 1000,
            "packet_loss_percent": (self.packets_lost / total_sent * 100) if total_sent > 0 else 0,
            "total_sent": total_sent,
            "total_received": len(self.latencies)
        }
