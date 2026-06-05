import matplotlib.pyplot as plt
import os
import json

class ReportGenerator:
    """Generates comparison charts and final reports from test metrics."""
    
    def __init__(self, results_dir: str = "simulation/results"):
        self.results_dir = results_dir
        self.charts_dir = os.path.join(results_dir, "charts")
        os.makedirs(self.charts_dir, exist_ok=True)
        
    def plot_latency_comparison(self, baseline_metrics: dict, secured_metrics: dict, filename: str = "latency_comparison.png"):
        """Plot a bar chart comparing latency."""
        labels = ['Mean Latency (ms)', 'Median Latency (ms)']
        baseline_vals = [baseline_metrics['latency_mean_ms'], baseline_metrics['latency_median_ms']]
        secured_vals = [secured_metrics['latency_mean_ms'], secured_metrics['latency_median_ms']]
        
        x = range(len(labels))
        width = 0.35
        
        fig, ax = plt.subplots(figsize=(8, 6))
        rects1 = ax.bar([i - width/2 for i in x], baseline_vals, width, label='Baseline (Unsecured)')
        rects2 = ax.bar([i + width/2 for i in x], secured_vals, width, label='Secured (IPsec+SEND)')
        
        ax.set_ylabel('Latency (ms)')
        ax.set_title('Impact of Security Architecture on Network Latency')
        ax.set_xticks(list(x))
        ax.set_xticklabels(labels)
        ax.legend()
        
        # Add labels on top
        for rects in [rects1, rects2]:
            for rect in rects:
                height = rect.get_height()
                ax.annotate(f'{height:.2f}',
                            xy=(rect.get_x() + rect.get_width() / 2, height),
                            xytext=(0, 3),  # 3 points vertical offset
                            textcoords="offset points",
                            ha='center', va='bottom')
                            
        fig.tight_layout()
        filepath = os.path.join(self.charts_dir, filename)
        plt.savefig(filepath)
        plt.close()
        return filepath
        
    def plot_throughput_comparison(self, baseline_metrics: dict, secured_metrics: dict, filename: str = "throughput_comparison.png"):
        """Plot a bar chart comparing throughput."""
        labels = ['Throughput (kbps)']
        baseline_vals = [baseline_metrics['throughput_kbps']]
        secured_vals = [secured_metrics['throughput_kbps']]
        
        x = range(len(labels))
        width = 0.2
        
        fig, ax = plt.subplots(figsize=(6, 6))
        rects1 = ax.bar([i - width/2 for i in x], baseline_vals, width, label='Baseline (Unsecured)')
        rects2 = ax.bar([i + width/2 for i in x], secured_vals, width, label='Secured (IPsec+SEND)')
        
        ax.set_ylabel('Throughput (kbps)')
        ax.set_title('Impact of Security Architecture on Throughput')
        ax.set_xticks(list(x))
        ax.set_xticklabels(labels)
        ax.legend()
        
        # Add labels
        for rects in [rects1, rects2]:
            for rect in rects:
                height = rect.get_height()
                ax.annotate(f'{height:.2f}',
                            xy=(rect.get_x() + rect.get_width() / 2, height),
                            xytext=(0, 3),
                            textcoords="offset points",
                            ha='center', va='bottom')
                            
        fig.tight_layout()
        filepath = os.path.join(self.charts_dir, filename)
        plt.savefig(filepath)
        plt.close()
        return filepath
        
    def generate_html_report(self, baseline_metrics: dict, secured_metrics: dict, security_stats: dict, filename: str = "final_report.html"):
        """Generate a simple HTML summary report."""
        
        html = f"""
        <html>
        <head>
            <title>Secure IoT Architecture Test Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 40px; }}
                table {{ border-collapse: collapse; width: 80%; margin-bottom: 30px; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                th {{ background-color: #f2f2f2; }}
                img {{ max-width: 600px; margin-bottom: 20px; }}
            </style>
        </head>
        <body>
            <h1>Secure IoT Architecture Validation Report</h1>
            
            <h2>1. Performance Comparison (FR10, FR11)</h2>
            <table>
                <tr>
                    <th>Metric</th>
                    <th>Baseline (Unsecured)</th>
                    <th>Secured (IPsec + SEND)</th>
                    <th>Overhead</th>
                </tr>
                <tr>
                    <td>Mean Latency (ms)</td>
                    <td>{baseline_metrics['latency_mean_ms']:.2f}</td>
                    <td>{secured_metrics['latency_mean_ms']:.2f}</td>
                    <td>{secured_metrics['latency_mean_ms'] - baseline_metrics['latency_mean_ms']:.2f} ms</td>
                </tr>
                <tr>
                    <td>Throughput (kbps)</td>
                    <td>{baseline_metrics['throughput_kbps']:.2f}</td>
                    <td>{secured_metrics['throughput_kbps']:.2f}</td>
                    <td>{((baseline_metrics['throughput_kbps'] - secured_metrics['throughput_kbps']) / baseline_metrics['throughput_kbps'] * 100) if baseline_metrics['throughput_kbps'] else 0:.1f}% reduction</td>
                </tr>
                <tr>
                    <td>Packet Loss (%)</td>
                    <td>{baseline_metrics['packet_loss_percent']:.1f}%</td>
                    <td>{secured_metrics['packet_loss_percent']:.1f}%</td>
                    <td>N/A</td>
                </tr>
            </table>
            
            <img src="charts/latency_comparison.png" alt="Latency Comparison">
            <br>
            <img src="charts/throughput_comparison.png" alt="Throughput Comparison">
            
            <h2>2. Security Validation (FR8, FR9)</h2>
            <p>Analysis of captured traffic during the secured run:</p>
            <ul>
                <li>Total Packets Captured: {security_stats.get('total_packets', 0)}</li>
                <li>IPv6 Packets: {security_stats.get('ipv6_packets', 0)}</li>
                <li>IPsec ESP Packets: {security_stats.get('ipsec_esp_packets', 0)} (Validates TC3)</li>
                <li>Plaintext UDP Packets: {security_stats.get('udp_plaintext_packets', 0)}</li>
                <li>SEND Protected ND Packets: {security_stats.get('send_protected_na', 0)} (Validates TC4)</li>
            </ul>
        </body>
        </html>
        """
        
        filepath = os.path.join(self.results_dir, filename)
        with open(filepath, 'w') as f:
            f.write(html)
        return filepath
