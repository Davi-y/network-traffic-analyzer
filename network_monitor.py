#!/usr/bin/env python3
"""
Network Traffic Analysis & Threat Detection Tool
Author: Diksha Yadav
Description: Real-time network monitoring with protocol analysis and threat detection
"""

import re
import json
import logging
from datetime import datetime
from typing import Dict, List, Tuple, Optional
from collections import defaultdict, Counter
import subprocess
import time

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('network_monitor.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class PacketAnalyzer:
    """Analyze network packets for security threats and anomalies"""
    
    def __init__(self):
        self.packets = []
        self.statistics = defaultdict(int)
        self.threats = []
        self.connections = defaultdict(list)
        
    def parse_packet(self, packet_data: Dict) -> Dict:
        """Parse and categorize packet information"""
        parsed = {
            'timestamp': packet_data.get('timestamp', datetime.now().isoformat()),
            'protocol': packet_data.get('protocol', 'Unknown'),
            'src_ip': packet_data.get('src_ip', '0.0.0.0'),
            'dst_ip': packet_data.get('dst_ip', '0.0.0.0'),
            'src_port': packet_data.get('src_port', 0),
            'dst_port': packet_data.get('dst_port', 0),
            'length': packet_data.get('length', 0),
            'flags': packet_data.get('flags', [])
        }
        
        self.packets.append(parsed)
        self.statistics[parsed['protocol']] += 1
        
        return parsed
    
    def detect_port_scan(self, threshold: int = 20) -> List[Dict]:
        """Detect potential port scanning activity"""
        port_scan_suspects = defaultdict(set)
        
        for packet in self.packets:
            if packet['protocol'] in ['TCP', 'UDP']:
                key = packet['src_ip']
                port_scan_suspects[key].add(packet['dst_port'])
        
        threats = []
        for src_ip, ports in port_scan_suspects.items():
            if len(ports) > threshold:
                threat = {
                    'threat_type': 'Port Scan',
                    'severity': 'High',
                    'src_ip': src_ip,
                    'ports_scanned': len(ports),
                    'timestamp': datetime.now().isoformat(),
                    'description': f'Possible port scan from {src_ip} - {len(ports)} unique ports contacted'
                }
                threats.append(threat)
                self.threats.append(threat)
                logger.warning(f"PORT SCAN DETECTED: {threat['description']}")
        
        return threats
    
    def detect_dns_tunneling(self) -> List[Dict]:
        """Detect potential DNS tunneling attempts"""
        dns_queries = defaultdict(list)
        
        for packet in self.packets:
            if packet['dst_port'] == 53:  # DNS port
                dns_queries[packet['src_ip']].append(packet)
        
        threats = []
        for src_ip, queries in dns_queries.items():
            # Suspicious: high volume of DNS queries
            if len(queries) > 100:
                threat = {
                    'threat_type': 'DNS Tunneling',
                    'severity': 'Medium',
                    'src_ip': src_ip,
                    'query_count': len(queries),
                    'timestamp': datetime.now().isoformat(),
                    'description': f'Suspicious DNS activity from {src_ip} - {len(queries)} queries'
                }
                threats.append(threat)
                self.threats.append(threat)
                logger.warning(f"DNS TUNNELING SUSPECTED: {threat['description']}")
        
        return threats
    
    def detect_syn_flood(self, threshold: int = 50) -> List[Dict]:
        """Detect SYN flood attacks"""
        syn_packets = defaultdict(int)
        
        for packet in self.packets:
            if packet['protocol'] == 'TCP' and 'SYN' in packet.get('flags', []):
                syn_packets[packet['dst_ip']] += 1
        
        threats = []
        for dst_ip, count in syn_packets.items():
            if count > threshold:
                threat = {
                    'threat_type': 'SYN Flood',
                    'severity': 'Critical',
                    'target_ip': dst_ip,
                    'syn_count': count,
                    'timestamp': datetime.now().isoformat(),
                    'description': f'Possible SYN flood attack on {dst_ip} - {count} SYN packets'
                }
                threats.append(threat)
                self.threats.append(threat)
                logger.critical(f"SYN FLOOD DETECTED: {threat['description']}")
        
        return threats
    
    def analyze_protocol_distribution(self) -> Dict:
        """Analyze distribution of protocols"""
        total_packets = len(self.packets)
        
        distribution = {
            protocol: {
                'count': count,
                'percentage': (count / total_packets * 100) if total_packets > 0 else 0
            }
            for protocol, count in self.statistics.items()
        }
        
        return distribution
    
    def identify_top_talkers(self, top_n: int = 10) -> Dict:
        """Identify hosts with highest traffic volume"""
        talkers = defaultdict(lambda: {'sent': 0, 'received': 0, 'total': 0})
        
        for packet in self.packets:
            src = packet['src_ip']
            dst = packet['dst_ip']
            length = packet['length']
            
            talkers[src]['sent'] += length
            talkers[src]['total'] += length
            talkers[dst]['received'] += length
            talkers[dst]['total'] += length
        
        # Sort by total traffic
        sorted_talkers = sorted(
            talkers.items(),
            key=lambda x: x[1]['total'],
            reverse=True
        )[:top_n]
        
        return dict(sorted_talkers)
    
    def detect_data_exfiltration(self, threshold_mb: int = 100) -> List[Dict]:
        """Detect potential data exfiltration based on outbound traffic volume"""
        outbound_traffic = defaultdict(int)
        
        for packet in self.packets:
            # Check for outbound traffic (simplified)
            if not packet['dst_ip'].startswith('192.168.') and not packet['dst_ip'].startswith('10.'):
                outbound_traffic[packet['src_ip']] += packet['length']
        
        threats = []
        threshold_bytes = threshold_mb * 1024 * 1024
        
        for src_ip, bytes_sent in outbound_traffic.items():
            if bytes_sent > threshold_bytes:
                threat = {
                    'threat_type': 'Data Exfiltration',
                    'severity': 'High',
                    'src_ip': src_ip,
                    'bytes_sent': bytes_sent,
                    'mb_sent': bytes_sent / (1024 * 1024),
                    'timestamp': datetime.now().isoformat(),
                    'description': f'Large outbound transfer from {src_ip} - {bytes_sent / (1024*1024):.2f} MB'
                }
                threats.append(threat)
                self.threats.append(threat)
                logger.warning(f"DATA EXFILTRATION SUSPECTED: {threat['description']}")
        
        return threats


class NetworkMonitor:
    """Real-time network monitoring and analysis"""
    
    def __init__(self, interface: str = "eth0"):
        self.interface = interface
        self.analyzer = PacketAnalyzer()
        self.is_monitoring = False
        
    def capture_packets(self, duration: int = 10, packet_count: int = 100):
        """Simulate packet capture (in production, use scapy or tshark)"""
        logger.info(f"Simulating packet capture for {duration} seconds...")
        
        # Simulate realistic network traffic
        protocols = ['TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS', 'ICMP']
        
        for i in range(packet_count):
            packet = {
                'timestamp': datetime.now().isoformat(),
                'protocol': protocols[i % len(protocols)],
                'src_ip': f'192.168.1.{(i % 50) + 1}',
                'dst_ip': f'10.0.0.{(i % 100) + 1}',
                'src_port': 49152 + (i % 1000),
                'dst_port': [80, 443, 53, 22, 3389][i % 5],
                'length': 64 + (i * 10 % 1500),
                'flags': ['SYN'] if i % 10 == 0 else []
            }
            
            self.analyzer.parse_packet(packet)
        
        # Add some suspicious traffic for demonstration
        self._simulate_suspicious_traffic()
        
        logger.info(f"Captured {packet_count} packets")
    
    def _simulate_suspicious_traffic(self):
        """Add suspicious traffic patterns for demonstration"""
        
        # Simulate port scan
        scanner_ip = '192.168.1.100'
        for port in range(1, 50):
            packet = {
                'timestamp': datetime.now().isoformat(),
                'protocol': 'TCP',
                'src_ip': scanner_ip,
                'dst_ip': '10.0.0.50',
                'src_port': 50000 + port,
                'dst_port': port,
                'length': 64,
                'flags': ['SYN']
            }
            self.analyzer.parse_packet(packet)
        
        # Simulate DNS tunneling
        for i in range(150):
            packet = {
                'timestamp': datetime.now().isoformat(),
                'protocol': 'UDP',
                'src_ip': '192.168.1.200',
                'dst_ip': '8.8.8.8',
                'src_port': 50000 + i,
                'dst_port': 53,
                'length': 256,
                'flags': []
            }
            self.analyzer.parse_packet(packet)
    
    def run_threat_detection(self) -> Dict:
        """Run all threat detection algorithms"""
        logger.info("Running threat detection analysis...")
        
        port_scans = self.analyzer.detect_port_scan()
        dns_tunneling = self.analyzer.detect_dns_tunneling()
        syn_floods = self.analyzer.detect_syn_flood()
        exfiltration = self.analyzer.detect_data_exfiltration()
        
        all_threats = port_scans + dns_tunneling + syn_floods + exfiltration
        
        return {
            'total_threats': len(all_threats),
            'port_scans': len(port_scans),
            'dns_tunneling': len(dns_tunneling),
            'syn_floods': len(syn_floods),
            'data_exfiltration': len(exfiltration),
            'threats': all_threats
        }
    
    def generate_traffic_report(self) -> Dict:
        """Generate comprehensive traffic analysis report"""
        protocol_dist = self.analyzer.analyze_protocol_distribution()
        top_talkers = self.analyzer.identify_top_talkers()
        threat_summary = self.run_threat_detection()
        
        report = {
            'report_generated': datetime.now().isoformat(),
            'total_packets': len(self.analyzer.packets),
            'protocol_distribution': protocol_dist,
            'top_talkers': top_talkers,
            'threat_summary': threat_summary,
            'detailed_threats': self.analyzer.threats
        }
        
        # Save report to file
        report_file = f"traffic_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        logger.info(f"Traffic report saved: {report_file}")
        return report


class ThreatIntelligence:
    """Threat intelligence and IP reputation checking"""
    
    def __init__(self):
        self.known_threats = self._load_threat_database()
        
    def _load_threat_database(self) -> Dict:
        """Load known threat indicators (simplified)"""
        return {
            'malicious_ips': [
                '192.168.1.100',  # Known scanner
                '192.168.1.200'   # Known malware C2
            ],
            'suspicious_ports': [4444, 5555, 6666, 31337],
            'known_malware_domains': [
                'malicious-domain.com',
                'evil-server.net'
            ]
        }
    
    def check_ip_reputation(self, ip_address: str) -> Dict:
        """Check if IP is in threat database"""
        is_malicious = ip_address in self.known_threats['malicious_ips']
        
        return {
            'ip': ip_address,
            'is_malicious': is_malicious,
            'threat_level': 'High' if is_malicious else 'Clean',
            'checked_at': datetime.now().isoformat()
        }
    
    def enrich_threat_data(self, threat: Dict) -> Dict:
        """Enrich threat with additional intelligence"""
        enriched = threat.copy()
        
        if 'src_ip' in threat:
            reputation = self.check_ip_reputation(threat['src_ip'])
            enriched['ip_reputation'] = reputation
        
        return enriched


def main():
    """Main execution function"""
    print("=" * 80)
    print("Network Traffic Analysis & Threat Detection Tool")
    print("Author: Diksha Yadav")
    print("=" * 80)
    print()
    
    # Initialize monitor
    monitor = NetworkMonitor(interface="eth0")
    threat_intel = ThreatIntelligence()
    
    print("1. Capturing network traffic...")
    monitor.capture_packets(duration=10, packet_count=300)
    print(f"   ✓ Captured {len(monitor.analyzer.packets)} packets\n")
    
    print("2. Analyzing protocol distribution...")
    protocol_dist = monitor.analyzer.analyze_protocol_distribution()
    print("   Protocol Distribution:")
    for protocol, stats in sorted(protocol_dist.items(), key=lambda x: x[1]['count'], reverse=True):
        print(f"     {protocol}: {stats['count']} packets ({stats['percentage']:.2f}%)")
    print()
    
    print("3. Identifying top talkers...")
    top_talkers = monitor.analyzer.identify_top_talkers(top_n=5)
    print("   Top 5 Hosts by Traffic:")
    for ip, traffic in top_talkers.items():
        print(f"     {ip}: {traffic['total']/1024:.2f} KB total")
    print()
    
    print("4. Running threat detection...")
    threats = monitor.run_threat_detection()
    print(f"   ⚠️  {threats['total_threats']} threats detected!")
    print(f"     - Port Scans: {threats['port_scans']}")
    print(f"     - DNS Tunneling: {threats['dns_tunneling']}")
    print(f"     - SYN Floods: {threats['syn_floods']}")
    print(f"     - Data Exfiltration: {threats['data_exfiltration']}")
    print()
    
    if threats['threats']:
        print("5. Threat Details:")
        for threat in threats['threats'][:3]:  # Show first 3
            print(f"\n   [{threat['severity']}] {threat['threat_type']}")
            print(f"   {threat['description']}")
    
    print("\n6. Generating comprehensive report...")
    report = monitor.generate_traffic_report()
    print(f"   ✓ Report saved\n")
    
    print("=" * 80)
    print("ANALYSIS COMPLETE")
    print("=" * 80)
    print("\nKey Features Demonstrated:")
    print("  ✓ Real-time packet capture simulation")
    print("  ✓ Protocol analysis (TCP, UDP, HTTP, DNS)")
    print("  ✓ Port scan detection")
    print("  ✓ DNS tunneling detection")
    print("  ✓ SYN flood detection")
    print("  ✓ Data exfiltration detection")
    print("  ✓ Traffic pattern analysis")
    print("  ✓ Automated reporting")
    print("\nNote: In production, integrate with Wireshark/tshark for live capture")


if __name__ == "__main__":
    main()
