#!/usr/bin/env python3
"""
Network Traffic Dashboard
Author: Diksha Yadav
Description: Interactive dashboard for visualizing network traffic and security threats
"""

import json
from datetime import datetime
from typing import Dict, List


class DashboardGenerator:
    """Generate HTML dashboard for network traffic visualization"""
    
    def __init__(self, report_data: Dict):
        self.report = report_data
        
    def generate_html_dashboard(self, output_file: str = "network_dashboard.html"):
        """Generate interactive HTML dashboard"""
        
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Network Traffic Analysis Dashboard</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
        }}
        
        .container {{
            max-width: 1400px;
            margin: 0 auto;
        }}
        
        .header {{
            background: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 20px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        
        .header h1 {{
            color: #333;
            margin-bottom: 10px;
        }}
        
        .header p {{
            color: #666;
        }}
        
        .metrics-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 20px;
        }}
        
        .metric-card {{
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            transition: transform 0.3s;
        }}
        
        .metric-card:hover {{
            transform: translateY(-5px);
        }}
        
        .metric-value {{
            font-size: 36px;
            font-weight: bold;
            color: #667eea;
            margin: 10px 0;
        }}
        
        .metric-label {{
            color: #666;
            font-size: 14px;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        
        .threat-card {{
            background: white;
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 15px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            border-left: 4px solid #667eea;
        }}
        
        .threat-critical {{
            border-left-color: #dc3545;
        }}
        
        .threat-high {{
            border-left-color: #ff6b6b;
        }}
        
        .threat-medium {{
            border-left-color: #ffa502;
        }}
        
        .threat-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }}
        
        .threat-type {{
            font-weight: bold;
            font-size: 18px;
            color: #333;
        }}
        
        .severity-badge {{
            padding: 5px 15px;
            border-radius: 20px;
            color: white;
            font-size: 12px;
            font-weight: bold;
        }}
        
        .severity-critical {{
            background: #dc3545;
        }}
        
        .severity-high {{
            background: #ff6b6b;
        }}
        
        .severity-medium {{
            background: #ffa502;
        }}
        
        .protocol-chart {{
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            margin-bottom: 20px;
        }}
        
        .protocol-bar {{
            margin: 15px 0;
        }}
        
        .protocol-name {{
            font-weight: bold;
            margin-bottom: 5px;
            color: #333;
        }}
        
        .bar-container {{
            background: #e9ecef;
            height: 30px;
            border-radius: 5px;
            overflow: hidden;
            position: relative;
        }}
        
        .bar-fill {{
            background: linear-gradient(90deg, #667eea, #764ba2);
            height: 100%;
            display: flex;
            align-items: center;
            justify-content: flex-end;
            padding-right: 10px;
            color: white;
            font-weight: bold;
            font-size: 14px;
            transition: width 0.5s ease;
        }}
        
        .talkers-section {{
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        
        .talker-item {{
            padding: 15px;
            border-bottom: 1px solid #e9ecef;
            display: flex;
            justify-content: space-between;
        }}
        
        .talker-ip {{
            font-family: 'Courier New', monospace;
            font-weight: bold;
            color: #667eea;
        }}
        
        .talker-traffic {{
            color: #666;
        }}
        
        h2 {{
            color: #333;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid #667eea;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Network Traffic Analysis Dashboard</h1>
            <p>Report Generated: {self.report.get('report_generated', 'N/A')}</p>
            <p>Author: Diksha Yadav | Network Security Analyst</p>
        </div>
        
        <div class="metrics-grid">
            <div class="metric-card">
                <div class="metric-label">Total Packets</div>
                <div class="metric-value">{self.report.get('total_packets', 0):,}</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">Threats Detected</div>
                <div class="metric-value">{self.report.get('threat_summary', {}).get('total_threats', 0)}</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">Port Scans</div>
                <div class="metric-value">{self.report.get('threat_summary', {}).get('port_scans', 0)}</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">DNS Threats</div>
                <div class="metric-value">{self.report.get('threat_summary', {}).get('dns_tunneling', 0)}</div>
            </div>
        </div>
        
        {self._generate_protocol_chart()}
        
        {self._generate_threats_section()}
        
        {self._generate_top_talkers()}
    </div>
</body>
</html>
"""
        
        with open(output_file, 'w') as f:
            f.write(html_content)
        
        print(f"✓ Dashboard generated: {output_file}")
        return output_file
    
    def _generate_protocol_chart(self) -> str:
        """Generate protocol distribution chart HTML"""
        protocols = self.report.get('protocol_distribution', {})
        
        html = '<div class="protocol-chart"><h2>📊 Protocol Distribution</h2>'
        
        for protocol, stats in sorted(protocols.items(), key=lambda x: x[1]['count'], reverse=True):
            percentage = stats['percentage']
            count = stats['count']
            html += f'''
            <div class="protocol-bar">
                <div class="protocol-name">{protocol}</div>
                <div class="bar-container">
                    <div class="bar-fill" style="width: {percentage}%;">
                        {count} ({percentage:.1f}%)
                    </div>
                </div>
            </div>
            '''
        
        html += '</div>'
        return html
    
    def _generate_threats_section(self) -> str:
        """Generate threats section HTML"""
        threats = self.report.get('detailed_threats', [])
        
        if not threats:
            return '<div class="protocol-chart"><h2>✅ No Threats Detected</h2><p>Network traffic appears normal.</p></div>'
        
        html = '<div class="protocol-chart"><h2>⚠️ Security Threats Detected</h2>'
        
        for threat in threats[:10]:  # Show top 10 threats
            severity = threat.get('severity', 'Medium').lower()
            severity_class = f"severity-{severity}"
            threat_class = f"threat-{severity}"
            
            html += f'''
            <div class="threat-card {threat_class}">
                <div class="threat-header">
                    <div class="threat-type">{threat.get('threat_type', 'Unknown Threat')}</div>
                    <div class="severity-badge {severity_class}">{threat.get('severity', 'Medium')}</div>
                </div>
                <p style="color: #666; margin: 10px 0;">{threat.get('description', 'No description')}</p>
                <p style="color: #999; font-size: 12px;">Detected: {threat.get('timestamp', 'N/A')}</p>
            </div>
            '''
        
        html += '</div>'
        return html
    
    def _generate_top_talkers(self) -> str:
        """Generate top talkers section HTML"""
        talkers = self.report.get('top_talkers', {})
        
        html = '<div class="talkers-section"><h2>💻 Top Network Talkers</h2>'
        
        for ip, traffic in talkers.items():
            total_kb = traffic.get('total', 0) / 1024
            html += f'''
            <div class="talker-item">
                <div class="talker-ip">{ip}</div>
                <div class="talker-traffic">{total_kb:.2f} KB</div>
            </div>
            '''
        
        html += '</div>'
        return html


def generate_dashboard_from_report(report_file: str):
    """Load report and generate dashboard"""
    try:
        with open(report_file, 'r') as f:
            report_data = json.load(f)
        
        dashboard = DashboardGenerator(report_data)
        output_file = dashboard.generate_html_dashboard()
        
        print(f"\n✓ Dashboard created successfully!")
        print(f"  Open {output_file} in your browser to view the dashboard")
        
    except FileNotFoundError:
        print(f"Error: Report file '{report_file}' not found")
    except json.JSONDecodeError:
        print(f"Error: Invalid JSON in report file")


if __name__ == "__main__":
    # Example usage
    print("Network Traffic Dashboard Generator")
    print("=" * 50)
    print("\nThis script generates an interactive HTML dashboard")
    print("from network traffic analysis reports.")
    print("\nUsage:")
    print("  python dashboard.py")
    print("\nOr import and use:")
    print("  from dashboard import generate_dashboard_from_report")
    print("  generate_dashboard_from_report('traffic_report_xxx.json')")
