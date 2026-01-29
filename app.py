import streamlit as st
import os
import requests
from dotenv import load_dotenv
from groq import Groq
import json
from datetime import datetime
import socket
import concurrent.futures
from threading import Thread
import time

load_dotenv()

st.set_page_config(
    page_title="Sentinel-AI: Incident Enrichment Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# risk level styles
st.markdown("""
    <style>
    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        color: #1f77b4;
        text-align: center;
        margin-bottom: 2rem;
    }
    .risk-critical {
        color: #d32f2f;
        font-weight: bold;
        font-size: 1.5rem;
    }
    .risk-high {
        color: #f57c00;
        font-weight: bold;
        font-size: 1.5rem;
    }
    .risk-medium {
        color: #fbc02d;
        font-weight: bold;
        font-size: 1.5rem;
    }
    .risk-low {
        color: #388e3c;
        font-weight: bold;
        font-size: 1.5rem;
    }
    </style>
""", unsafe_allow_html=True)

if 'analysis_history' not in st.session_state:
    st.session_state.analysis_history = []

with st.sidebar:
    st.title("⚙️ Configuration")
    
    st.subheader("API Status")
    
    groq_api_key = os.getenv("GROQ_API_KEY")
    vt_api_key = os.getenv("VT_API_KEY")
    shodan_api_key = os.getenv("SHODAN_API_KEY")
    
    groq_status = "✅ Connected" if groq_api_key else "❌ Not Configured"
    vt_status = "✅ Connected" if vt_api_key else "❌ Not Configured"
    shodan_status = "✅ Connected" if shodan_api_key else "⚠️ Optional"
    
    st.markdown(f"**Groq API:** {groq_status}")
    st.markdown(f"**VirusTotal API:** {vt_status}")
    st.markdown(f"**Shodan API:** {shodan_status}")
    
    if not groq_api_key or not vt_api_key:
        st.warning("⚠️ Please configure API keys in .env file")
        st.info("💡 Check .env.example for reference")
    
    st.divider()
    
    st.subheader("Settings")
    show_raw_data = st.checkbox("Show Raw API Responses", value=False)
    
    st.divider()
    
    st.subheader("About")
    st.markdown("""
    **Sentinel-AI** v2.0
    
    Professional SOC analyst tool for
    deep security analysis and incident
    enrichment.
    
    **Features:**
    - Port Scanning
    - Proxy/VPN/Tor Detection
    - Shodan Integration
    - Reverse IP Lookup
    - AI-Powered Analysis
    
    Built with:
    - Streamlit
    - Groq LLM
    - VirusTotal API
    - Shodan API
    """)

st.markdown('<p class="main-header">🛡️ Sentinel-AI: Incident Enrichment Dashboard</p>', unsafe_allow_html=True)
st.markdown("---")

col1, col2, col3 = st.columns([1, 2, 1])

with col2:
    st.markdown("### 📍 IP Address Analysis")
    
    ip_address = st.text_input(
        "Enter IP Address to Analyze",
        placeholder="e.g., 8.8.8.8",
        key="ip_input"
    )
    
    analyze_button = st.button("🔍 Analyze IP Address", type="primary", use_container_width=True)

# ports to scan
CRITICAL_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    443: "HTTPS",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt"
}

def scan_port(ip, port, timeout=2):
    # check single port
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except Exception:
        return False

def port_scan(ip_address, ports_dict):
    # scan multiple ports in parallel
    open_ports = {}
    vulnerable_ports = []
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        future_to_port = {executor.submit(scan_port, ip_address, port): port for port in ports_dict.keys()}
        
        for future in concurrent.futures.as_completed(future_to_port):
            port = future_to_port[future]
            try:
                is_open = future.result()
                if is_open:
                    service = ports_dict[port]
                    open_ports[port] = service
                    # risky ports
                    if port in [23, 21, 3389]:
                        vulnerable_ports.append((port, service))
            except:
                pass
    
    return open_ports, vulnerable_ports

def check_proxy_vpn_tor(ip_address):
    # check for proxy/vpn/tor
    results = {
        'is_proxy': False,
        'is_vpn': False,
        'is_tor': False,
        'proxy_type': None,
        'confidence': 0
    }
    
    # try iphub
    try:
        url = f"https://v2.api.iphub.info/ip/{ip_address}"
        headers = {"X-Key": os.getenv("IPHUB_API_KEY", "")}
        response = requests.get(url, headers=headers, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            block = data.get('block', 0)
            if block == 1:
                results['is_proxy'] = True
                results['proxy_type'] = "Datacenter/Proxy"
                results['confidence'] = 80
            elif block == 2:
                results['is_proxy'] = True
                results['proxy_type'] = "Residential Proxy"
                results['confidence'] = 60
    except:
        pass
    
    # check tor exit nodes
    try:
        tor_check_url = f"https://check.torproject.org/exit-addresses"
        response = requests.get(tor_check_url, timeout=5)
        if response.status_code == 200 and ip_address in response.text:
            results['is_tor'] = True
            results['confidence'] = 95
    except:
        pass
    
    # also try abuseipdb if key available
    abuse_api_key = os.getenv("ABUSEIPDB_API_KEY")
    if abuse_api_key:
        try:
            url = "https://api.abuseipdb.com/api/v2/check"
            headers = {"Key": abuse_api_key, "Accept": "application/json"}
            params = {"ipAddress": ip_address, "maxAgeInDays": 90, "verbose": ""}
            response = requests.get(url, headers=headers, params=params, timeout=5)
            if response.status_code == 200:
                data = response.json()
                usage_type = data.get('data', {}).get('usageType', '')
                if 'hosting' in usage_type.lower() or 'datacenter' in usage_type.lower():
                    results['is_proxy'] = True
                    results['proxy_type'] = usage_type
                    results['confidence'] = 70
        except:
            pass
    
    return results

def shodan_lookup(ip_address, api_key):
    # query shodan
    if not api_key:
        return None
    
    try:
        url = f"https://api.shodan.io/shodan/host/{ip_address}"
        params = {"key": api_key}
        response = requests.get(url, params=params, timeout=10)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.RequestException as e:
        return None

def extract_shodan_data(shodan_response):
    # parse shodan response
    if not shodan_response:
        return None
    
    data = {
        'hostnames': shodan_response.get('hostnames', []),
        'services': [],
        'vulnerabilities': [],
        'os': shodan_response.get('os', 'Unknown'),
        'ports': shodan_response.get('ports', []),
        'isp': shodan_response.get('isp', 'Unknown'),
        'org': shodan_response.get('org', 'Unknown')
    }
    
    # parse services
    for item in shodan_response.get('data', []):
        service_info = {
            'port': item.get('port'),
            'product': item.get('product', 'Unknown'),
            'version': item.get('version', ''),
            'banner': item.get('data', '')[:200]
        }
        data['services'].append(service_info)
    
    # vulnerabilities if any
    vulns = shodan_response.get('vulns', [])
    if vulns:
        data['vulnerabilities'] = list(vulns.keys())[:10]
    
    return data

def reverse_ip_lookup(ip_address):
    # find domains on same ip
    domains = []
    
    # try viewdns
    try:
        url = f"https://api.viewdns.info/reverseip/"
        params = {
            "host": ip_address,
            "apikey": os.getenv("VIEWDNS_API_KEY", ""),
            "output": "json"
        }
        response = requests.get(url, params=params, timeout=5)
        if response.status_code == 200:
            data = response.json()
            if data.get('response', {}).get('domains'):
                domains = [d.get('name', '') for d in data['response']['domains']]
    except:
        pass
    
    # also securitytrails if key available
    st_api_key = os.getenv("SECURITYTRAILS_API_KEY")
    if st_api_key:
        try:
            url = f"https://api.securitytrails.com/v1/ips/{ip_address}/associated_domains"
            headers = {"APIKEY": st_api_key}
            response = requests.get(url, headers=headers, timeout=5)
            if response.status_code == 200:
                data = response.json()
                domains.extend(data.get('records', []))
        except:
            pass
    
    return list(set(domains))[:50]
def get_virustotal_data(ip_address, api_key):
    # query virustotal
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
    headers = {
        "x-apikey": api_key
    }
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.RequestException as e:
        st.error(f"VirusTotal API Error: {str(e)}")
        return None

def extract_vt_data(vt_response):
    # parse virustotal response
    if not vt_response or 'data' not in vt_response:
        return None
    
    data = vt_response['data']
    attributes = data.get('attributes', {})
    
    last_analysis_stats = attributes.get('last_analysis_stats', {})
    malicious_count = last_analysis_stats.get('malicious', 0)
    total_engines = sum(last_analysis_stats.values())
    
    country = attributes.get('country', 'Unknown')
    as_owner = attributes.get('as_owner', 'Unknown')
    asn = attributes.get('asn', 'Unknown')
    reputation = attributes.get('reputation', 0)
    last_analysis_results = attributes.get('last_analysis_results', {})
    
    return {
        'malicious_count': malicious_count,
        'total_engines': total_engines,
        'country': country,
        'as_owner': as_owner,
        'asn': asn,
        'reputation': reputation,
        'last_analysis_results': last_analysis_results,
        'raw_data': vt_response
    }

def analyze_with_groq(vt_data, port_data, proxy_data, shodan_data, reverse_domains, api_key):
    # send all data to groq for analysis
    if not vt_data:
        return None
    
    client = Groq(api_key=api_key)
    
    data_summary = f"""
IP Address Comprehensive Security Analysis:

=== Threat Intelligence (VirusTotal) ===
- Malicious Detections: {vt_data['malicious_count']} out of {vt_data['total_engines']} security vendors
- Country: {vt_data['country']}
- AS Owner: {vt_data['as_owner']} (ASN: {vt_data['asn']})
- Reputation Score: {vt_data['reputation']}

=== Port Scanning Results ===
"""
    
    if port_data['open_ports']:
        data_summary += f"- Open Ports: {', '.join([f'{port} ({service})' for port, service in port_data['open_ports'].items()])}\n"
        if port_data['vulnerable_ports']:
            data_summary += f"- ⚠️ HIGH RISK: Vulnerable ports detected: {', '.join([f'{port} ({service})' for port, service in port_data['vulnerable_ports']])}\n"
    else:
        data_summary += "- No critical ports found open\n"
    
    data_summary += "\n=== Proxy/VPN/Tor Detection ===\n"
    if proxy_data['is_proxy'] or proxy_data['is_vpn'] or proxy_data['is_tor']:
        data_summary += f"- ⚠️ PROXY DETECTED: Type: {proxy_data.get('proxy_type', 'Unknown')}\n"
        if proxy_data['is_tor']:
            data_summary += "- 🚨 TOR EXIT NODE DETECTED - High risk for malicious activity\n"
        data_summary += f"- Confidence: {proxy_data['confidence']}%\n"
    else:
        data_summary += "- No proxy/VPN/Tor detected\n"
    
    if shodan_data:
        data_summary += "\n=== Shodan Intelligence ===\n"
        data_summary += f"- Services Found: {len(shodan_data['services'])}\n"
        data_summary += f"- Open Ports: {', '.join(map(str, shodan_data['ports'][:10]))}\n"
        if shodan_data['vulnerabilities']:
            data_summary += f"- 🚨 VULNERABILITIES: {', '.join(shodan_data['vulnerabilities'][:5])}\n"
        if shodan_data['hostnames']:
            data_summary += f"- Hostnames: {', '.join(shodan_data['hostnames'][:5])}\n"
    
    if reverse_domains:
        data_summary += f"\n=== Reverse IP Lookup ===\n"
        data_summary += f"- Domains on same IP: {len(reverse_domains)} domains found\n"
        data_summary += f"- Sample: {', '.join(reverse_domains[:5])}\n"
    
    prompt = f"""You are a SOC Tier 3 expert analyst. Analyze the following comprehensive threat intelligence data and provide a professional security assessment.

{data_summary}

CRITICAL ANALYSIS FACTORS:
- If Telnet (port 23) is open: This is CRITICAL risk - unencrypted protocol
- If Tor exit node detected: HIGH to CRITICAL risk for malicious activity
- If multiple vulnerabilities found in Shodan: Increase risk level
- If proxy/VPN detected: Medium to High risk depending on context
- If many malicious domains on same IP: High risk of compromised hosting

Please provide:
1. Risk Assessment: Classify the risk level as Low, Medium, High, or Critical based on ALL factors
2. Technical Justification: Provide a detailed technical explanation considering port security, network type, vulnerabilities, and threat intelligence
3. Incident Response Steps: Provide exactly 3 clear, actionable steps for incident response

Format your response as JSON with the following structure:
{{
    "risk_level": "Low|Medium|High|Critical",
    "technical_justification": "Your comprehensive technical analysis here",
    "incident_response_steps": [
        "Step 1 description",
        "Step 2 description",
        "Step 3 description"
    ]
}}
"""
    
    try:
        chat_completion = client.chat.completions.create(
            messages=[
                {
                    "role": "system",
                    "content": "You are an expert SOC Tier 3 analyst specializing in threat intelligence and incident response. Provide concise, actionable security assessments."
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            model="llama-3.3-70b-versatile",
            temperature=0.3,
            max_tokens=1000
        )
        
        response_text = chat_completion.choices[0].message.content
        
        # parse json from response
        try:
            # if wrapped in markdown
            if "```json" in response_text:
                json_start = response_text.find("```json") + 7
                json_end = response_text.find("```", json_start)
                response_text = response_text[json_start:json_end].strip()
            elif "```" in response_text:
                json_start = response_text.find("```") + 3
                json_end = response_text.find("```", json_start)
                response_text = response_text[json_start:json_end].strip()
            
            analysis = json.loads(response_text)
            return analysis
        except json.JSONDecodeError:
            # if json parsing failed
            return {
                "risk_level": "Medium",
                "technical_justification": response_text,
                "incident_response_steps": [
                    "Review the raw LLM response for detailed analysis",
                    "Cross-reference with additional threat intelligence sources",
                    "Document findings in incident management system"
                ],
                "raw_response": response_text
            }
            
    except Exception as e:
        st.error(f"Groq API Error: {str(e)}")
        return None

def get_risk_color(risk_level):
    # return color class for risk level
    risk_lower = risk_level.lower() if risk_level else "low"
    if "critical" in risk_lower:
        return "risk-critical"
    elif "high" in risk_lower:
        return "risk-high"
    elif "medium" in risk_lower:
        return "risk-medium"
    else:
        return "risk-low"

# Main analysis logic
if analyze_button and ip_address:
    if not groq_api_key or not vt_api_key:
        st.error("❌ Please configure API keys in .env file before analyzing.")
    else:
        # validate ip format
        ip_parts = ip_address.split('.')
        if len(ip_parts) != 4 or not all(part.isdigit() and 0 <= int(part) <= 255 for part in ip_parts):
            st.error("❌ Please enter a valid IPv4 address")
        else:
            with st.spinner("🔄 Fetching threat intelligence data..."):
                vt_response = get_virustotal_data(ip_address, vt_api_key)
                
                if vt_response:
                    vt_data = extract_vt_data(vt_response)
                    
                    if vt_data:
                        st.markdown("### 📊 Threat Intelligence Data")
                        
                        col1, col2, col3, col4 = st.columns(4)
                        
                        with col1:
                            st.metric(
                                "Malicious Detections",
                                f"{vt_data['malicious_count']}/{vt_data['total_engines']}",
                                delta=f"{vt_data['malicious_count']} vendors flagged"
                            )
                        
                        with col2:
                            st.metric("Country", vt_data['country'])
                        
                        with col3:
                            st.metric("AS Owner", vt_data['as_owner'][:20] + "..." if len(vt_data['as_owner']) > 20 else vt_data['as_owner'])
                        
                        with col4:
                            st.metric("Reputation Score", vt_data['reputation'])
                        
                        st.divider()
                        
                        st.markdown("### 🔍 Port Scanning Analysis")
                        port_data = {'open_ports': {}, 'vulnerable_ports': []}
                        try:
                            with st.spinner("🔍 Scanning critical ports..."):
                                open_ports, vulnerable_ports = port_scan(ip_address, CRITICAL_PORTS)
                                port_data = {'open_ports': open_ports, 'vulnerable_ports': vulnerable_ports}
                        except Exception as e:
                            st.warning(f"⚠️ Port scanning failed: {str(e)}. This may be due to firewall restrictions.")
                            st.info("💡 Port scanning requires network access. Some networks may block port scans.")
                        
                        if port_data['open_ports']:
                            col1, col2 = st.columns(2)
                            with col1:
                                st.markdown("#### Open Ports")
                                for port, service in port_data['open_ports'].items():
                                    st.write(f"🔴 **Port {port}** ({service}) - **OPEN**")
                            
                            if port_data['vulnerable_ports']:
                                with col2:
                                    st.markdown("#### ⚠️ Security Warnings")
                                    for port, service in port_data['vulnerable_ports']:
                                        if port == 23:
                                            st.error(f"🚨 **CRITICAL**: Port {port} ({service}) is open! Telnet is unencrypted and insecure.")
                                        elif port == 21:
                                            st.warning(f"⚠️ **HIGH RISK**: Port {port} ({service}) is open! FTP is often vulnerable.")
                                        elif port == 3389:
                                            st.warning(f"⚠️ **HIGH RISK**: Port {port} ({service}) is open! RDP is a common attack vector.")
                        else:
                            st.success("✅ No critical ports found open")
                        
                        st.divider()
                        
                        st.markdown("### 🌐 Network Type Analysis")
                        proxy_data = {'is_proxy': False, 'is_vpn': False, 'is_tor': False, 'proxy_type': None, 'confidence': 0}
                        try:
                            with st.spinner("🔍 Checking for proxy/VPN/Tor..."):
                                proxy_data = check_proxy_vpn_tor(ip_address)
                        except Exception as e:
                            st.warning(f"⚠️ Proxy detection partially failed: {str(e)}")
                        
                        if proxy_data['is_proxy'] or proxy_data['is_vpn'] or proxy_data['is_tor']:
                            if proxy_data['is_tor']:
                                st.error(f"🚨 **TOR EXIT NODE DETECTED** - This IP is a Tor exit node. High risk for malicious activity.")
                            else:
                                st.warning(f"⚠️ **PROXY/VPN DETECTED** - Type: {proxy_data.get('proxy_type', 'Unknown')} (Confidence: {proxy_data['confidence']}%)")
                            st.info("💡 **Implication**: Access from this IP to sensitive systems (banking, social media) should be flagged as suspicious.")
                        else:
                            st.success("✅ No proxy/VPN/Tor detected - appears to be residential/datacenter IP")
                        
                        st.divider()
                        
                        shodan_data = None
                        if shodan_api_key:
                            st.markdown("### 🔎 Shodan Intelligence")
                            with st.spinner("🔍 Querying Shodan database..."):
                                shodan_response = shodan_lookup(ip_address, shodan_api_key)
                                if shodan_response:
                                    shodan_data = extract_shodan_data(shodan_response)
                                    
                                    if shodan_data:
                                        col1, col2 = st.columns(2)
                                        with col1:
                                            st.metric("Services Found", len(shodan_data['services']))
                                            st.metric("Open Ports", len(shodan_data['ports']))
                                        
                                        with col2:
                                            if shodan_data['vulnerabilities']:
                                                st.error(f"🚨 **{len(shodan_data['vulnerabilities'])} Vulnerabilities Found**")
                                                with st.expander("View Vulnerabilities"):
                                                    for vuln in shodan_data['vulnerabilities'][:10]:
                                                        st.write(f"- {vuln}")
                                            else:
                                                st.success("✅ No known vulnerabilities")
                                        
                                        if shodan_data['services']:
                                            with st.expander("View Detected Services"):
                                                for service in shodan_data['services'][:10]:
                                                    st.write(f"**Port {service['port']}**: {service['product']} {service['version']}")
                                        
                                        if shodan_data['hostnames']:
                                            st.info(f"**Hostnames**: {', '.join(shodan_data['hostnames'][:5])}")
                                else:
                                    st.info("ℹ️ No Shodan data available (or API limit reached)")
                            st.divider()
                        
                        st.markdown("### 🔄 Reverse IP Lookup")
                        reverse_domains = []
                        try:
                            with st.spinner("🔍 Finding domains on same IP..."):
                                reverse_domains = reverse_ip_lookup(ip_address)
                        except Exception as e:
                            st.info(f"ℹ️ Reverse IP lookup partially unavailable: {str(e)}")
                        
                        # also check virustotal
                        if 'data' in vt_response:
                            vt_domains = vt_response['data'].get('attributes', {}).get('resolutions', [])
                            if vt_domains:
                                reverse_domains.extend([d.get('hostname', '') for d in vt_domains[:20]])
                        
                        reverse_domains = list(set([d for d in reverse_domains if d]))[:50]
                        
                        if reverse_domains:
                            st.warning(f"⚠️ **{len(reverse_domains)} domains found on this IP**")
                            st.info("💡 **Implication**: If this is a shared hosting IP, check if any neighboring sites are malicious.")
                            with st.expander(f"View {len(reverse_domains)} domains"):
                                for domain in reverse_domains[:30]:
                                    st.write(f"- {domain}")
                        else:
                            st.info("ℹ️ No domains found (or lookup service unavailable)")
                        
                        st.divider()
                        
                        with st.spinner("🤖 Performing comprehensive AI analysis..."):
                            analysis = analyze_with_groq(vt_data, port_data, proxy_data, shodan_data, reverse_domains, groq_api_key)
                            
                            if analysis:
                                st.markdown("### 🎯 AI-Powered Security Assessment")
                                
                                risk_level = analysis.get('risk_level', 'Unknown')
                                risk_color_class = get_risk_color(risk_level)
                                
                                st.markdown(f'<p class="{risk_color_class}">Risk Level: {risk_level.upper()}</p>', unsafe_allow_html=True)
                                
                                st.markdown("#### 📝 Technical Justification")
                                justification = analysis.get('technical_justification', 'No justification provided')
                                
                                if risk_level.lower() in ['critical', 'high']:
                                    st.warning(justification)
                                else:
                                    st.info(justification)
                                
                                st.markdown("#### 🚨 Incident Response Steps")
                                steps = analysis.get('incident_response_steps', [])
                                
                                for i, step in enumerate(steps, 1):
                                    st.markdown(f"**{i}.** {step}")
                                
                                st.session_state.analysis_history.append({
                                    'ip': ip_address,
                                    'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                    'risk_level': risk_level,
                                    'malicious_count': vt_data['malicious_count']
                                })
                                
                                if show_raw_data:
                                    st.divider()
                                    st.markdown("### 🔍 Raw Data")
                                    
                                    with st.expander("VirusTotal Raw Response"):
                                        st.json(vt_data['raw_data'])
                                    
                                    with st.expander("Groq LLM Raw Response"):
                                        st.json(analysis)
                    else:
                        st.error("❌ Failed to extract data from VirusTotal response")
                else:
                    st.error("❌ Failed to fetch data from VirusTotal API")

if st.session_state.analysis_history:
    st.divider()
    st.markdown("### 📜 Analysis History")
    
    for entry in reversed(st.session_state.analysis_history[-5:]):
        risk_color = get_risk_color(entry['risk_level'])
        st.markdown(
            f"**{entry['timestamp']}** | IP: `{entry['ip']}` | "
            f'<span class="{risk_color}">Risk: {entry["risk_level"]}</span> | '
            f"Detections: {entry['malicious_count']}",
            unsafe_allow_html=True
        )

