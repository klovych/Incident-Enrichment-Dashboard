# Sentinel-AI: Incident Enrichment Dashboard

Tool for SOC analysts to quickly analyze IP addresses and assess threats. Instead of just checking reputation, it does deep analysis: scans ports, detects proxy/VPN/Tor, finds vulnerabilities via Shodan, and analyzes everything through AI.

## What it does

Regular IP checkers just look at reputation in databases. This tool digs deeper:

- **Port scanning** - checks open ports (21, 22, 23, 80, 443, 3389, etc.) and finds vulnerable services
- **Network type detection** - recognizes proxy, VPN, Tor exit nodes
- **Shodan lookup** - finds devices, services and known vulnerabilities
- **Reverse IP lookup** - shows what domains are hosted on the same IP
- **AI analysis** - all data goes to Groq LLM for comprehensive risk assessment

## Features

- Reputation check via VirusTotal (70+ vendors)
- Active scanning of critical ports
- Proxy/VPN/Tor detection
- Shodan integration for device and vulnerability discovery
- Domain lookup on same IP
- AI risk analysis with technical justification
- Incident response recommendations

## Installation

1. Clone the repo:
```bash
git clone https://github.com/klovych/Incident-Enrichment-Dashboard.git
cd Incident-Enrichment-Dashboard
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Create `.env` file:
```bash
cp .env.example .env
```

4. Add API keys to `.env`:
```env
GROQ_API_KEY=your_groq_key
VT_API_KEY=your_virustotal_key
SHODAN_API_KEY=your_shodan_key (optional)
```

**Where to get keys:**
- Groq: https://console.groq.com/
- VirusTotal: https://www.virustotal.com/gui/join-us
- Shodan: https://account.shodan.io/ (optional but recommended)

5. Run it:
```bash
streamlit run app.py
```

Opens in browser at `http://localhost:8501`

## Usage

1. Enter IP address in the field
2. Click "Analyze IP Address"
3. Wait for all data to be collected (might take 10-30 seconds)
4. Check results:
   - VirusTotal metrics
   - Open ports and warnings
   - Proxy/VPN/Tor info
   - Shodan data (if you have the key)
   - List of domains on same IP
   - AI risk assessment with recommendations

## Test examples

- `8.8.8.8` (Google DNS) - should show low risk
- `1.1.1.1` (Cloudflare DNS) - low risk
- Any public web server - will show port scan results

<img width="1513" height="684" alt="image" src="https://github.com/user-attachments/assets/97c8f9d6-7077-438a-93cf-64e8e1eb5c3c" />
<img width="1499" height="639" alt="image" src="https://github.com/user-attachments/assets/737c852d-6e0d-45df-9527-057608975dcd" />



## Tech stack

- Python 3.8+
- Streamlit for UI
- Groq API (Llama 3.3 70B) for AI analysis
- VirusTotal API for threat intelligence
- Shodan API for device discovery (optional)
- Socket for port scanning

## Important notes

- **Don't commit `.env` file** - it's in `.gitignore`, but double check there are no keys there
- **Rate limits** - VirusTotal free tier gives 4 requests/minute, 500/day
- **Port scanning** - might not work if you have strict firewall or behind NAT
- **Legality** - only scan IPs you're authorized to scan

## Possible improvements

- IPv6 support
- Export reports to PDF/JSON
- SIEM integration
- Analysis history in database
- Domain support (not just IP)

## License

MIT License - use as you want, but at your own risk.

## Notes

This tool is for legitimate security analysis. Always make sure you have permission to analyze IP addresses that aren't yours.

If you find a bug or have ideas - create an issue or pull request.



