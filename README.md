# 🕵️‍♂️ Advanced Phishing Domain Detector (Web Crawler)

A powerful Flask-based web application that discovers, crawls, and ranks potential phishing domains and suspicious URLs by combining DuckDuckGo multi-page search crawling, Certificate Transparency (`crt.sh`) monitoring, lookalike DNS variations, SSL/DNS/WHOIS forensics, and continuous per-item AI threat judging.

## 🌟 Features

- **DuckDuckGo Multi-Page Crawler**: Crawls organic DuckDuckGo search results with configurable or unlimited page depth (default: `5` pages, or enter `100`, `1000`, or `0` for unlimited)
- **Certificate Transparency (`crt.sh`)**: Discovers newly issued SSL certificates matching the target brand
- **Domain Variation Discovery**: Generates combosquatting, typosquatting, homoglyphs, and TLD permutations with concurrent DNS resolution
- **SSL Certificate Analysis**: Checks for valid/expired SSL certificates from trusted CAs
- **Domain Authentication**: Validates DMARC, SPF, and MX DNS records
- **WHOIS Analysis**: Examines domain registration age using continuous exponential decay scoring
- **Content & Form Forensics**: Scans for credential/login forms, external form actions, cross-domain redirects, and obfuscated scripts
- **Non-Rule-Based Per-Item AI Judging**: Replaces coarse High/Medium/Low buckets with a continuous `0.00–100.00` 5-axis score, Groq LLM semantic classification, and exact single-item ranking (`#1` to `#N`)
- **Real-time Streaming & Export**: Live Server-Sent Events (SSE) progress updates with JSON and CSV export
- **Vercel Production Ready**: Stateless architecture with `vercel.json` (Fluid Compute) and `/tmp` caching

## 🚀 Quick Installation (Linux/macOS)

Run this single command to install and launch the application:

```bash
curl -sSL https://raw.githubusercontent.com/param-punjab/web-crawler/main/install.sh | sh
```

The application will be available at: `http://127.0.0.1:5000`

## 📋 Prerequisites

- Python 3.10+
- pip (Python package manager)
- Git
- Internet connection
- Optional: `GROQ_API_KEY` for LLM-powered per-item semantic judging (falls back to continuous 4-axis statistical scoring if unset)

## 🔧 Manual Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/param-punjab/web-crawler
   cd web-crawler
   ```

2. **Create virtual environment**:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables**:
   ```bash
   cp .env.example .env
   # Add your GROQ_API_KEY and a random SECRET_KEY in .env
   ```

5. **Run the application**:
   ```bash
   python3 app.py
   ```

## ☁️ Deploy to Vercel

1. Push the repository to GitHub (or run `vercel` CLI in the project root).
2. In your Vercel project **Settings → Environment Variables**, add:
   - `GROQ_API_KEY` — your Groq API key
   - `SECRET_KEY` — a random secret string (e.g. `python3 -c "import secrets; print(secrets.token_hex(32))"`)
3. Deploy. Note that very large crawl depths (e.g. `100+` pages) are best run locally, as serverless platforms enforce per-request execution timeouts (`60s` configured in `vercel.json`).

## 📊 Requirements

```txt
Flask>=3.0.0,<4.0.0
requests>=2.31.0
beautifulsoup4>=4.12.0
lxml>=5.1.0
tldextract>=5.1.0
dnspython>=2.6.0
python-whois>=0.9.4
jellyfish>=1.0.3
groq>=0.11.0
python-dotenv>=1.0.1
```

## 🎯 Usage

1. Open your browser and go to `http://127.0.0.1:5000`
2. Enter a target domain to analyze (e.g., `google.com`)
3. Set **Crawl Depth (Pages)** (defaults to `5`; enter any number like `100`, `1000`, or `0` for unlimited)
4. Click **Launch Deep Scan** (or switch to **Single URL / Domain Judge** to evaluate one URL directly)
5. View ranked candidates (`#1` to `#N`), click any row for full forensic telemetry, or export as JSON/CSV

## 🔍 Detection & Ranking Methods

The tool scores every single discovered URL/domain independently across 5 continuous axes:

1. **AI Semantic Intent (`Groq`)**: Evaluates brand mimicry, urgency, and credential-harvesting intent per item
2. **Content & Form Forensics**: Inspects login forms, external `action` targets, redirects, and script obfuscation
3. **Infrastructure Posture**: Evaluates SSL validity, HTTPS usage, DMARC/SPF records, and continuous WHOIS age decay
4. **Lexical Similarity**: Measures Jaro-Winkler and Levenshtein similarity, combosquatting lure tokens, and punycode (`xn--`)
5. **Discovery Provenance**: Weights DuckDuckGo search rank/page, Certificate Transparency (`crt.sh`) logs, and active DNS variations

## 📁 Project Structure

```
web-crawler/
├── app.py                          # Main Flask WSGI application & SSE pipeline
├── vercel.json                     # Vercel Fluid Compute & function config
├── requirements.txt                # Python dependencies
├── install.sh                      # Installation script
├── .env.example                    # Environment variable template
├── crawler/
│   ├── __init__.py
│   ├── duckduckgo_crawler.py       # Stateless DuckDuckGo crawler (custom/unlimited depth)
│   ├── variation_generator.py      # Lookalike domain generator & DNS resolver
│   └── crtsh_crawler.py            # Certificate Transparency log discovery
├── engine/
│   ├── __init__.py
│   ├── domain_inspector.py         # SSL, DNS, WHOIS & HTML form forensics
│   └── judge.py                    # Continuous 5-axis & Groq AI single-item ranker
└── templates/
    ├── index.html                  # Main scanner interface
    └── results.html                # Full-page ranked report view
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## 📝 License

This project is open source and available under the MIT License.

## ⚡ Troubleshooting

**Common issues:**
- Ensure Python 3.10+ is installed
- Check internet connection for DuckDuckGo, `crt.sh`, and DNS resolution
- Verify `GROQ_API_KEY` is set in `.env` (or Vercel Environment Variables) for AI semantic judging

**For support:**
Create an issue on GitHub with details about your problem.
