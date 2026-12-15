# Simple Proxy Scraper

A small asynchronous Python script that collects public proxy lists from several sources and writes them to \`proxies.txt\`.

Created by Joe Shenouda ([www.shenouda.nl](https://www.shenouda.nl))

## How it works

- Fetches these public sources concurrently with \`httpx\`:
  - \`spys.me/proxy.txt\`
  - \`api.proxyscrape.com\` (HTTP, SOCKS4 and SOCKS5 endpoints)
- Extracts IP addresses (\`1.2.3.4\` and \`1.2.3.4:port\`) with a regular expression.
- Saves every match, one per line, to \`proxies.txt\` in the working directory.

## Requirements

- Python 3.7 or newer
- \`httpx\` (\`pip install -r requirements.txt\`)

## Usage

1. Install the dependency:

   \`\`\`bash
   pip install httpx
   \`\`\`

2. Run the script:

   \`\`\`bash
   python proxy_scraper.py
   \`\`\`

3. When it finishes it prints \`Proxies have been saved to proxies.txt\`. The file contains one address per line, for example:

   \`\`\`text
   203.0.113.10:8080
   198.51.100.23
   \`\`\`

## Notes and limitations

- The script only collects lists. It does not check whether a proxy is alive, fast or safe to use, so verify proxies before relying on them.
- Public proxy lists change constantly and some sources may rate-limit or move; edit \`proxy_sources\` in the script if a source changes.
- Only use proxies in ways that are legal where you are and that respect the services you access.

## License

MIT. See the [LICENSE](LICENSE) file.

## Support

If you would like to support this project, you can make a donation through PayPal:

[![Donate with PayPal](https://img.shields.io/badge/Donate-PayPal-blue)](https://www.paypal.com/donate/?business=P9L4Y9YQYEW3Y&no_recurring=0&currency_code=EUR)
