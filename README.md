# Gateway Scanner v1.0

Payment Gateway Detection Tool - Detect payment gateways, CMS, and tech stack from websites.

## Features

- 🔍 **21+ Payment Gateways** — Stripe, PayPal, Midtrans, Xendit, GoPay, OVO, Dana, ShopeePay, QRIS
- 🖥️ **17 CMS Detection** — WordPress, Shopify, WooCommerce, Laravel, React, Next.js, Vue.js
- 📊 **Confidence Score** — Shows detection certainty
- 🔎 **Deep Scan** — Check /checkout, /cart, /shop pages
- 💾 **JSON Export** — Save results for analysis

## Installation

```bash
git clone https://github.com/kamen7402-hub/gateway-scanner.git
cd gateway-scanner
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# Single site
python scanner.py https://example.com

# Deep scan
python scanner.py example.com --deep

# Multiple sites from file
python scanner.py -f urls.txt

# Verbose output
python scanner.py example.com -v

# JSON output
python scanner.py example.com --json
```

## Detected Gateways

**Payment Gateways:**
Stripe, PayPal, Midtrans, Xendit, Razorpay, Square, Braintree, Authorize.net, Adyen, Klarna

**Indonesia Specific:**
Midtrans, Xendit, DOKU, Tripay, iPaymu, Duitku, GoPay, OVO, Dana, ShopeePay, QRIS

**CMS/Platforms:**
WordPress, Shopify, WooCommerce, Magento, Laravel, Django, React, Next.js, Vue.js, Nuxt.js

## License

MIT License
