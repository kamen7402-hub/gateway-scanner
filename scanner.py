#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║                 GATEWAY SCANNER v1.0                   ║
║         Payment Gateway Detection Tool                 ║
║                  by Kamen7402                          ║
╚══════════════════════════════════════════════════════════╝

Detects payment gateways, CMS, and tech stack from websites.

Usage:
    python scanner.py <url>
    python scanner.py -f urls.txt
    python scanner.py <url> --deep
"""

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup
from colorama import Fore, Style, init
from tqdm import tqdm

init(autoreset=True)

# ═══════════════════════════════════════════════════════════
# PAYMENT GATEWAY SIGNATURES
# ═══════════════════════════════════════════════════════════

GATEWAYS = {
    # Stripe
    "stripe": {
        "name": "Stripe",
        "category": "Payment Gateway",
        "signatures": {
            "js": [
                r"js\.stripe\.com",
                r"stripe\.com/js",
                r"Stripe\(",
                r"stripePublicKey",
                r"pk_live_",
                r"pk_test_",
            ],
            "html": [
                r"stripe",
                r"data-stripe",
                r"Stripe\.card",
            ],
            "meta": [
                r"stripe",
            ],
            "headers": [
                r"stripe",
            ],
        },
    },
    # PayPal
    "paypal": {
        "name": "PayPal",
        "category": "Payment Gateway",
        "signatures": {
            "js": [
                r"paypal\.com/sdk",
                r"paypal\.com/js",
                r"PayPal",
                r"paypal-object",
            ],
            "html": [
                r"paypal",
                r"data-paypal",
                r"paypal-button",
            ],
        },
    },
    # Midtrans
    "midtrans": {
        "name": "Midtrans",
        "category": "Payment Gateway (ID)",
        "signatures": {
            "js": [
                r"midtrans\.com",
                r"midtrans\.co\.id",
                r"Midtrans",
                r"snap\.midtrans",
            ],
            "html": [
                r"midtrans",
                r"data-midtrans",
            ],
        },
    },
    # Xendit
    "xendit": {
        "name": "Xendit",
        "category": "Payment Gateway (ID)",
        "signatures": {
            "js": [
                r"xendit\.co",
                r"Xendit",
                r"xendit\.com\.sg",
            ],
            "html": [
                r"xendit",
                r"data-xendit",
            ],
        },
    },
    # WooCommerce
    "woocommerce": {
        "name": "WooCommerce",
        "category": "E-commerce",
        "signatures": {
            "js": [
                r"woocommerce",
                r"wc-cart-fragments",
                r"wc_add_to_cart",
            ],
            "html": [
                r"woocommerce",
                r"wc-",
                r"woocommerce_cart",
            ],
            "headers": [
                r"WooCommerce",
            ],
        },
    },
    # Shopify
    "shopify": {
        "name": "Shopify",
        "category": "E-commerce",
        "signatures": {
            "js": [
                r"shopify\.com",
                r"Shopify",
                r"cdn\.shopify",
            ],
            "html": [
                r"shopify",
                r"Shopify\.theme",
            ],
            "headers": [
                r"shopify",
            ],
        },
    },
    # Razorpay
    "razorpay": {
        "name": "Razorpay",
        "category": "Payment Gateway",
        "signatures": {
            "js": [
                r"razorpay\.com",
                r"Razorpay",
            ],
            "html": [
                r"razorpay",
                r"data-razorpay",
            ],
        },
    },
    # Square
    "square": {
        "name": "Square",
        "category": "Payment Gateway",
        "signatures": {
            "js": [
                r"square\.com",
                r"sandbox\.web\.payments",
                r"Square\.PaymentForm",
            ],
            "html": [
                r"square",
                r"data-square",
            ],
        },
    },
    # Braintree
    "braintree": {
        "name": "Braintree",
        "category": "Payment Gateway",
        "signatures": {
            "js": [
                r"braintreegateway\.com",
                r"Braintree",
            ],
            "html": [
                r"braintree",
                r"data-braintree",
            ],
        },
    },
    # Authorize.net
    "authorizenet": {
        "name": "Authorize.net",
        "category": "Payment Gateway",
        "signatures": {
            "js": [
                r"authorize\.net",
                r"Accept\.js",
            ],
            "html": [
                r"authorizenet",
                r"authorize\.net",
            ],
        },
    },
    # DOKU
    "doku": {
        "name": "DOKU",
        "category": "Payment Gateway (ID)",
        "signatures": {
            "js": [
                r"doku\.com",
                r"DOKU",
            ],
            "html": [
                r"doku",
                r"data-doku",
            ],
        },
    },
    # Tripay
    "tripay": {
        "name": "Tripay",
        "category": "Payment Gateway (ID)",
        "signatures": {
            "js": [
                r"tripay\.co\.id",
                r"Tripay",
            ],
            "html": [
                r"tripay",
                r"data-tripay",
            ],
        },
    },
    # Ipaymu
    "ipaymu": {
        "name": "iPaymu",
        "category": "Payment Gateway (ID)",
        "signatures": {
            "js": [
                r"ipaymu\.com",
                r"iPaymu",
            ],
            "html": [
                r"ipaymu",
                r"data-ipaymu",
            ],
        },
    },
    # Duitku
    "duitku": {
        "name": "Duitku",
        "category": "Payment Gateway (ID)",
        "signatures": {
            "js": [
                r"duitku\.com",
                r"Duitku",
            ],
            "html": [
                r"duitku",
                r"data-duitku",
            ],
        },
    },
    # Adyen
    "adyen": {
        "name": "Adyen",
        "category": "Payment Gateway",
        "signatures": {
            "js": [
                r"adyen\.com",
                r"AdyenCheckout",
            ],
            "html": [
                r"adyen",
                r"data-adyen",
            ],
        },
    },
    # Klarna
    "klarna": {
        "name": "Klarna",
        "category": "Payment Gateway",
        "signatures": {
            "js": [
                r"klarna\.com",
                r"Klarna",
            ],
            "html": [
                r"klarna",
            ],
        },
    },
    # DOKU
    "gopay": {
        "name": "GoPay",
        "category": "E-Wallet (ID)",
        "signatures": {
            "js": [
                r"gopay\.co\.id",
                r"GoPay",
            ],
            "html": [
                r"gopay",
                r"go-pay",
            ],
        },
    },
    # OVO
    "ovo": {
        "name": "OVO",
        "category": "E-Wallet (ID)",
        "signatures": {
            "js": [
                r"ovo\.id",
                r"OVO",
            ],
            "html": [
                r"ovo",
            ],
        },
    },
    # Dana
    "dana": {
        "name": "Dana",
        "category": "E-Wallet (ID)",
        "signatures": {
            "js": [
                r"dana\.id",
                r"DANA",
            ],
            "html": [
                r"dana\.id",
                r"dana-id",
            ],
        },
    },
    # ShopeePay
    "shopeepay": {
        "name": "ShopeePay",
        "category": "E-Wallet (ID)",
        "signatures": {
            "js": [
                r"shopee\.co\.id",
                r"ShopeePay",
            ],
            "html": [
                r"shopeepay",
                r"shopee-pay",
            ],
        },
    },
    # QRIS
    "qris": {
        "name": "QRIS",
        "category": "QR Payment (ID)",
        "signatures": {
            "js": [
                r"qris",
            ],
            "html": [
                r"qris",
                r"qr-is",
            ],
        },
    },
}

# ═══════════════════════════════════════════════════════════
# CMS DETECTION
# ═══════════════════════════════════════════════════════════

CMS_SIGNATURES = {
    "WordPress": {
        "html": [r"wp-content", r"wp-includes", r"wordpress", r"wp-json"],
        "headers": [r"X-Powered-By.*WordPress"],
        "meta": [r"generator.*WordPress"],
    },
    "Shopify": {
        "html": [r"shopify", r"Shopify\.theme"],
        "headers": [r"shopify"],
    },
    "WooCommerce": {
        "html": [r"woocommerce", r"wc-"],
    },
    "Magento": {
        "html": [r"magento", r"Mage\."],
        "headers": [r"X-Powered-By.*Magento"],
    },
    "Laravel": {
        "headers": [r"Laravel", r"XSRF-TOKEN"],
        "cookies": [r"laravel_session"],
    },
    "Django": {
        "headers": [r"csrfmiddlewaretoken"],
        "cookies": [r"csrftoken", r"sessionid"],
    },
    "React": {
        "html": [r"__NEXT_DATA__", r"_react", r"react-root"],
        "meta": [r"generator.*React"],
    },
    "Next.js": {
        "html": [r"__NEXT_DATA__", r"_next/static"],
    },
    "Vue.js": {
        "html": [r"vue\.js", r"__vue__", r"data-v-"],
    },
    "Nuxt.js": {
        "html": [r"__NUXT__", r"_nuxt/"],
    },
    "Angular": {
        "html": [r"ng-version", r"angular"],
    },
    "Ghost": {
        "html": [r"ghost-", r"ghost/"],
        "headers": [r"X-Ghost"],
    },
    "Joomla": {
        "html": [r"joomla", r"/media/jui/"],
    },
    "Drupal": {
        "html": [r"drupal", r"Drupal\.settings"],
        "headers": [r"X-Generator.*Drupal"],
    },
    "Squarespace": {
        "html": [r"squarespace", r"static\.squarespace"],
    },
    "Wix": {
        "html": [r"wix\.com", r"Wix"],
    },
    "Static HTML": {
        "html": [r"<!DOCTYPE html>", r"<html"],
    },
}

# ═══════════════════════════════════════════════════════════
# SCANNER CLASS
# ═══════════════════════════════════════════════════════════

class GatewayScanner:
    """Scan websites for payment gateways and tech stack."""
    
    def __init__(self, timeout=15):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        })
    
    def scan(self, url, deep=False):
        """Scan a URL for gateways and CMS."""
        if not url.startswith(('http://', 'https://')):
            url = f"https://{url}"
        
        result = {
            "url": url,
            "timestamp": datetime.now().isoformat(),
            "status": None,
            "gateways": [],
            "cms": [],
            "tech": [],
            "headers": {},
            "cookies": [],
            "errors": [],
        }
        
        try:
            # Fetch page
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            result["status"] = resp.status_code
            result["final_url"] = resp.url
            result["headers"] = dict(resp.headers)
            result["cookies"] = [c.name for c in resp.cookies]
            
            html = resp.text.lower()
            headers_str = str(resp.headers).lower()
            
            # Detect gateways
            for gw_id, gw in GATEWAYS.items():
                matches = []
                
                # Check JS content
                if "js" in gw["signatures"]:
                    for pattern in gw["signatures"]["js"]:
                        if re.search(pattern, html, re.IGNORECASE):
                            matches.append(f"JS: {pattern[:30]}")
                
                # Check HTML content
                if "html" in gw["signatures"]:
                    for pattern in gw["signatures"]["html"]:
                        if re.search(pattern, html, re.IGNORECASE):
                            matches.append(f"HTML: {pattern[:30]}")
                
                # Check headers
                if "headers" in gw["signatures"]:
                    for pattern in gw["signatures"]["headers"]:
                        if re.search(pattern, headers_str, re.IGNORECASE):
                            matches.append(f"Header: {pattern[:30]}")
                
                # Check meta tags
                if "meta" in gw["signatures"]:
                    for pattern in gw["signatures"]["meta"]:
                        if re.search(pattern, html, re.IGNORECASE):
                            matches.append(f"Meta: {pattern[:30]}")
                
                if matches:
                    result["gateways"].append({
                        "id": gw_id,
                        "name": gw["name"],
                        "category": gw["category"],
                        "confidence": min(len(matches) * 25, 100),
                        "matches": matches[:3],
                    })
            
            # Detect CMS
            for cms_id, cms in CMS_SIGNATURES.items():
                matches = []
                
                if "html" in cms:
                    for pattern in cms["html"]:
                        if re.search(pattern, html, re.IGNORECASE):
                            matches.append(f"HTML: {pattern[:30]}")
                
                if "headers" in cms:
                    for pattern in cms["headers"]:
                        if re.search(pattern, headers_str, re.IGNORECASE):
                            matches.append(f"Header: {pattern[:30]}")
                
                if "meta" in cms:
                    for pattern in cms["meta"]:
                        if re.search(pattern, html, re.IGNORECASE):
                            matches.append(f"Meta: {pattern[:30]}")
                
                if "cookies" in cms:
                    for pattern in cms["cookies"]:
                        cookies_str = " ".join(result["cookies"])
                        if re.search(pattern, cookies_str, re.IGNORECASE):
                            matches.append(f"Cookie: {pattern[:30]}")
                
                if matches:
                    result["cms"].append({
                        "id": cms_id,
                        "name": cms_id,
                        "confidence": min(len(matches) * 30, 100),
                        "matches": matches[:3],
                    })
            
            # Deep scan - check additional pages
            if deep:
                result["deep_scan"] = self._deep_scan(url, resp.text)
            
        except requests.exceptions.SSLError:
            # Try HTTP if HTTPS fails
            try:
                url_http = url.replace("https://", "http://")
                resp = self.session.get(url_http, timeout=self.timeout, allow_redirects=True)
                result["status"] = resp.status_code
                result["final_url"] = resp.url
                result["note"] = "Used HTTP (SSL error)"
            except Exception as e:
                result["errors"].append(f"SSL Error: {str(e)[:100]}")
        except Exception as e:
            result["errors"].append(str(e)[:100])
        
        return result
    
    def _deep_scan(self, url, html):
        """Deep scan - check checkout, cart, etc."""
        deep_result = {
            "pages_checked": [],
            "additional_gateways": [],
        }
        
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        # Common checkout/cart paths
        paths = [
            "/checkout",
            "/cart",
            "/shop",
            "/pricing",
            "/buy",
            "/payment",
            "/store",
            "/wp-admin",
            "/admin",
        ]
        
        for path in paths:
            try:
                check_url = base + path
                resp = self.session.get(check_url, timeout=10, allow_redirects=True)
                if resp.status_code == 200:
                    deep_result["pages_checked"].append(path)
                    
                    html_lower = resp.text.lower()
                    for gw_id, gw in GATEWAYS.items():
                        for pattern in gw["signatures"].get("js", []):
                            if re.search(pattern, html_lower, re.IGNORECASE):
                                deep_result["additional_gateways"].append({
                                    "gateway": gw["name"],
                                    "found_at": path,
                                })
                                break
            except:
                pass
        
        return deep_result
    
    def print_result(self, result, verbose=False):
        """Print scan result."""
        url = result.get("final_url", result["url"])
        status = result.get("status", "?")
        
        # Status color
        if status == 200:
            status_str = f"{Fore.GREEN}{status}{Style.RESET_ALL}"
        elif status and status < 400:
            status_str = f"{Fore.YELLOW}{status}{Style.RESET_ALL}"
        else:
            status_str = f"{Fore.RED}{status}{Style.RESET_ALL}"
        
        print(f"\n{'='*60}")
        print(f"{Fore.CYAN}🔗 {url}{Style.RESET_ALL}")
        print(f"   Status: {status_str}")
        
        # Gateways
        if result["gateways"]:
            print(f"\n{Fore.GREEN}💳 Payment Gateways:{Style.RESET_ALL}")
            for gw in result["gateways"]:
                conf = gw["confidence"]
                if conf >= 70:
                    color = Fore.GREEN
                    icon = "✅"
                elif conf >= 40:
                    color = Fore.YELLOW
                    icon = "⚠️"
                else:
                    color = Fore.RED
                    icon = "❓"
                
                print(f"   {icon} {color}{gw['name']}{Style.RESET_ALL} ({gw['category']})")
                if verbose:
                    for match in gw["matches"]:
                        print(f"      └─ {match}")
        else:
            print(f"\n{Fore.YELLOW}💳 No payment gateways detected{Style.RESET_ALL}")
        
        # CMS
        if result["cms"]:
            print(f"\n{Fore.GREEN}🖥️  CMS/Platform:{Style.RESET_ALL}")
            for cms in result["cms"]:
                print(f"   • {cms['name']} ({cms['confidence']}% confidence)")
        
        # Headers (verbose)
        if verbose and result.get("headers"):
            print(f"\n{Fore.GREEN}📋 Key Headers:{Style.RESET_ALL}")
            for h in ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]:
                if h in result["headers"]:
                    print(f"   • {h}: {result['headers'][h]}")
        
        # Deep scan
        if result.get("deep_scan"):
            ds = result["deep_scan"]
            if ds["pages_checked"]:
                print(f"\n{Fore.GREEN}🔍 Deep Scan:{Style.RESET_ALL}")
                print(f"   Pages checked: {', '.join(ds['pages_checked'])}")
                if ds["additional_gateways"]:
                    for ag in ds["additional_gateways"]:
                        print(f"   • {ag['gateway']} found at {ag['found_at']}")
        
        # Errors
        if result["errors"]:
            print(f"\n{Fore.RED}❌ Errors:{Style.RESET_ALL}")
            for err in result["errors"]:
                print(f"   • {err}")
        
        print(f"{'='*60}")
    
    def save_results(self, results, output_dir="scan_results"):
        """Save results to JSON."""
        Path(output_dir).mkdir(exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = Path(output_dir) / f"scan_{timestamp}.json"
        
        with open(filepath, "w") as f:
            json.dump(results, f, indent=2, default=str)
        
        print(f"\n{Fore.GREEN}[+] Results saved: {filepath}{Style.RESET_ALL}")
        return filepath


# ═══════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════

def print_banner():
    banner = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════╗
║                                                          ║
║   ███████╗ ██████╗ ██████╗ ███████╗███████╗████████╗     ║
║   ██╔════╝██╔═══██╗██╔══██╗██╔════╝██╔════╝╚══██╔══╝     ║
║   █████╗  ██║   ██║██████╔╝█████╗  ███████╗   ██║        ║
║   ██╔══╝  ██║   ██║██╔══██╗██╔══╝  ╚════██║   ██║        ║
║   ██║     ╚██████╔╝██║  ██║███████╗███████║   ██║        ║
║   ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚══════╝╚══════╝   ╚═╝        ║
║                                                          ║
║         Payment Gateway Detection Tool                   ║
║                    v1.0 by Kamen7402                     ║
║                                                          ║
╚══════════════════════════════════════════════════════════╝
{Style.RESET_ALL}"""
    print(banner)


def main():
    parser = argparse.ArgumentParser(
        description="Gateway Scanner - Detect payment gateways from websites",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s https://example.com              # Scan single site
  %(prog)s example.com --deep               # Deep scan
  %(prog)s -f urls.txt                      # Scan multiple sites
  %(prog)s example.com -o results           # Save results
  %(prog)s example.com -v                   # Verbose output

Detected Gateways:
  Stripe, PayPal, Midtrans, Xendit, Razorpay, Square,
  Braintree, Authorize.net, Adyen, Klarna, DOKU, Tripay,
  iPaymu, Duitku, GoPay, OVO, Dana, ShopeePay, QRIS

Detected CMS:
  WordPress, Shopify, WooCommerce, Magento, Laravel,
  Django, React, Next.js, Vue.js, Nuxt.js, Angular,
  Ghost, Joomla, Drupal, Squarespace, Wix
        """,
    )
    
    parser.add_argument("url", nargs="?", help="Target URL to scan")
    parser.add_argument("-f", "--file", help="File with URLs (one per line)")
    parser.add_argument("--deep", action="store_true", help="Deep scan (check more pages)")
    parser.add_argument("-o", "--output", help="Output directory")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--json", action="store_true", help="Output JSON only")
    parser.add_argument("--timeout", type=int, default=15, help="Request timeout (default: 15)")
    
    args = parser.parse_args()
    
    if not args.url and not args.file:
        parser.print_help()
        return
    
    print_banner()
    
    scanner = GatewayScanner(timeout=args.timeout)
    results = []
    
    # Collect URLs
    urls = []
    if args.url:
        urls.append(args.url)
    if args.file:
        with open(args.file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    urls.append(line)
    
    # Scan
    print(f"{Fore.CYAN}Scanning {len(urls)} target(s)...{Style.RESET_ALL}\n")
    
    for url in tqdm(urls, desc="Scanning", bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt}"):
        result = scanner.scan(url, deep=args.deep)
        results.append(result)
        
        if not args.json:
            scanner.print_result(result, verbose=args.verbose)
    
    # JSON output
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    
    # Save results
    if results:
        scanner.save_results(results, args.output or "scan_results")
    
    # Summary
    if not args.json:
        total_gw = sum(len(r["gateways"]) for r in results)
        total_cms = sum(len(r["cms"]) for r in results)
        print(f"\n{Fore.CYAN}📊 Summary:{Style.RESET_ALL}")
        print(f"   Sites scanned: {len(results)}")
        print(f"   Gateways found: {total_gw}")
        print(f"   CMS detected: {total_cms}")
        print()


if __name__ == "__main__":
    main()
