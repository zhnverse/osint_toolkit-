#!/usr/bin/env python3
"""
OSINT Automation Toolkit
Metadata parsing, Domain Recon, Shodan Mapping
"""

import argparse
import sys
import json
import os

def print_json(data):
    print(json.dumps(data, indent=2, default=str))

def section(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")

def cmd_metadata(args):
    from osint.metadata import extract
    section(f"Metadata Extraction — {args.file}")
    result = extract(args.file)
    print_json(result)

def cmd_domain(args):
    from osint import domain_recon as dr
    domain = args.target
    if args.all:
        section(f"Full Domain Recon — {domain}")
        print_json(dr.full_recon(domain))
    else:
        if args.dns:
            print_json(dr.dns_records(domain))

def cmd_shodan(args):
    from osint.shodan_query import search, host_info, dork_examples
    if args.dorks:
        section("Shodan Dork Examples")
        for name, dork in dork_examples().items():
            print(f"  [{name}]\n    {dork}\n")
        return

    api_key = args.api_key or os.environ.get('SHODAN_API_KEY', '')
    if args.query:
        print_json(search(args.query, api_key))
    elif args.host:
        print_json(host_info(args.host, api_key))

def main():
    parser = argparse.ArgumentParser(prog='osint_toolkit')
    subparsers = parser.add_subparsers(dest='osint_type', required=True)

    m = subparsers.add_parser('metadata')
    m.add_argument('--file', required=True)
    m.set_defaults(func=cmd_metadata)

    d = subparsers.add_parser('domain')
    d.add_argument('--target', required=True)
    d.add_argument('--all', action='store_true')
    d.add_argument('--dns', action='store_true')
    d.set_defaults(func=cmd_domain)

    s = subparsers.add_parser('shodan')
    s.add_argument('--query')
    s.add_argument('--host')
    s.add_argument('--api-key')
    s.add_argument('--dorks', action='store_true')
    s.set_defaults(func=cmd_shodan)

    args = parser.parse_args()
    args.func(args)

if __name__ == '__main__':
    main()
