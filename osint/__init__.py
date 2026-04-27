"""
OSINT package: metadata extraction, domain recon, Shodan querying.
"""
from .metadata import extract
from .domain_recon import whois_lookup, dns_records, reverse_dns, check_zone_transfer, enumerate_subdomains, full_recon
from .shodan_query import search as shodan_search, host_info as shodan_host_info, dork_examples

__all__ = [
    'extract',
    'whois_lookup', 'dns_records', 'reverse_dns', 'check_zone_transfer',
    'enumerate_subdomains', 'full_recon',
    'shodan_search', 'shodan_host_info', 'dork_examples',
]
