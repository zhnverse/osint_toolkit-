import socket
import json

# Common subdomains for brute-force
COMMON_SUBDOMAINS = [
    'www', 'mail', 'ftp', 'smtp', 'pop', 'imap', 'webmail', 'ns1', 'ns2',
    'vpn', 'remote', 'admin', 'portal', 'api', 'dev', 'staging', 'test',
    'beta', 'app', 'docs', 'blog', 'shop', 'store', 'login', 'auth',
    'cdn', 'assets', 'static', 'm', 'mobile', 'secure', 'support', 'help',
    'git', 'gitlab', 'github', 'jenkins', 'jira', 'confluence', 'wiki',
    'old', 'new', 'backup', 'db', 'database', 'sql', 'mysql', 'redis',
    'internal', 'intranet', 'corp', 'office', 'hr', 'finance', 'it',
    'monitor', 'metrics', 'grafana', 'kibana', 'elastic', 'logs',
    'smtp', 'smtp2', 'mx', 'mx1', 'mx2', 'mail2', 'webmail', 'exchange',
    'autodiscover', 'autodiscovery', 'owa', 'cpanel', 'whm', 'plesk',
    'dashboard', 'panel', 'backend', 'frontend', 'status', 'uptime',
]

def whois_lookup(domain):
    """Perform a WHOIS lookup on a domain."""
    try:
        import whois
        w = whois.whois(domain)
        result = {
            "domain_name": str(w.domain_name),
            "registrar": str(w.registrar),
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "updated_date": str(w.updated_date),
            "name_servers": str(w.name_servers),
            "status": str(w.status),
            "emails": str(w.emails),
            "org": str(w.org),
            "country": str(w.country),
        }
        return result
    except ImportError:
        return {"error": "python-whois not installed. Run: pip install python-whois"}
    except Exception as e:
        return {"error": str(e)}


def dns_records(domain):
    """Enumerate DNS records: A, AAAA, MX, TXT, CNAME, NS."""
    try:
        import dns.resolver
    except ImportError:
        return {"error": "dnspython not installed. Run: pip install dnspython"}
    
    result = {}
    record_types = ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA']
    
    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=5)
            result[rtype] = [str(r) for r in answers]
        except Exception:
            result[rtype] = []
    
    return result


def reverse_dns(ip):
    """Perform reverse DNS lookup on an IP address."""
    try:
        import dns.reversename
        import dns.resolver
        rev_name = dns.reversename.from_address(ip)
        answers = dns.resolver.resolve(rev_name, 'PTR', lifetime=5)
        return {"ip": ip, "hostnames": [str(r) for r in answers]}
    except ImportError:
        return {"error": "dnspython not installed. Run: pip install dnspython"}
    except Exception as e:
        return {"ip": ip, "hostnames": [], "error": str(e)}


def check_zone_transfer(domain):
    """Attempt a DNS zone transfer (AXFR) against all NS servers."""
    try:
        import dns.resolver
        import dns.zone
        import dns.query
    except ImportError:
        return {"error": "dnspython not installed. Run: pip install dnspython"}
    
    results = {}
    try:
        ns_records = dns.resolver.resolve(domain, 'NS', lifetime=5)
        ns_servers = [str(r) for r in ns_records]
    except Exception as e:
        return {"error": f"Could not get NS records: {e}"}
    
    for ns in ns_servers:
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(ns, domain, timeout=5))
            records = []
            for name, node in zone.nodes.items():
                records.append(str(name))
            results[ns] = {"success": True, "records": records}
        except Exception as e:
            results[ns] = {"success": False, "error": str(e)}
    
    return {"domain": domain, "zone_transfer": results}


def enumerate_subdomains(domain, wordlist=None, timeout=2):
    """Enumerate subdomains via DNS brute-force."""
    words = wordlist or COMMON_SUBDOMAINS
    found = []
    
    for sub in words:
        target = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(target)
            found.append({"subdomain": target, "ip": ip})
        except socket.gaierror:
            continue
        except Exception:
            continue
    
    return {"domain": domain, "found_subdomains": found, "total": len(found)}


def full_recon(domain):
    """Run all recon modules against a domain and return combined results."""
    return {
        "domain": domain,
        "whois": whois_lookup(domain),
        "dns_records": dns_records(domain),
        "zone_transfer": check_zone_transfer(domain),
        "subdomains": enumerate_subdomains(domain),
    }
