SHODAN_DORKS = {
    "Apache 2.4":         'apache 2.4',
    "Open MongoDB":       'product:"MongoDB" port:27017',
    "Open Elasticsearch": 'product:"Elastic" port:9200',
    "Open Redis":         'port:6379 product:"Redis"',
    "Jenkins":            'product:"Jenkins" http.title:"Dashboard"',
    "RDP exposed":        'port:3389 product:"Remote Desktop"',
    "FTP Anonymous":      'ftp port:21',
    "Webcams":            'product:"webcam" has_screenshot:true',
    "SCADA/ICS":          'product:"SCADA" OR product:"Modbus"',
    "Open MySQL":         'port:3306 product:"MySQL"',
    "SSH banners":        'port:22 product:"OpenSSH"',
    "Kibana dashboards":  'product:"Kibana" port:5601',
    "Open Docker API":    'port:2375 product:"Docker"',
    "Printers":           'device:"printer"',
}


def search(query, api_key, limit=10):
    """Search Shodan with a query string."""
    try:
        import shodan
    except ImportError:
        return {"error": "shodan not installed. Run: pip install shodan"}
    
    try:
        api = shodan.Shodan(api_key)
        results = api.search(query, limit=limit)
        output = []
        for match in results.get('matches', []):
            output.append({
                "ip": match.get('ip_str', 'N/A'),
                "port": match.get('port', 'N/A'),
                "org": match.get('org', 'N/A'),
                "hostnames": match.get('hostnames', []),
                "country": match.get('location', {}).get('country_name', 'N/A'),
                "banner": match.get('data', '')[:300],
                "os": match.get('os', 'N/A'),
                "vulns": list(match.get('vulns', {}).keys()),
            })
        return {
            "query": query,
            "total_results": results.get('total', 0),
            "returned": len(output),
            "matches": output
        }
    except Exception as e:
        return {"error": str(e)}


def host_info(ip, api_key):
    """Get detailed Shodan info for a specific IP."""
    try:
        import shodan
    except ImportError:
        return {"error": "shodan not installed. Run: pip install shodan"}
    
    try:
        api = shodan.Shodan(api_key)
        host = api.host(ip)
        return {
            "ip": ip,
            "hostnames": host.get('hostnames', []),
            "org": host.get('org', 'N/A'),
            "country": host.get('country_name', 'N/A'),
            "city": host.get('city', 'N/A'),
            "isp": host.get('isp', 'N/A'),
            "os": host.get('os', 'N/A'),
            "last_update": host.get('last_update', 'N/A'),
            "tags": host.get('tags', []),
            "ports": host.get('ports', []),
            "vulns": list(host.get('vulns', {}).keys()),
            "services": [
                {
                    "port": s['port'],
                    "transport": s.get('transport', 'tcp'),
                    "product": s.get('product', ''),
                    "version": s.get('version', ''),
                    "banner": s.get('data', '')[:200],
                }
                for s in host.get('data', [])
            ]
        }
    except Exception as e:
        return {"error": str(e)}


def dork_examples():
    """Return a dictionary of useful Shodan dorks."""
    return SHODAN_DORKS
