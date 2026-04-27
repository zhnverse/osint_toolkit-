# OSINT Toolkit

An automated reconnaissance suite designed for bug bounties and security infrastructure mapping.

## Features
- **Metadata Analyzer**: Parses EXIF, PDF, and DOCX data to trace GPS coordinates, user author tags, and software artifacting. 
- **Domain Recon**: Extensively enumerates DNS configurations, attempts zone-transfers, and finds hidden subdomains on scope.
- **Shodan Query**: Identifies open endpoints (like unprotected MongoDB ports or RDP interfaces) automatically using integrated Shodan libraries.

## Usage
```bash
# Recon a domain extensively
python3 main.py domain --target example.com --all

# Search Shodan using integrated dorks
python3 main.py shodan --dorks
python3 main.py shodan --query "product:Jenkins" --api-key <YOUR_KEY>

# Extract metadata
python3 main.py metadata --file target.pdf
```
