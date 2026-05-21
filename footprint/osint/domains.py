def owned_domain_checklist(domain: str) -> list[str]:
    return [
        f"Confirm you own {domain} before any checks.",
        "Review WHOIS/RDAP privacy at the registrar.",
        "Review DNS records for personal emails, names, or addresses.",
        "Review certificate transparency logs manually for exposed subdomains.",
        "Review public contact pages, robots.txt, sitemap, and archived pages.",
        "Prepare deindex requests for stale pages after source removal.",
    ]
