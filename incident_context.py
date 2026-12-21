from ipaddress import ip_address, ip_network

ZONES = {
    "192.168.10.0/24": "Headquarters",
    "192.168.20.0/24": "Branch 1",
    "192.168.30.0/24": "Branch 2",
    "192.168.40.0/24": "DMZ"
}

SERVICES = {
    "192.168.40.100": "Corporate Portal",
    "192.168.40.101": "HR Portal",
    "192.168.40.102": "Finance Portal"
}

def get_zone(address):
    for network, name in ZONES.items():
        if ip_address(address) in ip_network(network):
            return name
    return "Unknown Network"

def enrich_incident(incident):
    result = dict(incident)
    result["source_zone"] = get_zone(incident["source"])
    result["destination_zone"] = get_zone(incident["destination"])
    result["target_service"] = SERVICES.get(
        incident["destination"], "Network Host"
    )

    if incident["status"] == "CORRELATED":
        result["recommendation"] = (
            "Review source activity and verify access authorization."
        )
    elif incident["status"] == "FIREWALL_ONLY":
        result["recommendation"] = (
            "Review firewall policy and IDS visibility."
        )
    else:
        result["recommendation"] = (
            "Investigate alerts and verify firewall evidence."
        )

    return result
