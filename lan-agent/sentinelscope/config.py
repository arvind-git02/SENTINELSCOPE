"""Application configuration, port profiles, service maps, and policy constants."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("SENTINELSCOPE_DATA_DIR", BASE_DIR / "data"))
REPORTS_DIR = Path(os.environ.get("SENTINELSCOPE_REPORTS_DIR", BASE_DIR / "reports"))
DB_PATH = Path(os.environ.get("SENTINELSCOPE_DB_PATH", DATA_DIR / "sentinelscope.db"))

# Safety & performance bounds for Windows local network auditing
MAX_CIDR_HOSTS = 256
MAX_CUSTOM_PORTS = 1000
DISCOVERY_TIMEOUT_SEC = 0.8
PORT_SCAN_TIMEOUT_SEC = 0.75
BANNER_TIMEOUT_SEC = 1.5
HTTP_TIMEOUT_SEC = 3.0
MAX_CONCURRENT_WORKERS = 64

SEVERITY_LEVELS = ("critical", "high", "medium", "low", "informational")

SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 7,
    "low": 2,
    "informational": 0,
}

AUTHORIZED_USE_NOTICE = (
    "Authorized use only. SENTINELSCOPE must be used only on devices and networks "
    "that the operator owns or has explicit permission to assess. Obtain approval "
    "from the network owner before scanning. Do not use the application to access, "
    "disrupt, or test third-party systems without authorization. Follow applicable "
    "institutional policies and laws, and stop an assessment if permission is withdrawn."
)

SCOPE_AND_LIMITATIONS = [
    "Intended only for networks and systems that the user owns or has explicit permission to assess.",
    "Focuses on selected TCP services and a defined set of common configuration and HTTP header checks.",
    "An open port or detected service is not automatically a vulnerability; findings must be interpreted in context.",
    "Results may be incomplete or include false positives and should be validated by a qualified administrator.",
    "Detection depends on network reachability, Windows/host firewall rules, permissions, and available service banners.",
    "SENTINELSCOPE does not exploit vulnerabilities, bypass access controls, or make unauthorized changes to target systems.",
]

# Common TCP ports used for reachability probes during pure-Python discovery
DISCOVERY_PROBE_PORTS = [80, 443, 445, 135, 22, 3389, 8080]

PORT_PROFILES: dict[str, list[int]] = {
    "quick": [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
        443, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443,
    ],
    "standard": [
        20, 21, 22, 23, 25, 53, 80, 110, 111, 135,
        139, 143, 389, 443, 445, 465, 587, 636, 993, 995,
        1433, 1521, 1723, 2049, 2121, 2375, 2376, 3000, 3306, 3389,
        5000, 5432, 5672, 5900, 5985, 5986, 6379, 8000, 8008, 8080,
        8081, 8443, 8888, 9000, 9090, 9200, 11211, 27017,
    ],
    "comprehensive": sorted({
        20, 21, 22, 23, 25, 43, 53, 69, 79, 80, 81, 88, 102, 110, 111, 113,
        119, 135, 139, 143, 161, 179, 199, 389, 427, 443, 444, 445, 465,
        500, 512, 513, 514, 515, 543, 544, 548, 554, 587, 631, 636, 873,
        902, 990, 993, 995, 1025, 1080, 1194, 1433, 1434, 1521, 1720, 1723,
        1883, 2049, 2121, 2181, 2375, 2376, 2483, 2484, 3000, 3128, 3268,
        3306, 3389, 3690, 4000, 4443, 4567, 4848, 5000, 5001, 5060, 5432,
        5555, 5601, 5672, 5800, 5900, 5984, 5985, 5986, 6000, 6379, 6443,
        7001, 7077, 7474, 8000, 8008, 8009, 8080, 8081, 8088, 8090, 8181,
        8443, 8888, 9000, 9042, 9090, 9092, 9100, 9200, 9300, 9443, 10000,
        11211, 15672, 27017, 27018, 50000,
    }),
    "extended": sorted({
        7, 9, 13, 17, 19, 20, 21, 22, 23, 25, 26, 37, 42, 43, 49, 53, 70, 79,
        80, 81, 82, 83, 84, 85, 88, 90, 99, 102, 106, 109, 110, 111, 113, 119,
        135, 139, 143, 144, 161, 179, 199, 254, 255, 280, 311, 389, 427, 443,
        444, 445, 464, 465, 497, 500, 512, 513, 514, 515, 520, 543, 544, 548,
        554, 587, 593, 623, 625, 631, 636, 646, 648, 666, 783, 800, 808, 843,
        873, 902, 912, 989, 990, 992, 993, 995, 1000, 1024, 1025, 1026, 1027,
        1028, 1029, 1080, 1099, 1110, 1194, 1214, 1234, 1311, 1337, 1352, 1433,
        1434, 1494, 1521, 1524, 1604, 1720, 1723, 1755, 1801, 1812, 1883, 1900,
        2000, 2001, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 2100, 2121, 2181,
        2222, 2375, 2376, 2379, 2380, 2401, 2483, 2484, 2601, 2717, 2869, 3000,
        3001, 3128, 3260, 3268, 3269, 3306, 3333, 3389, 3535, 3690, 3800, 4000,
        4045, 4125, 4200, 4369, 4443, 4444, 4500, 4567, 4662, 4848, 4899, 5000,
        5001, 5003, 5009, 5050, 5051, 5060, 5061, 5101, 5190, 5222, 5353, 5357,
        5432, 5500, 5555, 5601, 5631, 5666, 5672, 5800, 5900, 5901, 5984, 5985,
        5986, 6000, 6001, 6129, 6379, 6443, 6543, 6646, 6667, 7000, 7001, 7002,
        7070, 7077, 7474, 7777, 8000, 8001, 8008, 8009, 8010, 8020, 8080, 8081,
        8082, 8088, 8090, 8118, 8181, 8200, 8333, 8400, 8443, 8500, 8834, 8883,
        8888, 9000, 9001, 9042, 9080, 9090, 9091, 9092, 9100, 9200, 9300, 9418,
        9443, 9999, 10000, 10250, 11211, 15672, 27017, 27018, 28017, 50000,
    }),
}

PORT_SERVICE_MAP: dict[int, tuple[str, str]] = {
    20: ("ftp-data", "FTP Data Transfer"),
    21: ("ftp", "File Transfer Protocol (cleartext)"),
    22: ("ssh", "Secure Shell (SSH)"),
    23: ("telnet", "Telnet Remote Terminal (cleartext)"),
    25: ("smtp", "Simple Mail Transfer Protocol"),
    53: ("dns", "Domain Name System"),
    80: ("http", "Hypertext Transfer Protocol (cleartext web)"),
    81: ("http-alt", "Alternate HTTP Web Service"),
    88: ("kerberos", "Kerberos Authentication"),
    110: ("pop3", "Post Office Protocol v3"),
    111: ("rpcbind", "ONC RPC Portmapper"),
    135: ("msrpc", "Microsoft Windows RPC Endpoint Mapper"),
    139: ("netbios-ssn", "NetBIOS Session Service"),
    143: ("imap", "Internet Message Access Protocol"),
    389: ("ldap", "Lightweight Directory Access Protocol"),
    443: ("https", "HTTP over TLS/SSL"),
    445: ("microsoft-ds", "Windows SMB / File Sharing"),
    465: ("smtps", "SMTP over TLS"),
    512: ("exec", "Remote Process Execution (rexec)"),
    513: ("login", "Remote Login (rlogin)"),
    514: ("shell", "Remote Shell (rsh)"),
    548: ("afp", "Apple Filing Protocol"),
    554: ("rtsp", "Real Time Streaming Protocol"),
    587: ("submission", "SMTP Mail Submission"),
    631: ("ipp", "Internet Printing Protocol"),
    636: ("ldaps", "LDAP over TLS/SSL"),
    873: ("rsync", "Rsync File Synchronization"),
    990: ("ftps", "FTP over TLS/SSL"),
    993: ("imaps", "IMAP over TLS/SSL"),
    995: ("pop3s", "POP3 over TLS/SSL"),
    1080: ("socks", "SOCKS Proxy"),
    1433: ("ms-sql-s", "Microsoft SQL Server"),
    1521: ("oracle", "Oracle Database Listener"),
    1723: ("pptp", "Point-to-Point Tunneling Protocol VPN"),
    1883: ("mqtt", "MQTT Message Broker (unencrypted)"),
    2049: ("nfs", "Network File System"),
    2121: ("ftp-proxy", "Alternate FTP Service"),
    2375: ("docker", "Docker Engine API (unencrypted)"),
    2376: ("docker-tls", "Docker Engine API (TLS)"),
    2379: ("etcd-client", "etcd Cluster Client API"),
    2380: ("etcd-peer", "etcd Cluster Peer API"),
    3000: ("http-dev", "Web / Node.js Development Server"),
    3128: ("squid-http", "HTTP Proxy Service"),
    3268: ("msft-gc", "Active Directory Global Catalog (LDAP)"),
    3269: ("msft-gc-ssl", "Active Directory Global Catalog (LDAPS)"),
    3306: ("mysql", "MySQL / MariaDB Database"),
    3389: ("ms-wbt-server", "Windows Remote Desktop Protocol (RDP)"),
    5000: ("http-app", "Application / Flask / UPnP Web Service"),
    5050: ("http-app", "Web Application / Dashboard Service"),
    5357: ("wsdapi", "Windows Web Services for Devices (WSDAPI)"),
    5432: ("postgresql", "PostgreSQL Database"),
    5601: ("kibana", "Kibana Web Interface"),
    5672: ("amqp", "AMQP / RabbitMQ Broker"),
    5900: ("vnc", "Virtual Network Computing (VNC)"),
    5985: ("wsman", "Windows Remote Management (WinRM HTTP)"),
    5986: ("wsmans", "Windows Remote Management (WinRM HTTPS)"),
    6379: ("redis", "Redis In-Memory Data Store"),
    6443: ("kubernetes-api", "Kubernetes API Server"),
    8000: ("http-alt", "Alternate HTTP Web Service"),
    8008: ("http-alt", "Alternate HTTP Web Service"),
    8080: ("http-proxy", "HTTP Proxy / Web Application Server"),
    8081: ("http-alt", "Alternate HTTP Web Service"),
    8443: ("https-alt", "Alternate HTTPS Web Service"),
    8883: ("mqtts", "MQTT over TLS"),
    8888: ("http-alt", "Alternate HTTP / Jupyter Web Service"),
    9000: ("http-app", "Application / Management Web Service"),
    9090: ("http-mgmt", "Web Management Console"),
    9200: ("elasticsearch", "Elasticsearch HTTP API"),
    10250: ("kubelet", "Kubernetes Kubelet API"),
    11211: ("memcached", "Memcached Key-Value Store"),
    15672: ("rabbitmq-mgmt", "RabbitMQ Management UI"),
    27017: ("mongodb", "MongoDB Database"),
}

HTTP_PORTS = {80, 81, 82, 3000, 3001, 4200, 5000, 5050, 8000, 8001, 8008, 8080, 8081, 8082, 8088, 8090, 8181, 8500, 8888, 9000, 9080, 9090, 5601, 15672}
HTTPS_PORTS = {443, 4443, 8443, 9443}
