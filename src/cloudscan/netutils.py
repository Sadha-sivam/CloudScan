"""Port catalogues used by the network rules."""

SSH_PORTS = {22: "SSH"}
RDP_PORTS = {3389: "RDP"}
DATABASE_PORTS = {
    1433: "Microsoft SQL Server", 1521: "Oracle", 3306: "MySQL/MariaDB", 5432: "PostgreSQL",
    5439: "Amazon Redshift", 5984: "CouchDB", 6379: "Redis", 9042: "Cassandra", 9200: "Elasticsearch",
    9300: "Elasticsearch (transport)", 11211: "Memcached", 27017: "MongoDB", 27018: "MongoDB (shard)",
}
RISKY_SERVICE_PORTS = {
    21: "FTP", 23: "Telnet", 111: "rpcbind", 135: "MS RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
    445: "SMB", 2049: "NFS", 2375: "Docker API (unencrypted)", 2379: "etcd client", 2380: "etcd peer",
    5900: "VNC", 5985: "WinRM (HTTP)", 5986: "WinRM (HTTPS)", 10250: "Kubelet API",
}
