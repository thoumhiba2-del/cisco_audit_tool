from model.interface import Interface
from model.acl import ACL

class Device:
    def __init__(self, hostname):
        self.hostname = hostname
        self.interfaces = []
        self.acls = []
        self.ssh_enabled = False
        self.telnet_enabled = False
        # Les 2 nouvelles propriétés
        self.password_encryption = False
        self.snmp_communities = []

    def add_interface(self, interface: Interface):
        self.interfaces.append(interface)
        
    def add_acl(self, acl: ACL):
        self.acls.append(acl)