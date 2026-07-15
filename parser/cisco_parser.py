import re
from model.interface import Interface
from model.acl import ACL, ACE

class CiscoParser:
    def __init__(self):
        self.ip_pattern = re.compile(r"ip address (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)")

    def parse_blocks(self, lines: list[str]) -> list[dict]:
        blocks = []
        current = None
        for line in lines:
            if not line.startswith(" ") and not line.startswith("\t"):
                if current:
                    blocks.append(current)
                current = {"header": line.strip(), "body": []}
            else:
                if current:
                    current["body"].append(line.strip())
        if current:
            blocks.append(current)
        return blocks

    def parse_interface(self, block: dict) -> Interface:
        name = block["header"].replace("interface ", "").strip()
        interf = Interface(name)

        for line in block["body"]:
            if "shutdown" in line and "no shutdown" not in line:
                interf.is_active = False
            elif "switchport mode trunk" in line:
                interf.mode = "trunk"
            elif "switchport mode access" in line:
                interf.mode = "access"
            elif "switchport port-security" in line:
                interf.port_security = True
            elif "switchport access vlan" in line:
                interf.access_vlan = int(line.split()[-1])
            elif "switchport trunk native vlan" in line:
                interf.native_vlan = int(line.split()[-1])
            
            match = self.ip_pattern.search(line)
            if match:
                interf.ip = match.group(1)
                interf.mask = match.group(2)

        return interf
    
    def parse_line_vty(self, block: dict, device):
        for line in block["body"]:
            if "transport input ssh" in line:
                device.ssh_enabled = True
            elif "transport input telnet" in line or "transport input all" in line:
                device.telnet_enabled = True

    def parse_acl(self, block: dict) -> ACL:
        parts = block["header"].split()
        name = parts[-1] if len(parts) > 0 else "UNKNOWN"
        acl = ACL(name)
        
        for line in block["body"]:
            line_parts = line.strip().split()
            if len(line_parts) >= 4 and line_parts[0] in ["permit", "deny"]:
                action = line_parts[0]
                protocol = line_parts[1]
                src = line_parts[2]
                dst = line_parts[3] if len(line_parts) > 3 else "any"
                port = line_parts[-1] if "eq" in line_parts else None
                acl.entries.append(ACE(action, protocol, src, dst, port))
                
        return acl
    def parse_globals(self, block: dict, device):
        """Analyse les commandes globales du routeur."""
        header = block["header"]
        if header == "service password-encryption":
            device.password_encryption = True
        elif header.startswith("snmp-server community"):
            # ex: snmp-server community public RO
            parts = header.split()
            if len(parts) >= 3:
                device.snmp_communities.append(parts[2])