class ACE:
    def __init__(self, action, protocol, src, dst, port=None):
        self.action = action      # permit | deny
        self.protocol = protocol  # ip | tcp | udp
        self.src = src
        self.dst = dst
        self.port = port

    def __repr__(self):
        return f"{self.action} {self.protocol} {self.src} -> {self.dst} (Port: {self.port})"

class ACL:
    def __init__(self, name):
        self.name = name
        self.entries = [] # Liste d'objets ACE

    def __repr__(self):
        return f"<ACL: {self.name} | {len(self.entries)} règles>"