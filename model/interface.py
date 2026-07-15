class Interface:
    def __init__(self, name, ip=None, mask=None, is_active=True):
        self.name = name
        self.ip = ip
        self.mask = mask
        self.is_active = is_active
        self.mode = None 
        self.port_security = False
        self.access_vlan = 1
        self.native_vlan = 1