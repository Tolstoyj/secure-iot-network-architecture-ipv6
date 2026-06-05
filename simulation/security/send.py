import json
from scapy.all import Ether, IPv6, ICMPv6ND_NA, ICMPv6NDOptDstLLAddr, Raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from simulation.security.cga import CGA

class SEND:
    """Secure Neighbor Discovery (SEND) Simulator."""
    
    def __init__(self, cga: CGA):
        self.cga = cga
        
    def sign_na_packet(self, pkt):
        """
        Signs a Neighbor Advertisement packet using the CGA private key.
        The signature covers the IPv6 header and ICMPv6 payload.
        We append the signature and the public key to the packet payload.
        """
        if not pkt.haslayer(ICMPv6ND_NA):
            return pkt
            
        # Serialize the packet to bytes for signing (excluding mutable fields like hop limit)
        # For simulation, we sign the target IP and MAC address to bind them
        target_ip = pkt[ICMPv6ND_NA].tgt
        mac = pkt["ICMPv6 ND Opt Destination Link-Local Address"].lladdr if pkt.haslayer("ICMPv6 ND Opt Destination Link-Local Address") else ""
        
        message = f"{target_ip}|{mac}".encode('utf-8')
        
        signature = self.cga.private_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        # Attach RSA Signature Option and CGA Option (simulated via JSON in Raw payload)
        send_options = {
            "cga_pub_key": self.cga.get_public_key_bytes().hex(),
            "signature": signature.hex()
        }
        
        signed_pkt = pkt.copy()
        signed_pkt /= Raw(load=json.dumps(send_options).encode('utf-8'))
        
        return signed_pkt
        
    @staticmethod
    def verify_na_packet(pkt) -> bool:
        """
        Verifies a SEND-protected Neighbor Advertisement.
        Returns True if valid, False if spoofed or unsigned.
        """
        if not pkt.haslayer(ICMPv6ND_NA):
            return True # Not an NA, ignore
            
        target_ip = pkt[ICMPv6ND_NA].tgt
        mac = pkt["ICMPv6 ND Opt Destination Link-Local Address"].lladdr if pkt.haslayer("ICMPv6 ND Opt Destination Link-Local Address") else ""
        
        if not pkt.haslayer(Raw):
            # No SEND options attached! This is a baseline unsecured packet.
            return False
            
        try:
            send_options = json.loads(pkt[Raw].load.decode('utf-8'))
            pub_key_bytes = bytes.fromhex(send_options["cga_pub_key"])
            signature = bytes.fromhex(send_options["signature"])
            
            # 1. Verify CGA ownership (Does this public key match the IP address?)
            # To do this cleanly, we need a temporary CGA instance just for verification logic
            temp_cga = CGA()
            if not temp_cga.verify_address(target_ip, pub_key_bytes):
                print(f"[SEND] CGA Verification failed for {target_ip}")
                return False
                
            # 2. Verify Signature
            from cryptography.hazmat.primitives.serialization import load_der_public_key
            public_key = load_der_public_key(pub_key_bytes)
            
            message = f"{target_ip}|{mac}".encode('utf-8')
            
            public_key.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            
            return True
            
        except Exception as e:
            # print(f"[SEND] Verification error: {e}")
            return False
