import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

class CGA:
    """Cryptographically Generated Addresses (RFC 3972) Simulation."""
    
    def __init__(self):
        # Generate RSA key pair for this node
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        self.public_key = self.private_key.public_key()
        
    def get_public_key_bytes(self) -> bytes:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
    def generate_address(self, prefix: str = "fd00") -> str:
        """
        Generate an IPv6 address where the interface identifier (last 64 bits)
        is a cryptographic hash of the public key.
        Simplified version of RFC 3972 algorithm.
        """
        pub_bytes = self.get_public_key_bytes()
        
        # SHA-256 hash of public key
        h = hashlib.sha256(pub_bytes).digest()
        
        # Take first 8 bytes for interface identifier
        iid_bytes = bytearray(h[:8])
        
        # Set universal/local bit to 0 (local)
        iid_bytes[0] &= 0xfd
        
        # Format as IPv6 IID
        blocks = []
        for i in range(0, 8, 2):
            blocks.append(f"{iid_bytes[i]:02x}{iid_bytes[i+1]:02x}")
            
        iid_str = ":".join(blocks)
        
        return f"{prefix}::{iid_str}"
        
    def verify_address(self, ipv6_address: str, public_key_bytes: bytes) -> bool:
        """
        Verify that a given IPv6 address was generated from the given public key.
        """
        try:
            prefix, iid = ipv6_address.split("::")
            
            # Reconstruct the expected IID
            h = hashlib.sha256(public_key_bytes).digest()
            expected_iid_bytes = bytearray(h[:8])
            expected_iid_bytes[0] &= 0xfd
            
            blocks = []
            for i in range(0, 8, 2):
                blocks.append(f"{expected_iid_bytes[i]:02x}{expected_iid_bytes[i+1]:02x}")
            expected_iid_str = ":".join(blocks)
            
            # We must normalize the IID string for comparison (e.g. removing leading zeros)
            # A simple way is to re-parse it, but for our sim string matching the formatted hex is fine
            
            # Remove leading zeros in blocks for comparison
            iid_normalized = ":".join([hex(int(b, 16))[2:] for b in iid.split(":")])
            expected_normalized = ":".join([hex(int(b, 16))[2:] for b in expected_iid_str.split(":")])
            
            return iid_normalized == expected_normalized
        except Exception:
            return False
