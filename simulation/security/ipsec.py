import os
from scapy.all import IPv6, UDP, Raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class SimulatedIPsec:
    """Simulates IPsec ESP (Encapsulating Security Payload) transport mode."""
    
    def __init__(self, pre_shared_key: bytes = None):
        if not pre_shared_key:
            # 32 bytes for AES-256
            self.key = os.urandom(32)
        else:
            self.key = pre_shared_key
            
        self.aesgcm = AESGCM(self.key)
        
    def encapsulate(self, packet, spi: int = 100) -> bytes:
        """
        Encrypt the payload of an IPv6 packet using AES-GCM.
        In transport mode, we encrypt the upper layer protocol (e.g. UDP + Data).
        """
        if not packet.haslayer(IPv6):
            return packet
            
        # Extract everything after IPv6 header to encrypt
        inner_data = bytes(packet[IPv6].payload)
        
        # 12-byte nonce for AES-GCM
        nonce = os.urandom(12)
        
        # SPI (Security Parameter Index) as associated data (authenticated but not encrypted)
        aad = spi.to_bytes(4, 'big')
        
        # Encrypt and authenticate
        ciphertext = self.aesgcm.encrypt(nonce, inner_data, aad)
        
        # We replace the payload with the simulated ESP header + encrypted data
        # Simulated ESP format: [SPI (4 bytes)] [Nonce (12 bytes)] [Ciphertext + Auth Tag]
        esp_payload = spi.to_bytes(4, 'big') + nonce + ciphertext
        
        # Reconstruct packet (Simulated: Protocol 50 is ESP)
        # We just drop the raw ESP payload into the IPv6 packet
        encrypted_pkt = packet.copy()
        encrypted_pkt[IPv6].remove_payload()
        encrypted_pkt[IPv6].nh = 50 # Next Header: ESP
        encrypted_pkt /= Raw(load=esp_payload)
        
        # Fix lengths
        del encrypted_pkt[IPv6].plen
        
        return encrypted_pkt
        
    def decapsulate(self, packet):
        """
        Decrypt a simulated IPsec ESP packet.
        """
        if not packet.haslayer(IPv6) or packet[IPv6].nh != 50:
            return packet # Not our ESP packet
            
        esp_payload = bytes(packet[Raw].load)
        
        if len(esp_payload) < 16:
            raise ValueError("ESP payload too small")
            
        spi = int.from_bytes(esp_payload[:4], 'big')
        nonce = esp_payload[4:16]
        ciphertext = esp_payload[16:]
        aad = spi.to_bytes(4, 'big')
        
        # Decrypt (will throw InvalidTag if authentication fails)
        try:
            inner_data = self.aesgcm.decrypt(nonce, ciphertext, aad)
        except Exception as e:
            # print(f"IPsec Decryption failed: {e}")
            return None # Drop packet
            
        # Reconstruct original packet (Assuming next header was UDP for this simulation)
        decrypted_pkt = packet.copy()
        decrypted_pkt[IPv6].remove_payload()
        decrypted_pkt[IPv6].nh = 17 # UDP
        
        # Reattach the decrypted inner payload
        from scapy.all import IP, UDP # to parse the inner data back into Scapy layers
        # Since it's raw bytes of a UDP packet, we parse it
        inner_pkt = UDP(inner_data)
        
        decrypted_pkt /= inner_pkt
        del decrypted_pkt[IPv6].plen
        
        return decrypted_pkt
