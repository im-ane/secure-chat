import secrets

# paramètres simples pour DH
P = 0xFFFFFFFB  # un grand nombre premier (exemple)
G = 5           # générateur

def generate_private_key() -> int:
    return secrets.randbelow(P-2) + 1

def generate_public_key(private_key: int) -> int:
    return pow(G, private_key, P)

def compute_shared_secret(their_public: int, private_key: int) -> bytes:
    shared = pow(their_public, private_key, P)
    # convertir en 16 bytes pour AES
    return shared.to_bytes(16, 'big')