
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

import os

KEYS_DIR="keys"
os.makedirs(KEYS_DIR, exist_ok=True) 

def generate_rsa_keys(username):
    """
    Génère une paire de clés RSA pour un utilisateur donné et les sauvegarde dans des fichiers.
    retourne la clé publique (string)
    """
    private_key=rsa.generate_private_key(
        public_exponent=65537, #valeur standard pour l'exposant public sur les clés RSA
        key_size=2048
    )
    #geenrer la clé publique à partir de la clé privée
    public_key=private_key.public_key()
    private_pem=private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption() #pas de chiffrement pour la clé privée p
        
    )
    #sauvgarder dans fichier keysdir
    private_path=os.path.join(KEYS_DIR, f"{username}_private.pem")
    with open(private_path, "wb") as f:
        f.write(private_pem)
#serialiser la clé publique en format PEM pour l'enregistrer dans la db
    public_pem=public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )    

    return public_pem.decode()
def load_private_key(username):
  """
  charger la privee dun user d apres sont fichier
  """
  private_path=os.path.join(KEYS_DIR, f"{username}_private.pem")
  if not os.path.exists(private_path):
    raise FileNotFoundError(f"Clé privée pour {username} non trouvée.")
    with open(private_path,"rb" ) as f:
        return serialization.load_pem_private_key(f.read(),password=None)
def load_public_key(public_pem:str):
    """
    Charger la clé publique à partir d'une chaîne PEM daprer la db
    """
    public_key = serialization.load_pem_public_key(public_pem.encode())
    return public_key