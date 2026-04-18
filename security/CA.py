import os
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography import x509
from cryptography.x509.oid import NameOID
from datetime import timezone,datetime,timedelta
from cryptography.hazmat.primitives import serialization, hashes

CA_DIR="ca"
os.makedirs(CA_DIR, exist_ok=True)

CA_KEY_path=os.path.join(CA_DIR,"ca_private.pem")
CA_CERT_path=os.path.join(CA_DIR,"ca_cert.pem")

def init_ca():
    """
    creer une autorité de certification (CA) en générant une paire de clés RSA et un certificat auto-signé.
    appeler cette fonction une seule fois au demarrage de l'application pour initialiser la CA.
    """
    if os.path.exists(CA_KEY_path) and os.path.exists(CA_CERT_path):
        return # CA déjà existante, ne rien faire
    
    #générer la clé privée de la CA
    ca_key=rsa.generate_private_key(
        public_exponent=65537,#valeur standard pour l'exposant public sur les clés RSA
        key_size=2048 #taille de la clé en bits, 2048 est considéré comme sécurisé pour la plupart des usages
    )
    # cree certificat auto-signé de la CA
    #pour update later : ajouter d'autres champs dans le certificat (ex: country, organization, etc.)
    #COUNTRY_NAME (C) : Le code pays en deux lettres (ex: u"FR", u"CA").
    # STATE_OR_PROVINCE_NAME (ST) : La région ou le département (ex: u"Hérault").
    # LOCALITY_NAME (L) : La ville (ex: u"Montpellier").
    # ORGANIZATIONAL_UNIT_NAME (OU) : Le service dans l'entreprise (ex: u"Sécurité Informatique").
    # EMAIL_ADDRESS : Une adresse de contact (bien que de plus en plus rare dans les certificats modernes).

    subject=issuer=x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME,"MA PROPRE AUTHORITY DE CERTIFICATION"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME,"123456789"),
       ])
    ca_cert=(
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=3650)) #certificat valide pour 10 ans
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
         .sign(ca_key, hashes.SHA256())    #signature avec la clé privée de la CA, algorithm=None laisse le choix de l'algorithme à la bibliothèque
    )

    #sauvegarder la clé privée et le certificat de la CA dans des fichiers
    with open(CA_KEY_path, "wb") as f:
        f.write(ca_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption() #pas de chiffrement pour la clé privée de la CA
        ))
    #sauvegarder le certificat de la CA
    with open(CA_CERT_path, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

    print("CA cree avec succès..")    

def issue_certificate(username, public_key):
    """
        emet un certificat x.509 pour un utilisateur donné
        la ca singe la cle publique de l'utilisateur pour créer un certificat valide
        retourne le certificat en format PEM (string) pour l'enregistrer dans la db
    """
        #charger la clé privée de la CA et son certificat
    with open(CA_KEY_path, "rb") as f:
            ca_key=serialization.load_pem_private_key(f.read(), password=None)
    with open(CA_CERT_path, "rb") as f:
        ca_cert=x509.load_pem_x509_certificate(f.read())
    #charge la cle public de user
    public_key=serialization.load_pem_public_key(public_key.encode())
        #creer le certificat pour l'utilisateur
    subject=x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, username),
        ]) 

    cert=(
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)#issuer = la CA qui signe le certificat, on utilise le sujet du certificat de la CA
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365)) #certificat valide pour 1 an
            .sign(
                ca_key, hashes.SHA256()
            )
        )
    return cert.public_bytes(serialization.Encoding.PEM).decode() #retourne le certificat en format PEM (string) pour l'enregistrer dans la db


def get_serial_number(cert_pem: str) -> str:
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    return str(cert.serial_number)


def verify_certificate(cert_pem):
    """
            veriffier la validité d'un certificat en vérifiant sa signature avec la clé publique de la CA
            retourne True si le certificat est valide, False sinon
    """
    with open(CA_CERT_path, "rb") as f:
        ca_cert=x509.load_pem_x509_certificate(f.read())
    try:
            cert=x509.load_pem_x509_certificate( cert_pem.encode())
            ca_cert.public_key().verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm,
            )   
            return True
    except Exception :       
            return False
            