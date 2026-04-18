# Messagerie Sécurisée — Simulation VPN Applicatif

Mini projet de sécurité réseau — simulation d'une messagerie sécurisée entre deux utilisateurs (Alice et Bob) avec PKI complète.

## Technologies

- **FastAPI** — API REST + WebSocket
- **AES-CBC** — chiffrement des messages
- **RSA-2048** — échange de clés + signature numérique
- **X.509** — certificats numériques
- **CA** — Autorité de Certification simulée
- **CRL** — liste de révocation de certificats
- **JWT** — authentification
- **SQLite** — base de données

## Installation

### 1. Cloner le projet
\`\`\`bash
git clone https://github.com/TON_USERNAME/secure-chat.git
cd secure-chat
\`\`\`

### 2. Créer l'environnement virtuel
\`\`\`bash
python3 -m venv venv
source venv/bin/activate
\`\`\`

### 3. Installer les dépendances
\`\`\`bash
pip install -r requirements.txt
\`\`\`

### 4. Configurer les variables d'environnement
\`\`\`bash
cp .env.example .env
# Éditer .env et remplir les valeurs
\`\`\`

Générer une SECRET_KEY sécurisée :
\`\`\`bash
python3 -c "import secrets; print(secrets.token_hex(32))"
\`\`\`

### 5. Lancer le serveur
\`\`\`bash
uvicorn main:app --reload
\`\`\`

### 6. Tester l'API
Ouvrir : http://localhost:8000/docs

## Architecture

\`\`\`
backend/
├── main.py
├── config.py
├── routes/
│   ├── auth.py
│   └── certificates.py
├── websocket/
│   └── chatws.py
├── security/
│   ├── encryption.py   # AES
│   ├── rsa_keys.py     # Génération clés RSA
│   ├── rsa_cipher.py   # Chiffrement RSA + Signature
│   ├── ca.py           # Autorité de Certification
│   ├── validation.py   # Validation inputs
│   ├── logger.py       # Logging sécurité
│   └── hash.py         # bcrypt
├── models/
│   ├── user.py
│   ├── message.py
│   └── certificate.py
└── database/
    └── db.py
\`\`\`

## Flux de sécurité

\`\`\`
Alice                          Serveur                         Bob
  |                               |                              |
  |-- register -----------------> |-- génère clés RSA            |
  |                               |-- émet certificat X.509      |
  |-- login --------------------> |-- retourne JWT               |
  |                               |                              |
  |-- envoie message -----------> |-- vérifie signature RSA      |
  |   { message_chiffré_AES       |-- vérifie certificat         |
  |     clé_AES_chiffrée_RSA      |-- vérifie CRL                |
  |     signature_RSA }           |-- livre à Bob --------------> |
\`\`\`

## Tests de sécurité

\`\`\`bash
# Injection SQL
curl -X POST "http://localhost:8000/auth/register?username=admin'OR'1'='1&password=1234"

# Brute force (6 tentatives)
for i in {1..6}; do
  curl -s -X POST "http://localhost:8000/auth/login" \
    -H "Content-Type: application/json" \
    -d '{"username": "alice", "password": "mauvais"}'
done

# Certificat révoqué
curl -X POST "http://localhost:8000/certificates/revoke/bob" \
  -H "Authorization: Bearer $TOKEN"
\`\`\`

## Sécurité — OWASP Top 10

| Risque | Protection |
|--------|-----------|
| A01 - Access Control | Vérification ownership certificats |
| A03 - Injection | Validation regex username/password |
| A07 - Auth Failures | Rate limiting 5 req/min + JWT |
| A09 - Logging | security.log — traçabilité complète |
