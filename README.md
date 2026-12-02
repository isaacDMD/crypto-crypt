# Cryptographie

Atelier pour chiffrer un message, le déchiffrer, ou en calculer l’empreinte. Le calcul se fait dans le navigateur avec [Web Crypto](https://developer.mozilla.org/docs/Web/API/Web_Crypto_API). Le message et les clés restent dans l’onglet.

Version en ligne : [cryptographie-ebon.vercel.app](https://cryptographie-ebon.vercel.app)

## Utilisation

1. Choisir une méthode : symétrique, asymétrique ou hachage.
2. Poser la clé, ou la générer.
3. Écrire le message, puis chiffrer.
4. Pour revenir au texte, coller le message chiffré et la même clé, puis déchiffrer.

Le résultat se copie ou se télécharge. Après un chiffrement, **Déchiffrer ce résultat** replace le bloc dans le formulaire.

### Symétrique

AES-256-GCM. Une phrase secrète ou une clé AES sert des deux côtés.

La phrase passe par PBKDF2-SHA-256, avec un sel aléatoire et 210 000 tours. La clé AES-256 fait 32 octets, encodés en base64. Chaque message reçoit un IV neuf. Un sceau détecte toute modification : une mauvaise clé ou un texte altéré ne produit pas de message.

### Asymétrique

RSA-OAEP avec SHA-256, en 2048, 3072 ou 4096 bits. La clé publique chiffre. La clé privée déchiffre.

Le message, quelle que soit sa longueur, est chiffré en AES-256-GCM. RSA ne protège que la clé AES de 32 octets. Les clés sont au format PEM (`BEGIN PUBLIC KEY` et `BEGIN PRIVATE KEY`). Rien n’est enregistré : il faut les copier.

### Hachage

SHA-256, SHA-384 ou SHA-512. L’empreinte est à sens unique : elle ne redonne pas le texte. Coller une empreinte attendue, en hexadécimal ou en base64, indique si elle correspond au message.

## Lancer en local

Web Crypto n’est disponible qu’en contexte sûr. Ouvrir `index.html` en `file://` ne suffit pas. Depuis ce dossier :

```bash
python -m http.server 8753
```

Puis ouvrir [http://127.0.0.1:8753/](http://127.0.0.1:8753/).

## Tests

```bash
node test.mjs
```

Le script vérifie les allers-retours AES et RSA, le refus d’une mauvaise clé, et le vecteur SHA-256 de `abc`.

## Fichiers

| Fichier | Rôle |
| --- | --- |
| `index.html` | Page de l’atelier |
| `styles.css` | Présentation |
| `app.js` | Formulaire et actions |
| `crypto-atelier.js` | Chiffrement, déchiffrement, hachage |
| `test.mjs` | Vérifications exécutées avec Node |
| `favicon.svg` | Icône |

Un message est limité à 500 000 caractères.
