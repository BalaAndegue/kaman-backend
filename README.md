# Kaman, backend : mes données restent les miennes

Prototype de l'équipe Kaman pour le hackathon « Privacy et Sécurité » (défi 1).
Un usager confie ses données à un service public ; elles sont chiffrées dans son navigateur, chaque agent
ne voit que ce que sa tâche exige, et l'usager lit lui-même le journal des accès.

Ce dépôt contient le backend (Python, FastAPI, SQLite), le serveur du sous-traitant et l'agent IA.
L'interface et l'application cliente sont dans [kaman-frontend](https://github.com/BalaAndegue/kaman-frontend).
Toutes les données, personnes et organisations de la démonstration sont fictives.

## Les contraintes et leur réponse

| Contrainte | Réponse | Code |
|---|---|---|
| Minimisation | Un champ absent de la règle du service est refusé | `moteur.py`, `regles/` |
| Pseudonymisation | Pseudonyme différent par service ; textes libres masqués par l'agent IA | `coffre.py`, `ia.py` |
| Contrôle d'accès | Rôle, dossier affecté, finalité, consentement, durée ; refus par défaut | `moteur.py` |
| Chiffrement au repos | AES-256-GCM par champ, dans le navigateur ; clés dans un coffre séparé | `coffre.py` |
| Chiffrement en transit | HTTPS, ou canal Kaman si le réseau est en HTTP | `canal.py`, `ca.py` |
| Journalisation | Chaque décision, refus compris, scellée avec la précédente | `base.py` |
| Transparence | Pour chaque information, qui l'a vue ; signalement d'un accès, avec réponse du superviseur | `app.py` |
| Partage par l'usager | Champs, droit de correction et durée choisis ; retrait immédiat | `app.py` |
| Sous-traitant | Effectifs anonymisés seulement | `anonymisation.py`, `soustraitant.py` |

## Installer

Python 3.11 ou plus récent. Cloner les deux dépôts côte à côte :

```bash
git clone https://github.com/BalaAndegue/kaman-backend.git
git clone https://github.com/BalaAndegue/kaman-frontend.git
cd kaman-backend
python3 -m venv .venv && . .venv/bin/activate     # Windows : .venv\Scripts\activate
pip install -r requirements.txt
```

## Lancer

### Réseau HTTP, avec le canal Kaman (démonstration principale)

Trois terminaux :

```bash
python3 -m kaman.soustraitant                                   # dans kaman-backend
python3 -m kaman --demo --reinitialiser --http --sous-traitant http://localhost:8600 --duree-exception 60
python3 client.py --serveur http://localhost:8080               # dans kaman-frontend
```

Ouvrir http://localhost:5173. Chaque onglet a son propre canal et sa propre session : on peut donc ouvrir
un onglet par personne.

Depuis un autre poste : ajouter `--hote 0.0.0.0` au serveur, copier `~/.kaman-ca/ca-racine.pem` sur ce poste par
un moyen sûr (clé USB), puis `python3 client.py --serveur http://ADRESSE:8080 --racine ca-racine.pem`.

### Réseau HTTPS

```bash
python3 -m kaman.soustraitant --https
python3 -m kaman --demo --reinitialiser --sous-traitant https://localhost:8600
```

Ouvrir https://localhost:8443. Le certificat vient de notre CA : le navigateur affiche un avertissement tant que
`ca-racine.pem` n'y est pas importé. L'application cliente évite cet avertissement.

### Agent IA

Il fonctionne sans modèle, avec des règles simples. Pour un vrai modèle de langage, **sur cette machine** :

```bash
llama-server -m Qwen3-4B-Q4_K_M.gguf --port 8090 -c 4096        # détecté automatiquement
# ou, avec Ollama :
ollama pull qwen3:4b
python3 -m kaman --demo --ia http://localhost:11434 --ia-modele qwen3:4b
```

### Comptes de démonstration

| Compte | Rôle |
|---|---|
| amina, joseph | usagers |
| paul | agent de mairie, reçoit les dossiers |
| claire | agente de mairie, n'a pas accès aux dossiers de Paul |
| sophie | superviseure de la mairie |
| daniel, esther | agent et superviseure de l'université |

Mot de passe commun : `demo-kaman-2026`. Ces comptes n'existent qu'avec `--demo`.

## Déroulé de la démonstration (6 minutes)

Cinq onglets connectés d'avance : amina, joseph, claire, paul, sophie. Réseau HTTP.

| Temps | Qui | Action | À faire remarquer |
|---|---|---|---|
| 0:00 | amina | Tableau de bord : qui a vu chaque donnée, signaler la tentative de Claire. Déposer avec le champ « religion », puis sans | Minimisation ; chiffrement avant l'envoi |
| 0:50 | claire, paul | Claire : Attaques, dossier d'un collègue. Paul : « Traiter la demande » | Claire refusée ; Paul voit un pseudonyme, le motif et la commune |
| 1:30 | paul, sophie | Demander le contact en citant le nom de l'usagère, puis valider | L'agent IA masque le nom ; deux personnes décident |
| 2:20 | amina, joseph | Partager le téléphone avec joseph, qui le consulte ; retirer | L'usagère décide, pour un champ et une durée |
| 3:10 | amina | « Qui a vu mes données ? », puis « Expliquer en clair » | Tout y est, refus compris |
| 4:00 | sophie | Envoyer au sous-traitant ; demander un rapport à l'agent IA | Effectifs seulement ; catégorie rare retirée |
| 5:00 | second écran | Poste de contrôle : espion, voleur, preuves. Puis falsifier le journal dans « Attaques simulées » | Rien de lisible, même en HTTP |

Avec un modèle local, une réponse de l'agent IA peut prendre plusieurs dizaines de secondes sur un portable :
lancer le rapport de Sophie à l'avance.

## La base de données

SQLite, en deux fichiers : `donnees/donnees.db` (dossiers, valeurs chiffrées) et `~/.kaman-coffre/coffre.db` (clés, comptes,
journal). Aucun serveur à installer. Pour un vrai service, PostgreSQL remplacerait SQLite : plusieurs machines, rôles SQL séparés.

Avec `--demo`, elle contient 553 dossiers fictifs (402 en mairie, 151 à l'université) et environ 1 600 lignes de journal.
Les noms viennent de Wikidata (CC0) et les communes de Yaoundé sont pondérées par leur population au recensement de 2005
(BUCREP). Les personnes sont composées au hasard : aucune liste nominative réelle n'est utilisée. La répartition des motifs
et des filières est une hypothèse de l'équipe. Détail des sources : `kaman/jeu/sources.json`.

## Moindre privilège

| Acteur | Peut | Ne peut pas |
|---|---|---|
| Usager | Lire, corriger, partager, effacer ses dossiers | Voir ceux des autres sans partage |
| Agent | Voir ses dossiers, sous pseudonyme ; lire motif et commune | Voir les dossiers d'un collègue ; lire nom ou contact sans validation |
| Superviseur | Valider, purger, voir statuts et journal du service | Lire le contenu d'un dossier |
| Bénéficiaire d'un partage | Lire les champs ouverts, jusqu'à la date prévue | Repartager, effacer |
| Sous-traitant | Recevoir des effectifs | Interroger la base |
| Agent IA | Lire des effectifs et un journal sous alias | Ouvrir un dossier, décider, écrire |

## Capturer le réseau et prouver le chiffrement

L'espion se place entre le client et le serveur, sans droits root :

```bash
python3 -m outils.espion --ecoute 8081 --vers 8080 --mots Amina 699112233 demo-kaman-2026
python3 client.py --serveur http://localhost:8081       # dans kaman-frontend : le client passe par l'espion
```

Il commence par un envoi témoin **non protégé**, qu'il lit entièrement, puis montre le trafic réel. `capture.pcap` (trafic réel)
et `capture-temoin.pcap` (témoin en clair) s'ouvrent dans Wireshark (clic droit, Suivre, Flux TCP). Pour capturer directement avec Wireshark ou tcpdump :

```bash
sudo tcpdump -i lo -A 'tcp port 8080'
```

De serveur à serveur : `python3 -m outils.espion --ecoute 8601 --vers 8600 --pcap capture-serveurs.pcap`, et lancer Kaman avec
`--sous-traitant http://localhost:8601`.

Le script de preuves cherche les données de toutes les personnes fictives dans la base, le coffre, les fichiers du
sous-traitant et la capture :

```bash
python3 -m outils.preuves --capture capture.pcap --mots "Amina Exemple" 699112233
```

## Le poste de contrôle, sur le second écran

Tableau de bord Streamlit qui montre en direct la vue de l'extérieur : messages captés par l'espion, base volée, fichier du
sous-traitant, contrôles automatiques. Il ne lit que des fichiers et n'a aucune clé.

```bash
pip install -r requirements-controle.txt
python3 -m outils.espion --ecoute 8081 --vers 8080 --mots Amina 699112233 --suivi suivi-client.jsonl
streamlit run outils/controle.py            # http://localhost:8501
```

L'interface des usagers n'est volontairement pas en Streamlit : Streamlit calcule côté serveur, donc les données déchiffrées
y passeraient, et le chiffrement dans le navigateur n'aurait plus de sens.

## Le canal Kaman, quand le réseau est en HTTP

```
client                                                              serveur
   │ 1. nombre aléatoire, clé ECDH éphémère  ─────────────────────►  │
   │ ◄─────────────  certificat signé par la CA, clé ECDH éphémère,  │
   │                 signature RSA-PSS de tout l'échange             │
   │ 2. vérifie : CA, dates, nom, signature                          │
   │      secret commun ──► HKDF ──► deux clés AES-256, une par sens │
   │ 3. AES-256-GCM, messages numérotés  ◄────────────────────────►  │
```

1. **Certificats.** Le serveur présente celui que la CA lui a délivré. Entre serveurs, les deux se présentent et se
   vérifient. Un usager, lui, prouve son identité par mot de passe, à l'intérieur du canal.
2. **Asymétrique.** ECDH P-256 éphémère, signé avec la clé du certificat. Le vol ultérieur de cette clé ne permet pas
   de relire les échanges passés.
3. **Symétrique.** Méthode, adresse, corps, réponse et session sont chiffrés. Un message rejoué ou modifié est refusé.

En mode `--http`, toute requête hors du canal est refusée, et le serveur ne distribue pas l'interface : sur HTTP, un
attaquant pourrait la modifier. C'est le rôle de l'application cliente, installée sur le poste avec la racine de la CA.
En HTTPS, TLS suffit ; entre serveurs il est mutuel.

Ce protocole est écrit pour le défi. En production, TLS 1.3 reste le bon choix dès qu'il est possible.

## L'agent IA

| Tâche | Ce qu'il reçoit | Garde-fou |
|---|---|---|
| Pseudonymiser un texte ou une justification | Ce texte | Il signale les noms ; le code remplace. Les règles s'appliquent toujours en plus |
| Analyser le journal, l'expliquer à l'usager | Des actions comptées, agents sous alias | Les signaux d'alerte viennent de règles |
| Rédiger un rapport sur la base | Des effectifs, anonymisés pour les dossiers | Quatre outils en lecture seule ; un nombre inventé fait rejeter le texte |
| Contrôler la minimisation d'un formulaire | Une finalité et des noms de champs | Une donnée sensible n'est jamais déclarée nécessaire |

Il n'ouvre aucun dossier et ne décide d'aucun accès. Ses interventions sont journalisées sous « Agent IA ». Le journal
lui-même est écrit par le code, pas par le modèle : une preuve ne doit pas dépendre d'un texte généré.
Le modèle est local car l'article 32 soumet à autorisation l'envoi de données personnelles à l'étranger ; une adresse
distante est refusée au démarrage.

## Anonymisation pour le sous-traitant

Il reçoit des nombres de personnes par catégorie, jamais une ligne par personne. Une catégorie de moins de 5 personnes
est retirée, et les effectifs sont arrondis au multiple de 5 inférieur. Pour compter, le coffre ouvre seulement
les rubriques à liste fermée déclarées dans la règle (motif et commune, ou filière) : c'est l'unique lecture faite par le
serveur.

## Lien avec la loi n° 2024/017 du 23 décembre 2024

| Article | Exigence | Dans le prototype |
|---|---|---|
| 7, 15 | Confidentialité sur les réseaux, transmissions comprises | HTTPS ou canal Kaman |
| 9 | Consentement, ou dérogation prévue | Base juridique par service ; retrait qui coupe l'accès |
| 11 | Finalités déterminées | Champs et finalités fermés par la règle |
| 12, 42 | Données exactes, rectification | Correction par l'usager ou la personne qu'il autorise |
| 13 | Conservation limitée | Accès bloqué à l'échéance, purge |
| 16, 26, 30 | Garanties du sous-traitant | Données anonymisées, serveur authentifié |
| 21 | Information lors de la collecte | Notice affichée avant le formulaire |
| 22 (2) | Chiffrement et accès restreints | Chiffrement par champ, rôle et affectation |
| 27 (1) | Constater qui a lu quoi, et quand | Journal scellé, consultable par l'usager |
| 32 | Transfert à l'étranger soumis à autorisation | Modèle d'IA local |
| 36 | Interconnexion encadrée | Pseudonymes distincts par service |
| 39, 43 | Accès et copie des données | Tableau de bord, téléchargement au format JSON |
| 37, 38 | Effacement | Destruction des valeurs et des clés |

Les bases juridiques et durées choisies sont des hypothèses de démonstration, à valider par un juriste.

## Limites connues

- Qui contrôle le serveur **et** le coffre peut ouvrir les données : ici, les deux tournent dans le même processus.
  En production, le coffre irait sur une machine séparée ou un module matériel (HSM).
- La clé du coffre est protégée par les droits du fichier, pas par une phrase secrète.
- Pour la démonstration, la CA est sur la même machine que les serveurs, et il n'y a pas de liste de révocation.
- En HTTPS sans l'application cliente, le serveur distribue le code JavaScript : compromis, il pourrait le piéger.
- Le canal cache le contenu, pas l'adresse du serveur, la taille ni l'heure des messages.
- Une base volée révèle encore des métadonnées : pseudonymes, statuts, dates, noms des champs.
- La pseudonymisation de texte libre peut manquer un nom, surtout écrit en minuscules, ou masquer un mot ordinaire à
  majuscule : une relecture humaine reste nécessaire. Essayée avec Qwen3 4B sur un portable : 5 à 60 secondes par tâche.
- Le contrôle des rapports porte sur les nombres présents, pas sur le sens des phrases.
- Comparer plusieurs envois successifs au sous-traitant peut encore révéler une tendance.
- Une personne autorisée peut recopier ce qu'elle voit ; l'expiration efface l'écran, pas sa mémoire.
- Le remplacement du coffre entier par une ancienne copie n'est pas détecté ; il faudrait publier le dernier sceau ailleurs.
- Pas d'authentification à deux facteurs, de sauvegarde, ni de notification de violation (art. 22 (1)).

## Tests

```bash
python3 -m pytest -q
```

Ils couvrent les scénarios T01 à T07 de la conception, le canal (rejeu, altération, faux serveur, certificat volé), le
partage, l'anonymisation de serveur à serveur et les garde-fous de l'agent IA.
