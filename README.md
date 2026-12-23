# Kaman, backend : mes données restent les miennes

Prototype de l'équipe Kaman pour le hackathon « Privacy et Sécurité » (défi 1, Institut Universitaire Saint Jean, 23 décembre 2026).
Un usager confie ses données à un service public ; elles sont chiffrées dans son navigateur, chaque agent ne voit que ce que
sa tâche exige, la personne décide elle-même de certains accès, et elle lit le journal de tout ce qui a touché ses données.

Ce dépôt contient l'API (Python, FastAPI, PostgreSQL), le coffre, le moteur de règles, le serveur du sous-traitant et l'agent IA.
L'interface (React) est dans [kaman-frontend](https://github.com/BalaAndegue/kaman-frontend).
Toutes les données, personnes et organisations de la démonstration sont fictives.

## Les contraintes et leur réponse

| Contrainte | Réponse | Code |
|---|---|---|
| Minimisation | Un champ absent de la règle du service est refusé ; chaque finalité n'ouvre que ses champs | `moteur.py`, `regles/` |
| Pseudonymisation | Pseudonyme différent par service ; le personnel ne voit jamais l'identifiant d'un usager ; textes libres masqués par l'agent IA | `coffre.py`, `app.py`, `ia.py` |
| Contrôle d'accès | Rôle, dossier affecté, finalité, consentement, durée ; refus par défaut | `moteur.py` |
| Décision de la personne | Certains accès exceptionnels sont accordés par la personne concernée, pour 5, 15 ou 60 minutes, et révocables | `moteur.py`, `app.py` |
| Chiffrement au repos | AES-256-GCM par champ, dans le navigateur ; clé du coffre hors de la base | `coffre.py` |
| Chiffrement en transit | HTTPS ; canal Kaman si le réseau est en HTTP ; enveloppe signée et chiffrée de serveur à serveur | `canal.py`, `enveloppe.py`, `ca.py` |
| Journalisation | Chaque décision, refus compris, scellée avec la précédente (HMAC) avant toute remise de clé | `base.py` |
| Transparence | « Vu par » sous chaque information, signalement d'un accès, réponse obligatoire du superviseur | `app.py` |
| Comptes | Administrateur sécurité : suspension, mot de passe temporaire de 24 h, blocage après cinq échecs | `app.py` |
| Sous-traitant | Effectifs anonymisés seulement (au moins 5 personnes, arrondis) | `anonymisation.py`, `soustraitant.py` |

## Installer

Python 3.12 et PostgreSQL 15 ou plus récent. Cloner les deux dépôts côte à côte :

```bash
git clone https://github.com/BalaAndegue/kaman-backend.git
git clone https://github.com/BalaAndegue/kaman-frontend.git
cd kaman-backend
python3 -m venv .venv && . .venv/bin/activate     # Windows : .venv\Scripts\activate
pip install -r requirements-dev.txt
docker run -d --name kaman-pg -e POSTGRES_USER=kaman -e POSTGRES_PASSWORD=kaman-local -e POSTGRES_DB=kaman \
  -p 127.0.0.1:5433:5432 postgres:16-alpine            # ou une base existante : --base / DATABASE_URL
```

## Lancer

### Développement (configuration identique à l'hébergement)

```bash
python -m kaman.dev                 # API sur http://127.0.0.1:8000, jeu de démonstration, sous-traitant à côté
cd ../kaman-frontend && npm install && npm run dev      # interface sur http://localhost:5173
```

### Réseau HTTP, avec le canal Kaman

```bash
python3 -m kaman.soustraitant                                   # sous-traitant, port 8600
python3 -m kaman --demo --reinitialiser --http --sous-traitant http://localhost:8600 --duree-exception 60
cd ../kaman-frontend && npm run build && python3 client.py --serveur http://localhost:8080
```

Ouvrir http://localhost:5173. Chaque onglet a son propre canal et sa propre session. Depuis un autre poste : `--hote 0.0.0.0`
côté serveur, copier `~/.kaman-ca/ca-racine.pem` sur ce poste par un moyen sûr, puis `client.py --racine ca-racine.pem`.

### Réseau HTTPS

```bash
python3 -m kaman.soustraitant --https
python3 -m kaman --demo --reinitialiser --sous-traitant https://localhost:8600     # https://localhost:8443
```

## Déployer sur Vercel

L'API se déploie telle quelle (FastAPI, point d'entrée `index.py`, région Paris). La base est un PostgreSQL Neon relié au projet.

1. **Secrets**, sur un poste de confiance : la clé de la CA y reste, seul son certificat racine part chez l'hébergeur.
   ```bash
   python -m outils.secrets --sortie .env.production --demo \
     --origine https://kaman.vercel.app --api https://kaman-api.vercel.app
   ```
2. **Projet Vercel** depuis ce dépôt ; ajouter la base Neon (onglet Storage, ou `vercel integration add neon`) ;
   copier les variables de `.env.production` dans les variables d'environnement du projet.
3. **Jeu de démonstration** : il se charge seul au premier démarrage si `KAMAN_DEMO=1`. Pour le recharger :
   `python -m kaman.garnir --env .env.production --base "$DATABASE_URL_UNPOOLED" --reinitialiser`.
4. **Tâche nocturne** (`vercel.json`) : suspend les comptes au mot de passe temporaire expiré et détruit les dossiers échus.

| Variable | Rôle |
|---|---|
| `DATABASE_URL` | PostgreSQL (adresse « pooled » de Neon) |
| `KAMAN_CLE_COFFRE`, `KAMAN_SECRET` | Clé privée du coffre et secret HMAC : jamais dans la base |
| `KAMAN_ORIGINES` | Adresse de l'interface, autorisée à appeler l'API |
| `KAMAN_CA_RACINE`, `KAMAN_SERVEUR_*`, `KAMAN_SOUSTRAITANT_*` | Identités pour l'enveloppe de serveur à serveur |
| `KAMAN_DEMO` | `1` : comptes fictifs, attaques simulées, remise à zéro |
| `CRON_SECRET` | Jeton de la tâche nocturne |

## Comptes de démonstration

| Compte | Rôle |
|---|---|
| amina, joseph | usagers ; Daniel attend l'accord d'Amina pour voir son nom |
| paul, claire | agents de la mairie ; Claire a tenté d'ouvrir un dossier de Paul |
| sophie | superviseure de la mairie ; une validation l'attend |
| daniel, esther | agent et superviseure de l'université |
| ines | administratrice sécurité : comptes, alertes, intégrité, jamais le contenu |
| lina | 15 ans, rattachée à Amina : son dossier au lycée attend l'accord de sa mère |
| marc, rose | agent et superviseure du lycée ; Rose publie le formulaire du lycée |
| kaman | administration Kaman : affilie les structures, ne voit aucune donnée personnelle |

Mot de passe commun : `demo-kaman-2026`. Ces comptes n'existent qu'en mode démonstration, et leur mot de passe ne peut pas être changé.

## Structures, formulaires, familles et droits

- **Affiliation.** L'administration Kaman affilie une structure : un formulaire de départ et un compte superviseur
  (mot de passe temporaire). Elle voit le catalogue et des compteurs, jamais une donnée personnelle.
- **Formulaires publiés par la structure.** Le superviseur édite son formulaire (types : texte, date, nombre, courriel,
  téléphone, liste fermée, oui/non ; sections, aides, champs facultatifs), puis publie une nouvelle version
  (`POST /api/formulaire`). Le serveur la valide : **un champ qui ne sert aucune finalité est refusé** (minimisation).
  Chaque version est gardée (`donnees.formulaires`), journalisée, et prise en compte à chaud par toutes les instances ;
  un dossier garde la version sous laquelle il a été déposé.
- **Équipe.** Le superviseur crée les comptes de ses agents.
- **Mineurs (art. 9 (3), 18, 40 (3)).** À l'inscription, un mineur désigne un parent, qui doit accepter le rattachement.
  Chaque dossier d'un mineur attend l'accord parental : tant qu'il manque, aucun agent ne l'ouvre et l'assistant refuse.
  Le parent voit les dossiers de l'enfant ; le mineur ne peut ni partager ni accorder seul un accès.
- **Droits (art. 37 à 43).** L'usager adresse à une structure une demande d'accès, de rectification, d'effacement,
  d'opposition ou de portabilité ; la structure la reçoit sous pseudonyme et répond. Délai indicatif : 30 jours.
- **Partage de groupe.** Un même partage peut viser plusieurs personnes ; chacune garde un accès séparé, révocable.
- **Membrane de la donnée** (idée de rgpdOS, Tchana et al., DSN 2023). Chaque champ déclare ses finalités, sa conservation
  et sa **sensibilité** (`normale` ou `elevee` : un champ élevé ne part jamais chez le sous-traitant). Chaque valeur garde sa
  **provenance** (`usager`, `parent`, `personne de confiance`) et sa date de correction : un rôle, jamais un identifiant,
  pour que la base volée ne relie rien à une personne ; qui exactement est écrit au journal. L'export de l'usager
  restitue cette membrane, dans un format structuré.
- **Effacement.** Données **et clés** détruites : une ancienne sauvegarde ou un journal du disque ne contient que du
  chiffré devenu indéchiffrable.
- **Journal par rôle.** L'administration Kaman ne voit que ses propres actes.
- **Fiche d'une structure.** Versions publiées, équipe (comptes du personnel), dossiers par statut, demandes de droits,
  signalements, activité au journal, lots envoyés au sous-traitant : des compteurs, jamais une donnée d'usager
  (`GET /api/admin/structures/{service}`).
- **Suspension d'une structure.** Avec un motif inscrit au journal (`POST /api/admin/structures/{service}/suspension`) :
  les sessions du personnel sont fermées, plus aucun dépôt ni traitement ; le superviseur répond encore aux demandes de
  droits et les usagers gardent l'accès à leurs dossiers. La réactivation est aussi journalisée.
- **Santé de la plateforme.** Intégrité de la chaîne du journal, comptes par rôle, files d'attente (droits, signalements,
  accords parentaux), derniers lots, services (`GET /api/admin/sante`).

## Déroulé de la démonstration (6 minutes)

| Temps | Qui | Action | À faire remarquer |
|---|---|---|---|
| 0:00 | amina | Tableau de bord : « Vu par » sous chaque information, alerte rouge, « Signaler cet accès » | L'usager voit tout, refus compris |
| 0:50 | amina, daniel | Accepter la demande de Daniel pour 5 min ; Daniel lit le nom, compte à rebours ; Amina referme | La personne décide, et reprend la main |
| 1:50 | amina | « Nouvelle demande » avec le champ « religion » : refus du serveur ; puis sans | Minimisation imposée par le serveur, chiffrement avant l'envoi |
| 2:40 | paul, sophie | Paul ouvre « Traiter la demande » (motif, commune seulement) ; demande d'accès motivée, validée par Sophie | Pseudonyme, finalité, deux personnes |
| 3:40 | sophie | Sous-traitance : le lot exact, puis l'envoi dans une enveloppe signée et chiffrée | Effectifs seulement ; catégorie rare retirée |
| 4:30 | n'importe qui | « Ce que voit un attaquant » : voler la base, falsifier le journal, dossier d'un collègue | Rien de lisible ; retouche localisée |
| 5:20 | ines | Sécurité : journal intact, alertes ; suspendre un compte | Gérer les accès sans voir les données |

## La base de données

PostgreSQL, en trois schémas : `donnees` (dossiers, valeurs chiffrées), `coffre` (clés scellées, comptes, sessions, journal scellé)
et `soustraitant` (ce que reçoit le prestataire, quand il est hébergé à côté pour la démonstration). La clé privée du coffre et le
secret HMAC ne sont **pas** dans la base : une copie volée ne contient que du chiffré.

En démonstration : 553 dossiers fictifs et environ 1 600 lignes de journal. Les noms viennent de Wikidata (CC0) et les communes de
Yaoundé sont pondérées par leur population au recensement de 2005 (BUCREP). Les personnes sont composées au hasard : aucune liste
nominative réelle n'est utilisée. Détail des sources : `kaman/jeu/sources.json`.

## Moindre privilège

| Acteur | Peut | Ne peut pas |
|---|---|---|
| Usager | Lire, corriger, partager, effacer ses dossiers ; accorder ou refuser certains accès | Voir ceux des autres sans partage |
| Agent | Voir ses dossiers, sous pseudonyme ; ouvrir les champs d'une finalité | Voir les dossiers d'un collègue ; lire nom ou contact sans accord |
| Superviseur | Valider, répondre aux signalements, purger, voir statuts et journal du service | Lire le contenu d'un dossier ; savoir qui est derrière un pseudonyme |
| Sécurité (SSI) | Suspendre, réactiver, réinitialiser un compte ; voir l'intégrité et les alertes | Lire un dossier ; gérer son propre compte depuis l'écran SSI |
| Bénéficiaire d'un partage | Lire les champs ouverts, jusqu'à la date prévue | Repartager, effacer |
| Sous-traitant | Recevoir des effectifs | Interroger la base |
| Agent IA | Lire des effectifs et un journal sous alias | Ouvrir un dossier, décider, écrire |

## Capturer le réseau et prouver le chiffrement

L'espion se place entre le client et le serveur, sans droits root :

```bash
python3 -m outils.espion --ecoute 8081 --vers 8080 --mots Amina 699112233 demo-kaman-2026
python3 client.py --serveur http://localhost:8081       # dans kaman-frontend : le client passe par l'espion
```

Il commence par un envoi témoin **non protégé**, qu'il lit entièrement, puis montre le trafic réel. `capture.pcap` et
`capture-temoin.pcap` s'ouvrent dans Wireshark. Le script de preuves cherche les données des 550 personnes fictives dans la base
(copiée comme par un voleur), chez le sous-traitant et dans la capture :

```bash
python3 -m outils.preuves --base postgresql://… --capture capture.pcap --mots "Amina Exemple" 699112233
```

Le poste de contrôle Streamlit (`streamlit run outils/controle.py -- --base postgresql://…`) montre la même chose en direct, sur un
second écran ; il n'a aucune clé. L'interface des usagers n'est volontairement pas en Streamlit : il calcule côté serveur, donc
les données déchiffrées y passeraient.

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

Méthode, adresse, corps, réponse et session voyagent chiffrés ; un message rejoué ou modifié est refusé. En mode `--http`, toute
requête hors du canal est refusée et le serveur ne distribue pas l'interface : c'est le rôle de l'application cliente, installée
sur le poste avec la racine de la CA. En HTTPS, TLS suffit ; entre serveurs il est mutuel.

## L'enveloppe Kaman, d'un serveur à l'autre chez un hébergeur

Chez Vercel, TLS s'arrête à la frontière de l'hébergeur et le TLS mutuel est impossible. Chaque lot est donc **signé** par notre
serveur (RSA-PSS, certificat de la CA Kaman) et **chiffré pour le seul sous-traitant** (clé AES-256 scellée en RSA-OAEP pour son
certificat). Date, numéro et destinataire sont authentifiés : un message ancien, rejoué, altéré ou venu d'un inconnu est refusé.
La réponse revient chiffrée avec la même clé et signée par le sous-traitant. L'hébergeur transporte, il ne lit pas.

## L'agent IA

| Tâche | Ce qu'il reçoit | Garde-fou |
|---|---|---|
| Pseudonymiser une justification | Ce texte | Il signale les noms ; le code remplace. Les règles s'appliquent toujours en plus |
| Expliquer le journal | Des actions comptées, agents sous alias | Les signaux d'alerte viennent de règles |
| Rédiger un rapport | Des effectifs anonymisés | Quatre outils en lecture seule ; un nombre inventé fait rejeter le texte |
| Contrôler la minimisation d'un formulaire | Une finalité et des noms de champs | Une donnée sensible (art. 5) n'est jamais déclarée nécessaire |

Il n'ouvre aucun dossier et ne décide d'aucun accès ; ses interventions sont journalisées. Le modèle est local (article 32 :
transfert à l'étranger soumis à autorisation) ; une adresse distante est refusée. Hébergé, sans modèle, l'assistant répond avec ses
seules règles.

## Lien avec la loi n° 2024/017 du 23 décembre 2024

| Article | Exigence | Dans le prototype |
|---|---|---|
| 7, 15 | Confidentialité sur les réseaux, transmissions comprises | HTTPS, canal Kaman, enveloppe de serveur à serveur |
| 9 | Consentement, ou dérogation prévue | Base juridique par service ; retrait qui coupe l'accès ; accès accordés par la personne |
| 11 | Finalités déterminées | Champs et finalités fermés par la règle |
| 12, 38, 42 | Données exactes, rectification | Correction par l'usager ou la personne qu'il autorise |
| 13 | Conservation limitée | Accès bloqué à l'échéance, purge nocturne |
| 16, 26, 30 | Garanties du sous-traitant | Données anonymisées, émetteur et destinataire authentifiés |
| 21 | Information lors de la collecte | Notice dans la fenêtre « Nouvelle demande » |
| 22 (2) | Chiffrement et accès restreints | Chiffrement par champ, rôle, affectation, comptes suspendables |
| 27 (1) | Constater qui a lu quoi, et quand | Journal scellé, consultable par l'usager |
| 32 | Transfert à l'étranger soumis à autorisation | Modèle d'IA local |
| 36 | Interconnexion encadrée | Pseudonymes distincts par service |
| 37, 39, 43 | Accès et copie des données | Tableau de bord, export complet au format JSON |

Les bases juridiques et durées choisies sont des hypothèses de démonstration, à valider par un juriste.

## Limites connues

- Qui contrôle le serveur **et** ses secrets peut ouvrir les données : le coffre tourne dans le même processus. En production, il
  irait sur une machine séparée ou un module matériel (HSM). Hébergé, la clé du coffre vit dans les variables secrètes de Vercel.
- Le serveur distribue le code de l'interface : compromis, il pourrait le piéger (l'application cliente locale évite ce risque).
- Le canal et l'enveloppe cachent le contenu, pas l'adresse, la taille ni l'heure des messages. Une base volée révèle encore des
  métadonnées : pseudonymes, statuts, dates, noms des champs, identifiants de connexion.
- Une personne autorisée peut recopier ce qu'elle voit ; la fin d'un accès efface l'écran, pas sa mémoire.
- Le remplacement de toute la base par une ancienne copie n'est pas détecté ; il faudrait publier le dernier sceau ailleurs.
- La pseudonymisation de texte libre peut manquer un nom ; une relecture humaine reste nécessaire.
- Pas d'authentification à deux facteurs, de sauvegarde chiffrée, ni de notification de violation (art. 22 (1)).

## Tests

```bash
python3 -m pytest -q          # base de test : KAMAN_TEST_BASE, sinon le conteneur local (kaman_test)
```

66 tests : administration (fiche, suspension, santé), membrane (sensibilité, provenance), formulaires publiés et minimisation, affiliation et équipe, mineurs et accord parental, demandes de droits, scénarios T01 à T07 de la conception, consentement de la personne et révocation, comptes et mots de passe temporaires,
blocage en base, masquage des usagers pour le personnel, canal (rejeu, altération, faux serveur), enveloppe (rejeu, altération,
intrus, faux destinataire), anonymisation, jeu complet, point d'entrée hébergé et garde-fous de l'agent IA. Le parcours de
recette dans un navigateur est dans kaman-frontend (`tests/parcours.py`).
