# UserWatch

Petit outil pour surveiller l'activité d'un compte Linux sur ton VPS. Y'a des outils qui font sa comme wazuh mais exposer un serveur web etc... c'est lourd. 

Un peu comme k9s, mais pour voir ce qu'un utilisateur fait sur le serveur.

Pas de dashboard web, pas de DB, pas de daemon en plus. Juste `auditd` et une TUI.

## Stack

- Python 3
- Textual pour l'interface
- auditd pour les commandes et événements système
- psutil pour les processus
- Docker events pour l'activité Docker

## Installation

```bash
sudo ./install.sh
```

## Utilisation

### Surveiller un compte

```bash
sudo userwatch add <user>

# Ajouter aussi les fichiers Docker Compose détectés
sudo userwatch add <user> --discover

# Surveiller un dossier ou fichier en plus
sudo userwatch add <user> --path /srv

# Surveiller un fichier .env
sudo userwatch add <user> --env-file /chemin/.env
```

Tu peux ajouter plusieurs `--path` et `--env-file` si besoin.

### Ouvrir le dashboard

```bash
# Dashboard d'un compte précis
sudo userwatch dash <user>

# Premier compte enregistré
sudo userwatch dash

# Raccourci
sudo userwatch
```

Pour lire un ancien journal :

```bash
sudo userwatch dash <user> --log /var/log/audit/audit.log.1
```

### Diagnostic

```bash
sudo userwatch doctor
```

### Retirer la surveillance

```bash
# Retirer les règles d'un compte
sudo userwatch remove <user>

# Retirer les règles de tous les comptes
sudo userwatch uninstall

# Tout supprimer, y compris UserWatch
sudo userwatch uninstall --purge
```

### Aide

```bash
userwatch --help
userwatch add --help
```

Pense à adapter les chemins à ton serveur. Après avoir ajouté un compte, fais-le se reconnecter en SSH pour que la surveillance soit correctement prise en compte.

## Dashboard

7 vues disponibles :

1. **Dashboard** : résumé de l'activité
2. **Commands** : commandes exécutées
3. **Files** : modifications de fichiers surveillés
4. **Sudo** : utilisation de sudo
5. **SSH** : connexions
6. **Processes** : processus actifs
7. **Docker** : événements Docker

Navigation au clavier, recherche, filtres et détails des événements.

## Comment ça marche ?

UserWatch s'appuie sur auditd pour récupérer les événements Linux.

Il lit `/var/log/audit/audit.log`, regroupe les événements et essaie de reconstruire les commandes exécutées.

L'AUID permet de retrouver le compte à l'origine d'une action, même après un `sudo`.

Les règles sont filtrées par utilisateur et peuvent surveiller des chemins sensibles.

## Configuration

Fichier :

```bash
/etc/userwatch/config.json
```

Quelques options :

- `refresh_seconds` : fréquence de rafraîchissement
- `history_mb` : historique chargé
- `max_events` : nombre max d'événements
- `mask_secrets` : masquage de certaines données sensibles
- `capture_exit_codes` : récupération des codes de sortie
- `docker_events` : suivi des événements Docker

Logs UserWatch :

```bash
/var/log/userwatch/userwatch.log
```

## Limites à connaitre

UserWatch ne voit pas absolument tout :

- Les commandes internes du shell (`cd`, `export`, `source`, etc.) ne sont pas des processus exécutés.
- Les alias et fonctions shell ne sont pas directement visibles.
- Les arguments peuvent contenir des secrets. Le masquage n'est pas infaillible.
- Docker ne transmet pas directement l'identité de la personne qui utilise son API. Certaines associations restent donc approximatives.
- Les actions lancées par Jenkins, cron, systemd ou d'autres services ne sont pas forcément attribuables à un utilisateur.
- Un utilisateur avec les droits root peut désactiver ou contourner la surveillance.
- Le groupe `docker` donne pratiquement les mêmes privilèges que root.

Pour une meilleure traçabilité, évite de donner directement les accès root ou Docker à un compte surveillé.

## Tests

Créer deux comptes de test :

```bash
sudo adduser <user>
sudo adduser temoin
sudo usermod -aG sudo <user>

sudo userwatch add <user>
sudo userwatch doctor
```

Connecte-toi avec le compte surveillé et teste quelques commandes, puis vérifie que le compte `temoin` n'apparait pas dans les événements.

Lancer les tests Python :

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -t .
```

## Ressources

Pour voir ce que consomment les processus :

```bash
ps -o pid,rss,pcpu,etime,args -C python
ps -o rss,pcpu,comm -C auditd
sudo auditctl -s
sudo du -sh /var/log/audit
```

La TUI ne consomme rien quand elle est fermée. Par contre, auditd continue de fonctionner en arrière-plan.

**Important :** UserWatch est un outil de visibilité, pas une solution de sécurité infaillible. Pour des logs vraiment fiables, il faut aussi les envoyer vers une machine externe.