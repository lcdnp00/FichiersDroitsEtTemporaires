# Note 1 — Relever les droits réellement obtenus, et limites de `deleteOnExit`

## 1. Pourquoi « relever » et non « supposer »

Une faille de permissions ne lève aucune exception. Le programme s'exécute
normalement ; seul l'état laissé sur le système de fichiers est fautif. Le code
source ne permet donc pas de conclure : `Files.write` ne dit pas quel mode sera
obtenu, puisque celui-ci dépend du `umask` du processus, du type de système de
fichiers, des ACL héritées du répertoire parent et des options de montage.
La vérification doit être une **post-condition mesurée**, pas une intention.

## 2. Comment relever le mode effectif

### Depuis Java (vue POSIX)

```java
var s = Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS);
PosixFilePermissions.toString(s);   // "rw-------"
```

`NOFOLLOW_LINKS` est important : sans lui, on mesure la cible d'un éventuel
lien symbolique et non l'entrée que l'on croit auditer.

Vue plus complète, utile quand le propriétaire compte autant que le mode :

```java
var attrs = Files.readAttributes(p, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
attrs.owner(); attrs.group(); attrs.permissions();
```

Disponibilité de la vue :

```java
p.getFileSystem().supportedFileAttributeViews().contains("posix");
```

`Perms.java` dans le code joint encapsule ces appels, convertit en octal et
répond à la seule question qui compte en audit : *qui, hors propriétaire, peut
lire ou écrire ?*

### Depuis le système

| Besoin | Commande |
|---|---|
| mode d'un fichier | `stat -c '%a %U %G %n' fichier` |
| chaîne de répertoires complète | `namei -l /chemin/vers/fichier` |
| `umask` du processus Java vivant | `cat /proc/<pid>/status \| grep Umask` |
| fichiers trop ouverts dans une arborescence | `find . -type f -perm /o+rw -ls` |
| ACL POSIX éventuelles | `getfacl fichier` |
| attributs étendus | `lsattr fichier` |

`namei -l` est le plus utile des six : il révèle qu'un fichier en `0600` placé
dans un répertoire en `0777` est **remplaçable**, puisqu'un tiers autorisé à
écrire dans le répertoire peut `unlink` l'entrée et en recréer une sous son
contrôle. La sécurité d'un chemin est celle de la chaîne entière de ses
ancêtres, jamais celle de la feuille seule.

### Instrumentation permanente recommandée

Transformer le relevé en **garde-fou** plutôt qu'en ligne de log : refuser de
démarrer si une ressource sensible porte un bit `group` ou `other`, à la manière
d'OpenSSH qui rejette une clé privée trop permissive. C'est le rôle de
`Cwe732Demo#assertNoWorldAccess`. Le même contrôle doit s'appliquer aux
fichiers *reçus* (secret déposé par l'exploitant, volume monté), pas seulement
à ceux que le programme crée.

## 3. Droits obtenus dans la démonstration

| Cas | Mode obtenu | Lisible par |
|---|---|---|
| CWE-276 vulnérable (`umask 0022`) | `0644` | tout le monde |
| CWE-276 vulnérable (`umask 0000`, conteneur, cron) | `0666` | tout le monde, en écriture |
| CWE-276 corrigé | `0600` | propriétaire seul |
| CWE-732 vulnérable (répertoire / clé) | `0777` / `0666` | tout le monde, en écriture |
| CWE-732 corrigé | `0700` / `0600` | propriétaire seul |
| CWE-377 vulnérable (`/tmp`, nom prédictible) | `0644` dans un répertoire `1777` | tout le monde ; détournable par lien symbolique |
| CWE-377 corrigé | `0700` / `0600` | propriétaire seul |
| CWE-459 résidu | `0600` mais **persistant** | propriétaire seul, puis sauvegardes, images, volume réaffecté |

Le dernier cas montre que mode correct et sécurité ne se confondent pas : la
durée de vie est une dimension distincte du contrôle d'accès.

## 4. Limites de `File#deleteOnExit()`

### Ce que la méthode fait

Elle enregistre le chemin — une `String`, pas un descripteur — dans un
`LinkedHashSet` statique de `java.io.DeleteOnExitHook`, et installe un
*shutdown hook* qui parcourt cet ensemble en **ordre LIFO** à l'arrêt de la
JVM.

### Les cinq limites, par ordre de gravité

1. **Elle ne couvre que les arrêts ordonnés.** Retour de `main`,
   `System.exit()`, `SIGTERM`/`SIGINT` : le hook passe. `Runtime.halt()`,
   `SIGKILL`, OOM-killer du noyau, `docker kill`, `SIGSEGV` de la JVM, coupure
   d'alimentation : le hook ne passe pas. `Cwe459Demo#proveDeleteOnExitLimit`
   le démontre expérimentalement : une JVM fille enregistre un temporaire,
   appelle `Runtime.halt(0)`, et le processus parent constate que le fichier
   **existe encore et reste lisible**. Or la mort brutale est précisément le
   scénario où un attaquant a intérêt à faire tomber le processus.

2. **L'enregistrement est irrévocable.** Il n'existe aucun
   `cancelDeleteOnExit`. Dans un service de longue durée traitant N requêtes,
   l'ensemble statique croît sans borne : fuite mémoire mesurable, et nettoyage
   repoussé à un arrêt qui peut ne jamais venir pour un démon censé tourner des
   mois.

3. **Les échecs sont silencieux.** `File#delete()` renvoie un booléen que le
   hook ignore. Un répertoire non vide au moment du hook n'est pas supprimé, et
   aucune exception ne remonte. Comme l'ordre est LIFO, un répertoire enregistré
   *avant* ses fichiers sera traité *après* eux — ce qui fonctionne par
   accident ; l'ordre inverse échoue sans trace. On ne sait jamais si le
   nettoyage a réellement eu lieu.

4. **L'enregistrement se fait par chemin, pas par identité.** Entre
   l'enregistrement et le hook, le chemin peut désigner autre chose
   (suppression puis recréation, lien symbolique substitué). Dans un répertoire
   partagé, cela transforme le filet de sécurité en primitive de suppression
   arbitraire. C'est l'argument décisif pour n'employer `deleteOnExit` que sur
   des chemins situés dans un répertoire privé en `0700`.

5. **Elle ne fait qu'`unlink`.** Le contenu reste sur le support jusqu'à
   réécriture des blocs, et demeure accessible tant qu'un descripteur ouvert
   subsiste — y compris dans un autre processus.

### Conséquence pratique

`deleteOnExit` est au mieux un filet de **dernier recours**. La stratégie
primaire est un nettoyage **déterministe et local** :

```java
Path dir = Files.createTempDirectory("app-",
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
try {
    // ... travail ...
} finally {
    purge(fichier, dir);   // écrasement best-effort + deleteIfExists, fichier ET répertoire
}
```

Trois compléments :

- un **shutdown hook explicite**, enregistré puis **retiré** avec
  `removeShutdownHook` dans le `finally` — contrairement à `deleteOnExit`, il
  est déréférençable, donc sans fuite ;
- une **tâche de balayage au démarrage** qui supprime les résidus d'une
  exécution précédente interrompue, seule réponse possible au `SIGKILL` ;
- côté système, `systemd-tmpfiles`, `PrivateTmp=yes` dans l'unité systemd, ou
  un `emptyDir` Kubernetes : le nettoyage devient la propriété de
  l'environnement et non du code, ce qui survit à la mort brutale du processus.

Enfin, l'écrasement par zéros avant `unlink` est **best-effort** et non un
effacement sûr : sur système de fichiers journalisé, copy-on-write (Btrfs, ZFS,
APFS), ou sur SSD avec *wear leveling*, les blocs d'origine peuvent subsister.
La seule réponse robuste est de **ne pas écrire le secret sur disque** —
`tmpfs`, mémoire verrouillée, ou chiffrement du volume avec destruction de la
clé.
