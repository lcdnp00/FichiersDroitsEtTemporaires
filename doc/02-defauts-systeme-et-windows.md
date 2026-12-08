# Note 2 — Les droits par défaut suffisent-ils ? Et sans permissions POSIX ?

## 1. Réponse courte

**Non.** Les droits par défaut ne sont pas une propriété du programme : ils sont
le produit d'une politique d'environnement que le programme ne contrôle pas et
ne connaît pas. S'en remettre à eux, c'est faire dépendre la confidentialité
d'une variable héritée. C'est exactement la définition de CWE-276.

## 2. Pourquoi, en détail

Sous POSIX, la JVM appelle `open(2)` avec le mode `0666` pour un fichier
régulier (`0777` pour un répertoire). Le noyau applique ensuite :

```
mode_effectif = mode_demandé & ~umask
```

Le `umask` varie selon le contexte d'exécution, sans aucun avertissement :

| Contexte | `umask` usuel | Mode obtenu pour un fichier |
|---|---|---|
| Shell interactif Debian/RHEL | `0022` | `0644` — lisible par tous |
| Distribution à groupe privé (USERGROUPS_ENAB) | `0002` | `0664` — écriture par le groupe |
| Image Docker, entrypoint sans `umask` explicite | `0000` | `0666` — **écriture par tous** |
| `cron`, unité systemd sans `UMask=` | `0022` ou `0000` | variable |
| Serveur d'application avec `umask` positionné par un wrapper | imprévisible | imprévisible |

Quatre facteurs supplémentaires s'ajoutent au `umask` et peuvent le contredire :

- une **ACL POSIX par défaut** sur le répertoire parent (`setfacl -d`), qui
  impose des entrées héritées quel que soit le `umask` ;
- le **bit setgid** sur le répertoire, qui force le groupe propriétaire ;
- les **options de montage** (`fmask`/`dmask` sur FAT/exFAT/NTFS-3G, `noacl`) ;
- un **`FileSystem` sans vue POSIX** (FAT32, montage réseau, image jar), où les
  permissions demandées sont tout bonnement ignorées.

Conclusion : le seul comportement défendable est d'**exprimer le mode voulu dans
le code, à la création, puis de vérifier qu'il a été obtenu**. Exprimer sans
vérifier ne suffit pas ; vérifier permet d'échouer bruyamment plutôt que de
fuiter silencieusement.

## 3. La bonne forme : atomicité, et non `chmod` différé

L'antipattern :

```java
Files.writeString(p, secret);                    // t0 : fichier en 0644
Files.setPosixFilePermissions(p, only600);       // t1 : resserré
```

Entre `t0` et `t1` le secret est lisible par tous. La fenêtre est brève mais
exploitable par un processus en attente (`inotify`). C'est une *race condition*
(CWE-367) greffée sur un CWE-276.

La forme correcte pose le mode **dans l'appel de création** :

```java
var attr = PosixFilePermissions.asFileAttribute(
        PosixFilePermissions.fromString("rw-------"));
try (var ch = Files.newByteChannel(p,
        Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), attr)) {
    ch.write(buf);
}
```

`CREATE_NEW` ajoute `O_EXCL` : si le chemin existe déjà — y compris sous forme de
lien symbolique planté par un tiers — l'appel échoue au lieu d'écrire dans la
cible. Même logique pour les répertoires :
`Files.createDirectory(dir, asFileAttribute(fromString("rwx------")))`.

Mieux encore : **durcir le conteneur plutôt que chaque feuille**. Un répertoire
privé en `0700` rend le `umask` indifférent pour tout ce qu'il contient, et
protège contre la substitution d'entrée. C'est la stratégie retenue dans
`Cwe377Demo#fixedAndConsume`.

Et comme garde-fou résiduel, positionner un `umask` restrictif au niveau du
service — `UMask=0077` dans l'unité systemd — pour que les bibliothèques
tierces, qui n'expriment rien, n'annulent pas l'effort.

## 4. Windows, et plus généralement l'absence de vue POSIX

### Diagnostic

```java
boolean posix = p.getFileSystem()
        .supportedFileAttributeViews().contains("posix");   // false sur NTFS
```

Sur NTFS, `Files.setPosixFilePermissions` lève
`UnsupportedOperationException`, et les méthodes `java.io.File#setReadable/
setWritable/setExecutable` sont au mieux approximatives : `setReadable(false)`
renvoie souvent `false` sans rien changer, car NTFS ne possède pas de bit de
lecture mais une **liste de contrôle d'accès discrétionnaire (DACL)**, avec
héritage depuis le répertoire parent, ACE d'autorisation et de refus, et ordre
d'évaluation significatif. Ignorer cette différence revient à croire protéger un
fichier qui ne l'est pas.

Conséquence : le modèle `umask` n'existe pas ; le défaut vient de **l'héritage
d'ACL du répertoire parent**. Un fichier créé dans `C:\ProgramData` hérite
typiquement de droits de lecture pour `Users` ou `Authenticated Users` — soit
l'équivalent fonctionnel d'un `0644`, voire d'un `0664` dans les répertoires
historiquement laxistes.

### Ce qu'il faut faire

**(a) Choisir un emplacement déjà protégé par le système.** C'est la mesure la
plus efficace, et la seule qui ne dépende pas d'un code d'ACL correct.

| Emplacement | ACL par défaut |
|---|---|
| `%LOCALAPPDATA%` (`System.getenv("LOCALAPPDATA")`) | utilisateur + SYSTEM + Administrateurs |
| `%USERPROFILE%` | idem |
| `%ProgramData%` | **lisible par `Users`** — à éviter pour un secret |
| `%TEMP%` (par utilisateur sous Windows, contrairement à `/tmp`) | utilisateur ; acceptable, mais ACL à poser quand même |

À noter : sous Windows, `%TEMP%` est par défaut propre à chaque utilisateur, ce
qui atténue CWE-377 sans l'annuler — un service tournant sous un compte partagé
ou `SYSTEM` retrouve exactement le problème POSIX.

**(b) Écrire une ACL explicite, sans héritage.** Via `AclFileAttributeView` :

```java
var view = Files.getFileAttributeView(p, AclFileAttributeView.class);
UserPrincipal me = FileSystems.getDefault()
        .getUserPrincipalLookupService()
        .lookupPrincipalByName(System.getProperty("user.name"));
AclEntry ace = AclEntry.newBuilder()
        .setType(AclEntryType.ALLOW)
        .setPrincipal(me)
        .setPermissions(AclEntryPermission.READ_DATA,  AclEntryPermission.WRITE_DATA,
                        AclEntryPermission.READ_ATTRIBUTES, AclEntryPermission.WRITE_ATTRIBUTES,
                        AclEntryPermission.DELETE)
        .build();
view.setAcl(List.of(ace));     // ACL explicite : remplace, et coupe l'héritage
```

Points de vigilance :

- `setAcl` **remplace** l'ACL entière. Omettre `SYSTEM` et le groupe
  `Administrators` peut casser les sauvegardes, l'antivirus et l'administration
  de la machine. On ajoute donc ces principaux explicitement, sauf besoin
  contraire assumé.
- Un fichier déjà créé conserve ses ACE héritées jusqu'au `setAcl` : la fenêtre
  de course de la section 3 existe aussi sous Windows, et l'API Java n'offre pas
  d'équivalent de `FileAttribute` à la création pour les ACL. Deux parades :
  créer dans un **répertoire parent déjà restreint** (recommandé), ou créer avec
  `CREATE_NEW` dans `%LOCALAPPDATA%` puis poser l'ACL immédiatement.
- Les ACE de type `DENY` sont évaluées avant les `ALLOW`. Un `DENY` large hérité
  du parent peut rendre la ressource inutilisable ; l'auditer plutôt que
  l'ignorer.
- En dernier recours, `icacls` via `ProcessBuilder` :
  `icacls fichier /inheritance:r /grant:r "%USERNAME%":(R,W)`. À éviter en
  production (dépendance au shell, échappement, portabilité), utile en
  diagnostic.

**(c) Relever le résultat obtenu, comme sous POSIX.**

```java
Files.getFileAttributeView(p, AclFileAttributeView.class).getAcl()
        .forEach(System.out::println);
```

Équivalents système : `icacls fichier`, ou en PowerShell `Get-Acl fichier |
Format-List`. Même règle qu'avec `namei -l` : auditer **toute la chaîne de
répertoires**, pas seulement la feuille.

**(d) Écrire du code qui dégrade proprement.** Le patron retenu dans le code
joint : brancher sur `supportedFileAttributeViews()`, appliquer POSIX si
disponible, sinon ACL, et si **aucune** des deux vues n'existe — FAT32, certains
montages réseau — **échouer explicitement** plutôt que d'écrire un secret sur un
support qui ne sait pas le protéger. Un `catch` silencieux à cet endroit est
précisément la faille que l'on prétend corriger.

**(e) Déplacer la protection d'un cran, quand c'est possible.** La conclusion
la plus solide des quatre CWE étudiées : la permission de fichier est une
défense faible et dépendante de la plateforme. Chiffrer le secret et confier la
clé à un service dédié — DPAPI / `ProtectedData` sous Windows, Keychain sous
macOS, `systemd-creds` ou un coffre sous Linux — rend la question des droits
par défaut nettement moins critique. Et ne pas écrire le secret du tout reste la
meilleure option disponible.

## 5. Synthèse

| Question | Réponse |
|---|---|
| Les droits par défaut suffisent-ils ? | Non : ils dépendent du `umask`, des ACL héritées et du type de système de fichiers, tous hors du contrôle du programme. |
| Que faire ? | Exprimer le mode **à la création** (atomique), puis **vérifier** la post-condition et échouer bruyamment. |
| Sur quoi agir en priorité ? | Le **répertoire conteneur** (`0700`), plus efficace et plus durable que le durcissement de chaque fichier. |
| Et sous Windows ? | Pas de `umask` : l'héritage d'ACL décide. Choisir `%LOCALAPPDATA%`, poser une ACL explicite non héritée via `AclFileAttributeView` en conservant SYSTEM et Administrateurs, et relever le résultat avec `icacls` ou `Get-Acl`. |
| Sans POSIX ni ACL ? | Refuser d'écrire le secret, ou le chiffrer et protéger la clé ailleurs. |
