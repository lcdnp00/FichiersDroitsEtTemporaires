# FichiersDroitsEtTemporaires

Exemples Java minimaux et exécutables des failles **CWE-276**, **CWE-732**,
**CWE-377** et **CWE-459**, chacune accompagnée de sa version corrigée, avec
relevé des droits réellement obtenus à l'exécution.

## Structure

```
fichiers-droits/                        module Maven (Java 17)
  pom.xml
  src/main/java/org/example/
    Main.java                           point d'entrée, délègue à RunAll
    cwe/
      Perms.java                        relevé du mode effectif, audit, umask
      Cwe276Demo.java                   permissions par défaut (omission, umask)
      Cwe732Demo.java                   attribution explicite erronée (0777/0666)
      Cwe377Demo.java                   temporaire non sûr + attaque symlink démontrée
      Cwe459Demo.java                   nettoyage incomplet + preuve des limites de deleteOnExit
      RunAll.java                       lanceur des quatre démonstrateurs
doc/
  01-relever-les-droits-et-deleteOnExit.md
  02-defauts-systeme-et-windows.md
```

## Exécution

Avec Maven :

```sh
cd fichiers-droits
mvn -q compile exec:java
```

Un seul démonstrateur :

```sh
mvn -q compile
java -Dstdout.encoding=UTF-8 -cp target/classes org.example.cwe.Cwe377Demo
```

Sans Maven :

```sh
cd fichiers-droits
javac -encoding UTF-8 -d out $(find src/main/java -name '*.java')
java -Dstdout.encoding=UTF-8 -cp out org.example.Main
```

Pour observer l'influence du `umask` sur CWE-276 — c'est tout l'objet de cette
faille, le code ne change pas, seul l'environnement change :

```sh
( umask 022; java -cp out org.example.cwe.Cwe276Demo )   # version vulnérable en 0644
( umask 000; java -cp out org.example.cwe.Cwe276Demo )   # version vulnérable en 0666
```

Sous Windows, les relevés POSIX ne s'appliquent pas : `Perms` signale
`FS non POSIX` et les versions corrigées basculent sur `AclFileAttributeView`.
Voir `doc/02-defauts-systeme-et-windows.md`.

## Correspondance faille / correction

| CWE | Nature de la faute | Correction appliquée |
|---|---|---|
| 276 | omission : aucun mode exprimé, le `umask` décide seul | mode `0600` en `FileAttribute` **à la création** + post-condition vérifiée |
| 732 | intention erronée : `chmod 0777`/`0666` explicite | `0700`/`0600`, chaîne de répertoires durcie, garde-fou `assertNoWorldAccess` |
| 377 | nom prédictible dans `/tmp` (`1777`), liens symboliques suivis | répertoire privé `0700` + `createTempFile` avec `0600`, `O_EXCL`, refus des liens |
| 459 | nettoyage sur le seul chemin heureux, délégué à `deleteOnExit` | `finally` déterministe, écrasement puis `unlink`, fichier **et** répertoire, hook retirable |

## Ce que la démonstration prouve, au-delà du relevé de droits

- **CWE-377 n'est pas qu'un problème de confidentialité.** `Cwe377Demo` exécute
  une attaque réelle par lien symbolique : la victime croit écrire dans `/tmp`
  et écrase une cible choisie par l'attaquant. C'est une primitive d'écriture
  arbitraire, pas une simple fuite.
- **CWE-459 est une faille de durée de vie, pas de droits.** Le résidu laissé
  par la version vulnérable est en `0600` — mode parfaitement correct — et fuite
  malgré tout par les sauvegardes, les images de conteneur et la réaffectation
  de volume.
- **`deleteOnExit` ne survit pas à un arrêt brutal.** `Cwe459Demo` lance une JVM
  fille qui enregistre un temporaire puis appelle `Runtime.halt(0)` ; le
  processus parent constate que le fichier existe encore et reste lisible. Or la
  mort brutale du processus est précisément ce qu'un attaquant provoque.

## Documentation

- [`doc/01-relever-les-droits-et-deleteOnExit.md`](doc/01-relever-les-droits-et-deleteOnExit.md) —
  comment relever le mode effectif (Java et système), droits obtenus dans chaque
  cas, et les cinq limites de `File#deleteOnExit()`.
- [`doc/02-defauts-systeme-et-windows.md`](doc/02-defauts-systeme-et-windows.md) —
  les droits par défaut suffisent-ils, et que faire sous Windows en l'absence de
  permissions POSIX.

## Avertissement

Code pédagogique, codé par IA. Les versions vulnérables sont volontairement
exploitables et `Cwe377Demo` exécute une attaque réelle par lien symbolique sur
une cible qu'il crée lui-même. À exécuter sur une machine de test, jamais en
production.

---

*message me if the name of this repo conflicts with your own awesome project*
