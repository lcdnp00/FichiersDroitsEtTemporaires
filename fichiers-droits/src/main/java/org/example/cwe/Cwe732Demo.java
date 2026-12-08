package org.example.cwe;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.util.Set;

/**
 * ============================================================================
 *  CWE-732 — Incorrect Permission Assignment for Critical Resource
 * ============================================================================
 *
 * DÉFINITION
 *   Le produit assigne *explicitement* à une ressource sensible des
 *   permissions qui permettent à des acteurs non prévus de la lire ou de la
 *   modifier. Différence avec CWE-276 : ici il y a une intention codée. Le
 *   développeur a écrit l'appel ; il s'est trompé de valeur, ou a élargi les
 *   droits pour « faire marcher » le programme.
 *
 * MOTIFS RÉCURRENTS EN PRODUCTION
 *   - chmod 0777 / 0666 pour résoudre un « Permission denied » en recette ;
 *   - File#setReadable(true) avec ownerOnly implicitement false ;
 *   - répertoire de données en 0777 pour qu'un autre service puisse y écrire,
 *     au lieu d'utiliser un groupe dédié et le bit setgid ;
 *   - clé privée déployée en 0644 par un script d'installation.
 *
 * POINT D'ATTENTION : LE CONTENEUR COMPTE AUTANT QUE LE CONTENU
 *   Un fichier en 0600 dans un répertoire en 0777 reste illisible, mais il est
 *   *remplaçable* : un attaquant ayant le droit d'écriture sur le répertoire
 *   peut unlink(2) puis recréer un fichier homonyme sous son contrôle. La
 *   sécurité d'un chemin est celle de la chaîne complète de ses ancêtres.
 *
 * API JAVA — PIÈGE DOCUMENTÉ
 *   java.io.File#setReadable(boolean) == setReadable(boolean, true)
 *   (propriétaire seul), alors que setReadable(b, false) vise *tous* les
 *   utilisateurs. La surcharge à un argument est donc la plus sûre, ce qui est
 *   contre-intuitif : on lit souvent l'inverse. Le code ci-dessous illustre
 *   l'usage fautif de la surcharge à deux arguments.
 * ============================================================================
 */
public class Cwe732Demo {

    private static final String KEY = "-----BEGIN PRIVATE KEY-----\n(demo)\n";

    // ------------------------------------------------------------------ VULN
    /**
     * VERSION VULNÉRABLE.
     *
     * Trois fautes cumulées, toutes explicites :
     *   1. le répertoire de travail est mis en rwxrwxrwx (0777) ;
     *   2. la clé est mise en rw-rw-rw- (0666) via setWritable(true,false) ;
     *   3. aucune vérification a posteriori.
     *
     * Résultat : tout utilisateur local lit la clé et peut la remplacer.
     */
    static Path vulnerable(Path root) throws IOException {
        Path dir = root.resolve("keys-vuln");
        Files.createDirectories(dir);

        if (Perms.isPosix(dir)) {
            Files.setPosixFilePermissions(dir,
                    PosixFilePermissions.fromString("rwxrwxrwx"));   // 0777
        }

        Path key = dir.resolve("id_app.pem");
        Files.writeString(key, KEY);

        // API java.io : le second argument « ownerOnly=false » élargit à tous.
        key.toFile().setReadable(true, false);
        key.toFile().setWritable(true, false);                       // 0666
        return key;
    }

    // ----------------------------------------------------------------- FIXED
    /**
     * VERSION CORRIGÉE.
     *
     * Principes appliqués :
     *   - moindre privilège : 0700 sur le répertoire, 0600 sur la clé ;
     *   - permissions posées à la création (pas de chmod différé) ;
     *   - durcissement de toute la chaîne de répertoires sous la racine ;
     *   - post-condition vérifiée, échec bruyant si l'état n'est pas conforme.
     */
    static Path fixed(Path root) throws IOException {
        Set<PosixFilePermission> dir700 = PosixFilePermissions.fromString("rwx------");
        Set<PosixFilePermission> file600 = PosixFilePermissions.fromString("rw-------");

        Path dir = root.resolve("keys-fixed");
        if (Perms.isPosix(root)) {
            Files.createDirectory(dir, PosixFilePermissions.asFileAttribute(dir700));
        } else {
            Files.createDirectory(dir);
        }

        Path key = dir.resolve("id_app.pem");
        if (Perms.isPosix(root)) {
            try (var ch = Files.newByteChannel(key,
                    Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                    PosixFilePermissions.asFileAttribute(file600))) {
                ch.write(java.nio.ByteBuffer.wrap(KEY.getBytes()));
            }
            assertNoWorldAccess(dir);
            assertNoWorldAccess(key);
        } else {
            Files.writeString(key, KEY, StandardOpenOption.CREATE_NEW);
            // Repli non POSIX : voir Cwe276Demo#hardenNonPosix et doc/02.
        }
        return key;
    }

    /**
     * Garde-fou réutilisable : refuse tout bit group/other sur une ressource
     * sensible. À appeler aussi sur les fichiers *reçus* (clé fournie par
     * l'exploitant), à la manière de ssh(1) qui refuse une clé trop ouverte.
     */
    static void assertNoWorldAccess(Path p) throws IOException {
        if (!Perms.isPosix(p)) return;
        var s = Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS);
        boolean trop = s.stream().anyMatch(x -> x.name().startsWith("GROUP_")
                                             || x.name().startsWith("OTHERS_"));
        if (trop) {
            throw new IOException("Ressource sensible trop permissive : " + p
                    + " (" + PosixFilePermissions.toString(s) + ")");
        }
    }

    // ------------------------------------------------------------------ MAIN
    public static void main(String[] args) throws IOException {
        Path root = Files.createTempDirectory("cwe732-");
        System.out.println("=== CWE-732 : attribution explicite erronée ===");

        Path v = vulnerable(root);
        Perms.show("VULN  répertoire", v.getParent());
        Perms.show("VULN  clé privée", v);
        Perms.audit(v);

        Path f = fixed(root);
        Perms.show("FIXED répertoire", f.getParent());
        Perms.show("FIXED clé privée", f);
        Perms.audit(f);

        // Démonstration du garde-fou sur la version vulnérable.
        try {
            assertNoWorldAccess(v);
        } catch (IOException e) {
            System.out.println("  garde-fou déclenché        : " + e.getMessage());
        }

        Files.walk(root).sorted(java.util.Comparator.reverseOrder())
             .forEach(p -> { try { Files.delete(p); } catch (IOException ignored) { } });
    }
}
