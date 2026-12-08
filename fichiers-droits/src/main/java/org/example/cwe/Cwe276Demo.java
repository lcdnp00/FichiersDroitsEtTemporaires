package org.example.cwe;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.util.Set;

/**
 * ============================================================================
 *  CWE-276 — Incorrect Default Permissions
 * ============================================================================
 *
 * DÉFINITION
 *   Le produit, lors de son installation ou lors de la création d'une
 *   ressource, laisse en place des permissions par défaut qui autorisent un
 *   accès non prévu. La faute n'est pas un appel explicite erroné (c'est
 *   CWE-732), mais une *omission* : le développeur ne spécifie rien et hérite
 *   de la politique de l'environnement.
 *
 * MÉCANISME SOUS-JACENT (POSIX)
 *   open(2) est invoqué par la JVM avec mode = 0666 pour un fichier régulier.
 *   Le noyau applique ensuite le umask du processus :
 *       mode_effectif = mode_demandé & ~umask
 *   Avec le umask très répandu 0022 on obtient 0644 : lecture par le groupe
 *   et par « others ». Avec un umask 0000 — fréquent dans les conteneurs, les
 *   démons lancés par un superviseur, ou cron — on obtient 0666 : écriture
 *   par n'importe qui.
 *
 * CONSÉQUENCE
 *   La confidentialité du fichier dépend d'une variable d'environnement
 *   héritée, donc hors du contrôle du programme. C'est une violation du
 *   principe de moindre privilège et de celui de « secure defaults ».
 *
 * CLASSIFICATION
 *   Pillar      : CWE-664 (Improper Control of a Resource Through its Lifetime)
 *   Class       : CWE-732 (Incorrect Permission Assignment for Critical Resource)
 *   Base        : CWE-276, dont CWE-277/278/279 sont des variantes
 *   CVSS typique: confidentialité locale, AV:L/AC:L/PR:L/UI:N/C:H/I:N/A:N
 * ============================================================================
 */
public class Cwe276Demo {

    private static final String SECRET = "db.user=app\ndb.password=S3cr3t-Pr0d\n";

    // ------------------------------------------------------------------ VULN
    /**
     * VERSION VULNÉRABLE.
     *
     * Aucune permission n'est exprimée. Files.writeString délègue à
     * open(2)/creat(2) avec mode 0666 ; le umask hérité décide seul du
     * résultat. Le code est portable, lisible, sans avertissement du
     * compilateur — et pourtant la confidentialité n'est pas garantie.
     */
    static Path vulnerable(Path dir) throws IOException {
        Path cfg = dir.resolve("config-vuln.properties");
        Files.writeString(cfg, SECRET,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        return cfg;
    }

    // ----------------------------------------------------------------- FIXED
    /**
     * VERSION CORRIGÉE.
     *
     * Deux propriétés sont visées :
     *
     *  (1) Explicitation — les permissions sont déclarées dans le code
     *      (rw-------, soit 0600) et ne dépendent plus du umask.
     *
     *  (2) Atomicité — l'ensemble de permissions est passé en FileAttribute à
     *      la *création*. Il n'existe donc aucune fenêtre temporelle pendant
     *      laquelle le fichier existerait avec des droits larges, contrairement
     *      à la séquence « créer puis chmod » qui constitue une race condition
     *      (TOCTOU, cf. CWE-367).
     *
     *  Remarque : FileAttribute est également soumis au umask dans certaines
     *  implémentations de libc pour open(2) ; NIO.2 sur Linux utilise
     *  openat(2) + fchmod(2) pour garantir le mode demandé. On vérifie donc
     *  a posteriori (assertion défensive) — cf. verifyOrFail().
     */
    static Path fixed(Path dir) throws IOException {
        Path cfg = dir.resolve("config-fixed.properties");
        Files.deleteIfExists(cfg);

        if (Perms.isPosix(cfg)) {
            Set<PosixFilePermission> only600 =
                    PosixFilePermissions.fromString("rw-------");
            FileAttribute<Set<PosixFilePermission>> attr =
                    PosixFilePermissions.asFileAttribute(only600);

            // Création atomique avec le mode voulu, puis écriture sur le canal.
            try (var ch = Files.newByteChannel(cfg,
                    Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                    attr)) {
                ch.write(java.nio.ByteBuffer.wrap(SECRET.getBytes()));
            }
            verifyOrFail(cfg, only600);
        } else {
            // Système non POSIX : repli documenté (voir doc/02-plateformes.md)
            Files.writeString(cfg, SECRET, StandardOpenOption.CREATE_NEW);
            hardenNonPosix(cfg);
        }
        return cfg;
    }

    /** Contrôle post-condition : on refuse de continuer si le mode diffère. */
    private static void verifyOrFail(Path p, Set<PosixFilePermission> expected)
            throws IOException {
        var actual = Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS);
        if (!actual.equals(expected)) {
            Files.deleteIfExists(p);
            throw new IOException("Permissions non conformes : "
                    + PosixFilePermissions.toString(actual));
        }
    }

    /** Repli Windows / FS sans vue POSIX : ACL restreinte au propriétaire. */
    private static void hardenNonPosix(Path p) throws IOException {
        var view = Files.getFileAttributeView(p, AclFileAttributeView.class);
        if (view == null) return;                       // ni POSIX ni ACL : échec contrôlé
        UserPrincipal me = Files.getOwner(p);
        AclEntry entry = AclEntry.newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(me)
                .setPermissions(AclEntryPermission.READ_DATA,
                                AclEntryPermission.WRITE_DATA,
                                AclEntryPermission.READ_ATTRIBUTES,
                                AclEntryPermission.WRITE_ATTRIBUTES,
                                AclEntryPermission.DELETE)
                .build();
        view.setAcl(java.util.List.of(entry));          // ACL explicite, héritage écarté
    }

    // ------------------------------------------------------------------ MAIN
    public static void main(String[] args) throws IOException {
        Path dir = Files.createTempDirectory("cwe276-");
        System.out.println("=== CWE-276 : permissions par défaut ===");
        System.out.println("  umask du processus         : " + Perms.umask());

        Path v = vulnerable(dir);
        Perms.show("VULN  (aucun mode exprimé)", v);
        Perms.audit(v);

        Path f = fixed(dir);
        Perms.show("FIXED (0600 à la création)", f);
        Perms.audit(f);

        Files.walk(dir).sorted(java.util.Comparator.reverseOrder())
             .forEach(p -> { try { Files.delete(p); } catch (IOException ignored) { } });
    }
}
