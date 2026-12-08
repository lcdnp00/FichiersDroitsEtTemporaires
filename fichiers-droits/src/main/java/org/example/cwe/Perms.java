package org.example.cwe;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Utilitaire d'instrumentation commun aux quatre démonstrateurs.
 *
 * Objectif pédagogique : rendre observable l'état réel du système de fichiers
 * après chaque opération. Une faille de permissions n'est pas une exception
 * Java : le code "fonctionne", seul l'état résultant est fautif. Il faut donc
 * mesurer, et non se fier au code source.
 */
public final class Perms {

    private Perms() { }

    /** Affiche le mode POSIX effectif d'un chemin, sous forme rwx et octale. */
    public static void show(String label, Path p) throws IOException {
        if (!Files.exists(p, LinkOption.NOFOLLOW_LINKS)) {
            System.out.printf("  %-28s : <absent>%n", label);
            return;
        }
        if (!isPosix(p)) {                       // cf. documentation : cas Windows
            System.out.printf("  %-28s : %s (FS non POSIX)%n", label, p);
            return;
        }
        var set = Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS);
        System.out.printf("  %-28s : %s (%s)  %s%n",
                label, PosixFilePermissions.toString(set), toOctal(set), p);
    }

    /** Le FileStore du chemin expose-t-il la vue POSIX ? */
    public static boolean isPosix(Path p) {
        return p.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    /** Conversion de l'ensemble de permissions en notation octale lisible. */
    public static String toOctal(java.util.Set<java.nio.file.attribute.PosixFilePermission> s) {
        int m = 0;
        for (var perm : s) {
            m |= switch (perm) {
                case OWNER_READ -> 0400; case OWNER_WRITE -> 0200; case OWNER_EXECUTE -> 0100;
                case GROUP_READ -> 0040; case GROUP_WRITE -> 0020; case GROUP_EXECUTE -> 0010;
                case OTHERS_READ -> 0004; case OTHERS_WRITE -> 0002; case OTHERS_EXECUTE -> 0001;
            };
        }
        return String.format("0%03o", m);
    }

    /** Qui, hors propriétaire, peut lire ou écrire ? Réponse en clair. */
    public static void audit(Path p) throws IOException {
        if (!isPosix(p) || !Files.exists(p)) return;
        var s = Files.getPosixFilePermissions(p);
        boolean groupe = s.contains(java.nio.file.attribute.PosixFilePermission.GROUP_READ)
                      || s.contains(java.nio.file.attribute.PosixFilePermission.GROUP_WRITE);
        boolean autres = s.contains(java.nio.file.attribute.PosixFilePermission.OTHERS_READ)
                      || s.contains(java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE);
        System.out.printf("  -> accessible au groupe : %-5b | à tout le monde : %b%n", groupe, autres);
    }

    /** umask effectif du processus, lu via le shell (illustration de CWE-276). */
    public static String umask() {
        try {
            var pb = new ProcessBuilder("sh", "-c", "umask").redirectErrorStream(true);
            var pr = pb.start();
            String out = new String(pr.getInputStream().readAllBytes()).trim();
            pr.waitFor();
            return out;
        } catch (Exception e) {
            return "<indisponible>";
        }
    }
}
