package org.example.cwe;

import java.io.*;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.util.Set;

/**
 * ============================================================================
 *  CWE-377 — Insecure Temporary File
 * ============================================================================
 *
 * DÉFINITION
 *   Le produit crée un fichier temporaire d'une manière qui permet à un autre
 *   acteur d'en prédire le nom, d'en lire le contenu ou de le remplacer avant
 *   l'ouverture. Deux sous-problèmes la raffinent :
 *     - CWE-378 : fichier temporaire à permissions incorrectes ;
 *     - CWE-379 : répertoire temporaire à permissions incorrectes.
 *
 * POURQUOI /tmp EST HOSTILE
 *   /tmp est en 1777 : world-writable, avec le sticky bit (t) qui empêche
 *   seulement de *supprimer* l'entrée d'autrui. Il reste donc possible pour
 *   tout utilisateur local de *créer* une entrée, y compris un lien symbolique
 *   portant le nom que notre programme s'apprête à utiliser.
 *
 * ENCHAÎNEMENT D'ATTAQUE (TOCTOU, cf. CWE-367)
 *   t0  l'attaquant devine le nom : "export-<pid>.csv", "report-<timestamp>" ;
 *   t1  il crée /tmp/export-1234.csv -> /home/victime/.ssh/authorized_keys ;
 *   t2  la victime ouvre le chemin en écriture ; sans O_NOFOLLOW le noyau
 *       suit le lien et écrit dans la cible ;
 *   t3  l'attaquant obtient soit la divulgation du temporaire, soit
 *       l'écrasement arbitraire d'un fichier avec les droits de la victime.
 *
 * API JAVA : CE QUI EST SÛR ET CE QUI NE L'EST PAS
 *   - new File(tmpdir, nomPrévisible)                      : non sûr (nom) ;
 *   - File.createTempFile(...)                             : nom aléatoire,
 *     mais historiquement créé avec le umask (CWE-378) selon les versions,
 *     et surtout souvent détourné par l'antipattern « créer, delete(), puis
 *     réouvrir » qui réintroduit la fenêtre de course ;
 *   - Files.createTempFile(..., FileAttribute)              : sûr — O_EXCL +
 *     mode 0600 posé à la création ;
 *   - Files.createTempDirectory(..., 0700) puis fichiers    : préférable, car
 *     le conteneur lui-même devient inaccessible aux tiers.
 * ============================================================================
 */
public class Cwe377Demo {

    private static final String DATA = "numero_carte;montant\n4111111111111111;42\n";

    // ------------------------------------------------------------------ VULN
    /**
     * VERSION VULNÉRABLE.
     *
     * Le nom est dérivé du PID et de l'horloge : entièrement prédictible pour
     * un observateur local (/proc, date). Le fichier est ouvert sans O_EXCL ni
     * O_NOFOLLOW, donc un lien symbolique préexistant sera suivi, et sans mode
     * explicite, donc soumis au umask (CWE-378 en prime).
     */
    static Path vulnerable() throws IOException {
        String tmp = System.getProperty("java.io.tmpdir");
        long pid = ProcessHandle.current().pid();
        File f = new File(tmp, "export-" + pid + ".csv");       // nom prédictible

        try (var w = new FileWriter(f)) {                        // suit les liens
            w.write(DATA);
        }
        return f.toPath();
    }

    /**
     * Démonstration d'exploitation : on joue le rôle de l'attaquant local qui
     * a deviné le nom et a planté un lien symbolique vers une cible sensible.
     * La victime croit écrire dans /tmp ; elle écrase la cible.
     */
    static void demonstrateSymlinkAttack(Path victimTarget) throws IOException {
        String tmp = System.getProperty("java.io.tmpdir");
        long pid = ProcessHandle.current().pid();
        Path piege = Path.of(tmp, "export-" + pid + ".csv");

        Files.deleteIfExists(piege);
        Files.writeString(victimTarget, "contenu_legitime_a_proteger\n");
        Files.createSymbolicLink(piege, victimTarget);           // t1 : le piège

        vulnerable();                                            // t2 : la victime écrit

        System.out.println("  cible après attaque        : "
                + Files.readString(victimTarget).trim());
        Files.deleteIfExists(piege);
    }

    // ----------------------------------------------------------------- FIXED
    /**
     * VERSION CORRIGÉE.
     *
     * 1. Répertoire privé dédié, créé en 0700 : les tiers ne peuvent ni lister
     *    ni créer d'entrée, ce qui supprime la prédictibilité *utile* du nom.
     * 2. Fichier créé par Files.createTempFile avec mode 0600 en
     *    FileAttribute : atomique (O_CREAT|O_EXCL) et non soumis au umask.
     * 3. Ouverture via StandardOpenOption.WRITE sur le descripteur déjà obtenu,
     *    et LinkOption.NOFOLLOW_LINKS pour toute vérification ultérieure : on
     *    ne rouvre jamais par le nom (c'est la règle « use the handle, not the
     *    path »).
     * 4. Suppression déterministe en try-with-resources / finally (cf. CWE-459).
     */
    static void fixedAndConsume(java.util.function.Consumer<String> consumer)
            throws IOException {
        Set<PosixFilePermission> d700 = PosixFilePermissions.fromString("rwx------");
        Set<PosixFilePermission> f600 = PosixFilePermissions.fromString("rw-------");
        boolean posix = FileSystems.getDefault()
                .supportedFileAttributeViews().contains("posix");

        Path dir = posix
                ? Files.createTempDirectory("cwe377-safe-",
                        PosixFilePermissions.asFileAttribute(d700))
                : Files.createTempDirectory("cwe377-safe-");

        Path f = null;
        try {
            f = posix
                    ? Files.createTempFile(dir, "export-", ".csv",
                            PosixFilePermissions.asFileAttribute(f600))
                    : Files.createTempFile(dir, "export-", ".csv");

            // Garde-fou : refuser un chemin qui serait devenu un lien.
            if (Files.isSymbolicLink(f)) {
                throw new IOException("Chemin temporaire détourné : " + f);
            }

            try (var ch = Files.newByteChannel(f,
                    Set.of(StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING))) {
                ch.write(java.nio.ByteBuffer.wrap(DATA.getBytes()));
            }

            Perms.show("FIXED répertoire temporaire", dir);
            Perms.show("FIXED fichier temporaire", f);
            consumer.accept(Files.readString(f));
        } finally {
            // Nettoyage complet et immédiat : voir CWE-459.
            if (f != null) Files.deleteIfExists(f);
            Files.deleteIfExists(dir);
        }
    }

    // ------------------------------------------------------------------ MAIN
    public static void main(String[] args) throws IOException {
        System.out.println("=== CWE-377 : fichier temporaire non sûr ===");

        Path v = vulnerable();
        Perms.show("VULN  fichier dans /tmp", v);
        Perms.audit(v);
        System.out.println("  nom prédictible            : " + v.getFileName());
        Files.deleteIfExists(v);

        Path cible = Files.createTempDirectory("cwe377-victime-").resolve("cible.txt");
        demonstrateSymlinkAttack(cible);
        Files.deleteIfExists(cible);
        Files.deleteIfExists(cible.getParent());

        fixedAndConsume(contenu ->
                System.out.println("  contenu consommé en mémoire: " + contenu.lines().count() + " lignes"));
    }
}
