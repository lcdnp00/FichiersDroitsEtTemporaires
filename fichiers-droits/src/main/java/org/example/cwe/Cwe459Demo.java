package org.example.cwe;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Set;

/**
 * ============================================================================
 *  CWE-459 — Incomplete Cleanup
 * ============================================================================
 *
 * DÉFINITION
 *   Le produit ne nettoie pas, ou nettoie incomplètement, les ressources
 *   allouées avant la fin d'une opération ou du processus. Ici le défaut ne
 *   porte pas sur les droits d'une ressource mais sur sa *durée de vie* : un
 *   fichier correctement protégé mais jamais supprimé devient un résidu
 *   persistant, exposé aux sauvegardes, aux images de conteneur, à la
 *   réaffectation d'un volume ou à une faille ultérieure de permissions.
 *
 * TROIS FORMES CLASSIQUES
 *   (a) aucun nettoyage : le chemin heureux supprime, le chemin d'exception non ;
 *   (b) nettoyage délégué à File#deleteOnExit() — voir ci-dessous ;
 *   (c) nettoyage partiel : le fichier est supprimé, pas son répertoire ;
 *       ou l'entrée disparaît sans que le contenu soit écrasé.
 *
 * LIMITES DE File#deleteOnExit() (point central de l'exercice)
 *   1. Il n'est honoré que par un arrêt *ordonné* de la JVM : retour de main,
 *      System.exit(), SIGTERM/SIGINT avec hooks. Il ne s'exécute pas sur
 *      Runtime.halt(), SIGKILL, OOM-killer du noyau, panne matérielle,
 *      arrêt forcé d'un conteneur, ni sur une JVM crashée (SIGSEGV).
 *   2. Il est irrévocable : aucune API ne retire une entrée de la liste.
 *      Dans un processus de longue durée qui enregistre N temporaires, la
 *      LinkedHashSet statique de java.io.DeleteOnExitHook croît sans borne :
 *      fuite mémoire et nettoyage repoussé à l'infini pour un démon.
 *   3. L'ordre est LIFO, et une suppression échoue silencieusement : un
 *      répertoire non vide au moment du hook n'est pas supprimé, et aucune
 *      exception n'est propagée. On ne sait donc pas si le nettoyage a eu lieu.
 *   4. Il ne supprime que l'entrée de répertoire (unlink) : le contenu reste
 *      sur le support jusqu'à réécriture des blocs, et reste lisible tant
 *      qu'un descripteur ouvert subsiste.
 *   Conclusion : deleteOnExit est un filet de sécurité de dernier recours,
 *   jamais la stratégie de nettoyage primaire.
 * ============================================================================
 */
public class Cwe459Demo {

    private static final String SECRET = "token=eyJhbGciOiJIUzI1NiJ9.DEMO\n";

    // ------------------------------------------------------------------ VULN
    /**
     * VERSION VULNÉRABLE.
     *
     * Le nettoyage est confié à deleteOnExit(), et la suppression explicite
     * est placée *après* un traitement susceptible de lever une exception.
     * Sur le chemin d'erreur, comme sur un arrêt brutal, le secret subsiste.
     */
    static Path vulnerable(boolean declencherErreur) throws IOException {
        Path f = Files.createTempFile("cwe459-vuln-", ".tmp");
        f.toFile().deleteOnExit();                       // filet illusoire
        Files.writeString(f, SECRET);

        if (declencherErreur) {
            throw new IOException("échec métier simulé");  // on sort sans delete()
        }
        Files.delete(f);                                  // jamais atteint ici
        return f;
    }

    // ----------------------------------------------------------------- FIXED
    /**
     * VERSION CORRIGÉE.
     *
     * Quatre garanties :
     *   1. try/finally (ou try-with-resources) : la suppression est sur *tous*
     *      les chemins de sortie, succès comme exception.
     *   2. Écrasement du contenu avant unlink : réduit la fenêtre de
     *      récupération sur support non chiffré. Mesure best-effort, à ne pas
     *      confondre avec un effacement sûr (CoW, SSD, journal : voir doc).
     *   3. Nettoyage complet : fichier *et* répertoire conteneur.
     *   4. deleteOnExit n'est pas utilisé ; un shutdown hook explicite,
     *      déréférençable, sert de filet pour les arrêts ordonnés — avec la
     *      conscience qu'il ne couvre pas SIGKILL.
     */
    static void fixed() throws IOException {
        boolean posix = FileSystems.getDefault()
                .supportedFileAttributeViews().contains("posix");

        Path dir = posix
                ? Files.createTempDirectory("cwe459-fixed-",
                        PosixFilePermissions.asFileAttribute(
                                PosixFilePermissions.fromString("rwx------")))
                : Files.createTempDirectory("cwe459-fixed-");

        Path f = posix
                ? Files.createTempFile(dir, "work-", ".tmp",
                        PosixFilePermissions.asFileAttribute(
                                PosixFilePermissions.fromString("rw-------")))
                : Files.createTempFile(dir, "work-", ".tmp");

        // Filet pour arrêt ordonné, retirable (contrairement à deleteOnExit).
        Thread hook = new Thread(() -> purge(f, dir));
        Runtime.getRuntime().addShutdownHook(hook);

        try {
            Files.writeString(f, SECRET);
            throw new IOException("échec métier simulé");   // même chemin d'erreur
        } catch (IOException e) {
            System.out.println("  exception traitée          : " + e.getMessage());
        } finally {
            purge(f, dir);                                  // nettoyage déterministe
            Runtime.getRuntime().removeShutdownHook(hook);  // pas de fuite de hook
        }

        System.out.println("  FIXED fichier subsiste ?   : " + Files.exists(f));
        System.out.println("  FIXED répertoire subsiste ?: " + Files.exists(dir));
    }

    /** Écrasement best-effort puis suppression du fichier et du conteneur. */
    static void purge(Path file, Path dir) {
        try {
            if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)
                    && !Files.isSymbolicLink(file)) {
                long n = Files.size(file);
                try (var ch = java.nio.channels.FileChannel.open(file,
                        StandardOpenOption.WRITE)) {
                    ch.write(ByteBuffer.wrap(new byte[(int) n]));   // zéros
                    ch.force(true);                                 // vidage sur disque
                }
            }
        } catch (IOException ignored) {
            // L'écrasement est opportuniste ; l'unlink reste obligatoire.
        }
        try { Files.deleteIfExists(file); } catch (IOException ignored) { }
        try { Files.deleteIfExists(dir);  } catch (IOException ignored) { }
    }

    // ------------------------- PREUVE DE LA LIMITE DE deleteOnExit ----------
    /**
     * Mode enfant : crée un temporaire enregistré par deleteOnExit, imprime son
     * chemin, puis termine la JVM par Runtime.halt(), qui court-circuite les
     * shutdown hooks. Le parent constate ensuite que le fichier existe encore.
     */
    static void childHalt() throws IOException {
        Path f = Files.createTempFile("cwe459-halt-", ".tmp");
        f.toFile().deleteOnExit();
        Files.writeString(f, SECRET);
        System.out.println("CHILD_PATH=" + f.toAbsolutePath());
        System.out.flush();
        Runtime.getRuntime().halt(0);        // ni finally, ni hook, ni deleteOnExit
    }

    static void proveDeleteOnExitLimit() throws IOException, InterruptedException {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        var pb = new ProcessBuilder(List.of(java, "-cp",
                System.getProperty("java.class.path"), "org.example.cwe.Cwe459Demo", "--child-halt"))
                .redirectErrorStream(true);
        var proc = pb.start();
        String out = new String(proc.getInputStream().readAllBytes());
        proc.waitFor();

        Path leaked = out.lines()
                .filter(l -> l.startsWith("CHILD_PATH="))
                .map(l -> Path.of(l.substring("CHILD_PATH=".length()).trim()))
                .findFirst().orElseThrow();

        System.out.println("  JVM enfant arrêtée par halt()");
        System.out.println("  résidu après deleteOnExit  : " + Files.exists(leaked)
                + "  (" + leaked + ")");
        if (Files.exists(leaked)) {
            System.out.println("  contenu encore lisible     : "
                    + Files.readString(leaked).trim());
            Files.delete(leaked);
        }
    }

    // ------------------------------------------------------------------ MAIN
    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "--child-halt".equals(args[0])) {
            childHalt();
            return;
        }

        System.out.println("=== CWE-459 : nettoyage incomplet ===");

        Path residu = null;
        try {
            vulnerable(true);
        } catch (IOException e) {
            System.out.println("  exception non traitée      : " + e.getMessage());
        }
        // Le temporaire de la version vulnérable est toujours là.
        try (var s = Files.list(Path.of(System.getProperty("java.io.tmpdir")))) {
            residu = s.filter(p -> p.getFileName().toString().startsWith("cwe459-vuln-"))
                      .findFirst().orElse(null);
        }
        System.out.println("  VULN  résidu présent       : " + (residu != null)
                + (residu != null ? "  (" + residu + ")" : ""));
        if (residu != null) {
            Perms.show("VULN  résidu", residu);
            Files.delete(residu);
        }

        proveDeleteOnExitLimit();
        fixed();
    }
}
