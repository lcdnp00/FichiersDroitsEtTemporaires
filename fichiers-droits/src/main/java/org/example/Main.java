package org.example;

import org.example.cwe.RunAll;

/**
 * Point d'entrée du module.
 *
 * Délègue à {@link RunAll}, qui exécute successivement les quatre
 * démonstrateurs (CWE-276, CWE-732, CWE-377, CWE-459). Chaque démonstrateur
 * possède aussi son propre main() et peut être lancé isolément :
 *
 *   java -cp target/classes org.example.cwe.Cwe377Demo
 */
public class Main {
    public static void main(String[] args) throws Exception {
        RunAll.main(args);
    }
}
