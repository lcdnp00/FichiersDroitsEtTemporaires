package org.example.cwe;

import java.io.IOException;

/** Lanceur interne : exécute les quatre démonstrateurs dans l'ordre du sujet. */
public class RunAll {
    public static void main(String[] args) throws Exception {
        Cwe276Demo.main(new String[0]);  System.out.println();
        Cwe732Demo.main(new String[0]);  System.out.println();
        Cwe377Demo.main(new String[0]);  System.out.println();
        Cwe459Demo.main(new String[0]);
    }
}
