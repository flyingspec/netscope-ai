package com.packetanalyzer.cli;

import java.util.Arrays;
import java.util.concurrent.locks.LockSupport;

/** Isolated subprocess allows the real CLI failure exit and shutdown deadline to be tested. */
public final class InterruptPipeline {
    public static void main(String[] args) {
        String target = args[0];
        Thread interrupter = new Thread(() -> {
            while (true) {
                for (Thread thread : Thread.getAllStackTraces().keySet()) {
                    if (thread.getName().equals(target)) {
                        thread.interrupt();
                        return;
                    }
                }
                LockSupport.parkNanos(100_000);
            }
        });
        interrupter.setDaemon(true);
        interrupter.start();
        String[] options = Arrays.copyOfRange(args, 1, args.length);
        if (target.startsWith("DPI-MT-")) DpiMtMain.main(options);
        else DpiEngineMain.main(options);
    }
}
