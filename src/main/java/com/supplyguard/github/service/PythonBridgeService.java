
package com.supplyguard.github.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

@Service
public class PythonBridgeService {

    private final String pythonExecutable;
    private final Path bridgeScript;
    private final Path queueFile;
    private final Path workingDirectory;

    public PythonBridgeService(
            @Value("${supplyguard.analysis.python-executable:python}")
            String pythonExecutable,
            @Value("${supplyguard.analysis.bridge-script}")
            String bridgeScript,
            @Value("${supplyguard.analysis.queue-file:data/github_dependency_update_queue.jsonl}")
            String queueFile,
            @Value("${supplyguard.analysis.working-directory}")
            String workingDirectory) {

        this.pythonExecutable = pythonExecutable;
        this.bridgeScript = Path.of(bridgeScript).toAbsolutePath().normalize();
        this.queueFile = Path.of(queueFile).toAbsolutePath().normalize();
        this.workingDirectory =
                Path.of(workingDirectory).toAbsolutePath().normalize();
    }

  @org.springframework.scheduling.annotation.Async("webhookTaskExecutor")
    public void analyzeQueueLine(int lineNumber) {
        if (lineNumber < 1) {
            throw new IllegalArgumentException(
                    "Queue line number must be at least 1");
        }

        if (!bridgeScript.toFile().isFile()) {
            throw new IllegalStateException(
                    "Python bridge script not found: " + bridgeScript);
        }

        if (!queueFile.toFile().isFile()) {
            throw new IllegalStateException(
                    "Queue file not found: " + queueFile);
        }

        ProcessBuilder builder = new ProcessBuilder(
                pythonExecutable,
                bridgeScript.toString(),
                "--queue",
                queueFile.toString(),
                "--line",
                Integer.toString(lineNumber)
        );

        builder.directory(workingDirectory.toFile());
        builder.redirectErrorStream(true);

        try {
            Process process = builder.start();

            Thread outputReader = new Thread(() -> {
                try (var reader = process.inputReader()) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        System.out.println("[SupplyGuard Python] " + line);
                    }
                } catch (IOException e) {
                    System.err.println(
                            "[SupplyGuard Python] Output read failed: "
                                    + e.getMessage());
                }
            });

            outputReader.setDaemon(true);
            outputReader.start();

            boolean finished = process.waitFor(30, TimeUnit.MINUTES);

            if (!finished) {
                process.destroyForcibly();
                throw new IllegalStateException(
                        "Python bridge timed out for queue line "
                                + lineNumber);
            }

            outputReader.join(5000);

            if (process.exitValue() != 0) {
                throw new IllegalStateException(
                        "Python bridge failed with exit code "
                                + process.exitValue()
                                + " for queue line " + lineNumber);
            }

            System.out.println(
                    "[SupplyGuard] Python analysis finished for queue line "
                            + lineNumber);

        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(
                    "Python bridge was interrupted", e);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "Could not launch Python bridge. Check the Python "
                            + "executable and configured paths.", e);
        }
    }
}
