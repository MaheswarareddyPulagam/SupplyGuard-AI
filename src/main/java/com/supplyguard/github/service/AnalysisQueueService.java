
package com.supplyguard.github.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.supplyguard.github.model.DependencyUpdate;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

@Service
public class AnalysisQueueService {

    private final ObjectMapper objectMapper;
    private final Path queueFile;

    public AnalysisQueueService(
            ObjectMapper objectMapper,
            @Value("${supplyguard.analysis.queue-file:data/github_dependency_update_queue.jsonl}")
            String queueFile) {
        this.objectMapper = objectMapper;
        this.queueFile = Path.of(queueFile).toAbsolutePath().normalize();
    }

    public synchronized List<Integer> enqueue(
            List<DependencyUpdate> updates) {

        List<Integer> addedLines = new ArrayList<>();

        if (updates == null || updates.isEmpty()) {
            return addedLines;
        }

        try {
            Path parent = queueFile.getParent();

            if (parent != null) {
                Files.createDirectories(parent);
            }

            int currentLines = 0;

            if (Files.exists(queueFile)) {
                try (var lines = Files.lines(
                        queueFile, StandardCharsets.UTF_8)) {
                    currentLines = Math.toIntExact(lines.count());
                }
            }

            StringBuilder content = new StringBuilder();

            for (int i = 0; i < updates.size(); i++) {
                content.append(
                        objectMapper.writeValueAsString(updates.get(i))
                ).append(System.lineSeparator());

                addedLines.add(currentLines + i + 1);
            }

            Files.writeString(
                    queueFile,
                    content.toString(),
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.APPEND
            );

            System.out.println(
                    "[SupplyGuard] Queue file: " + queueFile);
            System.out.println(
                    "[SupplyGuard] Added queue records at lines: "
                            + addedLines);

            return addedLines;

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to queue dependency-analysis requests", e);
        }
    }
}
