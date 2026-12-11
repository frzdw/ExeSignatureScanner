package ru.sut.sigscanner.model;

import java.nio.file.Path;
import java.time.Instant;
import java.util.Objects;

/**
 * Результат обнаружения одного исполняемого файла, связывающий путь,
 * сработавшую сигнатуру, смещение совпадения и извлечённые метаданные.
 */
public class ScanResult {

    private final Path path;
    private final Signature matchedSignature;
    private final long matchOffset;
    private final int matchedLength;
    private final FileMetadata metadata;
    private final Instant detectedAt;

    /**
     * Создаёт запись о найденном исполняемом файле.
     *
     * @param path             абсолютный путь к файлу
     * @param matchedSignature сработавшая сигнатура
     * @param matchOffset      фактическое смещение совпадения в байтах
     * @param matchedLength    длина совпавшего шаблона в байтах
     * @param metadata         полные метаданные файла
     * @param detectedAt       момент обнаружения
     */
    public ScanResult(Path path,
                      Signature matchedSignature,
                      long matchOffset,
                      int matchedLength,
                      FileMetadata metadata,
                      Instant detectedAt) {
        this.path = Objects.requireNonNull(path);
        this.matchedSignature = Objects.requireNonNull(matchedSignature);
        this.matchOffset = matchOffset;
        this.matchedLength = matchedLength;
        this.metadata = Objects.requireNonNull(metadata);
        this.detectedAt = detectedAt != null ? detectedAt : Instant.now();
    }

    /** @return путь к найденному файлу */
    public Path getPath() { return path; }
    /** @return сработавшая сигнатура */
    public Signature getMatchedSignature() { return matchedSignature; }
    /** @return смещение совпадения в байтах */
    public long getMatchOffset() { return matchOffset; }
    /** @return длина совпавшей последовательности в байтах */
    public int getMatchedLength() { return matchedLength; }
    /** @return метаданные обнаруженного файла */
    public FileMetadata getMetadata() { return metadata; }
    /** @return временная метка обнаружения */
    public Instant getDetectedAt() { return detectedAt; }

    /**
     * Возвращает сводный статус проверки безопасности для отображения в таблице.
     *
     * @return предупреждение о маскировке/высокой энтропии либо «Норма»
     */
    public String getWarningText() {
        StringBuilder sb = new StringBuilder();
        if (metadata.isExtensionSpoofed()) {
            sb.append("Маскировка расширения");
        }
        if (metadata.getShannonEntropy() >= 7.2) {
            if (sb.length() > 0) sb.append("; ");
            sb.append("Высокая энтропия (упакован?)");
        }
        return sb.length() > 0 ? sb.toString() : "Норма";
    }
}
