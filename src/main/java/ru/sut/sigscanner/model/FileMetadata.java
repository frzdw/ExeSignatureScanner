package ru.sut.sigscanner.model;

import java.nio.file.Path;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Неизменяемый контейнер метаданных обнаруженного файла:
 * системные атрибуты ОС, контрольные суммы SHA-256 и MD5, энтропия Шеннона,
 * статус контроля маскировки расширения и декодированные поля бинарного заголовка.
 */
public class FileMetadata {

    private final Path filePath;
    private final String fileName;
    private final String parentDirectory;
    private final String extension;
    private final long sizeBytes;
    private final Instant createdTime;
    private final Instant modifiedTime;
    private final Instant lastAccessTime;
    private final boolean readable;
    private final boolean writable;
    private final boolean executableAttr;
    private final boolean hidden;
    private final boolean readOnly;
    private final boolean symbolicLink;
    private final String owner;
    private final String sha256;
    private final String md5;
    private final double shannonEntropy;
    private final String entropyAssessment;
    private final boolean extensionSpoofed;
    private final String spoofingNote;
    private final Map<String, String> binaryHeaderDetails;
    private final byte[] headerPreviewBytes;

    /**
     * Создаёт неизменяемый объект метаданных файла.
     *
     * @param filePath            абсолютный путь к файлу
     * @param fileName            имя файла
     * @param parentDirectory     родительский каталог
     * @param extension           расширение файла
     * @param sizeBytes           размер файла в байтах
     * @param createdTime         время создания
     * @param modifiedTime        время последнего изменения
     * @param lastAccessTime      время последнего доступа
     * @param readable            признак доступности чтения
     * @param writable            признак доступности записи
     * @param executableAttr      признак исполняемого атрибута ОС
     * @param hidden              признак скрытого файла
     * @param readOnly            признак атрибута «только чтение»
     * @param symbolicLink        признак символической ссылки
     * @param owner               владелец файла в ОС
     * @param sha256              контрольная сумма SHA-256
     * @param md5                 контрольная сумма MD5
     * @param shannonEntropy      информационная энтропия Шеннона (0..8)
     * @param entropyAssessment   текстовая оценка уровня энтропии
     * @param extensionSpoofed    флаг несоответствия расширения сигнатуре
     * @param spoofingNote        пояснение результата проверки расширения
     * @param binaryHeaderDetails карта декодированных полей заголовка
     * @param headerPreviewBytes  начальные байты файла для HEX-просмотра
     */
    public FileMetadata(Path filePath,
                        String fileName,
                        String parentDirectory,
                        String extension,
                        long sizeBytes,
                        Instant createdTime,
                        Instant modifiedTime,
                        Instant lastAccessTime,
                        boolean readable,
                        boolean writable,
                        boolean executableAttr,
                        boolean hidden,
                        boolean readOnly,
                        boolean symbolicLink,
                        String owner,
                        String sha256,
                        String md5,
                        double shannonEntropy,
                        String entropyAssessment,
                        boolean extensionSpoofed,
                        String spoofingNote,
                        Map<String, String> binaryHeaderDetails,
                        byte[] headerPreviewBytes) {
        this.filePath = filePath;
        this.fileName = fileName;
        this.parentDirectory = parentDirectory;
        this.extension = extension;
        this.sizeBytes = sizeBytes;
        this.createdTime = createdTime;
        this.modifiedTime = modifiedTime;
        this.lastAccessTime = lastAccessTime;
        this.readable = readable;
        this.writable = writable;
        this.executableAttr = executableAttr;
        this.hidden = hidden;
        this.readOnly = readOnly;
        this.symbolicLink = symbolicLink;
        this.owner = owner;
        this.sha256 = sha256;
        this.md5 = md5;
        this.shannonEntropy = shannonEntropy;
        this.entropyAssessment = entropyAssessment;
        this.extensionSpoofed = extensionSpoofed;
        this.spoofingNote = spoofingNote;
        this.binaryHeaderDetails = binaryHeaderDetails != null
                ? Collections.unmodifiableMap(new LinkedHashMap<>(binaryHeaderDetails))
                : Collections.emptyMap();
        this.headerPreviewBytes = headerPreviewBytes != null ? headerPreviewBytes.clone() : new byte[0];
    }

    /** @return абсолютный путь к файлу */
    public Path getFilePath() { return filePath; }
    /** @return имя файла */
    public String getFileName() { return fileName; }
    /** @return путь к родительскому каталогу */
    public String getParentDirectory() { return parentDirectory; }
    /** @return расширение файла в нижнем регистре */
    public String getExtension() { return extension; }
    /** @return размер файла в байтах */
    public long getSizeBytes() { return sizeBytes; }
    /** @return временная метка создания */
    public Instant getCreatedTime() { return createdTime; }
    /** @return временная метка изменения */
    public Instant getModifiedTime() { return modifiedTime; }
    /** @return временная метка последнего доступа */
    public Instant getLastAccessTime() { return lastAccessTime; }
    /** @return true, если файл доступен на чтение */
    public boolean isReadable() { return readable; }
    /** @return true, если файл доступен на запись */
    public boolean isWritable() { return writable; }
    /** @return true, если установлен флаг исполнения ОС */
    public boolean isExecutableAttr() { return executableAttr; }
    /** @return true, если файл скрыт */
    public boolean isHidden() { return hidden; }
    /** @return true, если файл открыт только для чтения */
    public boolean isReadOnly() { return readOnly; }
    /** @return true, если объект является символической ссылкой */
    public boolean isSymbolicLink() { return symbolicLink; }
    /** @return имя владельца файла */
    public String getOwner() { return owner; }
    /** @return шестнадцатеричный дайджест SHA-256 */
    public String getSha256() { return sha256; }
    /** @return шестнадцатеричный дайджест MD5 */
    public String getMd5() { return md5; }
    /** @return значение энтропии Шеннона (бит/байт) */
    public double getShannonEntropy() { return shannonEntropy; }
    /** @return текстовая классификация энтропии */
    public String getEntropyAssessment() { return entropyAssessment; }
    /** @return true при выявлении маскировки расширения */
    public boolean isExtensionSpoofed() { return extensionSpoofed; }
    /** @return пояснение проверки расширения */
    public String getSpoofingNote() { return spoofingNote; }
    /** @return неизменяемая карта разобранных полей бинарного заголовка */
    public Map<String, String> getBinaryHeaderDetails() { return binaryHeaderDetails; }
    /** @return копия массива байтов заголовка для HEX-просмотрщика */
    public byte[] getHeaderPreviewBytes() { return headerPreviewBytes.clone(); }

    /**
     * Форматирует размер файла в человекочитаемый вид (Б, КБ, МБ, ГБ).
     *
     * @return форматированная строка размера
     */
    public String getFormattedSize() {
        if (sizeBytes < 1024) {
            return sizeBytes + " Б";
        }
        double kb = sizeBytes / 1024.0;
        if (kb < 1024) {
            return String.format("%.2f КБ", kb);
        }
        double mb = kb / 1024.0;
        if (mb < 1024) {
            return String.format("%.2f МБ", mb);
        }
        return String.format("%.2f ГБ", mb / 1024.0);
    }

    /**
     * Формирует краткую сводку прав и системных флагов файла.
     *
     * @return строка вида "RWX [Скрытый]"
     */
    public String getAttributesSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append(readable ? "R" : "-");
        sb.append(writable ? "W" : "-");
        sb.append(executableAttr ? "X" : "-");
        if (hidden) sb.append(" [Скрытый]");
        if (readOnly) sb.append(" [Только чтение]");
        if (symbolicLink) sb.append(" [Симлинк]");
        return sb.toString();
    }
}
