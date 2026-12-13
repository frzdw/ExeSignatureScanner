package ru.sut.sigscanner.engine;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.sigscanner.model.FileMetadata;
import ru.sut.sigscanner.model.ScanResult;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * Экспорт результатов сигнатурного сканирования в формат CSV (UTF-8 с BOM для Microsoft Excel).
 */
public final class ReportExporter {

    private static final Logger LOG = LogManager.getLogger(ReportExporter.class);
    private static final DateTimeFormatter TS_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    /** Приватный конструктор для запрета создания экземпляров утилитного класса. */
    private ReportExporter() {
    }

    /**
     * Записывает список обнаруженных файлов и их метаданных в CSV-файл.
     *
     * @param results    перечень находок
     * @param targetFile путь сохранения CSV-файла
     * @throws IOException при ошибке записи на диск
     */
    public static void exportCsv(List<ScanResult> results, Path targetFile) throws IOException {
        try (BufferedWriter w = new BufferedWriter(
                new OutputStreamWriter(Files.newOutputStream(targetFile), StandardCharsets.UTF_8))) {
            w.write('\uFEFF');
            w.write("Имя файла;Полный путь;Сигнатура;Категория;Смещение (hex);Размер (Б);Изменён;Атрибуты;Энтропия;Маскировка;SHA-256;MD5;Подробности заголовка");
            w.newLine();

            for (ScanResult r : results) {
                w.write(formatCsvRow(r));
                w.newLine();
            }
        }
        LOG.info("Экспортирован CSV-отчёт ({} записей): {}", results.size(), targetFile.toAbsolutePath());
    }

    /**
     * Форматирует один результат сканирования в экранированную CSV-строку с разделителем {@code ;}.
     *
     * @param r объект результата сканирования
     * @return готовая строка CSV
     */
    private static String formatCsvRow(ScanResult r) {
        FileMetadata m = r.getMetadata();
        String details = m.getBinaryHeaderDetails().entrySet().stream()
                .map(e -> e.getKey() + ": " + e.getValue())
                .collect(Collectors.joining(" | "));

        String[] cols = {
                m.getFileName(),
                m.getFilePath().toString(),
                r.getMatchedSignature().getName(),
                r.getMatchedSignature().getCategory(),
                String.format("0x%X", r.getMatchOffset()),
                String.valueOf(m.getSizeBytes()),
                TS_FMT.format(m.getModifiedTime()),
                m.getAttributesSummary(),
                String.format(Locale.US, "%.3f", m.getShannonEntropy()),
                m.isExtensionSpoofed() ? "ДА (" + m.getSpoofingNote() + ")" : "Нет",
                m.getSha256(),
                m.getMd5(),
                details
        };
        return Arrays.stream(cols).map(ReportExporter::escapeCsv).collect(Collectors.joining(";"));
    }

    /**
     * Экранирует значение ячейки по правилам CSV (RFC 4180) с учётом разделителя {@code ;}.
     *
     * @param val исходное текстовое значение ячейки
     * @return экранированное значение, безопасное для записи в CSV
     */
    private static String escapeCsv(String val) {
        if (val == null) return "";
        String s = val.replace("\"", "\"\"");
        if (s.contains(";") || s.contains("\"") || s.contains("\n") || s.contains("\r")) {
            return "\"" + s + "\"";
        }
        return s;
    }
}
