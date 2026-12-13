package ru.sut.sigscanner.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Сводные метрики и перечень ошибок выполненного сеанса сканирования.
 */
public class ScanStatistics {

    private long filesVisited;
    private long directoriesVisited;
    private long filesMatched;
    private long filesSkippedBySize;
    private long accessErrors;
    private long totalBytesInspected;
    private long elapsedMillis;
    private boolean cancelled;
    private final Map<String, Integer> matchesByCategory = new LinkedHashMap<>();
    private final List<String> errorMessages = new ArrayList<>();

    /** Создаёт пустой контейнер статистики нового сканирования. */
    public ScanStatistics() {
    }

    /** @return количество проверенных файлов */
    public long getFilesVisited() { return filesVisited; }
    /** Увеличивает счётчик проверенных файлов на единицу. */
    public void incrementFilesVisited() { this.filesVisited++; }

    /** @return количество посещённых каталогов */
    public long getDirectoriesVisited() { return directoriesVisited; }
    /** Увеличивает счётчик посещённых каталогов на единицу. */
    public void incrementDirectoriesVisited() { this.directoriesVisited++; }

    /** @return число обнаруженных исполняемых файлов */
    public long getFilesMatched() { return filesMatched; }

    /**
     * Фиксирует совпадение и обновляет статистику по категории сигнатуры.
     *
     * @param category категория сработавшей сигнатуры
     */
    public void incrementFilesMatched(String category) {
        this.filesMatched++;
        matchesByCategory.merge(category, 1, Integer::sum);
    }

    /** @return число файлов, пропущенных из-за ограничения по размеру */
    public long getFilesSkippedBySize() { return filesSkippedBySize; }
    /** Увеличивает счётчик файлов, пропущенных по размеру. */
    public void incrementFilesSkippedBySize() { this.filesSkippedBySize++; }

    /** @return количество ошибок чтения или доступа */
    public long getAccessErrors() { return accessErrors; }

    /**
     * Регистрирует сообщение об ошибке доступа (сохраняется до 500 записей).
     *
     * @param message текст диагностического сообщения
     */
    public void addAccessError(String message) {
        this.accessErrors++;
        if (errorMessages.size() < 500) {
            errorMessages.add(message);
        }
    }

    /** @return суммарный объём прочитанных заголовочных байтов */
    public long getTotalBytesInspected() { return totalBytesInspected; }
    /** @param bytes количество прочитанных байтов для добавления к счётчику */
    public void addBytesInspected(long bytes) { this.totalBytesInspected += bytes; }

    /** @return продолжительность сканирования в миллисекундах */
    public long getElapsedMillis() { return elapsedMillis; }
    /** @param elapsedMillis время выполнения в миллисекундах */
    public void setElapsedMillis(long elapsedMillis) { this.elapsedMillis = elapsedMillis; }

    /** @return true, если операция была прервана пользователем */
    public boolean isCancelled() { return cancelled; }
    /** @param cancelled флаг прерывания сканирования */
    public void setCancelled(boolean cancelled) { this.cancelled = cancelled; }

    /** @return распределение находок по категориям форматов */
    public Map<String, Integer> getMatchesByCategory() {
        return Collections.unmodifiableMap(matchesByCategory);
    }

    /** @return неизменяемый список сообщений об ошибках доступа */
    public List<String> getErrorMessages() {
        return Collections.unmodifiableList(errorMessages);
    }

    /**
     * Вычисляет среднюю скорость обхода в файлах в секунду.
     *
     * @return пропускная способность (файлов/с)
     */
    public double getFilesPerSecond() {
        if (elapsedMillis <= 0) return filesVisited;
        return (filesVisited * 1000.0) / elapsedMillis;
    }

    /**
     * Вычисляет среднюю скорость чтения заголовков в мегабайтах в секунду.
     *
     * @return скорость чтения (МБ/с)
     */
    public double getMegabytesPerSecond() {
        if (elapsedMillis <= 0) return 0.0;
        return (totalBytesInspected / (1024.0 * 1024.0)) / (elapsedMillis / 1000.0);
    }
}
