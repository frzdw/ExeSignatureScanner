package ru.sut.sigscanner.engine;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.sigscanner.model.FileMetadata;
import ru.sut.sigscanner.model.ScanResult;
import ru.sut.sigscanner.model.ScanStatistics;
import ru.sut.sigscanner.model.Signature;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileVisitOption;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Сканер файловой системы на базе Java NIO.2 ({@link Files#walkFileTree}).
 * Поддерживает двухфазное чтение заголовка, отмену через {@link AtomicBoolean}
 * и протоколирование хода работы средствами Log4j 2.
 */
public class FileScanner {

    private static final Logger LOG = LogManager.getLogger(FileScanner.class);

    /**
     * Неизменяемая конфигурация одного запуска сканирования.
     */
    public static final class ScanConfig {
        private final Path rootDirectory;
        private final List<Signature> selectedSignatures;
        private final boolean recursive;
        private final boolean followSymlinks;
        private final boolean includeHidden;
        private final long maxFileSizeBytes;
        private final int floatingWindowSize;

        /**
         * Создаёт конфигурацию обхода каталога.
         *
         * @param rootDirectory      корневой каталог поиска
         * @param selectedSignatures список выбранных сигнатур
         * @param recursive          признак рекурсивного обхода подкаталогов
         * @param followSymlinks     признак перехода по символическим ссылкам
         * @param includeHidden      признак проверки скрытых файлов и каталогов
         * @param maxFileSizeBytes   максимальный размер проверяемого файла (0 — без лимита)
         * @param floatingWindowSize ширина окна чтения для сигнатур с плавающим смещением
         */
        public ScanConfig(Path rootDirectory,
                          List<Signature> selectedSignatures,
                          boolean recursive,
                          boolean followSymlinks,
                          boolean includeHidden,
                          long maxFileSizeBytes,
                          int floatingWindowSize) {
            this.rootDirectory = rootDirectory;
            this.selectedSignatures = new ArrayList<>(selectedSignatures);
            this.recursive = recursive;
            this.followSymlinks = followSymlinks;
            this.includeHidden = includeHidden;
            this.maxFileSizeBytes = maxFileSizeBytes;
            this.floatingWindowSize = Math.max(4096, floatingWindowSize);
        }

        /** @return корневой каталог поиска */
        public Path getRootDirectory() { return rootDirectory; }
        /** @return неизменяемый список активных сигнатур */
        public List<Signature> getSelectedSignatures() { return Collections.unmodifiableList(selectedSignatures); }
        /** @return true при включённой рекурсии */
        public boolean isRecursive() { return recursive; }
        /** @return true при разрешении переходов по симлинкам */
        public boolean isFollowSymlinks() { return followSymlinks; }
        /** @return true при включении скрытых объектов */
        public boolean isIncludeHidden() { return includeHidden; }
        /** @return лимит размера файла в байтах */
        public long getMaxFileSizeBytes() { return maxFileSizeBytes; }
        /** @return ширина окна плавающего поиска в байтах */
        public int getFloatingWindowSize() { return floatingWindowSize; }
    }

    /**
     * Интерфейс обратного вызова для потокового уведомления о прогрессе и находках.
     */
    public interface ScanListener {
        /**
         * Вызывается при переходе к проверке файла.
         *
         * @param file         текущий файл
         * @param visitedCount накопленное число посещённых файлов
         */
        void onFileScanning(Path file, long visitedCount);

        /**
         * Вызывается при обнаружении совпадения сигнатуры.
         *
         * @param result сформированная запись о находке
         */
        void onMatchFound(ScanResult result);

        /**
         * Вызывается при формировании сообщения журнала сканирования.
         *
         * @param message текст сообщения
         */
        void onLogMessage(String message);
    }

    private final AtomicBoolean cancelled = new AtomicBoolean(false);

    /** Создаёт новый экземпляр сканера файловой системы. */
    public FileScanner() {
    }

    /** Запрашивает досрочную остановку активного сканирования. */
    public void cancel() {
        cancelled.set(true);
        LOG.info("Получен запрос на остановку сканирования.");
    }

    /** @return true, если установлен флаг отмены */
    public boolean isCancelled() {
        return cancelled.get();
    }

    /**
     * Выполняет обход указанного каталога и сопоставляет файлы с активными сигнатурами.
     *
     * @param config   параметры запуска сканирования
     * @param listener слушатель событий (может быть null)
     * @return итоговая статистика сканирования
     * @throws IOException              если путь не существует или не является каталогом
     * @throws IllegalArgumentException если не выбрана ни одна сигнатура
     */
    public ScanStatistics scan(ScanConfig config, ScanListener listener) throws IOException {
        cancelled.set(false);
        validateConfig(config);

        Path root = config.getRootDirectory();
        List<Signature> signatures = config.getSelectedSignatures();
        int headerBufferSize = computeHeaderBufferSize(signatures, config.getFloatingWindowSize());
        byte[] sharedBuffer = new byte[headerBufferSize];

        ScanStatistics stats = new ScanStatistics();
        long startNanos = System.nanoTime();
        Set<FileVisitOption> visitOptions = config.isFollowSymlinks()
                ? EnumSet.of(FileVisitOption.FOLLOW_LINKS)
                : EnumSet.noneOf(FileVisitOption.class);
        int maxDepth = config.isRecursive() ? Integer.MAX_VALUE : 1;

        String startMsg = "Старт сканирования: " + root.toAbsolutePath()
                + " (активных сигнатур: " + signatures.size()
                + ", рекурсия: " + (config.isRecursive() ? "да" : "нет") + ")";
        LOG.info(startMsg);
        if (listener != null) listener.onLogMessage(startMsg);

        Files.walkFileTree(root, visitOptions, maxDepth, createVisitor(config, signatures, sharedBuffer, stats, listener));

        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
        stats.setElapsedMillis(elapsedMs);
        stats.setCancelled(cancelled.get());

        String summary = String.format(
                "Сканирование %s за %d мс. Проверено файлов: %d, найдено: %d, пропущено по размеру: %d, ошибок доступа: %d.",
                stats.isCancelled() ? "прервано пользователем" : "завершено",
                elapsedMs, stats.getFilesVisited(), stats.getFilesMatched(),
                stats.getFilesSkippedBySize(), stats.getAccessErrors());
        LOG.info(summary);
        if (listener != null) listener.onLogMessage(summary);

        return stats;
    }

    /**
     * Проверяет корректность параметров запуска сканирования перед началом обхода.
     *
     * @param config параметры запуска сканирования
     * @throws IOException              если корневой путь не существует или не является каталогом
     * @throws IllegalArgumentException если список выбранных сигнатур пуст
     */
    private void validateConfig(ScanConfig config) throws IOException {
        Path root = config.getRootDirectory();
        if (root == null || !Files.exists(root)) {
            throw new IOException("Указанный путь не существует: " + root);
        }
        if (!Files.isDirectory(root)) {
            throw new IOException("Указанный путь не является каталогом: " + root);
        }
        if (config.getSelectedSignatures().isEmpty()) {
            throw new IllegalArgumentException("Не выбрана ни одна сигнатура для поиска.");
        }
    }

    /**
     * Вычисляет минимально достаточный размер буфера чтения заголовка файла
     * на основе выбранных сигнатур и ширины окна плавающего поиска.
     *
     * @param signatures         список активных сигнатур
     * @param floatingWindowSize размер окна для сигнатур с плавающим смещением
     * @return размер буфера чтения в байтах (в диапазоне от 4 КБ до 256 КБ)
     */
    private int computeHeaderBufferSize(List<Signature> signatures, int floatingWindowSize) {
        int required = signatures.stream()
                .mapToInt(sig -> sig.getOffset() < 0 ? floatingWindowSize : sig.getRequiredHeaderBytes())
                .max()
                .orElse(4096);
        return Math.min(Math.max(required, 4096), 256 * 1024);
    }

    /**
     * Создаёт обработчик обхода дерева каталогов для {@link Files#walkFileTree}.
     *
     * @param config       параметры сканирования
     * @param signatures   список проверяемых сигнатур
     * @param sharedBuffer переиспользуемый буфер чтения заголовков
     * @param stats        объект накопления статистики
     * @param listener     слушатель прогресса и находок (может быть null)
     * @return экземпляр {@link SimpleFileVisitor} для рекурсивного обхода
     */
    private SimpleFileVisitor<Path> createVisitor(ScanConfig config,
                                                  List<Signature> signatures,
                                                  byte[] sharedBuffer,
                                                  ScanStatistics stats,
                                                  ScanListener listener) {
        Path root = config.getRootDirectory();
        return new SimpleFileVisitor<Path>() {
            /**
             * Обрабатывает вход в очередной каталог с проверкой отмены и скрытых папок.
             *
             * @param dir   текущий каталог
             * @param attrs базовые атрибуты каталога
             * @return директива продолжения, пропуска поддерева или завершения обхода
             */
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                if (cancelled.get()) return FileVisitResult.TERMINATE;
                if (!config.isIncludeHidden() && !dir.equals(root) && isHiddenSafe(dir)) {
                    return FileVisitResult.SKIP_SUBTREE;
                }
                stats.incrementDirectoriesVisited();
                return FileVisitResult.CONTINUE;
            }

            /**
             * Проверяет очередной файл на соответствие фильтрам и запускает сигнатурный анализ.
             *
             * @param file  путь к файлу
             * @param attrs базовые атрибуты файла
             * @return директива продолжения или досрочного завершения обхода
             */
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (cancelled.get()) return FileVisitResult.TERMINATE;
                if (!attrs.isRegularFile()) return FileVisitResult.CONTINUE;
                if (!config.isIncludeHidden() && isHiddenSafe(file)) return FileVisitResult.CONTINUE;

                long fileSize = attrs.size();
                if (config.getMaxFileSizeBytes() > 0 && fileSize > config.getMaxFileSizeBytes()) {
                    stats.incrementFilesSkippedBySize();
                    return FileVisitResult.CONTINUE;
                }

                stats.incrementFilesVisited();
                if (listener != null && (stats.getFilesVisited() <= 50 || stats.getFilesVisited() % 25 == 0)) {
                    listener.onFileScanning(file, stats.getFilesVisited());
                }
                if (fileSize == 0) return FileVisitResult.CONTINUE;

                inspectFile(file, signatures, sharedBuffer, stats, listener);
                return cancelled.get() ? FileVisitResult.TERMINATE : FileVisitResult.CONTINUE;
            }

            /**
             * Фиксирует ошибку доступа к файлу или каталогу без прерывания общего сканирования.
             *
             * @param file путь, на котором произошла ошибка
             * @param exc  возникшее исключение ввода-вывода
             * @return директива продолжения или завершения при отмене
             */
            @Override
            public FileVisitResult visitFileFailed(Path file, IOException exc) {
                if (cancelled.get()) return FileVisitResult.TERMINATE;
                String err = "Ошибка обхода " + file + ": " + (exc != null ? exc.getMessage() : "неизвестная ошибка");
                stats.addAccessError(err);
                LOG.warn(err);
                if (listener != null) listener.onLogMessage("[WARN] " + err);
                return FileVisitResult.CONTINUE;
            }
        };
    }

    /**
     * Считывает заголовок отдельного файла, сверяет его с активными сигнатурами
     * и при совпадении извлекает расширенные метаданные.
     *
     * @param file         путь к проверяемому файлу
     * @param signatures   список активных сигнатур
     * @param sharedBuffer общий буфер чтения заголовка
     * @param stats        статистика текущего сканирования
     * @param listener     слушатель событий сканирования (может быть null)
     */
    private void inspectFile(Path file,
                             List<Signature> signatures,
                             byte[] sharedBuffer,
                             ScanStatistics stats,
                             ScanListener listener) {
        try {
            int readBytes = readHeader(file, sharedBuffer);
            if (readBytes <= 0) return;
            stats.addBytesInspected(readBytes);

            for (Signature sig : signatures) {
                if (cancelled.get()) return;
                SignatureMatcher.MatchInfo match = SignatureMatcher.match(sharedBuffer, readBytes, sig);
                if (match.isMatched()) {
                    FileMetadata meta = MetadataExtractor.extract(file, sig, sharedBuffer, readBytes);
                    ScanResult result = new ScanResult(
                            file.toAbsolutePath().normalize(), sig,
                            match.getMatchOffset(), match.getMatchedLength(), meta, Instant.now());
                    stats.incrementFilesMatched(sig.getCategory());
                    LOG.debug("Найдено совпадение [{}]: {}", sig.getName(), file);
                    if (listener != null) listener.onMatchFound(result);
                    break;
                }
            }
        } catch (IOException e) {
            String err = "Нет доступа к файлу " + file + ": " + e.getMessage();
            stats.addAccessError(err);
            LOG.warn(err);
            if (listener != null) listener.onLogMessage("[WARN] " + err);
        }
    }

    /**
     * Безопасно проверяет, имеет ли файл или каталог атрибут скрытого объекта.
     *
     * @param path проверяемый путь
     * @return true, если объект скрыт; false при ошибке чтения атрибутов
     */
    private static boolean isHiddenSafe(Path path) {
        try {
            return Files.isHidden(path);
        } catch (IOException ignored) {
            return false;
        }
    }

    /**
     * Считывает начальный фрагмент файла в переданный буфер без перехода по символическим ссылкам.
     *
     * @param file   путь к файлу
     * @param buffer целевой буфер байтов
     * @return количество реально прочитанных байтов
     * @throws IOException при ошибке открытия или чтения файла
     */
    private static int readHeader(Path file, byte[] buffer) throws IOException {
        try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            int total = 0;
            while (total < buffer.length) {
                int r = in.read(buffer, total, buffer.length - total);
                if (r == -1) break;
                total += r;
            }
            return total;
        }
    }
}
