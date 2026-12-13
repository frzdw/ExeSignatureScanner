package ru.sut.sigscanner.engine;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.sigscanner.model.FileMetadata;
import ru.sut.sigscanner.model.Signature;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.DosFileAttributes;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Модуль извлечения метаданных найденного файла: системные атрибуты ОС (NIO.2),
 * однопроходный расчёт SHA-256, MD5 и информационной энтропии Шеннона,
 * контроль маскировки расширения и разбор заголовков PE, ELF, Mach-O, Java Class, DEX, WASM и Shebang.
 */
public final class MetadataExtractor {

    private static final Logger LOG = LogManager.getLogger(MetadataExtractor.class);
    private static final int HEADER_PREVIEW_SIZE = 512;
    private static final int HASH_BUFFER_SIZE = 65536;
    private static final long MAX_FULL_HASH_BYTES = 100L * 1024L * 1024L;
    private static final DateTimeFormatter UTC_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneId.of("UTC"));

    /** Приватный конструктор для запрета создания экземпляров утилитного класса. */
    private MetadataExtractor() {
    }

    /**
     * Извлекает полный набор метаданных для файла, удовлетворившего сигнатуре.
     *
     * @param file             путь к анализируемому файлу
     * @param matchedSignature сработавшая сигнатура
     * @param preReadHeader    уже считанный буфер заголовка
     * @param preReadLen       количество валидных байтов в буфере заголовка
     * @return заполненный объект FileMetadata
     * @throws IOException при ошибке чтения файловых атрибутов
     */
    public static FileMetadata extract(Path file, Signature matchedSignature, byte[] preReadHeader, int preReadLen)
            throws IOException {
        BasicFileAttributes basic = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        boolean isSymLink = Files.isSymbolicLink(file);
        boolean readable = Files.isReadable(file);
        boolean writable = Files.isWritable(file);
        boolean executableAttr = Files.isExecutable(file);
        boolean hidden = readHiddenFlag(file);
        boolean readOnly = readReadOnlyFlag(file, writable);
        String owner = readOwnerName(file);

        String fileName = file.getFileName() != null ? file.getFileName().toString() : file.toString();
        String parentDir = file.getParent() != null ? file.getParent().toAbsolutePath().toString() : "";
        String ext = extractExtension(fileName);
        long size = basic.size();

        HashAndEntropy metrics = computeHashesAndEntropy(file, size);
        SpoofingResult spoofing = checkExtensionSpoofing(ext, matchedSignature);
        int previewLen = Math.min(preReadLen, HEADER_PREVIEW_SIZE);
        byte[] headerPreview = previewLen > 0 ? Arrays.copyOf(preReadHeader, previewLen) : new byte[0];
        Map<String, String> binaryDetails = parseBinaryHeaders(preReadHeader, preReadLen);

        return new FileMetadata(
                file.toAbsolutePath().normalize(), fileName, parentDir, ext, size,
                basic.creationTime().toInstant(), basic.lastModifiedTime().toInstant(), basic.lastAccessTime().toInstant(),
                readable, writable, executableAttr, hidden, readOnly, isSymLink, owner,
                metrics.sha256, metrics.md5, metrics.entropy, assessEntropy(metrics.entropy),
                spoofing.spoofed, spoofing.note, binaryDetails, headerPreview
        );
    }

    /**
     * Определяет признак скрытого файла средствами NIO.2 и DOS-атрибутов ОС.
     *
     * @param file путь к проверяемому файлу
     * @return true, если файл является скрытым
     */
    private static boolean readHiddenFlag(Path file) {
        try {
            if (Files.isHidden(file)) return true;
            return Files.readAttributes(file, DosFileAttributes.class, LinkOption.NOFOLLOW_LINKS).isHidden();
        } catch (UnsupportedOperationException | IOException ignored) {
            return false;
        }
    }

    /**
     * Определяет признак атрибута «только чтение» для файла.
     *
     * @param file     путь к проверяемому файлу
     * @param writable предварительный флаг доступности записи
     * @return true, если файл защищён от записи
     */
    private static boolean readReadOnlyFlag(Path file, boolean writable) {
        try {
            return Files.readAttributes(file, DosFileAttributes.class, LinkOption.NOFOLLOW_LINKS).isReadOnly();
        } catch (UnsupportedOperationException | IOException ignored) {
            return !writable;
        }
    }

    /**
     * Считывает имя владельца файла из подсистемы безопасности ОС.
     *
     * @param file путь к файлу
     * @return имя владельца или «Недоступно» при ошибке чтения
     */
    private static String readOwnerName(Path file) {
        try {
            UserPrincipal principal = Files.getOwner(file, LinkOption.NOFOLLOW_LINKS);
            return principal != null ? principal.getName() : "Недоступно";
        } catch (UnsupportedOperationException | IOException ignored) {
            return "Недоступно";
        }
    }

    /**
     * Выделяет расширение имени файла в нижнем регистре без ведущей точки.
     *
     * @param fileName имя файла
     * @return расширение или строка «(без расширения)»
     */
    private static String extractExtension(String fileName) {
        int dot = fileName.lastIndexOf('.');
        if (dot <= 0 || dot == fileName.length() - 1) {
            return "(без расширения)";
        }
        return fileName.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    /**
     * Внутренний контейнер результата проверки маскировки расширения файла.
     */
    private static final class SpoofingResult {
        final boolean spoofed;
        final String note;

        /**
         * Создаёт результат проверки соответствия расширения сигнатуре.
         *
         * @param spoofed true при выявлении несоответствия расширения
         * @param note    текстовое пояснение проверки
         */
        SpoofingResult(boolean spoofed, String note) {
            this.spoofed = spoofed;
            this.note = note;
        }
    }

    /**
     * Сопоставляет фактическое расширение файла со списком допустимых расширений сигнатуры.
     *
     * @param ext фактическое расширение файла в нижнем регистре
     * @param sig сработавшая сигнатура
     * @return контейнер {@link SpoofingResult} с флагом маскировки и пояснением
     */
    private static SpoofingResult checkExtensionSpoofing(String ext, Signature sig) {
        if (sig == null || sig.getTypicalExtensions().isEmpty()) {
            return new SpoofingResult(false, "Типовые расширения не заданы");
        }
        if ("(без расширения)".equals(ext)) {
            String cat = sig.getCategory().toLowerCase(Locale.ROOT);
            if (cat.contains("elf") || cat.contains("mach") || cat.contains("скрипт") || cat.contains("script")) {
                return new SpoofingResult(false, "Отсутствие расширения типично для UNIX-систем");
            }
            return new SpoofingResult(true, "Исполняемый файл без расширения (ожидалось: " + sig.getExtensionsAsString() + ")");
        }

        List<String> expected = sig.getTypicalExtensions();
        boolean matchesExpected = expected.stream().anyMatch(e -> e.trim().equalsIgnoreCase(ext));
        if (matchesExpected) {
            return new SpoofingResult(false, "Расширение ." + ext + " соответствует сигнатуре");
        }
        return new SpoofingResult(true,
                "Обнаружено несоответствие! Расширение ." + ext
                        + " не входит в типовой список (" + sig.getExtensionsAsString() + ")");
    }

    /**
     * Контейнер результатов потокового расчёта хешей и энтропии.
     */
    public static final class HashAndEntropy {
        final String sha256;
        final String md5;
        final double entropy;

        /**
         * Создаёт контейнер вычисленных криптографических дайджестов и энтропии.
         *
         * @param sha256  шестнадцатеричный дайджест SHA-256
         * @param md5     шестнадцатеричный дайджест MD5
         * @param entropy информационная энтропия Шеннона
         */
        HashAndEntropy(String sha256, String md5, double entropy) {
            this.sha256 = sha256;
            this.md5 = md5;
            this.entropy = entropy;
        }
    }

    /**
     * За один потоковый проход по файлу вычисляет SHA-256, MD5 и энтропию Шеннона.
     *
     * @param file путь к файлу
     * @param size размер файла в байтах
     * @return вычисленные хеши и энтропия
     */
    public static HashAndEntropy computeHashesAndEntropy(Path file, long size) {
        if (size == 0) {
            return new HashAndEntropy(
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "d41d8cd98f00b204e9800998ecf8427e",
                    0.0);
        }
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            long[] freq = new long[256];
            long totalRead = 0;
            boolean truncated = size > MAX_FULL_HASH_BYTES;

            byte[] buf = new byte[HASH_BUFFER_SIZE];
            try (InputStream in = Files.newInputStream(file)) {
                int read;
                while ((read = in.read(buf)) != -1) {
                    sha256.update(buf, 0, read);
                    md5.update(buf, 0, read);
                    for (int i = 0; i < read; i++) {
                        freq[buf[i] & 0xFF]++;
                    }
                    totalRead += read;
                    if (truncated && totalRead >= MAX_FULL_HASH_BYTES) break;
                }
            }

            double entropy = calculateShannonEntropy(freq, totalRead);
            String shaHex = toHex(sha256.digest()) + (truncated ? " (первые 100 МБ)" : "");
            String md5Hex = toHex(md5.digest()) + (truncated ? " (первые 100 МБ)" : "");
            return new HashAndEntropy(shaHex, md5Hex, entropy);
        } catch (NoSuchAlgorithmException | IOException e) {
            LOG.warn("Ошибка расчёта хешей для {}: {}", file, e.getMessage());
            return new HashAndEntropy("Ошибка расчёта: " + e.getMessage(), "Ошибка расчёта", 0.0);
        }
    }

    /**
     * Вычисляет информационную энтропию Шеннона по массиву частот байтов с помощью Stream API.
     *
     * @param byteFrequencies гистограмма вхождений 256 возможных значений байта
     * @param totalBytes      общее число проанализированных байтов
     * @return энтропия в диапазоне [0.0; 8.0] бит/байт
     */
    public static double calculateShannonEntropy(long[] byteFrequencies, long totalBytes) {
        if (totalBytes <= 0) {
            return 0.0;
        }
        double log2 = Math.log(2.0);
        return Arrays.stream(byteFrequencies)
                .filter(count -> count > 0)
                .mapToDouble(count -> {
                    double p = (double) count / (double) totalBytes;
                    return -p * (Math.log(p) / log2);
                })
                .sum();
    }

    /**
     * Формирует текстовую оценку риска упаковки по величине энтропии Шеннона.
     *
     * @param entropy рассчитанное значение энтропии (0..8)
     * @return пояснение уровня энтропии
     */
    public static String assessEntropy(double entropy) {
        if (entropy < 1.0) return "Очень низкая (однородные данные / заполнение)";
        if (entropy < 5.0) return "Низкая (текстовый скрипт или разреженный код)";
        if (entropy < 6.8) return "Нормальная (стандартный скомпилированный бинарный код)";
        if (entropy < 7.2) return "Повышенная (насыщенный код или сжатые ресурсы)";
        return "Высокая (>= 7.2) — возможна упаковка (UPX/протектор) или шифрование";
    }

    /**
     * Преобразует массив байтов в шестнадцатеричную строку в нижнем регистре.
     *
     * @param bytes входной массив байтов
     * @return шестнадцатеричное строковое представление
     */
    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    /**
     * Декодирует структурные поля заголовков PE/COFF, ELF, Mach-O, Java Class,
     * Android DEX, WebAssembly и Shebang-скриптов.
     *
     * @param buf буфер начальных байтов файла
     * @param len число валидных байтов в буфере
     * @return упорядоченная карта «параметр заголовка -> значение»
     */
    public static Map<String, String> parseBinaryHeaders(byte[] buf, int len) {
        Map<String, String> details = new LinkedHashMap<>();
        if (buf == null || len < 2) {
            return details;
        }
        if (buf[0] == 0x4D && buf[1] == 0x5A) {
            parsePeHeader(buf, len, details);
        } else if (len >= 20 && buf[0] == 0x7F && buf[1] == 0x45 && buf[2] == 0x4C && buf[3] == 0x46) {
            parseElfHeader(buf, len, details);
        } else if (len >= 8 && (buf[0] & 0xFF) == 0xCA && (buf[1] & 0xFF) == 0xFE
                && (buf[2] & 0xFF) == 0xBA && (buf[3] & 0xFF) == 0xBE) {
            parseCafeBabeHeader(buf, details);
        } else if (len >= 16 && isMachOMagic(buf)) {
            int magicBE = ByteBuffer.wrap(buf, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt();
            parseMachOHeader(buf, magicBE, details);
        } else if (len >= 8 && buf[0] == 0x64 && buf[1] == 0x65 && buf[2] == 0x78 && buf[3] == 0x0A) {
            parseDexHeader(buf, len, details);
        } else if (len >= 8 && buf[0] == 0x00 && buf[1] == 0x61 && buf[2] == 0x73 && buf[3] == 0x6D) {
            int wasmVer = ByteBuffer.wrap(buf, 4, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            details.put("Формат контейнера", "WebAssembly Binary Module (WASM)");
            details.put("Версия спецификации", String.valueOf(wasmVer));
        } else if (buf[0] == 0x23 && buf[1] == 0x21) {
            parseShebangHeader(buf, len, details);
        }
        return details;
    }

    /**
     * Различает файлы Java Class и Mach-O Universal (Fat Binary), начинающиеся с {@code 0xCAFEBABE}.
     *
     * @param buf     буфер заголовка файла
     * @param details выходная карта метаданных заголовка
     */
    private static void parseCafeBabeHeader(byte[] buf, Map<String, String> details) {
        int val4 = ByteBuffer.wrap(buf, 4, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        if (val4 >= 1 && val4 <= 20) {
            details.put("Формат контейнера", "Mach-O Universal (Fat Binary)");
            details.put("Количество архитектур", String.valueOf(val4));
        } else {
            int minor = ByteBuffer.wrap(buf, 4, 2).order(ByteOrder.BIG_ENDIAN).getShort() & 0xFFFF;
            int major = ByteBuffer.wrap(buf, 6, 2).order(ByteOrder.BIG_ENDIAN).getShort() & 0xFFFF;
            details.put("Формат контейнера", "Java Bytecode (.class)");
            details.put("Версия байт-кода", major + "." + minor + " (" + mapJavaVersion(major) + ")");
        }
    }

    /**
     * Проверяет, соответствует ли первые 4 байта одному из магических чисел формата Mach-O.
     *
     * @param buf буфер заголовка файла
     * @return true, если обнаружена сигнатура Mach-O (32/64-bit, LE/BE)
     */
    private static boolean isMachOMagic(byte[] buf) {
        int magicBE = ByteBuffer.wrap(buf, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        return magicBE == 0xFEEDFACE || magicBE == 0xCEFAEDFE || magicBE == 0xFEEDFACF || magicBE == 0xCFFAEDFE;
    }

    /**
     * Разбирает поля заголовка байт-кода Android Dalvik Executable (DEX).
     *
     * @param buf     буфер заголовка файла
     * @param len     количество валидных байтов в буфере
     * @param details выходная карта метаданных заголовка
     */
    private static void parseDexHeader(byte[] buf, int len, Map<String, String> details) {
        String ver = new String(buf, 4, 3, StandardCharsets.US_ASCII);
        details.put("Формат контейнера", "Android Dalvik Executable (DEX)");
        details.put("Версия формата DEX", ver);
        if (len >= 36) {
            int fileSize = ByteBuffer.wrap(buf, 32, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            details.put("Размер в заголовке", fileSize + " Б");
        }
    }

    /**
     * Извлекает путь интерпретатора из первой строки UNIX Shebang-сценария.
     *
     * @param buf     буфер начала файла
     * @param len     количество валидных байтов в буфере
     * @param details выходная карта метаданных заголовка
     */
    private static void parseShebangHeader(byte[] buf, int len, Map<String, String> details) {
        int end = 2;
        while (end < Math.min(len, 128) && buf[end] != '\n' && buf[end] != '\r' && buf[end] != 0) {
            end++;
        }
        String interpreter = new String(buf, 2, end - 2, StandardCharsets.UTF_8).trim();
        details.put("Формат контейнера", "Исполняемый сценарий (Shebang)");
        details.put("Интерпретатор", interpreter.isEmpty() ? "(не указан)" : interpreter);
    }

    /**
     * Декодирует DOS-заголовок и COFF-таблицу файла Windows PE/COFF по указателю {@code e_lfanew}.
     *
     * @param buf     буфер заголовка файла
     * @param len     количество валидных байтов в буфере
     * @param details выходная карта метаданных заголовка
     */
    private static void parsePeHeader(byte[] buf, int len, Map<String, String> details) {
        details.put("DOS-заголовок", "MZ (0x4D 0x5A)");
        if (len < 0x40) {
            details.put("Тип формата", "DOS MZ-файл (без расширенного PE-заголовка)");
            return;
        }
        int peOffset = ByteBuffer.wrap(buf, 0x3C, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        if (peOffset < 0x40 || peOffset + 24 > len
                || buf[peOffset] != 0x50 || buf[peOffset + 1] != 0x45
                || buf[peOffset + 2] != 0x00 || buf[peOffset + 3] != 0x00) {
            details.put("Тип формата", "Устаревший MS-DOS / 16-bit NE/LE исполняемый файл");
            return;
        }

        ByteBuffer coff = ByteBuffer.wrap(buf, peOffset + 4, 20).order(ByteOrder.LITTLE_ENDIAN);
        int machine = coff.getShort() & 0xFFFF;
        int numSections = coff.getShort() & 0xFFFF;
        long timestamp = Integer.toUnsignedLong(coff.getInt());
        coff.getInt();
        coff.getInt();
        int optHeaderSize = coff.getShort() & 0xFFFF;
        int characteristics = coff.getShort() & 0xFFFF;

        details.put("Формат контейнера", "Microsoft Portable Executable (PE/COFF)");
        details.put("Смещение PE-заголовка (e_lfanew)", String.format("0x%X", peOffset));
        details.put("Целевая архитектура", mapPeMachine(machine));
        details.put("Количество секций", String.valueOf(numSections));
        details.put("Метка сборки (TimeDateStamp)",
                timestamp > 0 ? UTC_FMT.format(Instant.ofEpochSecond(timestamp)) : "0 (не задана / детерминированная)");
        details.put("Тип модуля", (characteristics & 0x2000) != 0
                ? "Динамическая библиотека (DLL)" : "Исполняемый образ (EXE/SYS)");

        parsePeOptionalHeader(buf, len, peOffset + 24, optHeaderSize, details);
    }

    /**
     * Декодирует опциональный заголовок PE (разрядность PE32/PE32+ и подсистему Windows).
     *
     * @param buf           буфер заголовка файла
     * @param len           количество валидных байтов в буфере
     * @param optStart      смещение начала опционального заголовка
     * @param optHeaderSize размер опционального заголовка из COFF
     * @param details       выходная карта метаданных заголовка
     */
    private static void parsePeOptionalHeader(byte[] buf, int len, int optStart, int optHeaderSize, Map<String, String> details) {
        if (optHeaderSize < 2 || optStart + 2 > len) return;
        int optMagic = ByteBuffer.wrap(buf, optStart, 2).order(ByteOrder.LITTLE_ENDIAN).getShort() & 0xFFFF;
        if (optMagic == 0x10B) {
            details.put("Разрядность образа", "PE32 (32-битный)");
        } else if (optMagic == 0x20B) {
            details.put("Разрядность образа", "PE32+ (64-битный)");
        } else {
            details.put("Разрядность образа", String.format("Нестандартная (0x%04X)", optMagic));
        }
        if (optHeaderSize >= 70 && optStart + 70 <= len) {
            int subsystem = ByteBuffer.wrap(buf, optStart + 68, 2).order(ByteOrder.LITTLE_ENDIAN).getShort() & 0xFFFF;
            details.put("Подсистема Windows", mapPeSubsystem(subsystem));
        }
    }

    /**
     * Декодирует поля заголовка исполняемого файла Linux/UNIX формата ELF.
     *
     * @param buf     буфер заголовка файла
     * @param len     количество валидных байтов в буфере
     * @param details выходная карта метаданных заголовка
     */
    private static void parseElfHeader(byte[] buf, int len, Map<String, String> details) {
        int eiClass = buf[4] & 0xFF;
        int eiData = buf[5] & 0xFF;
        int eiOsAbi = buf[7] & 0xFF;
        ByteOrder order = (eiData == 2) ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;

        int eType = ByteBuffer.wrap(buf, 16, 2).order(order).getShort() & 0xFFFF;
        int eMachine = ByteBuffer.wrap(buf, 18, 2).order(order).getShort() & 0xFFFF;

        details.put("Формат контейнера", "Executable and Linkable Format (ELF)");
        details.put("Разрядность", eiClass == 1 ? "32-битный (ELF32)" : (eiClass == 2 ? "64-битный (ELF64)" : "Неизвестно"));
        details.put("Порядок байтов", eiData == 1 ? "Little-Endian (LSB)" : (eiData == 2 ? "Big-Endian (MSB)" : "Неизвестно"));
        details.put("Целевая ОС/ABI", mapElfOsAbi(eiOsAbi));
        details.put("Тип ELF-файла", mapElfType(eType));
        details.put("Архитектура процессора", mapElfMachine(eMachine));
    }

    /**
     * Декодирует поля заголовка исполняемого файла macOS/iOS формата Mach-O.
     *
     * @param buf     буфер заголовка файла
     * @param magicBE первые 4 байта файла в порядке Big-Endian
     * @param details выходная карта метаданных заголовка
     */
    private static void parseMachOHeader(byte[] buf, int magicBE, Map<String, String> details) {
        boolean is64 = (magicBE == 0xFEEDFACF || magicBE == 0xCFFAEDFE);
        boolean isLE = (magicBE == 0xCEFAEDFE || magicBE == 0xCFFAEDFE);
        ByteOrder order = isLE ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN;

        int cpuType = ByteBuffer.wrap(buf, 4, 4).order(order).getInt();
        int fileType = ByteBuffer.wrap(buf, 12, 4).order(order).getInt();

        details.put("Формат контейнера", is64 ? "Mach-O 64-bit (macOS / iOS)" : "Mach-O 32-bit (macOS / iOS)");
        details.put("Порядок байтов", isLE ? "Little-Endian" : "Big-Endian");
        details.put("Архитектура CPU", mapMachOCpu(cpuType));
        details.put("Тип Mach-O", mapMachOType(fileType));
    }

    /**
     * Преобразует числовой код целевого процессора COFF в текстовое описание архитектуры.
     *
     * @param machine 16-битный код поля Machine
     * @return название архитектуры процессора
     */
    private static String mapPeMachine(int machine) {
        switch (machine) {
            case 0x014C: return "x86 (Intel 386, 32-bit)";
            case 0x8664: return "x86-64 (AMD64 / Intel 64)";
            case 0x01C4: return "ARM Thumb-2 (32-bit)";
            case 0xAA64: return "ARM64 (AArch64)";
            case 0x0200: return "Intel Itanium (IA-64)";
            default: return String.format("Код 0x%04X", machine);
        }
    }

    /**
     * Преобразует код подсистемы Windows PE в текстовое описание.
     *
     * @param subsystem код поля Subsystem опционального заголовка PE
     * @return название подсистемы Windows
     */
    private static String mapPeSubsystem(int subsystem) {
        switch (subsystem) {
            case 1: return "Native (драйвер ядра / системный процесс)";
            case 2: return "Windows GUI (графическое приложение)";
            case 3: return "Windows CUI (консольное приложение)";
            case 10: return "EFI Application";
            case 11: return "EFI Boot Service Driver";
            default: return "Подсистема #" + subsystem;
        }
    }

    /**
     * Преобразует код целевой ОС/ABI заголовка ELF в текстовое название.
     *
     * @param osAbi байт поля EI_OSABI
     * @return название целевой операционной системы или ABI
     */
    private static String mapElfOsAbi(int osAbi) {
        switch (osAbi) {
            case 0x00: return "UNIX System V";
            case 0x03: return "GNU / Linux";
            case 0x09: return "FreeBSD";
            case 0x0C: return "OpenBSD";
            default: return String.format("ABI 0x%02X", osAbi);
        }
    }

    /**
     * Преобразует код типа файла ELF ({@code e_type}) в текстовое описание.
     *
     * @param eType 16-битный код типа ELF-модуля
     * @return текстовое описание типа ELF
     */
    private static String mapElfType(int eType) {
        switch (eType) {
            case 1: return "ET_REL (объектный файл)";
            case 2: return "ET_EXEC (исполняемый файл)";
            case 3: return "ET_DYN (разделяемая библиотека / PIE-исполняемый)";
            case 4: return "ET_CORE (дамп памяти)";
            default: return "Тип " + eType;
        }
    }

    /**
     * Преобразует код архитектуры процессора ELF ({@code e_machine}) в текстовое описание.
     *
     * @param machine 16-битный код архитектуры ISA
     * @return название процессорной архитектуры
     */
    private static String mapElfMachine(int machine) {
        switch (machine) {
            case 0x03: return "x86 (IA-32)";
            case 0x28: return "ARM (32-bit)";
            case 0x3E: return "x86-64 (AMD64)";
            case 0xB7: return "AArch64 (ARM 64-bit)";
            case 0xF3: return "RISC-V";
            default: return String.format("ISA 0x%02X", machine);
        }
    }

    /**
     * Преобразует код архитектуры процессора Mach-O ({@code cputype}) в текстовое описание.
     *
     * @param cpu 32-битный код процессора Mach-O
     * @return название архитектуры CPU
     */
    private static String mapMachOCpu(int cpu) {
        switch (cpu) {
            case 7: return "x86 (32-bit)";
            case 0x01000007: return "x86-64 (Intel Mac)";
            case 12: return "ARM (32-bit)";
            case 0x0100000C: return "ARM64 (Apple Silicon)";
            default: return String.format("CPU 0x%08X", cpu);
        }
    }

    /**
     * Преобразует код типа бинарного образа Mach-O ({@code filetype}) в текстовое описание.
     *
     * @param type 32-битный код типа образа Mach-O
     * @return текстовое описание типа файла Mach-O
     */
    private static String mapMachOType(int type) {
        switch (type) {
            case 1: return "MH_OBJECT (объектный файл)";
            case 2: return "MH_EXECUTE (исполняемый файл)";
            case 6: return "MH_DYLIB (динамическая библиотека)";
            case 8: return "MH_BUNDLE (загружаемый модуль)";
            default: return "Тип " + type;
        }
    }

    /**
     * Преобразует старшую версию байт-кода Java Class в наименование версии платформы Java SE.
     *
     * @param major старший номер версии формата class-файла
     * @return текстовое обозначение версии Java
     */
    private static String mapJavaVersion(int major) {
        if (major >= 49) return "Java SE " + (major - 44);
        switch (major) {
            case 45: return "JDK 1.1";
            case 46: return "JDK 1.2";
            case 47: return "JDK 1.3";
            case 48: return "JDK 1.4";
            default: return "версия " + major;
        }
    }
}
