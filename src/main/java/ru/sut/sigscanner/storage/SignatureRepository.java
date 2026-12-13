package ru.sut.sigscanner.storage;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.sigscanner.model.Signature;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Локальный репозиторий базы данных сигнатур в формате JSON (RFC 8259, UTF-8).
 * Поддерживает операции CRUD, инициализацию встроенного справочника,
 * а также импорт и экспорт пользовательских наборов сигнатур.
 */
public class SignatureRepository {

    private static final Logger LOG = LogManager.getLogger(SignatureRepository.class);

    private final Path storagePath;
    private final List<Signature> signatures = new ArrayList<>();

    /**
     * Создаёт репозиторий, привязанный к указанному JSON-файлу.
     *
     * @param storagePath путь к файлу хранения базы сигнатур
     */
    public SignatureRepository(Path storagePath) {
        this.storagePath = storagePath;
    }

    /** @return путь к файлу хранения базы сигнатур */
    public Path getStoragePath() { return storagePath; }

    /** @return неизменяемый список всех сигнатур в базе */
    public List<Signature> getAll() {
        return Collections.unmodifiableList(signatures);
    }

    /**
     * Возвращает только отмеченные пользователем сигнатуры с использованием Stream API.
     *
     * @return список активных сигнатур
     */
    public List<Signature> getSelected() {
        return signatures.stream()
                .filter(Signature::isSelected)
                .collect(Collectors.toList());
    }

    /**
     * Загружает базу сигнатур с диска; при отсутствии файла инициализирует 16 встроенных записей.
     *
     * @throws IOException при ошибке чтения или некорректном формате JSON
     */
    public void load() throws IOException {
        signatures.clear();
        if (Files.exists(storagePath) && Files.size(storagePath) > 0) {
            String json = Files.readString(storagePath, StandardCharsets.UTF_8);
            signatures.addAll(parseJsonList(json));
            LOG.info("Загружено {} сигнатур из {}", signatures.size(), storagePath);
        }
        if (signatures.isEmpty()) {
            signatures.addAll(createDefaultSignatures());
            save();
            LOG.info("Инициализирована стандартная база из {} сигнатур.", signatures.size());
        }
    }

    /**
     * Сохраняет текущее состояние базы сигнатур в JSON-файл.
     *
     * @throws IOException при ошибке создания каталога или записи файла
     */
    public void save() throws IOException {
        Path parent = storagePath.getParent();
        if (parent != null && !Files.exists(parent)) {
            Files.createDirectories(parent);
        }
        Files.writeString(storagePath, serializeJsonList(signatures), StandardCharsets.UTF_8);
    }

    /**
     * Добавляет новую сигнатуру в базу и сохраняет изменения на диск.
     *
     * @param signature добавляемая запись
     * @return сохранённая сигнатура с присвоенным идентификатором
     * @throws IOException при ошибке сохранения
     */
    public Signature add(Signature signature) throws IOException {
        if (signature.getId() == null || signature.getId().isBlank()) {
            signature.setId("custom-" + UUID.randomUUID().toString().substring(0, 8));
        }
        signatures.add(signature);
        save();
        LOG.info("Добавлена сигнатура: {} [{}]", signature.getName(), signature.getHexPattern());
        return signature;
    }

    /**
     * Обновляет существующую сигнатуру по индексу.
     *
     * @param index   индекс обновляемой записи
     * @param updated новые данные сигнатуры
     * @throws IOException при ошибке сохранения
     */
    public void update(int index, Signature updated) throws IOException {
        if (index < 0 || index >= signatures.size()) {
            throw new IndexOutOfBoundsException("Некорректный индекс сигнатуры: " + index);
        }
        signatures.set(index, updated);
        save();
        LOG.info("Обновлена сигнатура #{}: {}", index, updated.getName());
    }

    /**
     * Удаляет сигнатуру по индексу и сохраняет обновлённую базу.
     *
     * @param index индекс удаляемой записи
     * @throws IOException при ошибке сохранения
     */
    public void remove(int index) throws IOException {
        if (index < 0 || index >= signatures.size()) {
            throw new IndexOutOfBoundsException("Некорректный индекс сигнатуры: " + index);
        }
        Signature removed = signatures.remove(index);
        save();
        LOG.info("Удалена сигнатура: {}", removed.getName());
    }

    /**
     * Восстанавливает исходный набор из 16 встроенных сигнатур.
     *
     * @throws IOException при ошибке записи файла
     */
    public void resetToDefaults() throws IOException {
        signatures.clear();
        signatures.addAll(createDefaultSignatures());
        save();
        LOG.info("База сигнатур сброшена к стандартным значениям.");
    }

    /**
     * Экспортирует текущую базу сигнатур в указанный JSON-файл.
     *
     * @param targetPath путь целевого файла
     * @throws IOException при ошибке записи
     */
    public void exportTo(Path targetPath) throws IOException {
        Files.writeString(targetPath, serializeJsonList(signatures), StandardCharsets.UTF_8);
        LOG.info("База сигнатур экспортирована в {}", targetPath);
    }

    /**
     * Импортирует сигнатуры из внешнего JSON-файла с пропуском дубликатов (Stream API).
     *
     * @param sourcePath путь к импортируемому файлу
     * @return количество фактически добавленных новых записей
     * @throws IOException при ошибке чтения или разбора JSON
     */
    public int importFrom(Path sourcePath) throws IOException {
        String json = Files.readString(sourcePath, StandardCharsets.UTF_8);
        List<Signature> imported = parseJsonList(json);
        List<Signature> unique = imported.stream()
                .filter(candidate -> signatures.stream().noneMatch(existing ->
                        existing.getId().equals(candidate.getId())
                                || (existing.getName().equalsIgnoreCase(candidate.getName())
                                && existing.getHexPattern().equalsIgnoreCase(candidate.getHexPattern()))))
                .collect(Collectors.toList());

        if (!unique.isEmpty()) {
            signatures.addAll(unique);
            save();
        }
        LOG.info("Импортировано {} новых сигнатур из {}", unique.size(), sourcePath);
        return unique.size();
    }

    /**
     * Возвращает стандартный справочник из 16 исполняемых сигнатур.
     *
     * @return список встроенных сигнатур
     */
    public static List<Signature> createDefaultSignatures() {
        List<Signature> list = new ArrayList<>();
        list.add(new Signature("pe-win-exe-dll", "Windows PE (EXE / DLL / SYS)", "Windows PE", "4D 5A", 0,
                "50 45 00 00", "PE_LFANEW", 0, Arrays.asList("exe", "dll", "sys", "ocx", "scr", "cpl", "efi"),
                "Исполняемый образ Microsoft Portable Executable: DOS-метка MZ (0x00) и подтверждённая сигнатура PE\\0\\0 по смещению e_lfanew (0x3C).", true, true));
        list.add(new Signature("dos-mz-legacy", "MS-DOS MZ Executable (без PE)", "Windows PE", "4D 5A", 0,
                "", "NONE", 0, Arrays.asList("exe", "com", "sys", "drv", "ovl"),
                "Базовая DOS-сигнатура MZ без проверки PE-заголовка; обнаруживает 16-разрядные исполняемые файлы и нестандартные заглушки.", true, false));
        list.add(new Signature("elf-64-le", "Linux / UNIX ELF 64-bit (Little-Endian)", "Linux ELF", "7F 45 4C 46 02 01", 0,
                "", "NONE", 0, Arrays.asList("elf", "so", "bin", "out", "o", "ko"),
                "64-разрядный исполняемый файл или разделяемая библиотека формата ELF для архитектур x86-64 / AArch64 / RISC-V.", true, true));
        list.add(new Signature("elf-32-le", "Linux / UNIX ELF 32-bit (Little-Endian)", "Linux ELF", "7F 45 4C 46 01 01", 0,
                "", "NONE", 0, Arrays.asList("elf", "so", "bin", "out", "o"),
                "32-разрядный исполняемый файл формата ELF (x86, ARM32, MIPS-LE).", true, true));
        list.add(new Signature("elf-any", "UNIX ELF (любая разрядность / Big-Endian)", "Linux ELF", "7F 45 4C 46", 0,
                "", "NONE", 0, Arrays.asList("elf", "so", "bin", "out", "o", "ko"),
                "Обобщённая сигнатура стандарта System V ABI ELF для любых архитектур, включая Big-Endian (PowerPC, SPARC).", true, false));
        list.add(new Signature("macho-64-le", "macOS / iOS Mach-O 64-bit (LE)", "macOS Mach-O", "CF FA ED FE", 0,
                "", "NONE", 0, Arrays.asList("macho", "dylib", "bundle", "o", "app"),
                "64-разрядный исполняемый модуль Mach-O для macOS/iOS (x86-64 и Apple Silicon ARM64).", true, true));
        list.add(new Signature("macho-32-le", "macOS Mach-O 32-bit (LE)", "macOS Mach-O", "CE FA ED FE", 0,
                "", "NONE", 0, Arrays.asList("macho", "dylib", "o"),
                "32-разрядный исполняемый файл Mach-O (Little-Endian).", true, false));
        list.add(new Signature("macho-fat-or-java", "Java Bytecode (.class) / Mach-O Fat", "JVM / Байт-код", "CA FE BA BE", 0,
                "", "NONE", 0, Arrays.asList("class", "dylib", "macho"),
                "Магическая константа 0xCAFEBABE, используемая скомпилированными файлами классов JVM и универсальными образами Mach-O.", true, true));
        list.add(new Signature("android-dex", "Android Dalvik Executable (DEX)", "JVM / Байт-код", "64 65 78 0A 30 ?? ?? 00", 0,
                "", "NONE", 0, Arrays.asList("dex"),
                "Исполняемый байт-код виртуальных машин Dalvik / ART для операционной системы Android (версии 035–040).", true, true));
        list.add(new Signature("wasm-binary", "WebAssembly Binary Module (WASM)", "Байт-код / Web", "00 61 73 6D 01 00 00 00", 0,
                "", "NONE", 0, Arrays.asList("wasm"),
                "Бинарный исполняемый модуль стандарта WebAssembly версии 1 (\\0asm).", true, true));
        list.add(new Signature("unix-shebang", "UNIX Исполняемый сценарий (Shebang #!)", "Сценарии", "23 21 2F", 0,
                "", "NONE", 0, Arrays.asList("sh", "bash", "py", "pl", "rb", "zsh", "ksh"),
                "Текстовый исполняемый скрипт UNIX/Linux, начинающийся с директивы интерпретатора #!/ (например, #!/bin/bash или #!/usr/bin/env).", true, true));
        list.add(new Signature("win-msi-ole", "Windows Installer Package (MSI / Compound)", "Windows PE", "D0 CF 11 E0 A1 B1 1A E1", 0,
                "", "NONE", 0, Arrays.asList("msi", "msp", "mst"),
                "Установочный пакет Windows Installer на базе составного бинарного формата Microsoft Compound File Binary (CFBF).", true, false));
        list.add(new Signature("win-upx-packed", "Упакованный PE (сигнатура секции UPX0)", "Упаковщики", "55 50 58 30 00 00 00 00", -1,
                "", "NONE", 0, Arrays.asList("exe", "dll"),
                "Признак упаковщика исполняемых файлов UPX (секция UPX0 в пределах заголовка файла, плавающее смещение).", true, false));
        list.add(new Signature("jar-apk-zip", "Java Archive / Android APK (PK ZIP)", "JVM / Байт-код", "50 4B 03 04", 0,
                "", "NONE", 0, Arrays.asList("jar", "war", "ear", "apk", "zip"),
                "Архивный контейнер ZIP, применяемый для распространения исполняемых пакетов Java (JAR/WAR) и приложений Android (APK).", true, false));
        list.add(new Signature("win-lnk-shortcut", "Windows Shell Link (Ярлык LNK)", "Windows PE", "4C 00 00 00 01 14 02 00", 0,
                "", "NONE", 0, Arrays.asList("lnk"),
                "Бинарный ярлык оболочки Windows, часто анализируемый специалистами ИБ на предмет скрытого запуска командных интерпретаторов.", true, false));
        list.add(new Signature("lua-bytecode", "Lua Compiled Bytecode", "JVM / Байт-код", "1B 4C 75 61", 0,
                "", "NONE", 0, Arrays.asList("luac", "lua", "bin"),
                "Скомпилированный байт-код встраиваемого интерпретатора Lua (\\x1BLua).", true, false));
        return list;
    }

    /**
     * Сериализует список сигнатур в форматированный JSON-массив (RFC 8259).
     *
     * @param list список сигнатур для сериализации
     * @return текстовое представление массива в формате JSON
     */
    private static String serializeJsonList(List<Signature> list) {
        StringBuilder sb = new StringBuilder();
        sb.append("[\n");
        for (int i = 0; i < list.size(); i++) {
            Signature s = list.get(i);
            sb.append("  {\n");
            appendField(sb, "id", s.getId(), true);
            appendField(sb, "name", s.getName(), true);
            appendField(sb, "category", s.getCategory(), true);
            appendField(sb, "hexPattern", s.getHexPattern(), true);
            appendIntField(sb, "offset", s.getOffset(), true);
            appendField(sb, "secondaryHex", s.getSecondaryHex(), true);
            appendField(sb, "secondaryMode", s.getSecondaryMode(), true);
            appendIntField(sb, "secondaryOffset", s.getSecondaryOffset(), true);
            appendStringArrayField(sb, "typicalExtensions", s.getTypicalExtensions(), true);
            appendField(sb, "description", s.getDescription(), true);
            appendBoolField(sb, "builtIn", s.isBuiltIn(), true);
            appendBoolField(sb, "selected", s.isSelected(), false);
            sb.append("  }");
            if (i < list.size() - 1) sb.append(',');
            sb.append('\n');
        }
        sb.append("]\n");
        return sb.toString();
    }

    /**
     * Добавляет строковое JSON-поле с экранированием специальных символов.
     *
     * @param sb    выходной буфер JSON
     * @param key   имя поля
     * @param val   строковое значение поля
     * @param comma true, если после поля требуется запятая
     */
    private static void appendField(StringBuilder sb, String key, String val, boolean comma) {
        sb.append("    \"").append(escapeJson(key)).append("\": \"")
                .append(escapeJson(val != null ? val : "")).append("\"")
                .append(comma ? ",\n" : "\n");
    }

    /**
     * Добавляет целочисленное JSON-поле в выходной буфер.
     *
     * @param sb    выходной буфер JSON
     * @param key   имя поля
     * @param val   целочисленное значение
     * @param comma true, если после поля требуется запятая
     */
    private static void appendIntField(StringBuilder sb, String key, int val, boolean comma) {
        sb.append("    \"").append(escapeJson(key)).append("\": ").append(val)
                .append(comma ? ",\n" : "\n");
    }

    /**
     * Добавляет логическое JSON-поле в выходной буфер.
     *
     * @param sb    выходной буфер JSON
     * @param key   имя поля
     * @param val   логическое значение
     * @param comma true, если после поля требуется запятая
     */
    private static void appendBoolField(StringBuilder sb, String key, boolean val, boolean comma) {
        sb.append("    \"").append(escapeJson(key)).append("\": ").append(val)
                .append(comma ? ",\n" : "\n");
    }

    /**
     * Добавляет JSON-поле со строковым массивом в выходной буфер.
     *
     * @param sb    выходной буфер JSON
     * @param key   имя поля
     * @param items список строковых элементов массива
     * @param comma true, если после поля требуется запятая
     */
    private static void appendStringArrayField(StringBuilder sb, String key, List<String> items, boolean comma) {
        String joined = items.stream()
                .map(item -> "\"" + escapeJson(item) + "\"")
                .collect(Collectors.joining(", "));
        sb.append("    \"").append(escapeJson(key)).append("\": [").append(joined).append(']')
                .append(comma ? ",\n" : "\n");
    }

    /**
     * Экранирует управляющие и служебные символы строки по стандарту JSON (RFC 8259).
     *
     * @param s исходная строка
     * @return экранированная строка, безопасная для записи внутри JSON-кавычек
     */
    private static String escapeJson(String s) {
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\b': out.append("\\b"); break;
                case '\f': out.append("\\f"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
            }
        }
        return out.toString();
    }

    /**
     * Разбирает JSON-массив сигнатур из строки в список объектов {@link Signature}.
     *
     * @param json исходный текст JSON
     * @return список разобранных сигнатур
     * @throws IOException при синтаксической или структурной ошибке JSON
     */
    @SuppressWarnings("unchecked")
    private static List<Signature> parseJsonList(String json) throws IOException {
        try {
            Object root = new SimpleJsonParser(json).parseValue();
            if (!(root instanceof List)) {
                throw new IOException("Ожидался JSON-массив сигнатур.");
            }
            List<Object> rawList = (List<Object>) root;
            List<Signature> result = new ArrayList<>();
            for (Object item : rawList) {
                if (item instanceof Map) {
                    result.add(mapToSignature((Map<String, Object>) item, result.size()));
                }
            }
            return result;
        } catch (RuntimeException e) {
            throw new IOException("Ошибка разбора базы сигнатур JSON: " + e.getMessage(), e);
        }
    }

    /**
     * Преобразует карту полей JSON-объекта в экземпляр {@link Signature}.
     *
     * @param m     карта «ключ -> значение» одного объекта JSON
     * @param index порядковый индекс записи для генерации резервного идентификатора
     * @return сконструированный объект сигнатуры
     */
    @SuppressWarnings("unchecked")
    private static Signature mapToSignature(Map<String, Object> m, int index) {
        List<String> exts = new ArrayList<>();
        Object rawExts = m.get("typicalExtensions");
        if (rawExts instanceof List) {
            exts = ((List<Object>) rawExts).stream()
                    .filter(e -> e != null && !e.toString().isBlank())
                    .map(e -> e.toString().trim())
                    .collect(Collectors.toList());
        }
        return new Signature(
                str(m.get("id"), "sig-" + index),
                str(m.get("name"), "Без имени"),
                str(m.get("category"), "Пользовательские"),
                str(m.get("hexPattern"), ""),
                num(m.get("offset"), 0),
                str(m.get("secondaryHex"), ""),
                str(m.get("secondaryMode"), "NONE"),
                num(m.get("secondaryOffset"), 0),
                exts,
                str(m.get("description"), ""),
                bool(m.get("builtIn"), false),
                bool(m.get("selected"), true)
        );
    }

    /**
     * Безопасно извлекает строковое значение из JSON-поля.
     *
     * @param o   сырое значение поля
     * @param def значение по умолчанию
     * @return строка или {@code def}, если тип не совпадает
     */
    private static String str(Object o, String def) { return o instanceof String ? (String) o : def; }

    /**
     * Безопасно извлекает целое число из JSON-поля.
     *
     * @param o   сырое значение поля
     * @param def значение по умолчанию
     * @return целое число или {@code def}, если тип не совпадает
     */
    private static int num(Object o, int def) { return o instanceof Number ? ((Number) o).intValue() : def; }

    /**
     * Безопасно извлекает логическое значение из JSON-поля.
     *
     * @param o   сырое значение поля
     * @param def значение по умолчанию
     * @return логическое значение или {@code def}, если тип не совпадает
     */
    private static boolean bool(Object o, boolean def) { return o instanceof Boolean ? (Boolean) o : def; }

    /**
     * Встроенный синтаксический анализатор JSON (RFC 8259) методом рекурсивного спуска.
     */
    private static final class SimpleJsonParser {
        private final String s;
        private int pos = 0;

        /**
         * Создаёт парсер для переданной JSON-строки.
         *
         * @param s входная строка JSON
         */
        SimpleJsonParser(String s) { this.s = s != null ? s : ""; }

        /**
         * Считывает и возвращает очередное JSON-значение (объект, массив, строку, число, boolean или null).
         *
         * @return разобранное Java-представление JSON-значения
         */
        Object parseValue() {
            skipWhitespace();
            if (pos >= s.length()) throw new IllegalArgumentException("Неожиданный конец JSON");
            char c = s.charAt(pos);
            if (c == '{') return parseObject();
            if (c == '[') return parseArray();
            if (c == '"') return parseString();
            if (c == 't' || c == 'f') return parseBoolean();
            if (c == 'n') return parseNull();
            if (c == '-' || (c >= '0' && c <= '9')) return parseNumber();
            throw new IllegalArgumentException("Неожиданный символ '" + c + "' в позиции " + pos);
        }

        /**
         * Разбирает JSON-объект {@code { ... }} в упорядоченную карту пар «ключ-значение».
         *
         * @return карта разобранных полей объекта
         */
        private Map<String, Object> parseObject() {
            expect('{');
            Map<String, Object> map = new LinkedHashMap<>();
            skipWhitespace();
            if (peek('}')) { pos++; return map; }
            while (true) {
                skipWhitespace();
                String key = parseString();
                skipWhitespace();
                expect(':');
                map.put(key, parseValue());
                skipWhitespace();
                if (peek(',')) pos++;
                else if (peek('}')) { pos++; break; }
                else throw new IllegalArgumentException("Ожидалась ',' или '}' в позиции " + pos);
            }
            return map;
        }

        /**
         * Разбирает JSON-массив {@code [ ... ]} в список элементов.
         *
         * @return список разобранных элементов массива
         */
        private List<Object> parseArray() {
            expect('[');
            List<Object> list = new ArrayList<>();
            skipWhitespace();
            if (peek(']')) { pos++; return list; }
            while (true) {
                list.add(parseValue());
                skipWhitespace();
                if (peek(',')) pos++;
                else if (peek(']')) { pos++; break; }
                else throw new IllegalArgumentException("Ожидалась ',' или ']' в позиции " + pos);
            }
            return list;
        }

        /**
         * Разбирает строковый литерал JSON с обработкой escape- и Unicode-последовательностей.
         *
         * @return декодированная строка
         */
        private String parseString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    if (pos >= s.length()) throw new IllegalArgumentException("Незавершённая escape-последовательность");
                    char esc = s.charAt(pos++);
                    switch (esc) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            sb.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                            pos += 4;
                            break;
                        default: sb.append(esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Незакрытая строка JSON");
        }

        /**
         * Разбирает целочисленный или вещественный числовой литерал JSON.
         *
         * @return объект {@link Long} или {@link Double}
         */
        private Number parseNumber() {
            int start = pos;
            if (s.charAt(pos) == '-') pos++;
            while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
            boolean isFloat = false;
            if (pos < s.length() && s.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
            }
            String sub = s.substring(start, pos);
            return isFloat ? Double.parseDouble(sub) : Long.parseLong(sub);
        }

        /**
         * Разбирает логический литерал JSON ({@code true} или {@code false}).
         *
         * @return логическое значение
         */
        private Boolean parseBoolean() {
            if (s.startsWith("true", pos)) { pos += 4; return Boolean.TRUE; }
            if (s.startsWith("false", pos)) { pos += 5; return Boolean.FALSE; }
            throw new IllegalArgumentException("Некорректное булево значение в позиции " + pos);
        }

        /**
         * Разбирает литерал {@code null} в JSON.
         *
         * @return {@code null}
         */
        private Object parseNull() {
            if (s.startsWith("null", pos)) { pos += 4; return null; }
            throw new IllegalArgumentException("Некорректный токен в позиции " + pos);
        }

        /** Пропускает пробельные символы и переводы строк начиная с текущей позиции курсора. */
        private void skipWhitespace() {
            while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) pos++;
        }

        /**
         * Проверяет без сдвига курсора, совпадает ли текущий символ с ожидаемым.
         *
         * @param expected ожидаемый символ
         * @return true, если текущий символ совпадает с {@code expected}
         */
        private boolean peek(char expected) {
            return pos < s.length() && s.charAt(pos) == expected;
        }

        /**
         * Проверяет наличие ожидаемого символа в текущей позиции и сдвигает курсор вперёд.
         *
         * @param expected обязательный символ
         * @throws IllegalArgumentException если символ отсутствует или не совпадает
         */
        private void expect(char expected) {
            if (pos >= s.length() || s.charAt(pos) != expected) {
                throw new IllegalArgumentException("Ожидался символ '" + expected + "' в позиции " + pos);
            }
            pos++;
        }
    }
}
