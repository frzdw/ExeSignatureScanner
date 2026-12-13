package ru.sut.sigscanner;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ru.sut.sigscanner.engine.FileScanner;
import ru.sut.sigscanner.engine.HexPatternParser;
import ru.sut.sigscanner.engine.MetadataExtractor;
import ru.sut.sigscanner.engine.ReportExporter;
import ru.sut.sigscanner.engine.SignatureMatcher;
import ru.sut.sigscanner.model.FileMetadata;
import ru.sut.sigscanner.model.ScanResult;
import ru.sut.sigscanner.model.ScanStatistics;
import ru.sut.sigscanner.model.Signature;
import ru.sut.sigscanner.storage.SignatureRepository;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Модульные, интеграционные и нагрузочные JUnit 5 тесты приложения ExeSigScanner.
 */
class ExeSigScannerTest {

    /**
     * Формирует синтетический заголовок 64-разрядного исполняемого файла Windows PE32+.
     *
     * @param isDll     признак динамической библиотеки DLL
     * @param subsystem код подсистемы Windows (2 — GUI, 3 — CUI)
     * @return байтовый буфер длиной 512 байтов с валидными заголовками DOS и PE/COFF
     */
    static byte[] buildSyntheticPe64(boolean isDll, int subsystem) {
        byte[] buf = new byte[512];
        buf[0] = 0x4D; buf[1] = 0x5A;
        int peOff = 0x80;
        ByteBuffer.wrap(buf, 0x3C, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(peOff);
        buf[peOff] = 0x50; buf[peOff + 1] = 0x45; buf[peOff + 2] = 0x00; buf[peOff + 3] = 0x00;
        ByteBuffer coff = ByteBuffer.wrap(buf, peOff + 4, 20).order(ByteOrder.LITTLE_ENDIAN);
        coff.putShort((short) 0x8664);
        coff.putShort((short) 6);
        coff.putInt(1735689600);
        coff.putInt(0);
        coff.putInt(0);
        coff.putShort((short) 240);
        coff.putShort((short) (isDll ? 0x2022 : 0x0022));
        int opt = peOff + 24;
        ByteBuffer.wrap(buf, opt, 2).order(ByteOrder.LITTLE_ENDIAN).putShort((short) 0x020B);
        ByteBuffer.wrap(buf, opt + 68, 2).order(ByteOrder.LITTLE_ENDIAN).putShort((short) subsystem);
        return buf;
    }

    /**
     * Формирует синтетический заголовок 64-разрядного исполняемого файла Linux ELF (x86-64).
     *
     * @return байтовый буфер длиной 128 байтов с заголовком ELF64
     */
    static byte[] buildSyntheticElf64() {
        byte[] buf = new byte[128];
        buf[0] = 0x7F; buf[1] = 0x45; buf[2] = 0x4C; buf[3] = 0x46;
        buf[4] = 0x02; buf[5] = 0x01; buf[6] = 0x01; buf[7] = 0x03;
        ByteBuffer.wrap(buf, 16, 4).order(ByteOrder.LITTLE_ENDIAN)
                .putShort((short) 2)
                .putShort((short) 0x3E);
        return buf;
    }

    /**
     * Формирует синтетический заголовок 64-разрядного исполняемого файла macOS Mach-O (ARM64).
     *
     * @return байтовый буфер длиной 64 байта с заголовком Mach-O 64-bit
     */
    static byte[] buildSyntheticMachO64() {
        byte[] buf = new byte[64];
        buf[0] = (byte) 0xCF; buf[1] = (byte) 0xFA; buf[2] = (byte) 0xED; buf[3] = (byte) 0xFE;
        ByteBuffer.wrap(buf, 4, 12).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(0x0100000C)
                .putInt(0)
                .putInt(2);
        return buf;
    }

    /**
     * Формирует синтетический заголовок файла байт-кода Java Class ({@code 0xCAFEBABE}).
     *
     * @param majorVersion старший номер версии формата class-файла (например, 60 для Java SE 16)
     * @return байтовый буфер длиной 64 байта с заголовком Java Class
     */
    static byte[] buildSyntheticJavaClass(int majorVersion) {
        byte[] buf = new byte[64];
        buf[0] = (byte) 0xCA; buf[1] = (byte) 0xFE; buf[2] = (byte) 0xBA; buf[3] = (byte) 0xBE;
        ByteBuffer.wrap(buf, 4, 4).order(ByteOrder.BIG_ENDIAN)
                .putShort((short) 0)
                .putShort((short) majorVersion);
        return buf;
    }

    /** Проверяет нормализацию и разбор валидных HEX-шаблонов с разделителями и масками {@code ??}. */
    @Test
    @DisplayName("T01: Разбор HEX-шаблонов (пробелы, 0x, слитно, маски ??)")
    void testHexParserPositive() {
        HexPatternParser.ParsedPattern p1 = HexPatternParser.parse("0x7f, 0x45-4c 46 ?? 01");
        assertEquals("7F 45 4C 46 ?? 01", p1.getNormalizedHex());
        assertEquals(6, p1.getBytes().length);
        assertTrue(p1.getMask()[0] && !p1.getMask()[4] && p1.getMask()[5]);

        HexPatternParser.ParsedPattern p2 = HexPatternParser.parse("CAFEBABE");
        assertEquals("CA FE BA BE", p2.getNormalizedHex());
    }

    /** Проверяет двухэтапное сопоставление PE32+ по указателю {@code e_lfanew} и разбор полей COFF. */
    @Test
    @DisplayName("T02: Сопоставление PE32+ (MZ + e_lfanew -> PE\\0\\0)")
    void testPeSignatureAndHeader() {
        Signature peSig = SignatureRepository.createDefaultSignatures().get(0);
        byte[] pe = buildSyntheticPe64(false, 3);
        SignatureMatcher.MatchInfo m = SignatureMatcher.match(pe, pe.length, peSig);
        assertTrue(m.isMatched());
        assertEquals(0L, m.getMatchOffset());

        Map<String, String> details = MetadataExtractor.parseBinaryHeaders(pe, pe.length);
        assertTrue(details.get("Целевая архитектура").contains("x86-64"));
        assertTrue(details.get("Разрядность образа").contains("PE32+"));
        assertTrue(details.get("Подсистема Windows").contains("CUI"));
    }

    /** Проверяет распознавание и декодирование заголовка Linux ELF 64-bit. */
    @Test
    @DisplayName("T03: Сопоставление и разбор заголовка ELF 64-bit (x86-64)")
    void testElf64Header() {
        Signature elfSig = SignatureRepository.createDefaultSignatures().get(2);
        byte[] elf = buildSyntheticElf64();
        assertTrue(SignatureMatcher.match(elf, elf.length, elfSig).isMatched());
        Map<String, String> details = MetadataExtractor.parseBinaryHeaders(elf, elf.length);
        assertTrue(details.get("Разрядность").contains("64"));
        assertTrue(details.get("Архитектура процессора").contains("x86-64"));
    }

    /** Проверяет распознавание и декодирование заголовка macOS Mach-O 64-bit (ARM64). */
    @Test
    @DisplayName("T04: Сопоставление и разбор заголовка Mach-O 64-bit (ARM64)")
    void testMachO64Header() {
        Signature machoSig = SignatureRepository.createDefaultSignatures().get(5);
        byte[] macho = buildSyntheticMachO64();
        assertTrue(SignatureMatcher.match(macho, macho.length, machoSig).isMatched());
        Map<String, String> details = MetadataExtractor.parseBinaryHeaders(macho, macho.length);
        assertTrue(details.get("Архитектура CPU").contains("ARM64"));
    }

    /** Проверяет отделение Java Class от Mach-O Fat и декодирование версии JDK. */
    @Test
    @DisplayName("T05: Сопоставление Java Class (0xCAFEBABE) и версии JDK")
    void testJavaClassHeader() {
        Signature classSig = SignatureRepository.createDefaultSignatures().get(7);
        byte[] cls = buildSyntheticJavaClass(60);
        assertTrue(SignatureMatcher.match(cls, cls.length, classSig).isMatched());
        Map<String, String> details = MetadataExtractor.parseBinaryHeaders(cls, cls.length);
        assertTrue(details.get("Версия байт-кода").contains("Java SE 16"));
    }

    /** Проверяет сопоставление Android DEX с масками {@code ??} и бинарного модуля WebAssembly. */
    @Test
    @DisplayName("T06: Сопоставление Android DEX (маска ??) и WebAssembly")
    void testDexAndWasm() {
        Signature dexSig = SignatureRepository.createDefaultSignatures().get(8);
        byte[] dex = new byte[64];
        System.arraycopy("dex\n039\0".getBytes(StandardCharsets.US_ASCII), 0, dex, 0, 8);
        assertTrue(SignatureMatcher.match(dex, dex.length, dexSig).isMatched());

        Signature wasmSig = SignatureRepository.createDefaultSignatures().get(9);
        byte[] wasm = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00};
        assertTrue(SignatureMatcher.match(wasm, wasm.length, wasmSig).isMatched());
    }

    /** Проверяет поиск сигнатуры с плавающим смещением ({@code offset = -1}) в буфере. */
    @Test
    @DisplayName("T07: Поиск плавающей сигнатуры UPX0 (offset = -1)")
    void testFloatingSignature() {
        Signature upxSig = SignatureRepository.createDefaultSignatures().get(12);
        byte[] data = new byte[1024];
        byte[] marker = {'U', 'P', 'X', '0', 0, 0, 0, 0};
        System.arraycopy(marker, 0, data, 312, marker.length);
        SignatureMatcher.MatchInfo m = SignatureMatcher.match(data, data.length, upxSig);
        assertTrue(m.isMatched());
        assertEquals(312L, m.getMatchOffset());
    }

    /**
     * Проверяет выявление маскировки расширения для PE-файла под видом {@code .jpg}.
     *
     * @param tmpDir временный каталог JUnit
     * @throws IOException при ошибке создания тестового файла
     */
    @Test
    @DisplayName("T08: Выявление маскировки расширения (PE под видом .jpg)")
    void testExtensionSpoofing(@TempDir Path tmpDir) throws IOException {
        Path fakeImg = tmpDir.resolve("invoice_scan.jpg");
        byte[] pe = buildSyntheticPe64(false, 2);
        Files.write(fakeImg, pe);

        Signature peSig = SignatureRepository.createDefaultSignatures().get(0);
        FileMetadata meta = MetadataExtractor.extract(fakeImg, peSig, pe, pe.length);
        assertTrue(meta.isExtensionSpoofed());
        assertTrue(meta.getSpoofingNote().contains(".jpg"));
    }

    /** Проверяет граничные значения (0,0 и 8,0) расчёта энтропии Шеннона через Stream API. */
    @Test
    @DisplayName("T09: Вычисление энтропии Шеннона через Stream API (0.0 vs 8.0)")
    void testShannonEntropy() {
        long[] uniform = new long[256];
        uniform[0] = 4096;
        assertTrue(MetadataExtractor.calculateShannonEntropy(uniform, 4096) < 0.0001);

        long[] maxFreq = new long[256];
        Arrays.fill(maxFreq, 16);
        assertEquals(8.0, MetadataExtractor.calculateShannonEntropy(maxFreq, 256L * 16L), 0.0001);
    }

    /**
     * Проверяет полный цикл CRUD, сохранения, экспорта и импорта JSON-базы сигнатур.
     *
     * @param tmpDir временный каталог JUnit
     * @throws IOException при ошибке файлового ввода-вывода
     */
    @Test
    @DisplayName("T10: CRUD, сохранение, импорт и экспорт JSON-базы сигнатур")
    void testRepositoryPersistence(@TempDir Path tmpDir) throws IOException {
        Path db = tmpDir.resolve("signatures.json");
        SignatureRepository repo = new SignatureRepository(db);
        repo.load();
        assertEquals(16, repo.getAll().size());

        Signature custom = new Signature("custom-test", "Custom Test Binary", "Пользовательские",
                "DE AD BE EF", 0, "", "NONE", 0, Collections.singletonList("bin"), "Тест", false, true);
        repo.add(custom);

        SignatureRepository reloaded = new SignatureRepository(db);
        reloaded.load();
        assertEquals(17, reloaded.getAll().size());

        Path exported = tmpDir.resolve("export.json");
        reloaded.exportTo(exported);
        reloaded.remove(16);
        assertEquals(16, reloaded.getAll().size());

        int imported = reloaded.importFrom(exported);
        assertEquals(1, imported);
    }

    /**
     * Проверяет рекурсивный обход дерева каталогов и выгрузку отчёта в CSV с меткой маскировки.
     *
     * @param tmpDir временный каталог JUnit
     * @throws IOException при ошибке работы с временными файлами
     */
    @Test
    @DisplayName("T11: Рекурсивное сканирование каталога и экспорт CSV")
    void testRecursiveScanAndCsv(@TempDir Path tmpDir) throws IOException {
        Path sub = Files.createDirectories(tmpDir.resolve("nested/bin"));
        Files.write(tmpDir.resolve("app.exe"), buildSyntheticPe64(false, 2));
        Files.write(sub.resolve("daemon"), buildSyntheticElf64());
        Files.write(sub.resolve("photo.png"), buildSyntheticPe64(true, 3));
        Files.write(sub.resolve("readme.txt"), "Обычный текстовый документ".getBytes(StandardCharsets.UTF_8));
        Files.write(sub.resolve("run.sh"), "#!/bin/bash\necho hello\n".getBytes(StandardCharsets.UTF_8));

        SignatureRepository repo = new SignatureRepository(tmpDir.resolve("db.json"));
        repo.load();
        FileScanner scanner = new FileScanner();
        List<ScanResult> found = new ArrayList<>();
        FileScanner.ScanConfig cfg = new FileScanner.ScanConfig(tmpDir, repo.getSelected(), true, false, true, 0, 65536);
        ScanStatistics stats = scanner.scan(cfg, new FileScanner.ScanListener() {
            @Override public void onFileScanning(Path file, long visitedCount) {}
            @Override public void onMatchFound(ScanResult result) { found.add(result); }
            @Override public void onLogMessage(String message) {}
        });

        assertEquals(4L, stats.getFilesMatched());
        Path csv = tmpDir.resolve("report.csv");
        ReportExporter.exportCsv(found, csv);
        String csvText = Files.readString(csv, StandardCharsets.UTF_8);
        assertTrue(csvText.contains("photo.png") && csvText.contains("ДА ("));
    }

    /** Проверяет выброс {@link IllegalArgumentException} на всех некорректных HEX-входах. */
    @Test
    @DisplayName("T12: Отклонение некорректных HEX-строк и пустых масок")
    void testHexParserNegative() {
        String[] badInputs = {"", "   ", "GG HH", "4D 5", "?? ?? ??", "123"};
        for (String bad : badInputs) {
            assertThrows(IllegalArgumentException.class, () -> HexPatternParser.parse(bad),
                    "Ожидалось исключение для: " + bad);
        }
    }

    /** Проверяет отказ при ложном MZ-заголовке с выходящим за пределы указателем {@code e_lfanew}. */
    @Test
    @DisplayName("T13: Отклонение ложного MZ-файла с повреждённым e_lfanew")
    void testFakeMzRejectedByPeSig() {
        Signature peSig = SignatureRepository.createDefaultSignatures().get(0);
        byte[] fake = new byte[256];
        fake[0] = 0x4D; fake[1] = 0x5A;
        ByteBuffer.wrap(fake, 0x3C, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(0x7FFFFFF0);
        assertFalse(SignatureMatcher.match(fake, fake.length, peSig).isMatched());
    }

    /** Проверяет выброс контролируемых исключений при несуществующем пути и пустом списке сигнатур. */
    @Test
    @DisplayName("T14: Обработка несуществующего каталога и пустого списка сигнатур")
    void testInvalidScanArguments() {
        FileScanner scanner = new FileScanner();
        Signature peSig = SignatureRepository.createDefaultSignatures().get(0);
        assertThrows(IOException.class, () -> scanner.scan(
                new FileScanner.ScanConfig(Path.of("Z:/non_existent_dir_99999"),
                        Collections.singletonList(peSig), true, false, true, 0, 4096), null));

        assertThrows(IllegalArgumentException.class, () -> scanner.scan(
                new FileScanner.ScanConfig(Path.of("."),
                        Collections.emptyList(), false, false, true, 0, 4096), null));
    }

    /**
     * Проверяет корректный пропуск пустых (0 Б) и усечённых (3 Б) файлов без сбоев.
     *
     * @param tmpDir временный каталог JUnit
     * @throws IOException при ошибке создания тестовых файлов
     */
    @Test
    @DisplayName("T15: Устойчивость к пустым (0 Б) и усечённым (3 Б) файлам")
    void testEmptyAndTruncatedFiles(@TempDir Path tmpDir) throws IOException {
        Files.write(tmpDir.resolve("empty.bin"), new byte[0]);
        Files.write(tmpDir.resolve("short.bin"), new byte[]{0x7F, 0x45, 0x4C});
        FileScanner scanner = new FileScanner();
        FileScanner.ScanConfig cfg = new FileScanner.ScanConfig(
                tmpDir, SignatureRepository.createDefaultSignatures(), true, false, true, 0, 4096);
        ScanStatistics st = scanner.scan(cfg, null);
        assertEquals(2L, st.getFilesVisited());
        assertEquals(0L, st.getFilesMatched());
    }

    /**
     * Проверяет генерацию {@link IOException} при загрузке синтаксически повреждённого JSON-файла.
     *
     * @param tmpDir временный каталог JUnit
     * @throws IOException при ошибке записи временного файла
     */
    @Test
    @DisplayName("T16: Обработка повреждённого JSON-файла базы данных")
    void testCorruptedJsonRepository(@TempDir Path tmpDir) throws IOException {
        Path bad = tmpDir.resolve("broken.json");
        Files.writeString(bad, "{ not a valid json array !!!", StandardCharsets.UTF_8);
        SignatureRepository repo = new SignatureRepository(bad);
        assertThrows(IOException.class, repo::load);
    }

    /**
     * Проверяет немедленную остановку сканирования при вызове {@link FileScanner#cancel()}.
     *
     * @param tmpDir временный каталог JUnit
     * @throws IOException при ошибке создания тестового корпуса
     */
    @Test
    @DisplayName("T17: Корректная отмена сканирования в процессе работы")
    void testScanCancellation(@TempDir Path tmpDir) throws IOException {
        for (int i = 0; i < 60; i++) {
            Files.write(tmpDir.resolve("f_" + i + ".dat"), new byte[128]);
        }
        FileScanner scanner = new FileScanner();
        FileScanner.ScanConfig cfg = new FileScanner.ScanConfig(
                tmpDir, SignatureRepository.createDefaultSignatures(), true, false, true, 0, 4096);
        ScanStatistics st = scanner.scan(cfg, new FileScanner.ScanListener() {
            @Override
            public void onFileScanning(Path file, long visitedCount) {
                if (visitedCount >= 10) scanner.cancel();
            }
            @Override public void onMatchFound(ScanResult result) {}
            @Override public void onLogMessage(String message) {}
        });
        assertTrue(st.isCancelled());
        assertTrue(st.getFilesVisited() < 60);
    }

    /**
     * Измеряет точность и производительность сканирования на корпусе из 1 000 файлов.
     *
     * @param tmpDir временный каталог JUnit
     * @throws IOException при ошибке создания тестового корпуса
     */
    @Test
    @DisplayName("T18: Бенчмарк сканирования корпуса из 1000 файлов")
    void testPerformanceBenchmark(@TempDir Path tmpDir) throws IOException {
        Random rnd = new Random(42);
        byte[] noise = new byte[4096];
        byte[] pe = buildSyntheticPe64(false, 2);
        byte[] elf = buildSyntheticElf64();
        byte[] cls = buildSyntheticJavaClass(61);

        for (int d = 0; d < 10; d++) {
            Path sub = Files.createDirectories(tmpDir.resolve("dir_" + d));
            for (int i = 0; i < 100; i++) {
                int globalIdx = d * 100 + i;
                Path p = sub.resolve("file_" + globalIdx + ".bin");
                if (globalIdx % 25 == 0) {
                    Files.write(p, pe);
                } else if (globalIdx % 33 == 0) {
                    Files.write(p, elf);
                } else if (globalIdx % 47 == 0) {
                    Files.write(p, cls);
                } else {
                    rnd.nextBytes(noise);
                    noise[0] = 0x11;
                    Files.write(p, noise);
                }
            }
        }

        List<Signature> active = SignatureRepository.createDefaultSignatures().stream()
                .filter(Signature::isSelected)
                .collect(Collectors.toList());
        FileScanner scanner = new FileScanner();
        FileScanner.ScanConfig cfg = new FileScanner.ScanConfig(tmpDir, active, true, false, true, 0, 65536);
        ScanStatistics st = scanner.scan(cfg, null);

        System.out.printf("[BENCH] 1000 файлов (8 активных сигнатур): время = %d мс, найдено = %d, скорость = %.1f файлов/с%n",
                st.getElapsedMillis(), st.getFilesMatched(), st.getFilesPerSecond());
        assertEquals(1000L, st.getFilesVisited());
        assertEquals(90L, st.getFilesMatched());
    }

    /**
     * Проверяет, что подсистема Apache Log4j 2 создаёт и наполняет файл {@code logs/sigscanner.log}.
     *
     * @param tmpDir временный каталог JUnit
     * @throws IOException при ошибке инициализации базы сигнатур
     */
    @Test
    @DisplayName("T19: Проверка записи логов Log4j 2 в файл logs/sigscanner.log")
    void testLog4jFileLogging(@TempDir Path tmpDir) throws IOException {
        SignatureRepository repo = new SignatureRepository(tmpDir.resolve("db.json"));
        repo.load();
        Path logFile = Paths.get("logs", "sigscanner.log");
        assertTrue(Files.exists(logFile) && Files.size(logFile) > 0,
                "Log4j 2 должен создавать и наполнять файл logs/sigscanner.log");
    }
}
