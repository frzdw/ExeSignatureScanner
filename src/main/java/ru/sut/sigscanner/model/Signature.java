package ru.sut.sigscanner.model;

import ru.sut.sigscanner.engine.HexPatternParser;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Сущность файловой сигнатуры из базы данных приложения.
 * Хранит нормализованную HEX-запись, смещение, параметры вторичной проверки
 * и предкомпилированные массивы байтов и масок для быстрого сопоставления.
 */
public class Signature {

    private String id;
    private String name;
    private String category;
    private String hexPattern;
    private int offset;
    private String secondaryHex;
    private String secondaryMode;
    private int secondaryOffset;
    private List<String> typicalExtensions;
    private String description;
    private boolean builtIn;
    private boolean selected;

    private byte[] patternBytes;
    private boolean[] patternMask;
    private byte[] secondaryBytes;
    private boolean[] secondaryMask;

    /**
     * Создаёт объект файловой сигнатуры и предкомпилирует байтовые шаблоны.
     *
     * @param id                уникальный идентификатор записи
     * @param name              отображаемое название сигнатуры
     * @param category          категория формата
     * @param hexPattern        первичный HEX-шаблон (поддерживаются маски ??)
     * @param offset            смещение от начала файла или -1 для плавающего поиска
     * @param secondaryHex      вторичный HEX-шаблон (может быть пустым)
     * @param secondaryMode     режим вторичной проверки: NONE, PE_LFANEW или FIXED
     * @param secondaryOffset   смещение вторичной сигнатуры при режиме FIXED
     * @param typicalExtensions перечень типовых расширений файла без точки
     * @param description       текстовое описание формата
     * @param builtIn           признак встроенной сигнатуры
     * @param selected          флаг участия сигнатуры в поиске
     */
    public Signature(String id,
                     String name,
                     String category,
                     String hexPattern,
                     int offset,
                     String secondaryHex,
                     String secondaryMode,
                     int secondaryOffset,
                     List<String> typicalExtensions,
                     String description,
                     boolean builtIn,
                     boolean selected) {
        this.id = Objects.requireNonNull(id, "id не может быть null");
        this.name = Objects.requireNonNull(name, "name не может быть null");
        this.category = category != null ? category : "Пользовательские";
        this.offset = offset;
        this.secondaryMode = (secondaryMode != null && !secondaryMode.isBlank()) ? secondaryMode : "NONE";
        this.secondaryOffset = secondaryOffset;
        this.typicalExtensions = typicalExtensions != null
                ? new ArrayList<>(typicalExtensions)
                : new ArrayList<>();
        this.description = description != null ? description : "";
        this.builtIn = builtIn;
        this.selected = selected;
        setHexPattern(hexPattern);
        setSecondaryHex(secondaryHex);
    }

    /**
     * Задаёт и предкомпилирует первичный HEX-шаблон сигнатуры.
     *
     * @param hexPattern шестнадцатеричная строка шаблона
     */
    public void setHexPattern(String hexPattern) {
        HexPatternParser.ParsedPattern parsed = HexPatternParser.parse(hexPattern);
        this.hexPattern = parsed.getNormalizedHex();
        this.patternBytes = parsed.getBytes();
        this.patternMask = parsed.getMask();
    }

    /**
     * Задаёт и предкомпилирует вторичный HEX-шаблон.
     *
     * @param secondaryHex вторичная шестнадцатеричная строка или пустая строка
     */
    public void setSecondaryHex(String secondaryHex) {
        if (secondaryHex == null || secondaryHex.isBlank()) {
            this.secondaryHex = "";
            this.secondaryBytes = new byte[0];
            this.secondaryMask = new boolean[0];
        } else {
            HexPatternParser.ParsedPattern parsed = HexPatternParser.parse(secondaryHex);
            this.secondaryHex = parsed.getNormalizedHex();
            this.secondaryBytes = parsed.getBytes();
            this.secondaryMask = parsed.getMask();
        }
    }

    /** @return идентификатор сигнатуры */
    public String getId() { return id; }
    /** @param id новый идентификатор сигнатуры */
    public void setId(String id) { this.id = id; }

    /** @return название сигнатуры */
    public String getName() { return name; }
    /** @param name новое название сигнатуры */
    public void setName(String name) { this.name = name; }

    /** @return категория формата */
    public String getCategory() { return category; }
    /** @param category новая категория формата */
    public void setCategory(String category) { this.category = category; }

    /** @return нормализованный первичный HEX-шаблон */
    public String getHexPattern() { return hexPattern; }

    /** @return смещение проверки (-1 для плавающего окна) */
    public int getOffset() { return offset; }
    /** @param offset новое смещение проверки */
    public void setOffset(int offset) { this.offset = offset; }

    /** @return нормализованный вторичный HEX-шаблон */
    public String getSecondaryHex() { return secondaryHex; }

    /** @return режим вторичной проверки */
    public String getSecondaryMode() { return secondaryMode; }
    /** @param secondaryMode новый режим вторичной проверки */
    public void setSecondaryMode(String secondaryMode) {
        this.secondaryMode = (secondaryMode != null && !secondaryMode.isBlank()) ? secondaryMode : "NONE";
    }

    /** @return фиксированное смещение вторичной проверки */
    public int getSecondaryOffset() { return secondaryOffset; }
    /** @param secondaryOffset новое смещение вторичной проверки */
    public void setSecondaryOffset(int secondaryOffset) { this.secondaryOffset = secondaryOffset; }

    /** @return неизменяемый список типовых расширений */
    public List<String> getTypicalExtensions() {
        return Collections.unmodifiableList(typicalExtensions);
    }

    /** @param typicalExtensions новый список типовых расширений */
    public void setTypicalExtensions(List<String> typicalExtensions) {
        this.typicalExtensions = typicalExtensions != null
                ? new ArrayList<>(typicalExtensions)
                : new ArrayList<>();
    }

    /** @return строка расширений через запятую */
    public String getExtensionsAsString() {
        return String.join(", ", typicalExtensions);
    }

    /** @return текстовое описание сигнатуры */
    public String getDescription() { return description; }
    /** @param description новое описание сигнатуры */
    public void setDescription(String description) {
        this.description = description != null ? description : "";
    }

    /** @return true, если сигнатура относится к встроенному набору */
    public boolean isBuiltIn() { return builtIn; }
    /** @param builtIn признак встроенной записи */
    public void setBuiltIn(boolean builtIn) { this.builtIn = builtIn; }

    /** @return true, если сигнатура отмечена для сканирования */
    public boolean isSelected() { return selected; }
    /** @param selected флаг активности сигнатуры */
    public void setSelected(boolean selected) { this.selected = selected; }

    /** @return массив байтов первичного шаблона */
    public byte[] getPatternBytes() { return patternBytes; }
    /** @return массив булевой маски первичного шаблона */
    public boolean[] getPatternMask() { return patternMask; }
    /** @return массив байтов вторичного шаблона */
    public byte[] getSecondaryBytes() { return secondaryBytes; }
    /** @return массив булевой маски вторичного шаблона */
    public boolean[] getSecondaryMask() { return secondaryMask; }

    /**
     * Проверяет, активна ли вторичная верификация для данной сигнатуры.
     *
     * @return true при наличии непустого вторичного шаблона и режима, отличного от NONE
     */
    public boolean hasSecondaryCheck() {
        return secondaryBytes != null && secondaryBytes.length > 0 && !"NONE".equalsIgnoreCase(secondaryMode);
    }

    /**
     * Вычисляет минимальный объём заголовка файла (в байтах), необходимый для проверки.
     *
     * @return минимальное число байтов буфера чтения
     */
    public int getRequiredHeaderBytes() {
        int base = (offset >= 0 ? offset : 0) + patternBytes.length;
        if ("PE_LFANEW".equalsIgnoreCase(secondaryMode)) {
            return Math.max(base, 4096);
        }
        if ("FIXED".equalsIgnoreCase(secondaryMode) && secondaryBytes.length > 0) {
            return Math.max(base, secondaryOffset + secondaryBytes.length);
        }
        return base;
    }

    /**
     * Сравнивает сигнатуры по уникальному идентификатору {@code id}.
     *
     * @param o сравниваемый объект
     * @return true, если объекты имеют одинаковый идентификатор
     */
    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Signature)) return false;
        Signature that = (Signature) o;
        return Objects.equals(id, that.id);
    }

    /**
     * Вычисляет хеш-код сигнатуры на основе идентификатора {@code id}.
     *
     * @return хеш-код объекта
     */
    @Override
    public int hashCode() {
        return Objects.hash(id);
    }

    /**
     * Возвращает краткое текстовое представление сигнатуры с её HEX-шаблоном.
     *
     * @return строка вида «Название [HEX]»
     */
    @Override
    public String toString() {
        return name + " [" + hexPattern + "]";
    }
}
