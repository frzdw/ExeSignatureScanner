package ru.sut.sigscanner.engine;

import java.util.ArrayList;
import java.util.List;

/**
 * Парсер и валидатор шестнадцатеричных шаблонов сигнатур с поддержкой масок (??).
 * Также формирует текстовый 16-байтный HEX/ASCII-дамп заголовка файла.
 */
public final class HexPatternParser {

    /** Приватный конструктор для запрета создания экземпляров утилитного класса. */
    private HexPatternParser() {
    }

    /**
     * Предкомпилированное представление разобранной HEX-сигнатуры.
     */
    public static final class ParsedPattern {
        private final byte[] bytes;
        private final boolean[] mask;
        private final String normalizedHex;

        /**
         * Создаёт контейнер разобранного шаблона.
         *
         * @param bytes         массив байтов шаблона
         * @param mask          маска значимых позиций (false для wildcard ??)
         * @param normalizedHex нормализованная HEX-строка в верхнем регистре
         */
        public ParsedPattern(byte[] bytes, boolean[] mask, String normalizedHex) {
            this.bytes = bytes;
            this.mask = mask;
            this.normalizedHex = normalizedHex;
        }

        /** @return массив байтов шаблона */
        public byte[] getBytes() { return bytes; }
        /** @return булева маска проверяемых байтов */
        public boolean[] getMask() { return mask; }
        /** @return нормализованная строка шаблона */
        public String getNormalizedHex() { return normalizedHex; }
    }

    /**
     * Разбирает строковую запись сигнатуры в байтовый массив и маску.
     *
     * @param input строка формата "4D 5A", "7F 45 4C 46 ?? 01" или "CAFEBABE"
     * @return разобранный и нормализованный шаблон
     * @throws IllegalArgumentException при пустом вводе, нечётной слитной записи или недопустимом символе
     */
    public static ParsedPattern parse(String input) {
        if (input == null || input.trim().isEmpty()) {
            throw new IllegalArgumentException("HEX-сигнатура не может быть пустой.");
        }

        String cleaned = input.trim()
                .replace(",", " ")
                .replace("-", " ")
                .replace(";", " ")
                .replace("0x", "")
                .replace("0X", "");

        String[] rawTokens = cleaned.split("\\s+");
        List<String> byteTokens = tokenize(rawTokens, input);

        if (byteTokens.isEmpty()) {
            throw new IllegalArgumentException("Сигнатура должна содержать хотя бы один байт.");
        }

        return compileTokens(byteTokens);
    }

    /**
     * Разбивает очищенный массив текстовых фрагментов на список двухсимвольных байтовых токенов.
     *
     * @param rawTokens     исходные фрагменты после удаления разделителей
     * @param originalInput исходная строка пользователя для сообщений об ошибках
     * @return список байтовых токенов длиной 2 символа
     * @throws IllegalArgumentException при некорректной длине токена или нечётной слитной записи
     */
    private static List<String> tokenize(String[] rawTokens, String originalInput) {
        List<String> byteTokens = new ArrayList<>();
        if (rawTokens.length == 1 && rawTokens[0].length() > 2) {
            String compact = rawTokens[0];
            if (compact.length() % 2 != 0) {
                throw new IllegalArgumentException(
                        "Нечётное количество символов в слитной HEX-записи: \"" + originalInput + "\"");
            }
            for (int i = 0; i < compact.length(); i += 2) {
                byteTokens.add(compact.substring(i, i + 2));
            }
            return byteTokens;
        }
        for (String token : rawTokens) {
            if (token.isEmpty()) continue;
            if (token.equals("?") || token.equals("*")) {
                byteTokens.add("??");
            } else if (token.length() == 2) {
                byteTokens.add(token);
            } else if (token.length() > 2 && token.length() % 2 == 0) {
                for (int i = 0; i < token.length(); i += 2) {
                    byteTokens.add(token.substring(i, i + 2));
                }
            } else {
                throw new IllegalArgumentException(
                        "Некорректный байтовый токен \"" + token + "\". Ожидаются пары HEX-символов или ??");
            }
        }
        return byteTokens;
    }

    /**
     * Преобразует список двухсимвольных токенов в предкомпилированный байтовый массив и маску.
     *
     * @param byteTokens список двухсимвольных HEX-токенов и масок {@code ??}
     * @return объект {@link ParsedPattern} с нормализованным шаблоном
     * @throws IllegalArgumentException при недопустимых HEX-символах или шаблоне только из масок
     */
    private static ParsedPattern compileTokens(List<String> byteTokens) {
        byte[] bytes = new byte[byteTokens.size()];
        boolean[] mask = new boolean[byteTokens.size()];
        StringBuilder normalized = new StringBuilder();
        int nonWildcardCount = 0;

        for (int i = 0; i < byteTokens.size(); i++) {
            String tok = byteTokens.get(i).toUpperCase();
            if (i > 0) normalized.append(' ');
            if ("??".equals(tok) || "**".equals(tok)) {
                bytes[i] = 0;
                mask[i] = false;
                normalized.append("??");
            } else {
                if (!isHexChar(tok.charAt(0)) || !isHexChar(tok.charAt(1))) {
                    throw new IllegalArgumentException(
                            "Недопустимые HEX-символы в токене \"" + tok + "\". Допустимы 0-9, A-F или ??.");
                }
                bytes[i] = (byte) Integer.parseInt(tok, 16);
                mask[i] = true;
                normalized.append(tok);
                nonWildcardCount++;
            }
        }

        if (nonWildcardCount == 0) {
            throw new IllegalArgumentException("Сигнатура не может состоять исключительно из масок ??.");
        }
        return new ParsedPattern(bytes, mask, normalized.toString());
    }

    /**
     * Проверяет, принадлежит ли символ допустимому шестнадцатеричному алфавиту (0-9, A-F).
     *
     * @param c проверяемый символ в верхнем регистре
     * @return true, если символ является шестнадцатеричной цифрой
     */
    private static boolean isHexChar(char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
    }

    /**
     * Формирует классический 16-байтный шестнадцатеричный и ASCII дамп.
     *
     * @param data     массив исходных байтов
     * @param maxBytes максимальное число выводимых байтов
     * @return форматированная строка HEX/ASCII дампа
     */
    public static String formatHexDump(byte[] data, int maxBytes) {
        if (data == null || data.length == 0) {
            return "(файл пуст)";
        }
        int len = Math.min(data.length, maxBytes);
        StringBuilder sb = new StringBuilder(len * 4);
        for (int row = 0; row < len; row += 16) {
            sb.append(String.format("%08X  ", row));
            for (int col = 0; col < 16; col++) {
                if (col == 8) sb.append(' ');
                if (row + col < len) {
                    sb.append(String.format("%02X ", data[row + col] & 0xFF));
                } else {
                    sb.append("   ");
                }
            }
            sb.append(" |");
            for (int col = 0; col < 16 && row + col < len; col++) {
                int b = data[row + col] & 0xFF;
                sb.append((b >= 32 && b <= 126) ? (char) b : '.');
            }
            sb.append('|');
            if (row + 16 < len) sb.append('\n');
        }
        return sb.toString();
    }
}
