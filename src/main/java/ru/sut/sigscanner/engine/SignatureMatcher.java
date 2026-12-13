package ru.sut.sigscanner.engine;

import ru.sut.sigscanner.model.Signature;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Движок побайтового сопоставления буфера заголовка файла с сигнатурой.
 * Поддерживает фиксированное и плавающее смещения, маски неопределённых байтов (??)
 * и двухэтапную проверку заголовков Windows PE через поле e_lfanew по смещению 0x3C.
 */
public final class SignatureMatcher {

    /**
     * Результат сопоставления файла с одной сигнатурой.
     */
    public static final class MatchInfo {
        private final boolean matched;
        private final long matchOffset;
        private final int matchedLength;

        /**
         * Создаёт объект результата сопоставления сигнатуры.
         *
         * @param matched       признак совпадения
         * @param matchOffset   смещение найденного совпадения в байтах
         * @param matchedLength длина совпавшего шаблона в байтах
         */
        private MatchInfo(boolean matched, long matchOffset, int matchedLength) {
            this.matched = matched;
            this.matchOffset = matchOffset;
            this.matchedLength = matchedLength;
        }

        /** @return пустой результат без совпадения */
        public static MatchInfo noMatch() {
            return new MatchInfo(false, -1, 0);
        }

        /**
         * Создаёт успешный результат сопоставления.
         *
         * @param offset смещение совпадения в байтах
         * @param length длина шаблона в байтах
         * @return объект MatchInfo со статусом matched = true
         */
        public static MatchInfo matched(long offset, int length) {
            return new MatchInfo(true, offset, length);
        }

        /** @return true, если сигнатура совпала */
        public boolean isMatched() { return matched; }
        /** @return смещение совпадения */
        public long getMatchOffset() { return matchOffset; }
        /** @return длина совпавшей последовательности */
        public int getMatchedLength() { return matchedLength; }
    }

    /** Приватный конструктор для запрета создания экземпляров утилитного класса. */
    private SignatureMatcher() {
    }

    /**
     * Проверяет считанный буфер заголовка файла на соответствие сигнатуре.
     *
     * @param buffer      буфер прочитанных байтов файла
     * @param validLength число реально считанных байтов в буфере
     * @param signature   проверяемая сигнатура
     * @return результат проверки MatchInfo
     */
    public static MatchInfo match(byte[] buffer, int validLength, Signature signature) {
        if (buffer == null || signature == null || validLength <= 0) {
            return MatchInfo.noMatch();
        }
        byte[] pat = signature.getPatternBytes();
        boolean[] mask = signature.getPatternMask();
        if (pat == null || pat.length == 0 || validLength < pat.length) {
            return MatchInfo.noMatch();
        }

        int foundAt = findPrimaryOffset(buffer, validLength, pat, mask, signature.getOffset());
        if (foundAt < 0) {
            return MatchInfo.noMatch();
        }

        if (signature.hasSecondaryCheck() && !matchesSecondary(buffer, validLength, signature)) {
            return MatchInfo.noMatch();
        }

        return MatchInfo.matched(foundAt, pat.length);
    }

    /**
     * Ищет позицию первичной сигнатуры по фиксированному смещению или в окне заголовка.
     *
     * @param buffer      буфер байтов заголовка файла
     * @param validLength количество валидных байтов в буфере
     * @param pat         массив байтов первичного шаблона
     * @param mask        маска значимых позиций шаблона
     * @param offset      фиксированное смещение или {@code -1} для плавающего поиска
     * @return смещение первого совпадения или {@code -1}, если совпадений нет
     */
    private static int findPrimaryOffset(byte[] buffer, int validLength, byte[] pat, boolean[] mask, int offset) {
        if (offset >= 0) {
            if (offset + pat.length <= validLength && matchesAt(buffer, offset, pat, mask)) {
                return offset;
            }
            return -1;
        }
        int maxStart = validLength - pat.length;
        for (int pos = 0; pos <= maxStart; pos++) {
            if (matchesAt(buffer, pos, pat, mask)) {
                return pos;
            }
        }
        return -1;
    }

    /**
     * Выполняет вторичную верификацию заголовка (по указателю {@code e_lfanew} или фиксированному смещению).
     *
     * @param buffer      буфер байтов заголовка файла
     * @param validLength количество валидных байтов в буфере
     * @param signature   сигнатура с параметрами вторичной проверки
     * @return true, если вторичная сигнатура подтверждена
     */
    private static boolean matchesSecondary(byte[] buffer, int validLength, Signature signature) {
        String mode = signature.getSecondaryMode();
        byte[] secPat = signature.getSecondaryBytes();
        boolean[] secMask = signature.getSecondaryMask();

        if ("PE_LFANEW".equalsIgnoreCase(mode)) {
            if (validLength < 0x40) return false;
            int peOffset = ByteBuffer.wrap(buffer, 0x3C, 4)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .getInt();
            if (peOffset < 0x40 || peOffset + secPat.length > validLength) return false;
            return matchesAt(buffer, peOffset, secPat, secMask);
        }
        if ("FIXED".equalsIgnoreCase(mode)) {
            int secOff = signature.getSecondaryOffset();
            if (secOff < 0 || secOff + secPat.length > validLength) return false;
            return matchesAt(buffer, secOff, secPat, secMask);
        }
        return true;
    }

    /**
     * Побайтово сравнивает участок буфера с шаблоном начиная с указанного смещения с учётом маски.
     *
     * @param data    исходный байтовый буфер
     * @param offset  начальное смещение в буфере
     * @param pattern массив эталонных байтов
     * @param mask    булева маска проверяемых позиций
     * @return true, если все значимые байты совпали
     */
    private static boolean matchesAt(byte[] data, int offset, byte[] pattern, boolean[] mask) {
        for (int i = 0; i < pattern.length; i++) {
            if (mask[i] && data[offset + i] != pattern[i]) {
                return false;
            }
        }
        return true;
    }
}
