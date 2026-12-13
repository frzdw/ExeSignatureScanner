package ru.sut.sigscanner.ui;

import ru.sut.sigscanner.model.FileMetadata;
import ru.sut.sigscanner.model.ScanResult;

import javax.swing.table.AbstractTableModel;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Табличная модель обнаруженных исполняемых файлов для отображения в главном окне.
 */
public class ScanResultTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {
            "№", "Имя файла", "Сигнатура", "Категория", "Размер", "Изменён", "Энтропия", "Статус", "Полный путь"
    };

    private static final DateTimeFormatter DATE_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private final List<ScanResult> results = new ArrayList<>();

    /** Создаёт пустую табличную модель результатов сканирования. */
    public ScanResultTableModel() {
    }

    /** Очищает таблицу результатов. */
    public void clear() {
        results.clear();
        fireTableDataChanged();
    }

    /**
     * Добавляет одиночный результат сканирования в конец таблицы.
     *
     * @param result запись о найденном файле
     */
    public void addResult(ScanResult result) {
        int idx = results.size();
        results.add(result);
        fireTableRowsInserted(idx, idx);
    }

    /**
     * Добавляет пакет результатов сканирования за одно уведомление модели.
     *
     * @param batch список найденных файлов
     */
    public void addResults(List<ScanResult> batch) {
        if (batch == null || batch.isEmpty()) return;
        int first = results.size();
        results.addAll(batch);
        fireTableRowsInserted(first, results.size() - 1);
    }

    /**
     * Возвращает запись о находке по индексу строки модели.
     *
     * @param rowIndex индекс строки
     * @return объект ScanResult
     */
    public ScanResult getResultAt(int rowIndex) {
        return results.get(rowIndex);
    }

    /** @return копия списка всех отображаемых результатов */
    public List<ScanResult> getAllResults() {
        return new ArrayList<>(results);
    }

    /**
     * Возвращает число строк в таблице результатов.
     *
     * @return количество обнаруженных файлов
     */
    @Override
    public int getRowCount() { return results.size(); }

    /**
     * Возвращает количество столбцов таблицы результатов.
     *
     * @return число столбцов
     */
    @Override
    public int getColumnCount() { return COLUMNS.length; }

    /**
     * Возвращает заголовок столбца по его индексу.
     *
     * @param column индекс столбца
     * @return название столбца
     */
    @Override
    public String getColumnName(int column) { return COLUMNS[column]; }

    /**
     * Возвращает тип данных столбца для корректной сортировки таблицы.
     *
     * @param columnIndex индекс столбца
     * @return класс значений столбца
     */
    @Override
    public Class<?> getColumnClass(int columnIndex) {
        if (columnIndex == 0) return Integer.class;
        if (columnIndex == 6) return Double.class;
        return String.class;
    }

    /**
     * Возвращает значение ячейки таблицы результатов по индексам строки и столбца.
     *
     * @param rowIndex    индекс строки
     * @param columnIndex индекс столбца
     * @return отображаемое значение ячейки
     */
    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        ScanResult r = results.get(rowIndex);
        FileMetadata m = r.getMetadata();
        switch (columnIndex) {
            case 0: return rowIndex + 1;
            case 1: return m.getFileName();
            case 2: return r.getMatchedSignature().getName();
            case 3: return r.getMatchedSignature().getCategory();
            case 4: return m.getFormattedSize();
            case 5: return DATE_FMT.format(m.getModifiedTime());
            case 6: return Math.round(m.getShannonEntropy() * 100.0) / 100.0;
            case 7: return r.getWarningText();
            case 8: return m.getFilePath().toString();
            default: return "";
        }
    }

    /**
     * Форматирует значение энтропии с двумя знаками после точки.
     *
     * @param val значение энтропии
     * @return форматированная строка
     */
    public static String formatEntropy(double val) {
        return String.format(Locale.US, "%.2f", val);
    }
}
