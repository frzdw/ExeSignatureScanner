package ru.sut.sigscanner.ui;

import ru.sut.sigscanner.model.Signature;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/**
 * Табличная модель базы данных сигнатур с колонкой флажков выбора.
 */
public class SignatureTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {"Выбор", "Название сигнатуры", "Категория", "HEX-шаблон", "Смещение"};
    private List<Signature> signatures = new ArrayList<>();
    private Runnable onSelectionChanged;

    /** Создаёт пустую табличную модель базы сигнатур. */
    public SignatureTableModel() {
    }

    /**
     * Обновляет отображаемый список сигнатур.
     *
     * @param signatures новый список сигнатур
     */
    public void setSignatures(List<Signature> signatures) {
        this.signatures = new ArrayList<>(signatures);
        fireTableDataChanged();
    }

    /**
     * Задаёт обработчик изменения состояния флажков выбора.
     *
     * @param onSelectionChanged обратный вызов при переключении флажка
     */
    public void setOnSelectionChanged(Runnable onSelectionChanged) {
        this.onSelectionChanged = onSelectionChanged;
    }

    /**
     * Возвращает сигнатуру по индексу строки модели.
     *
     * @param rowIndex индекс строки
     * @return объект Signature
     */
    public Signature getSignatureAt(int rowIndex) {
        return signatures.get(rowIndex);
    }

    /**
     * Подсчитывает количество отмеченных сигнатур с использованием Stream API.
     *
     * @return число выбранных сигнатур
     */
    public int getSelectedCount() {
        return (int) signatures.stream().filter(Signature::isSelected).count();
    }

    /**
     * Массово включает или снимает выбор со всех сигнатур.
     *
     * @param selected новое состояние флажка
     */
    public void selectAll(boolean selected) {
        signatures.forEach(s -> s.setSelected(selected));
        fireTableDataChanged();
        if (onSelectionChanged != null) onSelectionChanged.run();
    }

    /**
     * Возвращает количество строк (сигнатур) в модели таблицы.
     *
     * @return число сигнатур
     */
    @Override
    public int getRowCount() { return signatures.size(); }

    /**
     * Возвращает количество столбцов таблицы сигнатур.
     *
     * @return число столбцов
     */
    @Override
    public int getColumnCount() { return COLUMNS.length; }

    /**
     * Возвращает заголовок столбца по индексу.
     *
     * @param column индекс столбца
     * @return название столбца
     */
    @Override
    public String getColumnName(int column) { return COLUMNS[column]; }

    /**
     * Возвращает тип значений столбца (флажок {@link Boolean} для первого столбца).
     *
     * @param columnIndex индекс столбца
     * @return класс значений столбца
     */
    @Override
    public Class<?> getColumnClass(int columnIndex) {
        return columnIndex == 0 ? Boolean.class : String.class;
    }

    /**
     * Определяет, доступна ли ячейка для интерактивного редактирования (только флажок выбора).
     *
     * @param rowIndex    индекс строки
     * @param columnIndex индекс столбца
     * @return true только для нулевого столбца
     */
    @Override
    public boolean isCellEditable(int rowIndex, int columnIndex) { return columnIndex == 0; }

    /**
     * Возвращает значение ячейки таблицы сигнатур по индексам строки и столбца.
     *
     * @param rowIndex    индекс строки
     * @param columnIndex индекс столбца
     * @return отображаемое значение ячейки
     */
    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        Signature s = signatures.get(rowIndex);
        switch (columnIndex) {
            case 0: return s.isSelected();
            case 1: return s.getName();
            case 2: return s.getCategory();
            case 3: return s.getHexPattern();
            case 4: return s.getOffset() < 0 ? "Окно" : String.format("0x%X", s.getOffset());
            default: return "";
        }
    }

    /**
     * Обновляет состояние флажка выбора сигнатуры и уведомляет слушателя изменений.
     *
     * @param aValue      новое логическое значение
     * @param rowIndex    индекс строки
     * @param columnIndex индекс столбца
     */
    @Override
    public void setValueAt(Object aValue, int rowIndex, int columnIndex) {
        if (columnIndex == 0 && aValue instanceof Boolean) {
            signatures.get(rowIndex).setSelected((Boolean) aValue);
            fireTableCellUpdated(rowIndex, columnIndex);
            if (onSelectionChanged != null) onSelectionChanged.run();
        }
    }
}
