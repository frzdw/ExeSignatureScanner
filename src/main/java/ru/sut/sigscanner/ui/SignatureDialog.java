package ru.sut.sigscanner.ui;

import ru.sut.sigscanner.engine.HexPatternParser;
import ru.sut.sigscanner.model.Signature;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Модальный диалог добавления и редактирования файловой сигнатуры в базе данных.
 * Выполняет интерактивную валидацию HEX-шаблона при вводе.
 */
public class SignatureDialog extends JDialog {

    private static final String[] CATEGORIES = {
            "Windows PE", "Linux ELF", "macOS Mach-O", "JVM / Байт-код",
            "Байт-код / Web", "Сценарии", "Упаковщики", "Пользовательские"
    };

    private static final String[] SECONDARY_MODES = {
            "NONE — без вторичной проверки",
            "PE_LFANEW — проверка PE по указателю 0x3C",
            "FIXED — фиксированное смещение"
    };

    private final JTextField nameField = new JTextField(28);
    private final JComboBox<String> categoryBox = new JComboBox<>(CATEGORIES);
    private final JTextField hexField = new JTextField(28);
    private final JLabel hexValidationLabel = new JLabel(" ");
    private final JCheckBox floatingOffsetBox = new JCheckBox("Плавающее смещение (поиск в заголовке)");
    private final JSpinner offsetSpinner = new JSpinner(new SpinnerNumberModel(0, 0, 1048576, 1));
    private final JComboBox<String> secondaryModeBox = new JComboBox<>(SECONDARY_MODES);
    private final JTextField secondaryHexField = new JTextField(20);
    private final JSpinner secondaryOffsetSpinner = new JSpinner(new SpinnerNumberModel(0, 0, 1048576, 1));
    private final JTextField extensionsField = new JTextField(28);
    private final JTextArea descriptionArea = new JTextArea(4, 28);

    private final Signature editing;
    private Signature resultSignature;

    /**
     * Создаёт диалог добавления новой или редактирования существующей сигнатуры.
     *
     * @param owner   родительское окно
     * @param editing редактируемая сигнатура или null при создании новой записи
     */
    public SignatureDialog(JFrame owner, Signature editing) {
        super(owner, editing == null ? "Добавить сигнатуру в базу" : "Редактировать сигнатуру", true);
        this.editing = editing;
        initUi();
        if (editing != null) {
            populateFields(editing);
        } else {
            categoryBox.setSelectedItem("Пользовательские");
            updateSecondaryControls();
        }
        validateHexLive();
        pack();
        setMinimumSize(new Dimension(560, 480));
        setLocationRelativeTo(owner);
    }

    /** Инициализирует и размещает все элементы формы диалога. */
    private void initUi() {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBorder(BorderFactory.createEmptyBorder(14, 16, 12, 16));

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 4, 5, 6);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;

        int row = 0;
        addRow(form, gbc, row++, "Название*:", nameField);
        categoryBox.setEditable(true);
        addRow(form, gbc, row++, "Категория:", categoryBox);

        hexField.setFont(new Font(Font.MONOSPACED, Font.BOLD, 13));
        hexField.setToolTipText("Например: 4D 5A или 7F 45 4C 46 ?? 01");
        addRow(form, gbc, row++, "HEX-сигнатура*:", hexField);

        gbc.gridx = 1;
        gbc.gridy = row++;
        gbc.weightx = 1.0;
        hexValidationLabel.setFont(hexValidationLabel.getFont().deriveFont(11f));
        form.add(hexValidationLabel, gbc);

        JPanel offsetPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        offsetPanel.add(offsetSpinner);
        offsetPanel.add(new JLabel("байт"));
        offsetPanel.add(floatingOffsetBox);
        addRow(form, gbc, row++, "Смещение:", offsetPanel);

        addRow(form, gbc, row++, "Вторичная проверка:", secondaryModeBox);

        secondaryHexField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        JPanel secPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        secPanel.add(secondaryHexField);
        secPanel.add(new JLabel("Смещ.:"));
        secPanel.add(secondaryOffsetSpinner);
        addRow(form, gbc, row++, "Вторичный HEX:", secPanel);

        extensionsField.setToolTipText("Через запятую, без точки. Например: exe, dll, sys");
        addRow(form, gbc, row++, "Типовые расширения:", extensionsField);

        descriptionArea.setLineWrap(true);
        descriptionArea.setWrapStyleWord(true);
        JScrollPane descScroll = new JScrollPane(descriptionArea);
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.weightx = 0.0;
        gbc.anchor = GridBagConstraints.NORTHWEST;
        form.add(new JLabel("Описание:"), gbc);
        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.weighty = 1.0;
        gbc.fill = GridBagConstraints.BOTH;
        form.add(descScroll, gbc);

        root.add(form, BorderLayout.CENTER);
        root.add(buildButtonsPanel(), BorderLayout.SOUTH);
        setContentPane(root);
        bindListeners();
    }

    /**
     * Создаёт нижнюю панель диалога с кнопками «Отмена» и «Сохранить».
     *
     * @return панель управляющих кнопок
     */
    private JPanel buildButtonsPanel() {
        JPanel buttons = new JPanel();
        buttons.setLayout(new BoxLayout(buttons, BoxLayout.X_AXIS));
        JButton cancelBtn = new JButton("Отмена");
        JButton saveBtn = new JButton("Сохранить");
        saveBtn.setFont(saveBtn.getFont().deriveFont(Font.BOLD));
        cancelBtn.addActionListener(e -> {
            resultSignature = null;
            dispose();
        });
        saveBtn.addActionListener(e -> onSave());
        getRootPane().setDefaultButton(saveBtn);

        buttons.add(Box.createHorizontalGlue());
        buttons.add(cancelBtn);
        buttons.add(Box.createHorizontalStrut(8));
        buttons.add(saveBtn);
        return buttons;
    }

    /** Назначает обработчики событий изменения полей, переключателей и живой валидации HEX. */
    private void bindListeners() {
        floatingOffsetBox.addActionListener(e -> offsetSpinner.setEnabled(!floatingOffsetBox.isSelected()));
        secondaryModeBox.addActionListener(e -> updateSecondaryControls());
        hexField.getDocument().addDocumentListener(new DocumentListener() {
            /**
             * Перепроверяет HEX-шаблон при вставке текста.
             *
             * @param e событие изменения документа
             */
            @Override public void insertUpdate(DocumentEvent e) { validateHexLive(); }

            /**
             * Перепроверяет HEX-шаблон при удалении текста.
             *
             * @param e событие изменения документа
             */
            @Override public void removeUpdate(DocumentEvent e) { validateHexLive(); }

            /**
             * Перепроверяет HEX-шаблон при изменении атрибутов документа.
             *
             * @param e событие изменения документа
             */
            @Override public void changedUpdate(DocumentEvent e) { validateHexLive(); }
        });
    }

    /**
     * Добавляет пару «подпись — компонент ввода» в очередную строку сеточной компоновки.
     *
     * @param panel целевая панель формы
     * @param gbc   ограничения компоновки {@link GridBagConstraints}
     * @param row   номер добавляемой строки
     * @param label текст подписи поля
     * @param comp  компонент ввода значения
     */
    private void addRow(JPanel panel, GridBagConstraints gbc, int row, String label, Component comp) {
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.weightx = 0.0;
        gbc.weighty = 0.0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(new JLabel(label), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(comp, gbc);
    }

    /**
     * Заполняет поля формы текущими параметрами редактируемой сигнатуры.
     *
     * @param s редактируемая сигнатура
     */
    private void populateFields(Signature s) {
        nameField.setText(s.getName());
        categoryBox.setSelectedItem(s.getCategory());
        hexField.setText(s.getHexPattern());
        if (s.getOffset() < 0) {
            floatingOffsetBox.setSelected(true);
            offsetSpinner.setEnabled(false);
        } else {
            floatingOffsetBox.setSelected(false);
            offsetSpinner.setValue(s.getOffset());
        }
        String mode = s.getSecondaryMode();
        secondaryModeBox.setSelectedIndex("PE_LFANEW".equalsIgnoreCase(mode) ? 1 : ("FIXED".equalsIgnoreCase(mode) ? 2 : 0));
        secondaryHexField.setText(s.getSecondaryHex());
        secondaryOffsetSpinner.setValue(Math.max(0, s.getSecondaryOffset()));
        extensionsField.setText(s.getExtensionsAsString());
        descriptionArea.setText(s.getDescription());
        updateSecondaryControls();
    }

    /** Включает или отключает поля вторичной проверки в зависимости от выбранного режима. */
    private void updateSecondaryControls() {
        int idx = secondaryModeBox.getSelectedIndex();
        secondaryHexField.setEnabled(idx > 0);
        secondaryOffsetSpinner.setEnabled(idx == 2);
    }

    /** В реальном времени проверяет введённый HEX-шаблон и обновляет диагностическую подпись. */
    private void validateHexLive() {
        String txt = hexField.getText();
        if (txt.isBlank()) {
            hexValidationLabel.setForeground(new Color(120, 120, 120));
            hexValidationLabel.setText("Формат: пары байтов 00–FF и маски ??, например: 7F 45 4C 46 ?? 01");
            return;
        }
        try {
            HexPatternParser.ParsedPattern p = HexPatternParser.parse(txt);
            hexValidationLabel.setForeground(new Color(20, 125, 45));
            hexValidationLabel.setText("Корректно (" + p.getBytes().length + " байт): " + p.getNormalizedHex());
        } catch (IllegalArgumentException ex) {
            hexValidationLabel.setForeground(new Color(185, 30, 30));
            hexValidationLabel.setText("Ошибка: " + ex.getMessage());
        }
    }

    /** Выполняет полную валидацию полей формы, формирует объект {@link Signature} и закрывает диалог. */
    private void onSave() {
        String name = nameField.getText().trim();
        if (name.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Укажите название сигнатуры.", "Ошибка ввода", JOptionPane.WARNING_MESSAGE);
            nameField.requestFocusInWindow();
            return;
        }
        String hex = hexField.getText().trim();
        try {
            HexPatternParser.parse(hex);
        } catch (IllegalArgumentException ex) {
            JOptionPane.showMessageDialog(this, "Некорректная HEX-сигнатура:\n" + ex.getMessage(),
                    "Ошибка ввода", JOptionPane.ERROR_MESSAGE);
            hexField.requestFocusInWindow();
            return;
        }

        int secIdx = secondaryModeBox.getSelectedIndex();
        String secMode = secIdx == 1 ? "PE_LFANEW" : (secIdx == 2 ? "FIXED" : "NONE");
        String secHex = secIdx > 0 ? secondaryHexField.getText().trim() : "";
        if (secIdx > 0) {
            try {
                HexPatternParser.parse(secHex);
            } catch (IllegalArgumentException ex) {
                JOptionPane.showMessageDialog(this, "Некорректный вторичный HEX-шаблон:\n" + ex.getMessage(),
                        "Ошибка ввода", JOptionPane.ERROR_MESSAGE);
                return;
            }
        }

        int offset = floatingOffsetBox.isSelected() ? -1 : ((Number) offsetSpinner.getValue()).intValue();
        int secOffset = secIdx == 2 ? ((Number) secondaryOffsetSpinner.getValue()).intValue() : 0;
        List<String> exts = Arrays.stream(extensionsField.getText().split("[,;\\s]+"))
                .map(p -> p.trim().replaceFirst("^\\.", "").toLowerCase())
                .filter(p -> !p.isEmpty())
                .collect(Collectors.toList());

        String category = categoryBox.getSelectedItem() != null
                ? categoryBox.getSelectedItem().toString().trim()
                : "Пользовательские";
        if (category.isEmpty()) category = "Пользовательские";

        String id = editing != null ? editing.getId() : "custom-" + UUID.randomUUID().toString().substring(0, 8);
        this.resultSignature = new Signature(
                id, name, category, hex, offset, secHex, secMode, secOffset,
                exts, descriptionArea.getText().trim(), editing != null && editing.isBuiltIn(),
                editing == null || editing.isSelected());
        dispose();
    }

    /**
     * Заполняет поля формы программно (используется для демонстрации и проверки валидации).
     *
     * @param name        название сигнатуры
     * @param category    категория
     * @param hex         строка HEX-шаблона (в том числе ошибочная)
     * @param extensions  строка расширений через запятую
     * @param description текстовое описание
     */
    public void fillFormValues(String name, String category, String hex, String extensions, String description) {
        nameField.setText(name);
        categoryBox.setSelectedItem(category);
        hexField.setText(hex);
        extensionsField.setText(extensions);
        descriptionArea.setText(description);
        validateHexLive();
    }

    /** @return созданная или отредактированная сигнатура, либо null при отмене */
    public Signature getResultSignature() {
        return resultSignature;
    }
}
