package ru.sut.sigscanner.ui;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.sigscanner.engine.FileScanner;
import ru.sut.sigscanner.engine.HexPatternParser;
import ru.sut.sigscanner.engine.ReportExporter;
import ru.sut.sigscanner.model.FileMetadata;
import ru.sut.sigscanner.model.ScanResult;
import ru.sut.sigscanner.model.ScanStatistics;
import ru.sut.sigscanner.model.Signature;
import ru.sut.sigscanner.storage.SignatureRepository;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JMenu;
import javax.swing.JMenuBar;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JToolBar;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.border.TitledBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Главное окно приложения ExeSigScanner на базе Java Swing.
 * Объединяет панель параметров поиска, управление базой сигнатур,
 * таблицу обнаруженных исполняемых файлов, вкладки метаданных, HEX-дампа и журнала.
 */
public class MainFrame extends JFrame {

    private static final Logger LOG = LogManager.getLogger(MainFrame.class);
    private static final DateTimeFormatter TS_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private static final Color ACCENT_BLUE = new Color(25, 84, 152);
    private static final Color ACCENT_RED = new Color(180, 42, 42);
    private static final Color WARN_BG = new Color(255, 240, 238);
    private static final Color OK_GREEN = new Color(25, 118, 52);

    private final SignatureRepository repository;

    private final JTextField pathField = new JTextField();
    private final JButton browseBtn = new JButton("Обзор...");
    private final JButton scanBtn = new JButton("Начать поиск");
    private final JButton stopBtn = new JButton("Остановить");
    private final JCheckBox recursiveBox = new JCheckBox("Рекурсивный обход", true);
    private final JCheckBox hiddenBox = new JCheckBox("Включая скрытые", true);
    private final JCheckBox symlinksBox = new JCheckBox("Переходить по симлинкам", false);
    private final JSpinner maxSizeMbSpinner = new JSpinner(new SpinnerNumberModel(256, 0, 10240, 16));

    private final SignatureTableModel signatureTableModel = new SignatureTableModel();
    private final JTable signatureTable = new JTable(signatureTableModel);
    private final TableRowSorter<SignatureTableModel> signatureSorter = new TableRowSorter<>(signatureTableModel);
    private final JTextField sigFilterField = new JTextField();
    private final JLabel sigCountLabel = new JLabel("Сигнатур: 0");
    private final JTextArea sigDescArea = new JTextArea(3, 20);

    private final ScanResultTableModel resultTableModel = new ScanResultTableModel();
    private final JTable resultTable = new JTable(resultTableModel);
    private final TableRowSorter<ScanResultTableModel> resultSorter = new TableRowSorter<>(resultTableModel);
    private final JTextField resultFilterField = new JTextField();
    private final JLabel resultCountLabel = new JLabel("Найдено: 0");
    private final JButton exportCsvBtn = new JButton("Экспорт CSV");

    private final JTabbedPane detailTabs = new JTabbedPane();
    private final DefaultTableModel metadataTableModel = new DefaultTableModel(new String[]{"Параметр", "Значение"}, 0) {
        /**
         * Запрещает интерактивное редактирование ячеек таблицы метаданных.
         *
         * @param row индекс строки
         * @param col индекс столбца
         * @return всегда {@code false}
         */
        @Override public boolean isCellEditable(int row, int col) { return false; }
    };
    private final JTable metadataTable = new JTable(metadataTableModel);
    private final JTextArea hexViewerArea = new JTextArea();
    private final JTextArea logArea = new JTextArea();

    private final JProgressBar progressBar = new JProgressBar();
    private final JLabel statusLabel = new JLabel("Готов к работе.");
    private final JLabel statsLabel = new JLabel("Проверено: 0 | Найдено: 0 | Ошибок: 0");

    private FileScanner activeScanner;
    private SwingWorker<ScanStatistics, ScanResult> activeWorker;

    /**
     * Конструирует главное окно приложения и загружает список сигнатур в таблицу.
     *
     * @param repository репозиторий базы данных сигнатур
     */
    public MainFrame(SignatureRepository repository) {
        super("ExeSigScanner — Поиск исполняемых файлов по сигнатуре");
        this.repository = repository;

        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setMinimumSize(new Dimension(1120, 720));
        setPreferredSize(new Dimension(1320, 820));

        buildMenuBar();
        buildContent();
        loadSignaturesIntoUi();

        pathField.setText(System.getProperty("user.home"));
        pack();
        setLocationRelativeTo(null);
    }

    /** Создаёт и устанавливает главное меню окна приложения. */
    private void buildMenuBar() {
        JMenuBar menuBar = new JMenuBar();
        menuBar.add(buildFileMenu());
        menuBar.add(buildDbMenu());
        menuBar.add(buildHelpMenu());
        setJMenuBar(menuBar);
    }

    /**
     * Формирует выпадающее меню «Файл».
     *
     * @return меню выбора каталога, экспорта и выхода
     */
    private JMenu buildFileMenu() {
        JMenu fileMenu = new JMenu("Файл");
        JMenuItem openDirItem = new JMenuItem("Выбрать каталог поиска...");
        openDirItem.addActionListener(e -> chooseDirectory());
        JMenuItem exportItem = new JMenuItem("Экспорт результатов в CSV...");
        exportItem.addActionListener(e -> exportResultsCsv());
        JMenuItem exitItem = new JMenuItem("Выход");
        exitItem.addActionListener(e -> dispose());
        fileMenu.add(openDirItem);
        fileMenu.add(exportItem);
        fileMenu.addSeparator();
        fileMenu.add(exitItem);
        return fileMenu;
    }

    /**
     * Формирует выпадающее меню «База сигнатур» с операциями CRUD, импорта и экспорта.
     *
     * @return меню управления базой сигнатур
     */
    private JMenu buildDbMenu() {
        JMenu dbMenu = new JMenu("База сигнатур");
        JMenuItem addSigItem = new JMenuItem("Добавить сигнатуру...");
        addSigItem.addActionListener(e -> addSignature());
        JMenuItem editSigItem = new JMenuItem("Редактировать выбранную...");
        editSigItem.addActionListener(e -> editSelectedSignature());
        JMenuItem delSigItem = new JMenuItem("Удалить выбранную");
        delSigItem.addActionListener(e -> deleteSelectedSignature());
        JMenuItem importItem = new JMenuItem("Импорт базы из JSON...");
        importItem.addActionListener(e -> importSignatures());
        JMenuItem exportDbItem = new JMenuItem("Экспорт базы в JSON...");
        exportDbItem.addActionListener(e -> exportSignatures());
        JMenuItem resetDbItem = new JMenuItem("Сбросить к стандартной базе");
        resetDbItem.addActionListener(e -> resetDatabase());
        dbMenu.add(addSigItem);
        dbMenu.add(editSigItem);
        dbMenu.add(delSigItem);
        dbMenu.addSeparator();
        dbMenu.add(importItem);
        dbMenu.add(exportDbItem);
        dbMenu.addSeparator();
        dbMenu.add(resetDbItem);
        return dbMenu;
    }

    /**
     * Формирует выпадающее меню «Справка» со сведениями о программе.
     *
     * @return меню справки
     */
    private JMenu buildHelpMenu() {
        JMenu helpMenu = new JMenu("Справка");
        JMenuItem aboutItem = new JMenuItem("О программе");
        aboutItem.addActionListener(e -> JOptionPane.showMessageDialog(this,
                "ExeSigScanner v1.0\n"
                        + "Приложение поиска исполняемых файлов по байтовым сигнатурам.\n\n"
                        + "СПбГУТ им. проф. М.А. Бонч-Бруевича\n"
                        + "Кафедра защищённых систем связи\n"
                        + "Дисциплина: Разработка защищённых сетевых приложений\n\n"
                        + "Поддерживает форматы PE/COFF, ELF, Mach-O, JVM Class, Android DEX,\n"
                        + "WebAssembly, Shebang-скрипты и пользовательские HEX-шаблоны с масками.",
                "О программе", JOptionPane.INFORMATION_MESSAGE));
        helpMenu.add(aboutItem);
        return helpMenu;
    }

    /** Собирает основную компоновку главного окна с разделителями и строкой состояния. */
    private void buildContent() {
        JPanel root = new JPanel(new BorderLayout(8, 8));
        root.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
        root.add(buildTopSearchPanel(), BorderLayout.NORTH);

        JSplitPane mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                buildSignaturePanel(),
                buildResultsAndDetailsSplit());
        mainSplit.setDividerLocation(430);
        mainSplit.setResizeWeight(0.32);
        root.add(mainSplit, BorderLayout.CENTER);
        root.add(buildStatusBar(), BorderLayout.SOUTH);
        setContentPane(root);
    }

    /**
     * Создаёт верхнюю панель задания пути, флагов обхода и кнопок запуска/остановки.
     *
     * @return панель параметров поиска
     */
    private JPanel buildTopSearchPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createTitledBorder(
                BorderFactory.createEtchedBorder(), "Параметры поиска",
                TitledBorder.LEFT, TitledBorder.TOP, panel.getFont().deriveFont(Font.BOLD)));

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 6, 4, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0; gbc.gridy = 0; gbc.weightx = 0.0;
        panel.add(new JLabel("Путь поиска:"), gbc);
        gbc.gridx = 1; gbc.weightx = 1.0;
        pathField.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 13));
        panel.add(pathField, gbc);
        gbc.gridx = 2; gbc.weightx = 0.0;
        browseBtn.addActionListener(e -> chooseDirectory());
        panel.add(browseBtn, gbc);

        gbc.gridx = 3;
        scanBtn.setBackground(ACCENT_BLUE);
        scanBtn.setForeground(Color.WHITE);
        scanBtn.setOpaque(true);
        scanBtn.setFont(scanBtn.getFont().deriveFont(Font.BOLD));
        scanBtn.addActionListener(e -> startScan());
        panel.add(scanBtn, gbc);

        gbc.gridx = 4;
        stopBtn.setBackground(ACCENT_RED);
        stopBtn.setForeground(Color.WHITE);
        stopBtn.setOpaque(true);
        stopBtn.setEnabled(false);
        stopBtn.addActionListener(e -> stopScan());
        panel.add(stopBtn, gbc);

        JPanel opts = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 0));
        opts.add(recursiveBox);
        opts.add(hiddenBox);
        opts.add(symlinksBox);
        opts.add(new JLabel("Макс. размер файла (МБ, 0 = без лимита):"));
        ((JSpinner.DefaultEditor) maxSizeMbSpinner.getEditor()).getTextField().setColumns(5);
        opts.add(maxSizeMbSpinner);

        gbc.gridx = 0; gbc.gridy = 1; gbc.gridwidth = 5; gbc.weightx = 1.0;
        panel.add(opts, gbc);
        return panel;
    }

    /**
     * Создаёт левую панель управления базой данных сигнатур и областью описания.
     *
     * @return панель базы сигнатур
     */
    private JPanel buildSignaturePanel() {
        JPanel panel = new JPanel(new BorderLayout(6, 6));
        panel.setBorder(BorderFactory.createTitledBorder(
                BorderFactory.createEtchedBorder(), "База данных сигнатур",
                TitledBorder.LEFT, TitledBorder.TOP, panel.getFont().deriveFont(Font.BOLD)));

        JPanel topBox = new JPanel(new BorderLayout(4, 4));
        topBox.add(buildSignatureToolbar(), BorderLayout.NORTH);

        JPanel filterRow = new JPanel(new BorderLayout(6, 0));
        filterRow.add(new JLabel("Фильтр:"), BorderLayout.WEST);
        filterRow.add(sigFilterField, BorderLayout.CENTER);
        filterRow.add(sigCountLabel, BorderLayout.EAST);
        topBox.add(filterRow, BorderLayout.SOUTH);
        panel.add(topBox, BorderLayout.NORTH);

        configureSignatureTable();
        panel.add(new JScrollPane(signatureTable), BorderLayout.CENTER);

        sigDescArea.setEditable(false);
        sigDescArea.setLineWrap(true);
        sigDescArea.setWrapStyleWord(true);
        sigDescArea.setBackground(new Color(247, 249, 252));
        sigDescArea.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
        JScrollPane descPane = new JScrollPane(sigDescArea);
        descPane.setBorder(BorderFactory.createTitledBorder("Описание выбранной сигнатуры"));
        descPane.setPreferredSize(new Dimension(200, 92));
        panel.add(descPane, BorderLayout.SOUTH);
        return panel;
    }

    /**
     * Создаёт панель инструментов с кнопками добавления, правки, удаления и массового выбора сигнатур.
     *
     * @return панель инструментов таблицы сигнатур
     */
    private JToolBar buildSignatureToolbar() {
        JToolBar tb = new JToolBar();
        tb.setFloatable(false);
        JButton addBtn = new JButton("+ Добавить");
        JButton editBtn = new JButton("Изменить");
        JButton delBtn = new JButton("Удалить");
        JButton allBtn = new JButton("Все");
        JButton noneBtn = new JButton("Снять");

        addBtn.addActionListener(e -> addSignature());
        editBtn.addActionListener(e -> editSelectedSignature());
        delBtn.addActionListener(e -> deleteSelectedSignature());
        allBtn.addActionListener(e -> signatureTableModel.selectAll(true));
        noneBtn.addActionListener(e -> signatureTableModel.selectAll(false));

        tb.add(addBtn);
        tb.add(editBtn);
        tb.add(delBtn);
        tb.addSeparator();
        tb.add(allBtn);
        tb.add(noneBtn);
        return tb;
    }

    /** Настраивает столбцы, сортировку, рендерер и слушатели событий таблицы сигнатур. */
    private void configureSignatureTable() {
        signatureTable.setRowSorter(signatureSorter);
        signatureTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        signatureTable.setRowHeight(24);
        signatureTable.getColumnModel().getColumn(0).setPreferredWidth(46);
        signatureTable.getColumnModel().getColumn(0).setMaxWidth(52);
        signatureTable.getColumnModel().getColumn(1).setPreferredWidth(185);
        signatureTable.getColumnModel().getColumn(2).setPreferredWidth(95);
        signatureTable.getColumnModel().getColumn(3).setPreferredWidth(115);
        signatureTable.getColumnModel().getColumn(4).setPreferredWidth(60);

        signatureTable.getColumnModel().getColumn(3).setCellRenderer(new DefaultTableCellRenderer() {
            private final Font mono = new Font(Font.MONOSPACED, Font.PLAIN, 12);
            /**
             * Отрисовывает столбец HEX-шаблона моноширинным шрифтом.
             *
             * @param t   таблица
             * @param v   значение ячейки
             * @param sel признак выделения строки
             * @param foc признак фокуса
             * @param r   индекс строки
             * @param c   индекс столбца
             * @return настроенный компонент отрисовки ячейки
             */
            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean foc, int r, int c) {
                Component comp = super.getTableCellRendererComponent(t, v, sel, foc, r, c);
                comp.setFont(mono);
                return comp;
            }
        });

        signatureTableModel.setOnSelectionChanged(() -> {
            updateSignatureCountLabel();
            try {
                repository.save();
            } catch (IOException ex) {
                LOG.warn("Не удалось сохранить выбор сигнатур: {}", ex.getMessage());
            }
        });

        signatureTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) updateSelectedSignatureDescription();
        });

        sigFilterField.getDocument().addDocumentListener(simpleDocListener(() -> {
            String text = sigFilterField.getText().trim();
            signatureSorter.setRowFilter(text.isEmpty() ? null : RowFilter.regexFilter("(?i)" + Pattern.quote(text)));
        }));
    }

    /**
     * Создаёт правый вертикальный разделитель между таблицей находок и вкладками подробностей.
     *
     * @return разделитель результатов и детальной информации
     */
    private JSplitPane buildResultsAndDetailsSplit() {
        JSplitPane rightSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                buildResultsPanel(), buildDetailsPanel());
        rightSplit.setDividerLocation(340);
        rightSplit.setResizeWeight(0.50);
        return rightSplit;
    }

    /**
     * Создаёт панель таблицы обнаруженных файлов с фильтром и кнопкой экспорта CSV.
     *
     * @return панель результатов сканирования
     */
    private JPanel buildResultsPanel() {
        JPanel panel = new JPanel(new BorderLayout(6, 6));
        panel.setBorder(BorderFactory.createTitledBorder(
                BorderFactory.createEtchedBorder(), "Найденные исполняемые файлы",
                TitledBorder.LEFT, TitledBorder.TOP, panel.getFont().deriveFont(Font.BOLD)));

        JPanel bar = new JPanel(new BorderLayout(8, 0));
        JPanel leftBar = new JPanel(new BorderLayout(6, 0));
        leftBar.add(new JLabel("Поиск в результатах:"), BorderLayout.WEST);
        leftBar.add(resultFilterField, BorderLayout.CENTER);

        JPanel rightBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        resultCountLabel.setFont(resultCountLabel.getFont().deriveFont(Font.BOLD));
        exportCsvBtn.setEnabled(false);
        exportCsvBtn.addActionListener(e -> exportResultsCsv());
        rightBar.add(resultCountLabel);
        rightBar.add(exportCsvBtn);

        bar.add(leftBar, BorderLayout.CENTER);
        bar.add(rightBar, BorderLayout.EAST);
        panel.add(bar, BorderLayout.NORTH);

        configureResultTable();
        panel.add(new JScrollPane(resultTable), BorderLayout.CENTER);
        return panel;
    }

    /** Настраивает столбцы, цветовую подсветку рисков, контекстное меню и фильтр таблицы результатов. */
    private void configureResultTable() {
        resultTable.setRowSorter(resultSorter);
        resultTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        resultTable.setRowHeight(24);
        resultTable.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);

        int[] widths = {42, 165, 195, 105, 84, 138, 72, 155, 360};
        for (int i = 0; i < widths.length; i++) {
            resultTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }

        resultTable.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            /**
             * Подсвечивает строки с признаками маскировки расширения или высокой энтропии.
             *
             * @param t   таблица результатов
             * @param val значение ячейки
             * @param sel признак выделения
             * @param foc признак фокуса
             * @param r   индекс строки
             * @param c   индекс столбца
             * @return компонент отрисовки ячейки
             */
            @Override
            public Component getTableCellRendererComponent(JTable t, Object val, boolean sel, boolean foc, int r, int c) {
                Component comp = super.getTableCellRendererComponent(t, val, sel, foc, r, c);
                int modelRow = t.convertRowIndexToModel(r);
                ScanResult sr = resultTableModel.getResultAt(modelRow);
                boolean warn = sr.getMetadata().isExtensionSpoofed() || sr.getMetadata().getShannonEntropy() >= 7.2;
                if (!sel) {
                    comp.setBackground(warn ? WARN_BG : Color.WHITE);
                    comp.setForeground(c == 7 ? (warn ? ACCENT_RED : OK_GREEN) : Color.BLACK);
                }
                return comp;
            }
        });

        resultTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showSelectedResultDetails();
        });

        JPopupMenu popup = new JPopupMenu();
        JMenuItem copyPath = new JMenuItem("Копировать полный путь");
        copyPath.addActionListener(e -> copySelectedField(r -> r.getPath().toString()));
        JMenuItem copySha = new JMenuItem("Копировать SHA-256");
        copySha.addActionListener(e -> copySelectedField(r -> r.getMetadata().getSha256()));
        JMenuItem openFolder = new JMenuItem("Открыть содержащую папку");
        openFolder.addActionListener(e -> openSelectedFolder());
        popup.add(copyPath);
        popup.add(copySha);
        popup.addSeparator();
        popup.add(openFolder);
        resultTable.setComponentPopupMenu(popup);

        resultFilterField.getDocument().addDocumentListener(simpleDocListener(() -> {
            String text = resultFilterField.getText().trim();
            resultSorter.setRowFilter(text.isEmpty() ? null : RowFilter.regexFilter("(?i)" + Pattern.quote(text)));
        }));
    }

    /**
     * Создаёт нижнюю панель вкладок: метаданные, HEX-просмотрщик заголовка и журнал сканирования.
     *
     * @return панель вкладок подробностей
     */
    private JTabbedPane buildDetailsPanel() {
        metadataTable.setRowHeight(23);
        metadataTable.getColumnModel().getColumn(0).setPreferredWidth(240);
        metadataTable.getColumnModel().getColumn(0).setMaxWidth(310);
        metadataTable.getColumnModel().getColumn(1).setPreferredWidth(540);
        metadataTable.getColumnModel().getColumn(0).setCellRenderer(new DefaultTableCellRenderer() {
            /**
             * Выделяет имена параметров метаданных полужирным шрифтом и лёгкой заливкой.
             *
             * @param t таблица метаданных
             * @param v значение ячейки
             * @param s признак выделения
             * @param f признак фокуса
             * @param r индекс строки
             * @param c индекс столбца
             * @return компонент отрисовки ячейки
             */
            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean s, boolean f, int r, int c) {
                Component comp = super.getTableCellRendererComponent(t, v, s, f, r, c);
                comp.setFont(comp.getFont().deriveFont(Font.BOLD));
                if (!s) comp.setBackground(new Color(246, 248, 251));
                return comp;
            }
        });

        hexViewerArea.setEditable(false);
        hexViewerArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        hexViewerArea.setBackground(new Color(250, 251, 253));
        hexViewerArea.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));

        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        logArea.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));

        detailTabs.addTab("Метаданные файла", new JScrollPane(metadataTable));
        detailTabs.addTab("HEX-просмотр заголовка (512 Б)", new JScrollPane(hexViewerArea));
        detailTabs.addTab("Журнал сканирования", new JScrollPane(logArea));
        return detailTabs;
    }

    /**
     * Создаёт нижнюю строку состояния с индикатором прогресса и счётчиками сканирования.
     *
     * @return панель строки состояния
     */
    private JPanel buildStatusBar() {
        JPanel bar = new JPanel(new BorderLayout(10, 0));
        bar.setBorder(BorderFactory.createEmptyBorder(4, 4, 2, 4));
        progressBar.setPreferredSize(new Dimension(150, 18));
        bar.add(statusLabel, BorderLayout.WEST);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 12, 0));
        right.add(statsLabel);
        right.add(progressBar);
        bar.add(right, BorderLayout.EAST);
        return bar;
    }

    /** Загружает актуальный список сигнатур из репозитория в табличную модель интерфейса. */
    private void loadSignaturesIntoUi() {
        signatureTableModel.setSignatures(repository.getAll());
        updateSignatureCountLabel();
        if (signatureTableModel.getRowCount() > 0) {
            signatureTable.setRowSelectionInterval(0, 0);
        }
    }

    /** Обновляет счётчик выбранных и общих сигнатур в панели базы данных. */
    private void updateSignatureCountLabel() {
        sigCountLabel.setText(String.format("Выбрано %d из %d",
                signatureTableModel.getSelectedCount(), signatureTableModel.getRowCount()));
    }

    /** Отображает описание, типовые расширения и параметры вторичной проверки выделенной сигнатуры. */
    private void updateSelectedSignatureDescription() {
        int viewRow = signatureTable.getSelectedRow();
        if (viewRow < 0) {
            sigDescArea.setText("");
            return;
        }
        Signature s = signatureTableModel.getSignatureAt(signatureTable.convertRowIndexToModel(viewRow));
        StringBuilder sb = new StringBuilder(s.getDescription());
        if (!s.getTypicalExtensions().isEmpty()) {
            sb.append("\nТиповые расширения: ").append(s.getExtensionsAsString());
        }
        if (s.hasSecondaryCheck()) {
            sb.append("\nВторичная проверка (").append(s.getSecondaryMode()).append("): ").append(s.getSecondaryHex());
        }
        sigDescArea.setText(sb.toString());
        sigDescArea.setCaretPosition(0);
    }

    /** Открывает диалог выбора каталога и подставляет выбранный путь в поле поиска. */
    private void chooseDirectory() {
        JFileChooser fc = new JFileChooser();
        fc.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        fc.setDialogTitle("Выберите каталог для сигнатурного поиска");
        Path current = Paths.get(pathField.getText().trim());
        if (Files.isDirectory(current)) {
            fc.setCurrentDirectory(current.toFile());
        }
        if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            pathField.setText(fc.getSelectedFile().getAbsolutePath());
        }
    }

    /** Открывает диалог создания новой сигнатуры и сохраняет её в репозиторий. */
    private void addSignature() {
        SignatureDialog dialog = new SignatureDialog(this, null);
        dialog.setVisible(true);
        Signature created = dialog.getResultSignature();
        if (created != null) {
            try {
                repository.add(created);
                loadSignaturesIntoUi();
                appendLog("Добавлена новая сигнатура: " + created.getName() + " [" + created.getHexPattern() + "]");
            } catch (IOException ex) {
                LOG.error("Ошибка сохранения базы сигнатур: {}", ex.getMessage(), ex);
                showError("Не удалось сохранить базу сигнатур: " + ex.getMessage());
            }
        }
    }

    /** Открывает диалог редактирования выделенной сигнатуры и обновляет запись в базе. */
    private void editSelectedSignature() {
        int viewRow = signatureTable.getSelectedRow();
        if (viewRow < 0) {
            JOptionPane.showMessageDialog(this, "Выберите сигнатуру в таблице слева.", "Внимание", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        int modelRow = signatureTable.convertRowIndexToModel(viewRow);
        Signature existing = signatureTableModel.getSignatureAt(modelRow);
        SignatureDialog dialog = new SignatureDialog(this, existing);
        dialog.setVisible(true);
        Signature updated = dialog.getResultSignature();
        if (updated != null) {
            try {
                repository.update(modelRow, updated);
                loadSignaturesIntoUi();
                appendLog("Обновлена сигнатура: " + updated.getName());
            } catch (IOException ex) {
                LOG.error("Ошибка обновления сигнатуры: {}", ex.getMessage(), ex);
                showError("Не удалось сохранить изменения: " + ex.getMessage());
            }
        }
    }

    /** Запрашивает подтверждение и удаляет выделенную сигнатуру из базы данных. */
    private void deleteSelectedSignature() {
        int viewRow = signatureTable.getSelectedRow();
        if (viewRow < 0) {
            JOptionPane.showMessageDialog(this, "Выберите сигнатуру для удаления.", "Внимание", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        int modelRow = signatureTable.convertRowIndexToModel(viewRow);
        Signature existing = signatureTableModel.getSignatureAt(modelRow);
        int confirm = JOptionPane.showConfirmDialog(this,
                "Удалить сигнатуру «" + existing.getName() + "» из базы данных?",
                "Подтверждение удаления", JOptionPane.YES_NO_OPTION);
        if (confirm == JOptionPane.YES_OPTION) {
            try {
                repository.remove(modelRow);
                loadSignaturesIntoUi();
                appendLog("Удалена сигнатура: " + existing.getName());
            } catch (IOException ex) {
                LOG.error("Ошибка удаления сигнатуры: {}", ex.getMessage(), ex);
                showError("Ошибка удаления: " + ex.getMessage());
            }
        }
    }

    /** Открывает диалог выбора JSON-файла и импортирует из него новые сигнатуры. */
    private void importSignatures() {
        JFileChooser fc = new JFileChooser();
        fc.setFileFilter(new FileNameExtensionFilter("JSON база сигнатур (*.json)", "json"));
        if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            try {
                int added = repository.importFrom(fc.getSelectedFile().toPath());
                loadSignaturesIntoUi();
                JOptionPane.showMessageDialog(this, "Импортировано новых сигнатур: " + added,
                        "Импорт завершён", JOptionPane.INFORMATION_MESSAGE);
                appendLog("Импортировано сигнатур из " + fc.getSelectedFile().getName() + ": " + added);
            } catch (IOException ex) {
                LOG.error("Ошибка импорта JSON: {}", ex.getMessage(), ex);
                showError("Ошибка импорта JSON: " + ex.getMessage());
            }
        }
    }

    /** Открывает диалог сохранения и экспортирует текущую базу сигнатур в JSON-файл. */
    private void exportSignatures() {
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File("signatures_export.json"));
        fc.setFileFilter(new FileNameExtensionFilter("JSON база сигнатур (*.json)", "json"));
        if (fc.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            try {
                repository.exportTo(fc.getSelectedFile().toPath());
                JOptionPane.showMessageDialog(this, "База сигнатур сохранена в:\n" + fc.getSelectedFile().getAbsolutePath(),
                        "Экспорт завершён", JOptionPane.INFORMATION_MESSAGE);
            } catch (IOException ex) {
                LOG.error("Ошибка экспорта базы: {}", ex.getMessage(), ex);
                showError("Ошибка экспорта базы: " + ex.getMessage());
            }
        }
    }

    /** Запрашивает подтверждение и восстанавливает стандартный набор из 16 сигнатур. */
    private void resetDatabase() {
        int confirm = JOptionPane.showConfirmDialog(this,
                "Сбросить базу сигнатур к исходному набору из 16 встроенных записей?",
                "Сброс базы данных", JOptionPane.YES_NO_OPTION);
        if (confirm == JOptionPane.YES_OPTION) {
            try {
                repository.resetToDefaults();
                loadSignaturesIntoUi();
                appendLog("База сигнатур сброшена к стандартным значениям.");
            } catch (IOException ex) {
                LOG.error("Ошибка сброса базы: {}", ex.getMessage(), ex);
                showError("Ошибка сброса: " + ex.getMessage());
            }
        }
    }

    /** Проверяет входные параметры, готовит интерфейс и запускает фоновое сканирование каталога. */
    private void startScan() {
        String rawPath = pathField.getText().trim();
        if (rawPath.isEmpty()) {
            showError("Укажите путь к каталогу для поиска.");
            return;
        }
        Path rootDir = Paths.get(rawPath);
        if (!Files.exists(rootDir) || !Files.isDirectory(rootDir)) {
            LOG.warn("Запрошен несуществующий каталог: {}", rawPath);
            showError("Указанный путь не существует или не является каталогом:\n" + rawPath);
            return;
        }
        List<Signature> selected = repository.getSelected();
        if (selected.isEmpty()) {
            showError("Выберите хотя бы одну сигнатуру в базе данных слева.");
            return;
        }

        long maxMb = ((Number) maxSizeMbSpinner.getValue()).longValue();
        long maxBytes = maxMb > 0 ? maxMb * 1024L * 1024L : 0L;
        FileScanner.ScanConfig config = new FileScanner.ScanConfig(
                rootDir, selected, recursiveBox.isSelected(), symlinksBox.isSelected(),
                hiddenBox.isSelected(), maxBytes, 65536);

        resetUiBeforeScan(rootDir);
        launchScanWorker(config);
    }

    /**
     * Очищает предыдущие результаты и переводит элементы управления в состояние активного поиска.
     *
     * @param rootDir корневой каталог запускаемого сканирования
     */
    private void resetUiBeforeScan(Path rootDir) {
        resultTableModel.clear();
        metadataTableModel.setRowCount(0);
        hexViewerArea.setText("");
        resultCountLabel.setText("Найдено: 0");
        exportCsvBtn.setEnabled(false);
        scanBtn.setEnabled(false);
        stopBtn.setEnabled(true);
        progressBar.setIndeterminate(true);
        statusLabel.setText("Идёт сканирование: " + rootDir.toAbsolutePath());
    }

    /**
     * Запускает асинхронную задачу {@link SwingWorker} для выполнения сканирования в фоновом потоке.
     *
     * @param config неизменяемая конфигурация сканирования
     */
    private void launchScanWorker(FileScanner.ScanConfig config) {
        activeScanner = new FileScanner();
        activeWorker = new SwingWorker<ScanStatistics, ScanResult>() {
            /**
             * Выполняет обход каталога и сопоставление сигнатур в фоновом потоке.
             *
             * @return итоговая статистика выполненного сканирования
             * @throws Exception при ошибке доступа к корневому каталогу или сбое обхода
             */
            @Override
            protected ScanStatistics doInBackground() throws Exception {
                return activeScanner.scan(config, new FileScanner.ScanListener() {
                    /**
                     * Обновляет строку состояния именем текущего проверяемого файла в потоке EDT.
                     *
                     * @param file         проверяемый файл
                     * @param visitedCount число посещённых файлов
                     */
                    @Override
                    public void onFileScanning(Path file, long visitedCount) {
                        SwingUtilities.invokeLater(() -> {
                            statusLabel.setText("Проверка: " + file.getFileName());
                            statsLabel.setText("Проверено: " + visitedCount
                                    + " | Найдено: " + resultTableModel.getRowCount());
                        });
                    }

                    /**
                     * Передаёт обнаруженный файл в пакетную публикацию для таблицы результатов.
                     *
                     * @param result запись о найденном файле
                     */
                    @Override
                    public void onMatchFound(ScanResult result) { publish(result); }

                    /**
                     * Направляет сообщение журнала сканирования в текстовую вкладку в потоке EDT.
                     *
                     * @param message текст сообщения
                     */
                    @Override
                    public void onLogMessage(String message) {
                        SwingUtilities.invokeLater(() -> appendLog(message));
                    }
                });
            }

            /**
             * Добавляет очередную порцию найденных файлов в модель таблицы результатов в потоке EDT.
             *
             * @param chunks список поступивших результатов сканирования
             */
            @Override
            protected void process(List<ScanResult> chunks) {
                resultTableModel.addResults(chunks);
                resultCountLabel.setText("Найдено: " + resultTableModel.getRowCount());
            }

            /** Завершает фоновую задачу и обновляет итоговое состояние интерфейса. */
            @Override
            protected void done() {
                onScanFinished(this);
            }
        };
        activeWorker.execute();
    }

    /**
     * Восстанавливает состояние кнопок после завершения фонового поиска и отображает статистику.
     *
     * @param worker завершившийся экземпляр {@link SwingWorker}
     */
    private void onScanFinished(SwingWorker<ScanStatistics, ScanResult> worker) {
        progressBar.setIndeterminate(false);
        scanBtn.setEnabled(true);
        stopBtn.setEnabled(false);
        exportCsvBtn.setEnabled(resultTableModel.getRowCount() > 0);
        try {
            ScanStatistics st = worker.get();
            statusLabel.setText(st.isCancelled()
                    ? "Сканирование остановлено пользователем."
                    : String.format(Locale.US, "Готово за %d мс (%.1f файлов/с).",
                    st.getElapsedMillis(), st.getFilesPerSecond()));
            statsLabel.setText(String.format("Проверено: %d | Найдено: %d | Ошибок доступа: %d",
                    st.getFilesVisited(), st.getFilesMatched(), st.getAccessErrors()));
            if (resultTableModel.getRowCount() > 0 && resultTable.getSelectedRow() < 0) {
                resultTable.setRowSelectionInterval(0, 0);
            }
        } catch (Exception ex) {
            LOG.error("Ошибка во время фонового сканирования: {}", ex.getMessage(), ex);
            statusLabel.setText("Ошибка сканирования.");
            appendLog("[ERROR] " + ex.getMessage());
            showError("Ошибка во время сканирования:\n" + ex.getMessage());
        }
    }

    /** Отправляет сигнал досрочной остановки активному экземпляру сканера. */
    private void stopScan() {
        if (activeScanner != null) {
            activeScanner.cancel();
            statusLabel.setText("Остановка сканирования...");
            stopBtn.setEnabled(false);
        }
    }

    /** Заполняет таблицу метаданных и HEX-просмотрщик сведениями о выделенном найденном файле. */
    private void showSelectedResultDetails() {
        int viewRow = resultTable.getSelectedRow();
        if (viewRow < 0) {
            metadataTableModel.setRowCount(0);
            hexViewerArea.setText("");
            return;
        }
        int modelRow = resultTable.convertRowIndexToModel(viewRow);
        ScanResult r = resultTableModel.getResultAt(modelRow);
        FileMetadata m = r.getMetadata();

        metadataTableModel.setRowCount(0);
        addMetaRow("Имя файла", m.getFileName());
        addMetaRow("Полный путь", m.getFilePath().toString());
        addMetaRow("Каталог", m.getParentDirectory());
        addMetaRow("Сработавшая сигнатура", r.getMatchedSignature().getName()
                + " [" + r.getMatchedSignature().getHexPattern() + "]");
        addMetaRow("Категория / смещение", r.getMatchedSignature().getCategory()
                + String.format(" (смещение 0x%X, длина %d Б)", r.getMatchOffset(), r.getMatchedLength()));
        addMetaRow("Размер файла", m.getFormattedSize() + " (" + m.getSizeBytes() + " байт)");
        addMetaRow("Расширение и контроль маскировки", "." + m.getExtension() + " — " + m.getSpoofingNote());
        addMetaRow("Дата создания", formatInstant(m.getCreatedTime()));
        addMetaRow("Дата изменения", formatInstant(m.getModifiedTime()));
        addMetaRow("Последний доступ", formatInstant(m.getLastAccessTime()));
        addMetaRow("Атрибуты ОС / Владелец", m.getAttributesSummary() + " | Владелец: " + m.getOwner());
        addMetaRow("Энтропия Шеннона", String.format(Locale.US, "%.4f бит/байт — %s",
                m.getShannonEntropy(), m.getEntropyAssessment()));
        addMetaRow("SHA-256", m.getSha256());
        addMetaRow("MD5", m.getMd5());

        for (Map.Entry<String, String> entry : m.getBinaryHeaderDetails().entrySet()) {
            addMetaRow("Заголовок :: " + entry.getKey(), entry.getValue());
        }

        String headerBanner = String.format(
                "Файл: %s | Сигнатура: %s | Совпадение по смещению 0x%X (%d Б)\n"
                        + "------------------------------------------------------------------------------\n",
                m.getFileName(), r.getMatchedSignature().getHexPattern(), r.getMatchOffset(), r.getMatchedLength());
        hexViewerArea.setText(headerBanner + HexPatternParser.formatHexDump(m.getHeaderPreviewBytes(), 512));
        hexViewerArea.setCaretPosition(0);
    }

    /**
     * Добавляет пару «параметр — значение» в таблицу метаданных выбранного файла.
     *
     * @param key   название параметра
     * @param value текстовое значение параметра
     */
    private void addMetaRow(String key, String value) {
        metadataTableModel.addRow(new Object[]{key, value != null ? value : ""});
    }

    /** Открывает диалог сохранения и выгружает текущие результаты сканирования в CSV-файл. */
    private void exportResultsCsv() {
        List<ScanResult> list = resultTableModel.getAllResults();
        if (list.isEmpty()) return;
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File("scan_report.csv"));
        fc.setFileFilter(new FileNameExtensionFilter("CSV таблица (*.csv)", "csv"));
        if (fc.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            try {
                ReportExporter.exportCsv(list, fc.getSelectedFile().toPath());
                JOptionPane.showMessageDialog(this,
                        "Отчёт успешно сохранён:\n" + fc.getSelectedFile().getAbsolutePath(),
                        "Экспорт CSV", JOptionPane.INFORMATION_MESSAGE);
                appendLog("Экспортирован CSV-отчёт: " + fc.getSelectedFile().getAbsolutePath());
            } catch (IOException ex) {
                LOG.error("Ошибка экспорта CSV: {}", ex.getMessage(), ex);
                showError("Не удалось сохранить CSV: " + ex.getMessage());
            }
        }
    }

    /**
     * Копирует извлечённое строковое поле выделенной находки в системный буфер обмена.
     *
     * @param extractor функция извлечения текста из объекта {@link ScanResult}
     */
    private void copySelectedField(Function<ScanResult, String> extractor) {
        int viewRow = resultTable.getSelectedRow();
        if (viewRow < 0) return;
        ScanResult sr = resultTableModel.getResultAt(resultTable.convertRowIndexToModel(viewRow));
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(extractor.apply(sr)), null);
    }

    /** Открывает родительский каталог выделенного файла в файловом менеджере ОС. */
    private void openSelectedFolder() {
        int viewRow = resultTable.getSelectedRow();
        if (viewRow < 0) return;
        ScanResult sr = resultTableModel.getResultAt(resultTable.convertRowIndexToModel(viewRow));
        Path parent = sr.getPath().getParent();
        if (parent != null && Desktop.isDesktopSupported()) {
            try {
                Desktop.getDesktop().open(parent.toFile());
            } catch (IOException ex) {
                LOG.warn("Не удалось открыть каталог {}: {}", parent, ex.getMessage());
                showError("Не удалось открыть каталог: " + ex.getMessage());
            }
        }
    }

    /**
     * Добавляет строку с временной меткой во вкладку журнала сканирования.
     *
     * @param msg текст сообщения
     */
    public void appendLog(String msg) {
        String ts = TS_FORMAT.format(Instant.now());
        logArea.append("[" + ts + "] " + msg + "\n");
        logArea.setCaretPosition(logArea.getDocument().getLength());
    }

    /**
     * Отображает модальное диалоговое окно с сообщением об ошибке.
     *
     * @param message текст ошибки
     */
    private void showError(String message) {
        JOptionPane.showMessageDialog(this, message, "Ошибка", JOptionPane.ERROR_MESSAGE);
    }

    /**
     * Форматирует временную метку {@link Instant} в строку локального времени.
     *
     * @param instant временная метка (может быть null)
     * @return форматированная дата и время либо «—»
     */
    private static String formatInstant(Instant instant) {
        return instant != null ? TS_FORMAT.format(instant) : "—";
    }

    /**
     * Создаёт упрощённый слушатель {@link DocumentListener}, вызывающий переданное действие при любом изменении текста.
     *
     * @param action выполняемое действие при правке текста
     * @return адаптер {@link DocumentListener}
     */
    private static DocumentListener simpleDocListener(Runnable action) {
        return new DocumentListener() {
            /**
             * Вызывает действие при вставке символов.
             *
             * @param e событие изменения документа
             */
            @Override public void insertUpdate(DocumentEvent e) { action.run(); }

            /**
             * Вызывает действие при удалении символов.
             *
             * @param e событие изменения документа
             */
            @Override public void removeUpdate(DocumentEvent e) { action.run(); }

            /**
             * Вызывает действие при изменении атрибутов документа.
             *
             * @param e событие изменения документа
             */
            @Override public void changedUpdate(DocumentEvent e) { action.run(); }
        };
    }

    /** @param text текст для поля пути поиска */
    public void setScanPathText(String text) { pathField.setText(text); }

    /**
     * Загружает готовые результаты и статистику сканирования для отображения в интерфейсе.
     *
     * @param results список находок
     * @param stats   итоговая статистика
     */
    public void loadScanResultsForDisplay(List<ScanResult> results, ScanStatistics stats) {
        resultTableModel.clear();
        resultTableModel.addResults(results);
        resultCountLabel.setText("Найдено: " + results.size());
        exportCsvBtn.setEnabled(!results.isEmpty());
        if (stats != null) {
            statusLabel.setText(String.format(Locale.US, "Готово за %d мс (%.1f файлов/с).",
                    stats.getElapsedMillis(), stats.getFilesPerSecond()));
            statsLabel.setText(String.format("Проверено: %d | Найдено: %d | Ошибок доступа: %d",
                    stats.getFilesVisited(), stats.getFilesMatched(), stats.getAccessErrors()));
        }
        if (!results.isEmpty()) {
            resultTable.setRowSelectionInterval(0, 0);
            showSelectedResultDetails();
        }
    }

    /** @param index индекс открываемой вкладки нижней панели */
    public void selectDetailTab(int index) { detailTabs.setSelectedIndex(index); }

    /** @param row индекс выделяемой строки в таблице результатов */
    public void selectResultRow(int row) {
        if (row >= 0 && row < resultTable.getRowCount()) {
            resultTable.setRowSelectionInterval(row, row);
            showSelectedResultDetails();
        }
    }
}
