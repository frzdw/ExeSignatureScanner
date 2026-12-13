package ru.sut.sigscanner;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import ru.sut.sigscanner.storage.SignatureRepository;
import ru.sut.sigscanner.ui.MainFrame;

import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Точка входа в приложение ExeSigScanner.
 */
public final class Main {

    private static final Logger LOG = LogManager.getLogger(Main.class);

    /** Приватный конструктор для запрета создания экземпляров утилитного класса. */
    private Main() {
    }

    /**
     * Инициализирует системный Look &amp; Feel, загружает локальную базу сигнатур
     * и запускает главное окно Swing в потоке EDT.
     *
     * @param args аргументы командной строки; первый аргумент может задавать путь к JSON-файлу базы
     */
    public static void main(String[] args) {
        LOG.info("Запуск приложения ExeSigScanner (Java {})", System.getProperty("java.version"));
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ex) {
            LOG.warn("Не удалось применить системную тему оформления: {}", ex.getMessage());
        }

        Path dbPath = (args.length > 0 && !args[0].isBlank())
                ? Paths.get(args[0])
                : Paths.get("data", "signatures.json");

        SignatureRepository repository = new SignatureRepository(dbPath);
        try {
            repository.load();
            LOG.info("База сигнатур загружена ({} записей): {}", repository.getAll().size(), dbPath.toAbsolutePath());
        } catch (IOException ex) {
            LOG.error("Ошибка инициализации базы сигнатур {}: {}", dbPath.toAbsolutePath(), ex.getMessage(), ex);
            SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(null,
                    "Не удалось загрузить базу сигнатур (" + dbPath.toAbsolutePath() + "):\n" + ex.getMessage(),
                    "Ошибка инициализации", JOptionPane.ERROR_MESSAGE));
            return;
        }

        SwingUtilities.invokeLater(() -> {
            MainFrame frame = new MainFrame(repository);
            frame.setVisible(true);
            LOG.info("Главное окно приложения отображено.");
        });
    }
}
