package com.llm.injection.fuzzer.ui.theme;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.Window;
import java.awt.event.KeyEvent;
import java.util.List;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;

/**
 * Themed Swing modal dialogs replacing raw {@link javax.swing.JOptionPane}.
 * Adheres strictly to the project theme (Dark/Light), wraps multi-line text cleanly,
 * and supports ESC to close and Enter for primary action.
 */
public final class Dialogs {

    public enum Kind {
        INFO, SUCCESS, WARNING, ERROR
    }

    private static final int CONTENT_WIDTH = 440;
    private static final int GUIDE_TEXT_WIDTH = 410;

    private Dialogs() {
    }

    /**
     * Shows a themed message dialog with an OK button.
     */
    public static void message(Component parent, String title, String message, Kind kind) {
        if (!SwingUtilities.isEventDispatchThread()) {
            try {
                SwingUtilities.invokeAndWait(() -> message(parent, title, message, kind));
            } catch (Exception ignored) {
            }
            return;
        }
        Window owner = ownerWindow(parent);
        JDialog dialog = new JDialog(owner, title, java.awt.Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        dialog.setResizable(false);
        dialog.setContentPane(buildMessagePanel(dialog, title, message, kind, dialog::dispose));
        installEscape(dialog, dialog::dispose);
        showDialog(dialog, parent);
    }

    /**
     * Shows a themed confirm dialog with OK and Cancel buttons.
     *
     * @return true if the user clicks the primary/OK button; false on Cancel, ESC, or close.
     */
    public static boolean confirm(Component parent, String title, String message,
                                  String okText, String cancelText, Kind kind) {
        if (!SwingUtilities.isEventDispatchThread()) {
            boolean[] res = {false};
            try {
                SwingUtilities.invokeAndWait(() -> res[0] = confirm(parent, title, message, okText, cancelText, kind));
            } catch (Exception ignored) {
            }
            return res[0];
        }
        boolean[] result = {false};
        Window owner = ownerWindow(parent);
        JDialog dialog = new JDialog(owner, title, java.awt.Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        dialog.setResizable(false);
        dialog.setContentPane(buildConfirmPanel(dialog, title, message, okText, cancelText, kind, choice -> {
            result[0] = choice;
            dialog.dispose();
        }));
        installEscape(dialog, dialog::dispose);
        showDialog(dialog, parent);
        return result[0];
    }

    /**
     * Shows a themed guide dialog with numbered badge steps and a 'Got it' button.
     */
    public static void guide(Component parent, String title, List<String> steps) {
        if (!SwingUtilities.isEventDispatchThread()) {
            try {
                SwingUtilities.invokeAndWait(() -> guide(parent, title, steps));
            } catch (Exception ignored) {
            }
            return;
        }
        Window owner = ownerWindow(parent);
        JDialog dialog = new JDialog(owner, title, java.awt.Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        dialog.setResizable(false);
        dialog.setContentPane(buildGuidePanel(dialog, title, steps, dialog::dispose));
        installEscape(dialog, dialog::dispose);
        showDialog(dialog, parent);
    }

    // ---------------- Panel Builders (testable & reusable) ----------------

    public static JPanel buildMessagePanel(Window dialog, String title, String message, Kind kind, Runnable onClose) {
        JPanel root = new JPanel(new BorderLayout(0, 14));
        root.setBackground(Theme.PANEL);
        root.setBorder(Theme.pad(18, 20, 16, 20));

        root.add(buildHeader(title, iconFor(kind)), BorderLayout.NORTH);
        root.add(createBody(message, CONTENT_WIDTH), BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttons.setOpaque(false);
        JButton ok = Widgets.button("OK", Widgets.Kind.ACCENT);
        ok.addActionListener(e -> {
            if (onClose != null) {
                onClose.run();
            }
        });
        buttons.add(ok);
        root.add(buttons, BorderLayout.SOUTH);

        if (dialog instanceof JDialog) {
            ((JDialog) dialog).getRootPane().setDefaultButton(ok);
            SwingUtilities.invokeLater(ok::requestFocusInWindow);
        }

        return root;
    }

    public static JPanel buildConfirmPanel(Window dialog, String title, String message,
                                           String okText, String cancelText, Kind kind,
                                           java.util.function.Consumer<Boolean> onChoice) {
        JPanel root = new JPanel(new BorderLayout(0, 14));
        root.setBackground(Theme.PANEL);
        root.setBorder(Theme.pad(18, 20, 16, 20));

        root.add(buildHeader(title, iconFor(kind)), BorderLayout.NORTH);
        root.add(createBody(message, CONTENT_WIDTH), BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttons.setOpaque(false);

        JButton cancel = Widgets.button(cancelText != null ? cancelText : "Cancel", Widgets.Kind.FLAT);
        cancel.addActionListener(e -> {
            if (onChoice != null) {
                onChoice.accept(false);
            }
        });
        buttons.add(cancel);

        JButton ok = Widgets.button(okText != null ? okText : "OK", Widgets.Kind.ACCENT);
        ok.addActionListener(e -> {
            if (onChoice != null) {
                onChoice.accept(true);
            }
        });
        buttons.add(ok);

        root.add(buttons, BorderLayout.SOUTH);

        if (dialog instanceof JDialog) {
            ((JDialog) dialog).getRootPane().setDefaultButton(ok);
            SwingUtilities.invokeLater(ok::requestFocusInWindow);
        }

        return root;
    }

    public static JPanel buildGuidePanel(Window dialog, String title, List<String> steps, Runnable onClose) {
        JPanel root = new JPanel(new BorderLayout(0, 14));
        root.setBackground(Theme.PANEL);
        root.setBorder(Theme.pad(18, 20, 16, 20));

        root.add(buildHeader(title, new NavIcon(NavIcon.Kind.INFO, 20, Theme.ACCENT)), BorderLayout.NORTH);

        JPanel stepsPanel = new JPanel();
        stepsPanel.setLayout(new BoxLayout(stepsPanel, BoxLayout.Y_AXIS));
        stepsPanel.setOpaque(false);

        if (steps != null) {
            for (int i = 0; i < steps.size(); i++) {
                if (i > 0) {
                    stepsPanel.add(Box.createVerticalStrut(10));
                }
                JPanel stepRow = new JPanel(new BorderLayout(10, 0));
                stepRow.setOpaque(false);

                JPanel badgeWrap = new JPanel(new FlowLayout(FlowLayout.CENTER, 0, 1));
                badgeWrap.setOpaque(false);
                badgeWrap.add(stepBadge(i + 1));
                stepRow.add(badgeWrap, BorderLayout.WEST);

                JComponent stepText = createBody(steps.get(i), GUIDE_TEXT_WIDTH);
                stepRow.add(stepText, BorderLayout.CENTER);

                stepsPanel.add(stepRow);
            }
        }
        root.add(stepsPanel, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttons.setOpaque(false);
        JButton ok = Widgets.button("Got it", Widgets.Kind.ACCENT);
        ok.addActionListener(e -> {
            if (onClose != null) {
                onClose.run();
            }
        });
        buttons.add(ok);
        root.add(buttons, BorderLayout.SOUTH);

        if (dialog instanceof JDialog) {
            ((JDialog) dialog).getRootPane().setDefaultButton(ok);
            SwingUtilities.invokeLater(ok::requestFocusInWindow);
        }

        return root;
    }

    // ---------------- UI Helpers ----------------

    private static JPanel buildHeader(String title, NavIcon icon) {
        JPanel header = new JPanel(new BorderLayout(10, 0));
        header.setOpaque(false);

        JLabel iconLabel = new JLabel(icon);
        header.add(iconLabel, BorderLayout.WEST);

        JLabel titleLabel = new JLabel(title != null ? title : "");
        titleLabel.setFont(Theme.H);
        titleLabel.setForeground(Theme.TEXT);
        header.add(titleLabel, BorderLayout.CENTER);

        header.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER),
                Theme.pad(0, 0, 12, 0)));
        return header;
    }

    private static JComponent createBody(String message, int width) {
        JTextArea area = new JTextArea(message != null ? message : "");
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setEditable(false);
        area.setFocusable(false);
        area.setOpaque(false);
        area.setForeground(Theme.TEXT);
        area.setFont(Theme.SANS);
        area.setBorder(null);
        area.setSize(width, Short.MAX_VALUE);
        int h = Math.max(20, area.getPreferredSize().height);
        area.setPreferredSize(new Dimension(width, h));
        if (h > 360) {
            JScrollPane sp = new JScrollPane(area);
            sp.setOpaque(false);
            sp.getViewport().setOpaque(false);
            sp.setBorder(null);
            sp.setPreferredSize(new Dimension(width, 360));
            return sp;
        }
        return area;
    }

    private static JComponent stepBadge(int number) {
        JLabel badge = new JLabel(String.valueOf(number), SwingConstants.CENTER) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(Theme.ACCENT);
                g2.fillOval(0, 0, getWidth(), getHeight());
                g2.dispose();
                super.paintComponent(g);
            }
        };
        badge.setOpaque(false);
        badge.setFont(Theme.SANS_BOLD.deriveFont(11f));
        badge.setForeground(Widgets.bestOn(Theme.ACCENT));
        badge.setPreferredSize(new Dimension(20, 20));
        badge.setMinimumSize(new Dimension(20, 20));
        badge.setMaximumSize(new Dimension(20, 20));
        return badge;
    }

    private static NavIcon iconFor(Kind kind) {
        if (kind == null) {
            return new NavIcon(NavIcon.Kind.INFO, 20, Theme.BLUE);
        }
        switch (kind) {
            case SUCCESS:
                return new NavIcon(NavIcon.Kind.CHECK, 20, Theme.GREEN);
            case WARNING:
                return new NavIcon(NavIcon.Kind.WARN, 20, Theme.AMBER);
            case ERROR:
                return new NavIcon(NavIcon.Kind.WARN, 20, Theme.RED);
            case INFO:
            default:
                return new NavIcon(NavIcon.Kind.INFO, 20, Theme.BLUE);
        }
    }

    private static Window ownerWindow(Component parent) {
        if (parent == null) {
            return null;
        }
        if (parent instanceof Window) {
            return (Window) parent;
        }
        return SwingUtilities.getWindowAncestor(parent);
    }

    private static void installEscape(JDialog dialog, Runnable onEscape) {
        dialog.getRootPane().registerKeyboardAction(
                e -> {
                    if (onEscape != null) {
                        onEscape.run();
                    }
                },
                KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                JComponent.WHEN_IN_FOCUSED_WINDOW);
    }

    private static void showDialog(JDialog dialog, Component parent) {
        dialog.pack();
        // Căn giữa cửa sổ ứng dụng, không phải theo component truyền vào: nếu parent là 1 nút nhỏ (vd Save ở
        // góc footer) thì setLocationRelativeTo(parent) đẩy dialog về góc. Ưu tiên owner window → giữa màn.
        Window owner = ownerWindow(parent);
        if (owner != null && owner.isShowing()) {
            dialog.setLocationRelativeTo(owner);
        } else if (parent != null && parent.isShowing()) {
            dialog.setLocationRelativeTo(parent);
        } else {
            dialog.setLocationRelativeTo(null);
        }
        dialog.setVisible(true);
    }
}
