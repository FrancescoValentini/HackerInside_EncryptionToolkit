package it.hackerinside.etk.GUI;



import it.hackerinside.etk.Utils.X509Utils;


import com.formdev.flatlaf.FlatClientProperties;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.security.auth.x500.X500Principal;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import it.hackerinside.etk.GUI.icons.WarningIcon;
/**
 * Modal dialog asking the user to explicitly trust a certificate (direct trust model).
 * Self-signed certificates are treated as perfectly normal: the user decides.
 *
 * Usage:
 * <pre>
 *   private boolean certImportWarning(X509Certificate crt) {
 *       return CertificateImportDialog.show(null, crt);
 *   }
 * </pre>
 */
public final class CertificateImportDialog {

	private static final Color WARN_COLOR   = new Color(0xF5A623);
	private static final Color DANGER_COLOR = new Color(0xC62828);
	private static final Color OK_COLOR     = new Color(0x2E7D32);

	/** Maximum width (px) of a detail value; longer values are cut with "..." */
	private static final int VALUE_MAX_WIDTH = 330;

	private CertificateImportDialog() {
	}

	/**
	 * Shows the dialog and blocks until the user decides.
	 *
	 * @param parent component used to locate the dialog; can be null
	 * @param crt    the certificate to be imported
	 * @return true if the user chose "Trust & Import", false otherwise
	 */
	public static boolean show(Component parent, X509Certificate crt) {
		Window owner = parent != null
				? SwingUtilities.getWindowAncestor(parent)
						: KeyboardFocusManager.getCurrentKeyboardFocusManager().getActiveWindow();

		JDialog dialog = new JDialog(owner, "Import Certificate", Dialog.ModalityType.APPLICATION_MODAL);
		final boolean[] result = {false};

		//  Header: big icon + title + explanation 
		JLabel iconLabel = new JLabel(new WarningIcon(64, WARN_COLOR));
		iconLabel.setVerticalAlignment(SwingConstants.TOP);

		JLabel titleLabel = new JLabel("Trust this certificate?");
		titleLabel.putClientProperty(FlatClientProperties.STYLE, "font: +6 bold");

		JLabel subtitleLabel = new JLabel(
				"<html><body style='width:380px'>" +
						"You are about to import a certificate and mark it as <b>trusted</b>.<br><br>" +
						"<b>Compare the fingerprint below with the one provided by the certificate's owner "
						+ "through a trusted channel.</b> If it does not match exactly, cancel." +
				"</body></html>");

		JPanel textBox = new JPanel();
		textBox.setLayout(new BoxLayout(textBox, BoxLayout.Y_AXIS));
		textBox.setOpaque(false);
		titleLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
		subtitleLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
		textBox.add(titleLabel);
		textBox.add(Box.createVerticalStrut(8));
		textBox.add(subtitleLabel);

		JPanel header = new JPanel(new BorderLayout(18, 0));
		header.setOpaque(false);
		header.add(iconLabel, BorderLayout.WEST);
		header.add(textBox, BorderLayout.CENTER);

		//  Certificate details 
		DateTimeFormatter fmt = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")
				.withZone(ZoneId.systemDefault());
		String validity = fmt.format(crt.getNotBefore().toInstant())
				+ "  -->  " + fmt.format(crt.getNotAfter().toInstant());

		String status;
		Color statusColor;
		try {
			crt.checkValidity();
			status = "Currently valid";
			statusColor = OK_COLOR;
		} catch (CertificateExpiredException e) {
			status = "EXPIRED";
			statusColor = DANGER_COLOR;
		} catch (CertificateNotYetValidException e) {
			status = "NOT YET VALID";
			statusColor = DANGER_COLOR;
		}

		JPanel details = new JPanel(new GridBagLayout());
		details.setBorder(BorderFactory.createCompoundBorder(
				BorderFactory.createLineBorder(UIManager.getColor("Component.borderColor")),
				new EmptyBorder(10, 12, 10, 12)));
		int row = 0;
		addDetailRow(details, row++, "Subject", getCommonName(crt.getSubjectX500Principal()), null);
		addDetailRow(details, row++, "Issuer", getCommonName(crt.getIssuerX500Principal()), null);
		addDetailRow(details, row++, "Valid", validity, null);
		addDetailRow(details, row++, "Status", status, statusColor);
		addDetailRow(details, row++, "Serial", crt.getSerialNumber().toString(16).toUpperCase(), null);

		//  Fingerprint 
		final String fingerprint =
				X509Utils.formatFingerprint(X509Utils.getCertificateFingerprint(crt));

		JLabel fpTitle = new JLabel("SHA-256 Fingerprint");
		fpTitle.putClientProperty(FlatClientProperties.STYLE, "font: bold");

		JTextArea fpArea = new JTextArea(fingerprint, 3, 40);
		fpArea.setEditable(false);
		fpArea.setLineWrap(true);
		fpArea.setWrapStyleWord(false);
		fpArea.setFont(new Font(Font.MONOSPACED, Font.BOLD, 16));
		fpArea.setBorder(new EmptyBorder(8, 10, 8, 10));
		fpArea.putClientProperty(FlatClientProperties.STYLE, "background: $TextField.background");
		JScrollPane fpScroll = new JScrollPane(fpArea);
		fpScroll.setBorder(BorderFactory.createLineBorder(WARN_COLOR, 2));

		JButton copyBtn = new JButton("Copy");
		copyBtn.setFocusable(false);
		copyBtn.addActionListener(e -> {
			Toolkit.getDefaultToolkit().getSystemClipboard()
			.setContents(new StringSelection(fingerprint), null);
			copyBtn.setText("Copied \u2713");
		});

		JPanel fpHeader = new JPanel(new BorderLayout());
		fpHeader.setOpaque(false);
		fpHeader.add(fpTitle, BorderLayout.WEST);
		fpHeader.add(copyBtn, BorderLayout.EAST);

		JPanel fpPanel = new JPanel(new BorderLayout(0, 6));
		fpPanel.setOpaque(false);
		fpPanel.add(fpHeader, BorderLayout.NORTH);
		fpPanel.add(fpScroll, BorderLayout.CENTER);

		//  Confirmation checkbox + buttons 
		JCheckBox verified = new JCheckBox("I have verified that this fingerprint matches the expected value");

		JButton cancelBtn = new JButton("Cancel");
		cancelBtn.putClientProperty(FlatClientProperties.STYLE, "font: bold; minimumWidth: 100");
		cancelBtn.addActionListener(e -> dialog.dispose());

		JButton trustBtn = new JButton("Trust & Import");
		trustBtn.putClientProperty(FlatClientProperties.STYLE,
				"background: #C62828; foreground: #FFFFFF; hoverBackground: #D32F2F; " +
				"pressedBackground: #B71C1C; focusedBackground: #C62828; font: bold; minimumWidth: 130");
		trustBtn.setEnabled(false);
		trustBtn.addActionListener(e -> {
			result[0] = true;
			dialog.dispose();
		});
		verified.addActionListener(e -> trustBtn.setEnabled(verified.isSelected()));

		JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
		buttons.setOpaque(false);
		buttons.add(cancelBtn);
		buttons.add(trustBtn);

		JPanel footer = new JPanel(new BorderLayout(0, 12));
		footer.setOpaque(false);
		footer.add(verified, BorderLayout.NORTH);
		footer.add(buttons, BorderLayout.SOUTH);

		//  Assemble 
		JPanel center = new JPanel();
		center.setOpaque(false);
		center.setLayout(new BoxLayout(center, BoxLayout.Y_AXIS));
		details.setAlignmentX(Component.LEFT_ALIGNMENT);
		fpPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
		center.add(details);
		center.add(Box.createVerticalStrut(14));
		center.add(fpPanel);

		JPanel content = new JPanel(new BorderLayout(0, 16));
		content.setBorder(new EmptyBorder(20, 20, 16, 20));
		content.add(header, BorderLayout.NORTH);
		content.add(center, BorderLayout.CENTER);
		content.add(footer, BorderLayout.SOUTH);

		dialog.setContentPane(content);
		dialog.getRootPane().setDefaultButton(cancelBtn);   // Enter = safe choice
		dialog.getRootPane().registerKeyboardAction(        // Esc = cancel
				e -> dialog.dispose(),
				KeyStroke.getKeyStroke("ESCAPE"),
				JComponent.WHEN_IN_FOCUSED_WINDOW);
		dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
		dialog.pack();
		dialog.setResizable(false);
		dialog.setLocationRelativeTo(owner);
		cancelBtn.requestFocusInWindow();
		dialog.setVisible(true);   // blocks until closed

		return result[0];
	}

	/** Returns the Common Name (CN) of the principal, or "N/A" if there is none. */
	private static String getCommonName(X500Principal principal) {
		try {
			LdapName ldapName = new LdapName(principal.getName(X500Principal.RFC2253));
			for (int i = ldapName.size() - 1; i >= 0; i--) {
				Rdn rdn = ldapName.getRdn(i);
				if ("CN".equalsIgnoreCase(rdn.getType())) {
					String cn = String.valueOf(rdn.getValue()).trim();
					if (!cn.isEmpty()) {
						return cn;
					}
				}
			}
		} catch (InvalidNameException ignored) {
			// fall through
		}
		return "N/A";
	}

	private static void addDetailRow(JPanel panel, int row, String label, String value, Color valueColor) {
		GridBagConstraints c = new GridBagConstraints();
		c.gridy = row;
		c.anchor = GridBagConstraints.NORTHWEST;

		JLabel l = new JLabel(label);
		l.putClientProperty(FlatClientProperties.STYLE, "font: bold; foreground: $Label.disabledForeground");
		c.gridx = 0;
		c.weightx = 0;
		c.insets = new Insets(3, 0, 3, 12);
		panel.add(l, c);

		// Single-line label with a capped width: long values are cut with "..." instead of
		// stretching the dialog, and the full text is available as a tooltip.
		JLabel v = new JLabel(value) {
			@Override
			public Dimension getPreferredSize() {
				Dimension d = super.getPreferredSize();
				d.width = Math.min(d.width, VALUE_MAX_WIDTH);
				return d;
			}

			@Override
			public Dimension getMinimumSize() {
				Dimension d = super.getMinimumSize();
				d.width = Math.min(d.width, VALUE_MAX_WIDTH);
				return d;
			}
		};
		v.setToolTipText(value);
		if (valueColor != null) {
			v.setForeground(valueColor);
			v.putClientProperty(FlatClientProperties.STYLE, "font: bold");
		}
		c.gridx = 1;
		c.weightx = 1;
		c.fill = GridBagConstraints.HORIZONTAL;
		c.insets = new Insets(3, 0, 3, 0);
		panel.add(v, c);
	}

	
}