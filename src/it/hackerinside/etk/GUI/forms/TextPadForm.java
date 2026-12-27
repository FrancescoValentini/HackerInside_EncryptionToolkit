package it.hackerinside.etk.GUI.forms;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.EventQueue;
import java.awt.Font;
import java.awt.GridLayout;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.MouseWheelEvent;
import java.awt.event.MouseWheelListener;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;

import javax.crypto.SecretKey;
import javax.swing.GroupLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.GroupLayout.Alignment;
import javax.swing.border.EtchedBorder;
import javax.swing.border.TitledBorder;

import it.hackerinside.etk.GUI.DialogUtils;
import it.hackerinside.etk.GUI.ETKContext;
import it.hackerinside.etk.GUI.FileDialogUtils;
import it.hackerinside.etk.GUI.Utils;
import it.hackerinside.etk.GUI.DTOs.CertificateWrapper;
import it.hackerinside.etk.GUI.DTOs.SecretKeyWrapper;
import it.hackerinside.etk.GUI.Renderer.ComboBoxCertificateRenderer;
import it.hackerinside.etk.Utils.X509CertificateLoader;
import it.hackerinside.etk.Utils.X509KeyUsageValidator;
import it.hackerinside.etk.Utils.X509Utils;
import it.hackerinside.etk.core.Models.DefaultExtensions;
import it.hackerinside.etk.core.Models.EncodingOption;
import it.hackerinside.etk.core.Models.KeyUsageProfile;
import it.hackerinside.etk.core.Models.PQCAlgorithms;
import it.hackerinside.etk.core.Models.SymmetricAlgorithms;
import it.hackerinside.etk.core.Services.DecryptionService;
import it.hackerinside.etk.core.Services.EncryptionService;
import it.hackerinside.etk.core.keystore.AbstractKeystore;

import javax.swing.LayoutStyle.ComponentPlacement;
import javax.swing.JTabbedPane;
import javax.swing.JTextField;
import javax.swing.JCheckBox;
import javax.swing.JPasswordField;

public class TextPadForm {
	private record DecryptionKey(Object key, String alias) {}
	
	private JFrame frmEncryptedNote;
	private JTextField txtbRecipientFile;
	private ETKContext ctx;
	private JComboBox<SymmetricAlgorithms> cmbEncAlgorithm;
	private JComboBox<CertificateWrapper> cmbRecipientCert;
	private X509Certificate recipient;
	private JTextArea txtbData;
	private JButton btnDecrypt;
	private JCheckBox chckbUseSKI;
	private DecryptionService dc;
	private EncryptionService ec;
	private JComboBox<SecretKeyWrapper> cmbSymmetricKeys;
	private JTabbedPane tabbedPane;
	private String symmetricRecipient;
	private JPanel pwdPanel;
	private JPasswordField txtbPassword;
	private JPanel pnlKnownCert;
	private JPanel pnlFileCert;
	private JPanel pnlSymmetricEncryption;
	/**
	 * Launch the application.
	 */
	public static void main(String[] args) {
		EventQueue.invokeLater(new Runnable() {
			public void run() {
				try {
					TextPadForm window = new TextPadForm();
					window.frmEncryptedNote.setVisible(true);
				} catch (Exception e) {
					e.printStackTrace();
				}
			}
		});
	}

	/**
	 * Create the application.
	 */
	public TextPadForm() {
		ctx = ETKContext.getInstance();
		initialize();
	}
	
	public void setVisible() {
		this.frmEncryptedNote.setVisible(true);
	}

	/**
	 * Initialize the contents of the frame.
	 */
	private void initialize() {
		frmEncryptedNote = new JFrame();
		frmEncryptedNote.setTitle("HackerInside Encryption Toolkit | Notepad");
		frmEncryptedNote.setBounds(100, 100, 1048, 766);
		
		JPanel panel = new JPanel();

		frmEncryptedNote.getContentPane().add(panel, BorderLayout.CENTER);

		JPanel panel_1 = new JPanel();
		panel_1.setBorder(new TitledBorder(new EtchedBorder(EtchedBorder.LOWERED, new Color(255, 255, 255), new Color(160, 160, 160)), "", TitledBorder.LEADING, TitledBorder.TOP, null, new Color(0, 0, 0)));

		txtbData = new JTextArea();
		txtbData.setLineWrap(true);
		txtbData.setToolTipText("");
		txtbData.setFont(new Font("Monospaced", Font.PLAIN, 14));


		JScrollPane scrollPane = new JScrollPane(txtbData, JScrollPane.VERTICAL_SCROLLBAR_ALWAYS, JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);

		JButton btnEncrypt = new JButton("ENCRYPT");

		btnEncrypt.setFont(new Font("Tahoma", Font.BOLD, 13));

		btnDecrypt = new JButton("DECRYPT");

		btnDecrypt.setFont(new Font("Tahoma", Font.BOLD, 13));



		// TextArea prefs
		txtbData.setWrapStyleWord(true);
		txtbData.setLineWrap(true);

		JPopupMenu popupMenu = new JPopupMenu();
		

		popupMenu.setLayout(new GridLayout(2, 1, 0, 3)); 

		JButton btnOpenFile = new JButton("Open File");
		JButton btnSaveFile = new JButton("Save File");

		Dimension buttonSize = new Dimension(85, 30);
		btnOpenFile.setPreferredSize(buttonSize);
		btnSaveFile.setPreferredSize(buttonSize);

		popupMenu.add(btnOpenFile);
		popupMenu.add(btnSaveFile);
		
		addPopup(txtbData, popupMenu);

		GroupLayout gl_panel = new GroupLayout(panel);
		gl_panel.setHorizontalGroup(
			gl_panel.createParallelGroup(Alignment.TRAILING)
				.addGroup(gl_panel.createSequentialGroup()
					.addGap(10)
					.addGroup(gl_panel.createParallelGroup(Alignment.TRAILING)
						.addComponent(panel_1, Alignment.LEADING, GroupLayout.DEFAULT_SIZE, 1012, Short.MAX_VALUE)
						.addComponent(scrollPane, Alignment.LEADING, GroupLayout.DEFAULT_SIZE, 1012, Short.MAX_VALUE))
					.addGap(10))
		);
		gl_panel.setVerticalGroup(
			gl_panel.createParallelGroup(Alignment.LEADING)
				.addGroup(gl_panel.createSequentialGroup()
					.addContainerGap()
					.addComponent(panel_1, GroupLayout.PREFERRED_SIZE, 116, GroupLayout.PREFERRED_SIZE)
					.addPreferredGap(ComponentPlacement.UNRELATED)
					.addComponent(scrollPane, GroupLayout.DEFAULT_SIZE, 742, Short.MAX_VALUE)
					.addContainerGap())
		);
		
		tabbedPane = new JTabbedPane(JTabbedPane.TOP);
		tabbedPane.setFont(new Font("Tahoma", Font.PLAIN, 16));
		
		cmbEncAlgorithm = new JComboBox<SymmetricAlgorithms>();
		cmbEncAlgorithm.setFont(new Font("Tahoma", Font.PLAIN, 16));
		
		JLabel lblEncryptionAlgorithm = new JLabel("Encryption Algorithm:");
		lblEncryptionAlgorithm.setFont(new Font("Tahoma", Font.PLAIN, 16));
		
		 chckbUseSKI = new JCheckBox("Use SKI");
		chckbUseSKI.setFont(new Font("Tahoma", Font.PLAIN, 16));
		GroupLayout gl_panel_1 = new GroupLayout(panel_1);
		gl_panel_1.setHorizontalGroup(
			gl_panel_1.createParallelGroup(Alignment.LEADING)
				.addGroup(gl_panel_1.createSequentialGroup()
					.addContainerGap()
					.addComponent(tabbedPane, GroupLayout.PREFERRED_SIZE, 557, GroupLayout.PREFERRED_SIZE)
					.addPreferredGap(ComponentPlacement.RELATED)
					.addGroup(gl_panel_1.createParallelGroup(Alignment.LEADING)
						.addGroup(gl_panel_1.createSequentialGroup()
							.addGroup(gl_panel_1.createParallelGroup(Alignment.LEADING)
								.addGroup(gl_panel_1.createSequentialGroup()
									.addComponent(btnEncrypt, GroupLayout.DEFAULT_SIZE, 208, Short.MAX_VALUE)
									.addPreferredGap(ComponentPlacement.UNRELATED))
								.addGroup(gl_panel_1.createSequentialGroup()
									.addComponent(lblEncryptionAlgorithm, GroupLayout.DEFAULT_SIZE, 208, Short.MAX_VALUE)
									.addGap(10)))
							.addGroup(gl_panel_1.createParallelGroup(Alignment.LEADING)
								.addComponent(cmbEncAlgorithm, Alignment.TRAILING, 0, 207, Short.MAX_VALUE)
								.addComponent(btnDecrypt, Alignment.TRAILING, GroupLayout.DEFAULT_SIZE, 207, Short.MAX_VALUE)))
						.addComponent(chckbUseSKI))
					.addContainerGap())
		);
		gl_panel_1.setVerticalGroup(
			gl_panel_1.createParallelGroup(Alignment.LEADING)
				.addGroup(gl_panel_1.createSequentialGroup()
					.addGap(6)
					.addGroup(gl_panel_1.createParallelGroup(Alignment.LEADING)
						.addComponent(tabbedPane, GroupLayout.PREFERRED_SIZE, 84, GroupLayout.PREFERRED_SIZE)
						.addGroup(gl_panel_1.createSequentialGroup()
							.addGroup(gl_panel_1.createParallelGroup(Alignment.BASELINE)
								.addComponent(btnDecrypt, GroupLayout.PREFERRED_SIZE, 36, GroupLayout.PREFERRED_SIZE)
								.addComponent(btnEncrypt, GroupLayout.PREFERRED_SIZE, 36, GroupLayout.PREFERRED_SIZE))
							.addPreferredGap(ComponentPlacement.RELATED)
							.addGroup(gl_panel_1.createParallelGroup(Alignment.BASELINE)
								.addComponent(cmbEncAlgorithm, GroupLayout.PREFERRED_SIZE, 28, GroupLayout.PREFERRED_SIZE)
								.addComponent(lblEncryptionAlgorithm, GroupLayout.PREFERRED_SIZE, 20, GroupLayout.PREFERRED_SIZE))))
					.addContainerGap(22, Short.MAX_VALUE))
				.addGroup(Alignment.TRAILING, gl_panel_1.createSequentialGroup()
					.addContainerGap(76, Short.MAX_VALUE)
					.addComponent(chckbUseSKI)
					.addContainerGap())
		);
		
		pnlKnownCert = new JPanel();
		pnlKnownCert.setLayout(null);
		tabbedPane.addTab("Known Certificates", null, pnlKnownCert, null);
		
		cmbRecipientCert = new JComboBox();
		cmbRecipientCert.setFont(new Font("Tahoma", Font.PLAIN, 16));
		cmbRecipientCert.setBounds(10, 11, 414, 28);
		pnlKnownCert.add(cmbRecipientCert);
		
		JButton btnCertDetails = new JButton("DETAILS");


		btnCertDetails.setFont(new Font("Tahoma", Font.PLAIN, 14));
		btnCertDetails.setBounds(434, 11, 108, 28);
		pnlKnownCert.add(btnCertDetails);
		
		pnlFileCert = new JPanel();
		pnlFileCert.setLayout(null);
		tabbedPane.addTab("File", null, pnlFileCert, null);
		
		JButton btnOpenCertFile = new JButton("...");

		btnOpenCertFile.setFont(new Font("Tahoma", Font.PLAIN, 14));
		btnOpenCertFile.setBounds(481, 12, 61, 25);
		pnlFileCert.add(btnOpenCertFile);
		
		txtbRecipientFile = new JTextField();
		txtbRecipientFile.setFont(new Font("Tahoma", Font.PLAIN, 16));
		txtbRecipientFile.setColumns(10);
		txtbRecipientFile.setBounds(10, 11, 448, 26);
		pnlFileCert.add(txtbRecipientFile);
		
		pnlSymmetricEncryption = new JPanel();
		tabbedPane.addTab("Symmetric", null, pnlSymmetricEncryption, null);
		pnlSymmetricEncryption.setLayout(null);
		
		cmbSymmetricKeys = new JComboBox();
		cmbSymmetricKeys.setFont(new Font("Tahoma", Font.PLAIN, 16));
		cmbSymmetricKeys.setBounds(10, 11, 532, 28);
		pnlSymmetricEncryption.add(cmbSymmetricKeys);
		
		pwdPanel = new JPanel();
		tabbedPane.addTab("Password", null, pwdPanel, null);
		pwdPanel.setLayout(null);

		JLabel lblNewLabel = new JLabel("Password:");
		lblNewLabel.setFont(new Font("Tahoma", Font.PLAIN, 17));
		lblNewLabel.setBounds(10, 11, 120, 25);
		pwdPanel.add(lblNewLabel);

		txtbPassword = new JPasswordField();
		txtbPassword.setFont(new Font("Tahoma", Font.PLAIN, 16));
		txtbPassword.setBounds(143, 11, 399, 26);
		pwdPanel.add(txtbPassword);
		
		
		panel_1.setLayout(gl_panel_1);
		panel.setLayout(gl_panel);
		
		scrollPane.addMouseWheelListener(new MouseWheelListener() { // Mouse wheel zoom
			public void mouseWheelMoved(MouseWheelEvent e) {
				if (e.isControlDown()) { 
					txtbData.setFont(new java.awt.Font(txtbData.getFont().getFontName(), txtbData.getFont().getStyle(),
							e.getUnitsToScroll() > 0 ? txtbData.getFont().getSize() - 2 
									: txtbData.getFont().getSize() + 2));
				}
			}
		});
		
		// Open file button
		btnOpenFile.addActionListener(new ActionListener() {
			public void actionPerformed(ActionEvent e) {
				File f = FileDialogUtils.openFileDialog(null, "Open Encrypted Text File", ".", 
			            DefaultExtensions.CRYPTO_P7E);
				
				if(f != null) {
					txtbData.setText(readTextFile(f));
				}

			}
		});
		
		// Save file button
		btnSaveFile.addActionListener(new ActionListener() {
			public void actionPerformed(ActionEvent e) {
				File f = FileDialogUtils.saveFileDialog(null,
			            "Save encrypted text file",
			            java.time.LocalDate.now().format(java.time.format.DateTimeFormatter.ofPattern("dd-MM-yyyy")) + ".txt",
			            DefaultExtensions.CRYPTO_P7E);
				
				if(f != null) {
					writeTextToFile(f,txtbData.getText().toString());
				}

			}
		});
		
		
		cmbRecipientCert.addActionListener(e -> {
			CertificateWrapper selected = (CertificateWrapper) cmbRecipientCert.getSelectedItem();
			if (selected != null) {
				try {
					this.recipient = selected.getKeystore().getCertificate(selected.getAlias());
				} catch (KeyStoreException e1) {
					e1.printStackTrace();
				}
			}else {
				this.recipient = null;
			}
		});
		
		
		
		cmbSymmetricKeys.addActionListener(e -> {
			SecretKeyWrapper selected = (SecretKeyWrapper) cmbSymmetricKeys.getSelectedItem();
			if (selected != null) this.symmetricRecipient = selected.getAlias();
			else this.symmetricRecipient = null;
		});
		
		
		btnCertDetails.addActionListener(new ActionListener() {
			public void actionPerformed(ActionEvent e) {
				showRecipientDetails();
			}
		});

		
		btnEncrypt.addActionListener(new ActionListener() {
			public void actionPerformed(ActionEvent e) {
				
				if(tabbedPane.getSelectedComponent() == pnlSymmetricEncryption) {
					symetricKeyEncrypt();
				}else if(tabbedPane.getSelectedComponent() == pwdPanel) {
					passwordEncrypt();
				}else {
					encrypt();
				}
			}
		});
		
		btnDecrypt.addActionListener(new ActionListener() {
			public void actionPerformed(ActionEvent e) {
				decrypt();
			}
		});
		
		btnOpenCertFile.addActionListener(new ActionListener() {
			public void actionPerformed(ActionEvent e) {
				loadCertificateFromFile();
			}
		});
		

		tabbedPane.addChangeListener(e -> reset());
		
		start();
		
		
	}
	
	private void start() {
		Utils.populateSymmetricAlgorithms(this.cmbEncAlgorithm);
		this.cmbEncAlgorithm.setSelectedItem(ctx.getCipher());
		this.chckbUseSKI.setSelected(ctx.useSKI());
		this.ec = new EncryptionService(ctx);
		
		cmbRecipientCert.setRenderer(new ComboBoxCertificateRenderer());
		
		populateKnowCerts(cmbRecipientCert);
		populateSecretKeys(cmbSymmetricKeys);
		
		if (!ctx.isLoggedIn()) {
		    int index = tabbedPane.indexOfComponent(pnlSymmetricEncryption);

		    if (index >= 0) {
		        tabbedPane.setEnabledAt(index, false);
		    }
		}
		
		dc = new DecryptionService(ctx);
	}
	
	/**
	 * Displays details of the currently selected recipient certificate.
	 */
	private void showRecipientDetails() {
	    if (this.recipient != null) {
	        new CertificateDetailsForm(this.recipient);
	    }
	}
	
	/**
	 * Populates a combo box with certificates from both the personal keystore and known certificates store.
	 * Includes a null option for empty selection.
	 * 
	 * @param combo the combo box to populate with certificate wrappers
	 */
	private void populateKnowCerts(JComboBox<CertificateWrapper> combo) {
	    combo.addItem(null);


		List<AbstractKeystore> keystores = Stream.of(
		        ctx.getKeystore(),
		        ctx.getKnownCerts()
		    )
		    .filter(Objects::nonNull)
		    .toList();
		Utils.populateCerts(combo,
				keystores,
			    cert -> {
			        String alg = cert.getPublicKey().getAlgorithm();
			        boolean validCert = ctx.hideInvalidCerts() ? X509Utils.checkTimeValidity(cert) : true;
			        boolean showNonPqc = ctx.disableNonPqcKeys() ? PQCAlgorithms.isPQC(cert) : true;
				    boolean hideECC = false; /*ctx.usePKCS11() && !ctx.isPkcs11SignOnly()
				    		&& alg != null && alg.toUpperCase().contains("EC");*/
				    boolean validKeyUsages = ctx.validateKeyUsages() ? X509KeyUsageValidator.hasKeyUsage(cert, X509KeyUsageValidator.Mode.ANY, KeyUsageProfile.ENCRYPTION) : true;
			        return alg != null && validCert && !alg.toUpperCase().contains("DSA") && !hideECC && validKeyUsages && showNonPqc;
			    }
			);
	}
	
	/**
	 * Populates a combo box with SecretKey
	 * Includes a null option for empty selection.
	 * 
	 * @param combo the combo box to populate with SecretKey wrappers
	 */
	private void populateSecretKeys(JComboBox<SecretKeyWrapper> combo) {
		combo.addItem(null);
		List<AbstractKeystore> keystores = Stream.of(
		        ctx.getKeystore()
		    )
		    .filter(Objects::nonNull)
		    .toList();
		
		Utils.populateSecretKeys(combo, keystores);
	}
	
	private ByteArrayInputStream toInput(String text) {return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));}
	private String fromOutput(ByteArrayOutputStream output) {return output.toString(StandardCharsets.UTF_8);}
	private SymmetricAlgorithms getSelectedCipher() {return (SymmetricAlgorithms) cmbEncAlgorithm.getSelectedItem();}
	
	
	/**
	 * Encrypts the data in the text box using the selected symmetric algorithm and CMS encryption.
	 * The encrypted data is displayed in the same text box after successful encryption.
	 * If encryption fails, an error dialog is displayed and the original data remains unchanged.
	 */
	private void encrypt() {
		if(this.recipient == null) {
	        DialogUtils.showMessageBox(
	                null,
	                "Invalid recipient",
	                "Select a recipient!",
	                "",
	                JOptionPane.WARNING_MESSAGE
	        );
	        return;
		}
	    if (!isRecipientValid()) return;

	    SymmetricAlgorithms cipher = getSelectedCipher();
	    ByteArrayInputStream input = toInput(txtbData.getText());
	    ByteArrayOutputStream output = new ByteArrayOutputStream();

	    try {
	        ec.encrypt(
	                cipher,
	                EncodingOption.ENCODING_PEM,
	                List.of(recipient),
	                input,
	                output,
	                chckbUseSKI.isSelected(),
	                ctx.useRsaOaep()
	        );
	        txtbData.setText(fromOutput(output));

	    } catch (Exception e) {
	        showError("Error during encryption", "Error during encryption!", e);
	    }
	}
	

	/**
	 * Extracts recipient identifiers from CMS encrypted data and attempts to find a matching
	 * private key alias in the keystore.
	 *
	 * @param data The input stream containing CMS encrypted data in PEM encoding
	 * @return An Optional containing the recipient alias if found, empty Optional otherwise
	 */
	private Optional<String> findRecipientAlias(ByteArrayInputStream data) {
        Optional<String> recipient = java.util.Optional.empty();
        if(!ctx.isLoggedIn()) return recipient;
        try {
        	recipient = dc.identifyRecipient(data, EncodingOption.ENCODING_PEM);
		} catch (Exception e) {
            DialogUtils.showMessageBox(
                    null,
                    "Error",
                    "Error identifying key",
                    e.getMessage(),
                    JOptionPane.ERROR_MESSAGE
                );
			e.printStackTrace();
		}
        return recipient;
	}
	
	/**
	 * Retrieves the private key needed for decryption by first identifying the recipient
	 * from the encrypted data, then prompting the user for the key password.
	 *
	 * @return The private key for decryption, or null if no matching key is found or
	 *         password entry fails/cancels
	 * @throws Exception 
	 */
	private DecryptionKey getDecryptionKey() throws Exception {
		
		// autodetect
	    String text = txtbData.getText();
	    ByteArrayInputStream input =
	            new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
	    
	    
	    Optional<String> aliasOpt = findRecipientAlias(input);
	    
	    // Password 
	    boolean hasPassword = dc.hasPasswordRecipient(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)), EncodingOption.ENCODING_PEM);
	    if (!aliasOpt.isPresent()) {

	    	if (hasPassword) {
	    	    if (txtbPassword.getPassword().length != 0) {
	    	        return new DecryptionKey(txtbPassword.getPassword(), null);
	    	    } else {
	    	        char[] password = DialogUtils.showPasswordInputBox(
	    	                null,
	    	                "Password",
	    	                "Decryption Password",
	    	                "Password"
	    	        );

	    	        if (password == null) {
	    	            return null; // User cancelled
	    	        }

	    	        return new DecryptionKey(password, null);
	    	    }
	    	}

	        DialogUtils.showMessageBox(
	                null,
	                "Key not found!",
	                "No matching key found for decryption",
	                "",
	                JOptionPane.WARNING_MESSAGE
	        );
	    }

	    String aliasAuto =null;
	    
	    try {
	    	aliasAuto = aliasOpt.get();
	    } catch (Exception ignored) {}
	    		
	    if(aliasAuto != null) {
		    try {
		        if (ctx.getKeystore().isPrivateKey(aliasAuto)) {
		            PrivateKey priv = Utils.getPrivateKeyDialog(aliasAuto);
		            if (priv != null) return new DecryptionKey(priv, aliasAuto);
		            return null;
		        }
		    } catch (Exception ignored) {}

		    try {
		        if (ctx.getKeystore().isSecretKeyEntry(aliasAuto)) {
		            SecretKey sk = Utils.getSecretKeyDialog(aliasAuto);
		            if (sk != null) return new DecryptionKey(sk, aliasAuto);
		            return null;
		        }
		    } catch (Exception ignored) {}
	    }

		
		// user selection
	    CertificateWrapper certWrapper = (CertificateWrapper) cmbRecipientCert.getSelectedItem();
	    if (certWrapper != null && tabbedPane.getSelectedComponent() == pnlKnownCert) {
	        try {
	            String alias = certWrapper.getAlias();
	            if (ctx.getKeystore().isPrivateKey(alias)) {
	                PrivateKey priv = Utils.getPrivateKeyDialog(alias);
	                if (priv != null) return new DecryptionKey(priv, alias);
	            }
	        } catch (Exception ignored) {}
	    }

	    SecretKeyWrapper skWrapper = (SecretKeyWrapper) cmbSymmetricKeys.getSelectedItem();
	    if (skWrapper != null && tabbedPane.getSelectedComponent() == pnlSymmetricEncryption) {
	        try {
	            String alias = skWrapper.getAlias();
	            if (ctx.getKeystore().isSecretKeyEntry(alias)) {
	                SecretKey sk = Utils.getSecretKeyDialog(alias);
	                if (sk != null) return new DecryptionKey(sk, alias);
	            }
	        } catch (Exception ignored) {}
	    }
	    
	  

	    

	    return null;
	}
	
	/**
	 * Decrypts the CMS encrypted data in the text box using the corresponding private key.
	 * The decrypted data is displayed in the same text box after successful decryption.
	 * If decryption fails, an error dialog is displayed and the encrypted data remains unchanged.
	 */
	private void decrypt() {
	    DecryptionKey keyElement = null;
	    
		try {
			keyElement = getDecryptionKey();
		} catch (Exception e) {
			e.printStackTrace();
		}
	    if (keyElement == null) return;
	    Object key = keyElement.key;
	    if(key == null) return;
	    ByteArrayInputStream input = toInput(txtbData.getText());
	    ByteArrayOutputStream output = new ByteArrayOutputStream();

	    try {
	        if (key instanceof PrivateKey pk) {
	        	X509Certificate crt = ctx.getKeystore().getCertificate(keyElement.alias);
	            dc.decrypt(pk, crt, EncodingOption.ENCODING_PEM, input, output);
	        } else if (key instanceof SecretKey sk) {
	            dc.decrypt(sk, EncodingOption.ENCODING_PEM, input, output);
	        } else if (key instanceof char[] pwd) {
	        	dc.decrypt(pwd, EncodingOption.ENCODING_PEM, input, output);
	        }
	        else {
	            throw new IllegalStateException("Unsupported key type");
	        }

	        txtbData.setText(fromOutput(output));

	    } catch (Exception e) {
	        showError("Error during decryption", "Error during decryption!", e);
	    }
	}
	
	private void symetricKeyEncrypt() {
		if(this.symmetricRecipient == null || symmetricRecipient.isEmpty()) {
	        DialogUtils.showMessageBox(
	                null,
	                "Invalid recipient",
	                "Select a recipient!",
	                "",
	                JOptionPane.WARNING_MESSAGE
	        );
	        return;
		}
	    SecretKey sk = Utils.getSecretKeyDialog(symmetricRecipient);
	    if (sk == null) return;

	    Map<byte[], SecretKey> keys = Map.of(
	            symmetricRecipient.getBytes(StandardCharsets.UTF_8), sk
	    );

	    ByteArrayInputStream input = toInput(txtbData.getText());
	    ByteArrayOutputStream output = new ByteArrayOutputStream();

	    try {
	        ec.encrypt(
	                getSelectedCipher(),
	                EncodingOption.ENCODING_PEM,
	                Collections.emptyList(),
	                keys,
	                input,
	                output,
	                chckbUseSKI.isSelected(),
	                ctx.useRsaOaep()
	        );
	        txtbData.setText(fromOutput(output));

	    } catch (Exception e) {
	        showError("Error during encryption", "Error during encryption!", e);
	    }
	}
	
	private void passwordEncrypt() {
		char[] pwd = txtbPassword.getPassword();
		if(pwd == null || pwd.length == 0) {
	        DialogUtils.showMessageBox(
	                null,
	                "Invalid recipient",
	                "Set a password!",
	                "",
	                JOptionPane.WARNING_MESSAGE
	        );
	        return;
		}
		
		ByteArrayInputStream input = toInput(txtbData.getText());
	    ByteArrayOutputStream output = new ByteArrayOutputStream();

	    try {
	        ec.encrypt(
	                getSelectedCipher(),
	                EncodingOption.ENCODING_PEM,
	                Collections.emptyList(),
	                Collections.emptyMap(),
	                List.of(pwd),
	                input,
	                output,
	                chckbUseSKI.isSelected(),
	                ctx.useRsaOaep()
	        );
	        txtbData.setText(fromOutput(output));

	    } catch (Exception e) {
	        showError("Error during encryption", "Error during encryption!", e);
	    }
	}
	
	/**
	 * Adds a popup menu trigger to the specified component.
	 *
	 * @param component The component to which the popup menu should be attached
	 * @param popup The popup menu to display when the component is right-clicked
	 */
	private void addPopup(Component component, final JPopupMenu popup) { 
		component.addMouseListener(new MouseAdapter() {
			public void mousePressed(MouseEvent e) {
				if (e.isPopupTrigger()) {
					showMenu(e);
				}
			}
			public void mouseReleased(MouseEvent e) {
				if (e.isPopupTrigger()) {
					showMenu(e);
				}
			}
			private void showMenu(MouseEvent e) {
				popup.show(e.getComponent(), e.getX(), e.getY());
			}
		});
	}

	/**
	 * Reads the entire content of a text file and returns it as a single string.
	 *
	 * @param f The file to read from
	 * @return The complete content of the file as a string, or empty string if file not found
	 */
	private String readTextFile(File file) {
	    StringBuilder sb = new StringBuilder();

	    try (BufferedReader reader = Files.newBufferedReader(file.toPath(), StandardCharsets.UTF_8)) {

	        char[] buffer = new char[8192];
	        int n;

	        while ((n = reader.read(buffer)) != -1) {
	            sb.append(buffer, 0, n);
	        }

	    } catch (IOException e) {
	        showError("Error reading the file","An error occurred while reading the file.",e);
	        e.printStackTrace();
	    }

	    return sb.toString();
	}


	/**
	 * Writes text data to a specified file.
	 *
	 * @param f The file to write to
	 * @param data The text data to write to the file
	 */
	private void writeTextToFile(File file, String data) {
	    try (BufferedWriter writer = Files.newBufferedWriter(file.toPath(), StandardCharsets.UTF_8)) {
	        writer.write(data);
	    } catch (IOException e) {
	        showError("Error writing the file","An error occurred while writing the file.",e);
	        e.printStackTrace();
	    }
	}
	
	/**
	 * Loads a recipient certificate from a file selected via file dialog.
	 */
	private void loadCertificateFromFile() {
	    File certFile = FileDialogUtils.openFileDialog(
	            null,
	            "Select recipient certificate",
	            ".",
	            DefaultExtensions.CRYPTO_PEM,
	            DefaultExtensions.CRYPTO_CER,
	            DefaultExtensions.CRYPTO_CRT,
	            DefaultExtensions.CRYPTO_DER
	    );

	    if (certFile != null) {
	    	txtbRecipientFile.setText(certFile.getAbsolutePath());
	        this.recipient = loadX509Certificate(certFile);
	    }
	}

	/**
	 * Loads an X.509 certificate from the specified file.
	 * 
	 * @param certFile the file containing the certificate
	 * @return the loaded X509Certificate, or null if loading failed
	 */
	private X509Certificate loadX509Certificate(File certFile) {
	    try {
	        return X509CertificateLoader.loadFromFile(certFile);
	    } catch (CertificateException | IOException e) {
	        e.printStackTrace();
			DialogUtils.showMessageBox(null, "Invalid certificate", "Invalid certificate!", 
			        e.getMessage(), 
			        JOptionPane.ERROR_MESSAGE);
	        return null;
	    }
	}
		
	private void showError(String title, String message, Exception e) {
	    DialogUtils.showMessageBox(
	            null,
	            title,
	            message,
	            e.getMessage(),
	            JOptionPane.ERROR_MESSAGE
	    );
	    e.printStackTrace();
	}
	
	private boolean isRecipientValid() {
	    if (!Utils.acceptX509Certificate(recipient)) return false;

	    return !ctx.validateKeyUsages() ||
	           Utils.validateCertFlags(recipient, KeyUsageProfile.ENCRYPTION);
	}
	private void reset() {
		this.cmbRecipientCert.setSelectedItem(null);
		this.cmbSymmetricKeys.setSelectedItem(null);
		this.symmetricRecipient = null;
		this.txtbPassword.setText("");
		this.recipient = null;

	}
}
