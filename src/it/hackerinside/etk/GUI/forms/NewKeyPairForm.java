package it.hackerinside.etk.GUI.forms;

import java.awt.BorderLayout;
import java.awt.Font;
import java.awt.event.ActionEvent;
import java.awt.event.ItemEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.security.InvalidParameterException;
import java.security.KeyPair;
import java.security.cert.X509Certificate;

import javax.swing.ButtonGroup;
import javax.swing.DefaultComboBoxModel;
import javax.swing.DefaultListModel;
import javax.swing.DefaultListSelectionModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JSpinner;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.text.AbstractDocument;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.KeyUsage;

import it.hackerinside.etk.GUI.DialogUtils;
import it.hackerinside.etk.GUI.ETKContext;
import it.hackerinside.etk.GUI.TwoLetterFilter;
import it.hackerinside.etk.Utils.X509Builder;
import it.hackerinside.etk.Utils.X509PQCBuilder;
import it.hackerinside.etk.core.Models.PQCAlgorithms;
import it.hackerinside.etk.core.Services.KeysManagementService;

public class NewKeyPairForm {

    private static final int FORM_WIDTH = 651;
    private static final int FIELD_X = 166;

    private class KeyUsageItem {

        private final int bit;
        private final String displayName;

        public KeyUsageItem(int bit, String displayName) {
            this.bit = bit;
            this.displayName = displayName;
        }

        public int getBit() {
            return bit;
        }

        @Override
        public String toString() {
            return displayName;
        }
    }

    private JFrame frmNewKeypair;
    private JPanel panel;
    private ETKContext ctx;
    private KeysManagementService kms;
    private Runnable callback;

    // Basic fields
    private JTextField txtbCommonName;
    private JTextField txtbState;
    private JTextField txtbCountryCode;
    private JSpinner spinnerExpDays;
    private JLabel lblCommonName;

    // Purpose (PQC only)
    private JLabel lblPurpose;
    private JPanel panelPurpose;
    private JRadioButton rbSignature;
    private JRadioButton rbEncryption;

    // Algorithm / curve
    private JLabel lblAlgorithm;
    private JComboBox<String> cmbAlgorithm;

    // Advanced
    private JCheckBox chckbAdvanced;
    private JPanel panelAdvanced;
    private JCheckBox chckbECC;
    private JCheckBox chckbX500;
    private JLabel lblKeyUsage;
    private JList<KeyUsageItem> listKeyUsage;

    // Bottom
    private JLabel lblWarning;
    private JButton btnGenerateCertificate;

    /**
     * Create the application.
     */
    public NewKeyPairForm() {
        ctx = ETKContext.getInstance();
        initialize();
    }

    public void setVisible() {
        this.frmNewKeypair.setVisible(true);
    }

    public void setCallback(Runnable r) {
        this.callback = r;
    }

    /**
     * @return true when the PQC mode is active (default), false when legacy ECC is selected
     */
    private boolean isPqc() {
        return !chckbECC.isSelected();
    }

    /**
     * Initialize the contents of the frame.
     */
    private void initialize() {
        frmNewKeypair = new JFrame();
        frmNewKeypair.setResizable(false);
        frmNewKeypair.setTitle("New Keypair");
        frmNewKeypair.setBounds(100, 100, FORM_WIDTH, 560);
        frmNewKeypair.getContentPane().setLayout(new BorderLayout(0, 0));

        JLabel lblTitle = new JLabel("NEW KEYPAIR");
        lblTitle.setHorizontalAlignment(SwingConstants.CENTER);
        lblTitle.setFont(new Font("Tahoma", Font.BOLD, 27));
        frmNewKeypair.getContentPane().add(lblTitle, BorderLayout.NORTH);

        panel = new JPanel();
        frmNewKeypair.getContentPane().add(panel, BorderLayout.CENTER);
        panel.setLayout(null);

        
        // BASIC FIELDS (always visible)
        
        lblCommonName = new JLabel("Common Name:");
        lblCommonName.setFont(new Font("Tahoma", Font.PLAIN, 14));
        lblCommonName.setBounds(10, 14, 146, 17);
        panel.add(lblCommonName);

        txtbCommonName = new JTextField();
        txtbCommonName.setFont(new Font("Tahoma", Font.PLAIN, 14));
        txtbCommonName.setBounds(FIELD_X, 11, 455, 23);
        panel.add(txtbCommonName);

        JLabel lblStateName = new JLabel("State Name:");
        lblStateName.setFont(new Font("Tahoma", Font.PLAIN, 14));
        lblStateName.setBounds(10, 48, 146, 17);
        panel.add(lblStateName);

        txtbState = new JTextField();
        txtbState.setFont(new Font("Tahoma", Font.PLAIN, 14));
        txtbState.setBounds(FIELD_X, 45, 455, 23);
        panel.add(txtbState);

        JLabel lblCountryCode = new JLabel("Country Code:");
        lblCountryCode.setFont(new Font("Tahoma", Font.PLAIN, 14));
        lblCountryCode.setBounds(10, 82, 146, 17);
        panel.add(lblCountryCode);

        txtbCountryCode = new JTextField();
        txtbCountryCode.setFont(new Font("Tahoma", Font.PLAIN, 14));
        txtbCountryCode.setBounds(FIELD_X, 79, 85, 23);
        ((AbstractDocument) txtbCountryCode.getDocument()).setDocumentFilter(new TwoLetterFilter());
        panel.add(txtbCountryCode);

        JLabel lblExpire = new JLabel("Expire (Days):");
        lblExpire.setFont(new Font("Tahoma", Font.PLAIN, 14));
        lblExpire.setBounds(10, 118, 146, 17);
        panel.add(lblExpire);

        spinnerExpDays = new JSpinner();
        spinnerExpDays.setModel(new SpinnerNumberModel(Integer.valueOf(1095), Integer.valueOf(1), null, Integer.valueOf(1)));
        spinnerExpDays.setFont(new Font("Tahoma", Font.PLAIN, 16));
        spinnerExpDays.setBounds(FIELD_X, 116, 85, 23);
        panel.add(spinnerExpDays);

        
        // PURPOSE (PQC only): signature or encryption
        
        lblPurpose = new JLabel("Certificate for:");
        lblPurpose.setFont(new Font("Tahoma", Font.PLAIN, 14));
        panel.add(lblPurpose);

        panelPurpose = new JPanel(null);
        panelPurpose.setOpaque(false);

        rbSignature = new JRadioButton("Signature (sign documents)");
        rbSignature.setFont(new Font("Tahoma", Font.PLAIN, 13));
        rbSignature.setBounds(0, 0, 455, 23);
        
        panelPurpose.add(rbSignature);

        rbEncryption = new JRadioButton("Encryption (encrypt data)");
        rbEncryption.setFont(new Font("Tahoma", Font.PLAIN, 13));
        rbEncryption.setBounds(0, 25, 455, 23);
        rbEncryption.setSelected(true);
        panelPurpose.add(rbEncryption);

        ButtonGroup purposeGroup = new ButtonGroup();
        purposeGroup.add(rbSignature);
        purposeGroup.add(rbEncryption);

        // Reload the algorithm list whenever the purpose changes
        rbSignature.addItemListener(e -> {
            if (e.getStateChange() == ItemEvent.SELECTED) loadPqcAlgorithms();
        });
        rbEncryption.addItemListener(e -> {
            if (e.getStateChange() == ItemEvent.SELECTED) loadPqcAlgorithms();
        });

        panel.add(panelPurpose);

        
        // ALGORITHM / CURVE
        
        lblAlgorithm = new JLabel("Algorithm:");
        lblAlgorithm.setFont(new Font("Tahoma", Font.PLAIN, 14));
        panel.add(lblAlgorithm);

        cmbAlgorithm = new JComboBox<>();
        cmbAlgorithm.setFont(new Font("Tahoma", Font.PLAIN, 14));
        panel.add(cmbAlgorithm);

        
        // ADVANCED TOGGLE + PANEL
        
        chckbAdvanced = new JCheckBox("Show advanced options");
        chckbAdvanced.setFont(new Font("Tahoma", Font.PLAIN, 12));
        chckbAdvanced.addItemListener(e -> {
            if (e.getStateChange() != ItemEvent.SELECTED) {
                // Hiding the advanced section restores the simple defaults (PQC, no custom X.500)
                chckbECC.setSelected(false);
                chckbX500.setSelected(false);
            }
            updateLayout();
        });
        panel.add(chckbAdvanced);

        panelAdvanced = new JPanel(null);
        panelAdvanced.setOpaque(false);
        panelAdvanced.setVisible(false);
        panel.add(panelAdvanced);

        // Legacy ECC
        chckbECC = new JCheckBox("Use legacy ECC instead of Post-Quantum (not quantum-safe)");
        chckbECC.setFont(new Font("Tahoma", Font.PLAIN, 12));
        chckbECC.setBounds(FIELD_X - 10, 0, 455, 23);
        chckbECC.addItemListener(e -> {
            if (e.getStateChange() == ItemEvent.SELECTED) {
                loadECCurves();
                lblAlgorithm.setText("Curve:");
            } else {
                loadPqcAlgorithms();
                lblAlgorithm.setText("Algorithm:");
            }
            updateLayout();
        });
        panelAdvanced.add(chckbECC);

        // Custom X.500
        chckbX500 = new JCheckBox("Use a custom X.500 string");
        chckbX500.setFont(new Font("Tahoma", Font.PLAIN, 12));
        chckbX500.setBounds(FIELD_X - 10, 28, 455, 23);
        chckbX500.addItemListener(e -> {
            if (e.getStateChange() == ItemEvent.SELECTED) {
                lblCommonName.setText("X500 String:");
                txtbCountryCode.setEnabled(false);
                txtbState.setEnabled(false);
                txtbCountryCode.setText("");
                txtbState.setText("");
            } else {
                lblCommonName.setText("Common Name:");
                txtbCountryCode.setEnabled(true);
                txtbState.setEnabled(true);
            }
        });
        panelAdvanced.add(chckbX500);

        // Key usage (ECC only)
        lblKeyUsage = new JLabel("Key Usage:");
        lblKeyUsage.setFont(new Font("Tahoma", Font.PLAIN, 14));
        lblKeyUsage.setBounds(0, 60, 146, 23);
        lblKeyUsage.setVisible(false);
        panelAdvanced.add(lblKeyUsage);

        listKeyUsage = new JList<>();
        listKeyUsage.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        listKeyUsage.setSelectionModel(new DefaultListSelectionModel() {
            @Override
            public void setSelectionInterval(int index0, int index1) {
                if (isSelectedIndex(index0)) {
                    removeSelectionInterval(index0, index1);
                } else {
                    addSelectionInterval(index0, index1);
                }
            }
        });
        listKeyUsage.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                if (SwingUtilities.isRightMouseButton(e)) {
                    listKeyUsage.clearSelection();
                    loadKeyUsages(); // reset to defaults
                }
            }
        });
        listKeyUsage.setBounds(FIELD_X - 10, 60, 264, 105);
        listKeyUsage.setVisible(false);
        panelAdvanced.add(listKeyUsage);

        
        // WARNING + GENERATE
        
        lblWarning = new JLabel("<html>\r\n<p color=\"red\">\r\nThis certificate is not signed by a recognized Certificate Authority (CA) and, therefore, has no legal value for trustworthy identification by third parties.\r\n</p>\r\n</html>");
        lblWarning.setVerticalAlignment(SwingConstants.TOP);
        lblWarning.setHorizontalAlignment(SwingConstants.CENTER);
        lblWarning.setFont(new Font("Tahoma", Font.PLAIN, 15));
        panel.add(lblWarning);

        btnGenerateCertificate = new JButton("GENERATE");
        btnGenerateCertificate.addActionListener((ActionEvent e) -> generateCertificate());
        btnGenerateCertificate.setFont(new Font("Tahoma", Font.PLAIN, 16));
        panel.add(btnGenerateCertificate);

        
        // INITIAL STATE: PQC + Signature
        
        if(ctx.usePKCS11()) { // SunPKCS11 does not support PQC
        	chckbECC.setSelected(true);
        	chckbAdvanced.setSelected(true);
        	loadKeyUsages();
        	lblAlgorithm.setText("Curve:");
        	loadECCurves();
        	updateLayout();
        }else {
            loadKeyUsages();
            loadPqcAlgorithms();
            updateLayout();
        }
        kms = new KeysManagementService(ctx);
    }

    /**
     * Repositions the components according to the current mode
     * (PQC / ECC, advanced visible / hidden) and resizes the frame.
     */
    private void updateLayout() {
        boolean pqc = isPqc();
        boolean advanced = chckbAdvanced.isSelected();

        int y = 156;

        // Purpose (PQC only)
        lblPurpose.setVisible(pqc);
        panelPurpose.setVisible(pqc);
        if (pqc) {
            lblPurpose.setBounds(10, y + 2, 146, 17);
            panelPurpose.setBounds(FIELD_X - 4, y - 4, 460, 52);
            y += 58;
        }

        // Algorithm / curve
        lblAlgorithm.setBounds(10, y + 3, 146, 17);
        cmbAlgorithm.setBounds(FIELD_X, y, 330, 24);
        y += 42;

        // Advanced toggle
        chckbAdvanced.setBounds(FIELD_X - 4, y, 300, 23);
        y += 30;

        // Advanced panel
        panelAdvanced.setVisible(advanced);
        if (advanced) {
            lblKeyUsage.setVisible(!pqc);
            listKeyUsage.setVisible(!pqc);
            int h = pqc ? 58 : 172;
            panelAdvanced.setBounds(10, y, 610, h);
            y += h + 5;
        }

        // Warning + button
        y += 10;
        lblWarning.setBounds(32, y, 570, 52);
        y += 62;
        btnGenerateCertificate.setBounds(242, y, 151, 52);
        y += 52;

        // title (~40) + window decorations (~40) + bottom margin
        frmNewKeypair.setSize(FORM_WIDTH, y + 100);
        panel.revalidate();
        panel.repaint();
    }

    /**
     * Loads the PQC algorithms matching the selected purpose
     * (signature -> canSign() == true, encryption -> canSign() == false).
     */
    private void loadPqcAlgorithms() {
        boolean forSigning = rbSignature.isSelected();

        DefaultComboBoxModel<String> model = new DefaultComboBoxModel<>();
        for (PQCAlgorithms alg : PQCAlgorithms.values()) {
            if (alg.canSign == forSigning) {
                model.addElement(alg.bcName);
            }
        }
        cmbAlgorithm.setModel(model);
        if (model.getSize() > 0) {
            cmbAlgorithm.setSelectedIndex(0);
        }
    }

    private void loadECCurves() {
        cmbAlgorithm.setModel(
                new DefaultComboBoxModel<>(new String[] {
                        "secp384r1",
                        "secp521r1",
                        "brainpoolP384r1",
                        "brainpoolP512r1"
                }));
        cmbAlgorithm.setSelectedIndex(1);
    }

    private void loadKeyUsages() {
        DefaultListModel<KeyUsageItem> model = new DefaultListModel<>();

        model.addElement(new KeyUsageItem(KeyUsage.digitalSignature, "Digital Signature"));
        model.addElement(new KeyUsageItem(KeyUsage.nonRepudiation, "Non Repudiation"));
        model.addElement(new KeyUsageItem(KeyUsage.keyEncipherment, "Key Encipherment"));
        model.addElement(new KeyUsageItem(KeyUsage.dataEncipherment, "Data Encipherment"));
        model.addElement(new KeyUsageItem(KeyUsage.keyAgreement, "Key Agreement"));

        listKeyUsage.setModel(model);
        listKeyUsage.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);

        int defaultUsage =
                KeyUsage.digitalSignature |
                KeyUsage.nonRepudiation |
                KeyUsage.keyAgreement;

        for (int i = 0; i < model.size(); i++) {
            if ((defaultUsage & model.get(i).getBit()) != 0) {
                listKeyUsage.addSelectionInterval(i, i);
            }
        }
    }

    /**
     * Generate the certificate with the form data
     */
    private void generateCertificate() {
        String alg = (String) cmbAlgorithm.getSelectedItem();

        KeyPair kp = null;
        X509Certificate crt = null;

        boolean errors = false;

        try {
            if (alg == null) {
                throw new InvalidParameterException("No algorithm available for the selected options!");
            }

            if (!isPqc()) { // LEGACY ECC
            	if(ctx.usePKCS11()) {
            		kp = X509Builder.generateECKeyPair(alg, ctx.getKeystore().getProvider());
            	}else {
            		kp = X509Builder.generateECKeyPair(alg);
            	}
                
            } else { // PQC
                PQCAlgorithms pqcAlgo = PQCAlgorithms.fromString(alg);
                kp = X509PQCBuilder.generatePQCKeyPair(pqcAlgo);
            }

            if (!chckbX500.isSelected()) {
                crt = generateNormalCertificate(kp);
            } else {
                crt = generateCustomNameCertificate(kp);
            }

            if (crt != null) {
                kms.setAliasProvider(() -> DialogUtils.showInputBox(
                        null,
                        "Private key alias",
                        "Private key alias",
                        "Alias:"
                        ));

                kms.setPwdProvider((a) -> DialogUtils.showPasswordInputBox(
                        null,
                        "Private key password",
                        a,
                        "Password:"
                        ));

                kms.saveToKeystore(kp.getPrivate(), crt);
            }
        } catch (Exception e) {
            e.printStackTrace();
            DialogUtils.showMessageBox(
                    null,
                    "Error during certificate generation!",
                    "Error during certificate generation!",
                    e.getMessage(),
                    JOptionPane.ERROR_MESSAGE
                );
            errors = true;
        }

        if (!errors) {
            if (callback != null) callback.run();
            DialogUtils.showMessageBox(
                    null,
                    "Certificate generated successfully!",
                    "Certificate generated successfully!",
                    "",
                    JOptionPane.INFORMATION_MESSAGE
                );
        }
    }

    /**
     * Generates a self-signed X.509 certificate using a custom X.500 distinguished name.
     * Depending on user selections, this method creates either a standard or a PQC-based
     * certificate with the appropriate key usage and algorithm.
     *
     * @param kp the key pair used to populate and/or sign the certificate
     * @return the generated {@link X509Certificate}
     * @throws Exception if validation fails or certificate generation encounters an error
     */
    private X509Certificate generateCustomNameCertificate(KeyPair kp) throws Exception {
        String commonName = txtbCommonName.getText();
        int exp = (int) spinnerExpDays.getValue();

        if (commonName.isBlank()) throw new InvalidParameterException("Please fill in all the fields!");

        X500Name name = generateX500Name();

        if (!isPqc()) { // LEGACY ECC
            KeyUsage ku = getSelectedKeyUsage();
        	if(ctx.usePKCS11()) {
        		return X509Builder.buildCertificate(name, exp, ku, kp.getPublic(), kp.getPrivate(), ctx.getKeystore().getProvider());
        	}else {        		
        		return X509Builder.buildCertificate(name, exp, ku, kp.getPublic(), kp.getPrivate());
        	}
        } else { // PQC
            PQCAlgorithms pqcAlgo = PQCAlgorithms.fromString((String) cmbAlgorithm.getSelectedItem());
            return X509PQCBuilder.buildPQCCertificate(
                    name, exp, kp.getPublic(), kp.getPrivate(), pqcAlgo);
        }
    }

    /**
     * Generates a self-signed X.509 certificate using individual subject fields
     * (Common Name, State, Country). Depending on user selections, this method creates
     * either a standard or a PQC-based certificate.
     *
     * @param kp the key pair used to populate and/or sign the certificate
     * @return the generated {@link X509Certificate}
     * @throws Exception if input validation fails or certificate generation encounters an error
     */
    private X509Certificate generateNormalCertificate(KeyPair kp) throws Exception {
        String commonName = txtbCommonName.getText();
        String state = txtbState.getText();
        String country = txtbCountryCode.getText().toUpperCase();
        int exp = (int) spinnerExpDays.getValue();

        if (commonName.isBlank() || country.isBlank() || state.isBlank())
            throw new InvalidParameterException("Please fill in all the fields!");

        if (country.length() != 2) {
            throw new InvalidParameterException("Country code must have 2 letters!");
        }

        if (!isPqc()) { // LEGACY ECC
            KeyUsage ku = getSelectedKeyUsage();
            if(ctx.usePKCS11()) {
            	return X509Builder.buildCertificate(commonName, country, state, exp, ku, kp.getPublic(), kp.getPrivate(),ctx.getKeystore().getProvider());
        	}else {        		
        		return X509Builder.buildCertificate(commonName, country, state, exp, ku, kp.getPublic(), kp.getPrivate());
        	}
        } else { // PQC
            PQCAlgorithms pqcAlgo = PQCAlgorithms.fromString((String) cmbAlgorithm.getSelectedItem());
            return X509PQCBuilder.buildPQCCertificate(
                    commonName, country, state, exp, kp.getPublic(), kp.getPrivate(), pqcAlgo);
        }
    }

    /**
     * Builds a {@link KeyUsage} object from the key usage values currently selected
     * by the user (legacy ECC only).
     *
     * @return the constructed {@link KeyUsage} representing the selected usages
     * @throws Exception if no key usage is selected or an error occurs during construction
     */
    private KeyUsage getSelectedKeyUsage() throws Exception {
        int keyUsageBits = 0;
        if (listKeyUsage.getSelectedValuesList().isEmpty())
            throw new InvalidParameterException("You must select at least one key usage!");

        for (KeyUsageItem item : listKeyUsage.getSelectedValuesList()) {
            keyUsageBits |= item.getBit();
        }

        return new KeyUsage(keyUsageBits);
    }

    /**
     * Generates an {@link X500Name} from the user-provided distinguished name string.
     *
     * @return the parsed {@link X500Name}
     * @throws InvalidParameterException if the DN cannot be parsed
     */
    private X500Name generateX500Name() {
        String dn = txtbCommonName.getText();

        try {
            return new X500Name(dn);
        } catch (IllegalArgumentException e) {
            throw new InvalidParameterException(
                    "Invalid X.500 name: " + e.getMessage() + "\n\nExample: CN=DEMO, C=IT");
        }
    }
}