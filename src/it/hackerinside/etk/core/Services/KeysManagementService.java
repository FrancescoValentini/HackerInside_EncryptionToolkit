package it.hackerinside.etk.core.Services;

import java.io.File;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.UnrecoverableKeyException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import it.hackerinside.etk.GUI.ETKContext;
import it.hackerinside.etk.GUI.DTOs.CertificateTableRow;
import it.hackerinside.etk.GUI.DTOs.KeysLocations;
import it.hackerinside.etk.core.keystore.AbstractKeystore;
import it.hackerinside.etk.core.keystore.PKCS12Keystore;

public class KeysManagementService {
	private final ETKContext ctx;
	PasswordProvider pwdProvider;
	ConfirmationProvider confirmationProvider;
	AliasProvider aliasProvider;
	PasswordProvider newPwdProvider;
	PasswordProvider confirmPwdProvider;
	CertificateValidationProvider certValProvider;
	NamedPasswordProvider namedPasswordProvider;
	
	
	public KeysManagementService(ETKContext ctx) {
		this.ctx = ctx;
	}

	public void setPwdProvider(PasswordProvider pwdProvider) {this.pwdProvider = pwdProvider;}
	public void setPwdProvider(NamedPasswordProvider namedPasswordProvider) {this.namedPasswordProvider = namedPasswordProvider;}
	public void setConfirmationProvider(ConfirmationProvider confirmationProvider) {this.confirmationProvider = confirmationProvider;}
	public void setAliasProvider(AliasProvider aliasProvider) {this.aliasProvider = aliasProvider;}
	public void setConfirmPwdProvider(PasswordProvider provider) { this.confirmPwdProvider = provider; }
	public void setNewPwdProvider(PasswordProvider provider) { this.newPwdProvider = provider; }
	public void setCertificateValidationProvider(CertificateValidationProvider certValProvider) {this.certValProvider = certValProvider;}
	private <T> T requireProvider(T provider, String name) {
		Objects.requireNonNull(provider,name + " is not set");
	    return provider;
	}
	
	public char[] invokePwdProvider() {return requireProvider(pwdProvider, "PasswordProvider").getPassword();}
	public char[] invokePwdProvider(String alias) {return requireProvider(namedPasswordProvider, "NamedPasswordProvider").getPassword(alias);}

	public boolean invokeConfirmationProvider() {return requireProvider(confirmationProvider, "ConfirmationProvider").confirm();}
	public String invokeAliasProvider() {return requireProvider(aliasProvider, "AliasProvider").getAlias();}
	private char[] invokeNewPwdProvider() {return requireProvider(newPwdProvider, "NewPasswordProvider").getPassword();}
	private char[] invokeConfirmPwdProvider() { return requireProvider(confirmPwdProvider, "ConfirmPasswordProvider").getPassword();}
	public boolean invokeCertificateValidationProvider(X509Certificate crt) {return requireProvider(certValProvider, "CertificateValidationProvider").acceptX509Certificate(crt);}

	/*
	 * ====
	 * COMMON FUNCTIONS
	 * ====
	 * 
	 */
	
	/**
	 * Retrieves all certificates from available keystore locations.
	 *
	 * @param includePrivate if true, includes certificates from the private keystore (PKCS11 or PKCS12)
	 * @return a list of all certificate table rows
	 * @throws KeyStoreException if an error occurs while accessing the keystore
	 */
	public List<CertificateTableRow> getAllCertificates(boolean includePrivate) throws KeyStoreException {
		List<CertificateTableRow> rows = new ArrayList<>();

	    if (includePrivate) {
	        KeysLocations privateLocation = ctx.usePKCS11()
	            ? KeysLocations.PKCS11
	            : KeysLocations.PKCS12;

	        rows.addAll(getCertificates(privateLocation));
	    }

	    rows.addAll(getCertificates(KeysLocations.KNOWN_CERTIFICATES));

	    return rows;
	}
	
	/**
	 * Retrieves certificates from a specific keystore location.
	 *
	 * @param location the source location of the certificates
	 * @return a list of certificate table rows from the specified location
	 * @throws KeyStoreException if an error occurs while accessing the keystore
	 */
	public List<CertificateTableRow> getCertificates(KeysLocations location) throws KeyStoreException {
	    AbstractKeystore keystore;

	    switch (location) {
	        case KNOWN_CERTIFICATES:
	            keystore = ctx.getKnownCerts();
	            break;

	        case PKCS11:
	        case PKCS12:
	            keystore = ctx.getKeystore();
	            break;

	        default:
	            return Collections.emptyList();
	    }

	    return getKeystoreEntryDtos(keystore, location);
	}
	
	/**
	 * Rename an alias
	 * @param row the entry to rename
	 */
	public String renameAlias(CertificateTableRow row) throws Exception {
	    String currentAlias = row.keystoreAlias();
	    KeysLocations location = row.location();

	    if (location == KeysLocations.PKCS11) {
	        throw new UnsupportedOperationException(
	            "Renaming certificates from PKCS11 devices is not supported!"
	        );
	    }

	    String newAlias = invokeAliasProvider();
	    if (newAlias == null || newAlias.isBlank()) {
	        return null;
	    }

	    char[] pwd = null;

	    try {
	        if (location == KeysLocations.PKCS12) {
	            pwd = invokePwdProvider();
	            if (pwd == null || pwd.length == 0) return null;

	            ctx.getKeystore().renameEntry(currentAlias, newAlias, pwd);
	            ctx.getKeystore().save();

	        } else if (location == KeysLocations.KNOWN_CERTIFICATES) {
	            ctx.getKnownCerts().renameEntry(currentAlias, newAlias, null);
	            ctx.getKnownCerts().save();
	        }
	        
	        return newAlias;

	    } finally {
	        if (pwd != null) Arrays.fill(pwd, (char) 0x00);
	    }
	}
	
	/**
	 * Changes the password for a certificate entry in the keystore.
	 *
	 * @param row the certificate table row containing alias and location
	 * @return true if the password was successfully changed, false otherwise
	 * @throws Exception if password retrieval fails or passwords do not match
	 * @throws UnsupportedOperationException if the operation is not supported for the certificate type
	 */
	public boolean changeEntryPassword(CertificateTableRow row) throws Exception {
	    String alias = row.keystoreAlias();
	    KeysLocations location = row.location();

	    if(location == KeysLocations.PKCS12) {

	        char[] currPwd = null;
	        char[] newPwd  = null;

	        try {
	            currPwd = invokePwdProvider();

	            if(currPwd == null || currPwd.length == 0) return false;
	            
	            newPwd = passwordConfirm();
	            if(newPwd == null || newPwd.length == 0) return false;
	            
	            ctx.getKeystore().updateEntryPassword(alias, currPwd, newPwd);
	            ctx.getKeystore().save();
	            return true;
	        } finally {
	            if(currPwd != null) Arrays.fill(currPwd, (char)0x00);
	            if(newPwd != null) Arrays.fill(newPwd, (char)0x00);
	        }

	    } else if(location == KeysLocations.KNOWN_CERTIFICATES) {
	        throw new UnsupportedOperationException("Cannot change password for certificates without private key");
	    } else if(location == KeysLocations.PKCS11) {
	        throw new UnsupportedOperationException("Operation not supported for PKCS11");
	    }
	    return false;
	}
	
	/**
	 * Deletes a certificate from the appropriate keystore based on its location.
	 * PKCS11 certificates cannot be deleted and will show a warning message.
	 * 
	 * @param row the certificate table row containing the certificate to delete
	 */
	public boolean deleteAlias(CertificateTableRow row) throws Exception {
	    KeysLocations location = row.location();
	    if(location == KeysLocations.PKCS12 || location == KeysLocations.PKCS11) {
	    	boolean ok = invokeConfirmationProvider();
	    	if(ok) {
	            ctx.getKeystore().deleteKeyOrCertificate(row.keystoreAlias());
	            ctx.getKeystore().save();
	    		return true;
	    	}
	    } else if(location == KeysLocations.KNOWN_CERTIFICATES) {
            ctx.getKnownCerts().deleteKeyOrCertificate(row.keystoreAlias());
            ctx.getKnownCerts().save();
	    } 
	    return false;
	}
	
	/**
	 * Prompts the user to enter a new password and confirm it.
	 *
	 * @return the confirmed password, or null if input was cancelled or empty
	 * @throws Exception if the new password and confirmation do not match
	 */
	private char[] passwordConfirm() throws Exception {
        char newPwd[] = invokeNewPwdProvider();
        if(newPwd == null || newPwd.length == 0) return null;
        char confirmPwd[] = invokeConfirmPwdProvider();
        if(confirmPwd == null || confirmPwd.length == 0) return null;
        
        if(!Arrays.equals(newPwd, confirmPwd)) {
            throw new Exception("The two entry passwords do not match");
        }
        if(newPwd != null) Arrays.fill(newPwd, (char)0x00);
        return confirmPwd;
	}

	/**
	 * Converts certificates from the given keystore into data transfer objects.
	 *
	 * @param keystore the keystore to read certificates from
	 * @param location the location associated with the certificates
	 * @return a list of certificate table rows
	 * @throws KeyStoreException if an error occurs while accessing the keystore
	 */
	public List<CertificateTableRow> getKeystoreEntryDtos(AbstractKeystore keystore, KeysLocations location) throws KeyStoreException {
	    List<CertificateTableRow> dtos = new ArrayList<>();

	    if (keystore == null) {
	        return Collections.emptyList();
	    }

	    for (String alias : Collections.list(keystore.listAliases())) {
	        X509Certificate crt = (X509Certificate) keystore.getCertificate(alias);
	        if (crt != null) {
	            dtos.add(new CertificateTableRow(alias, location, crt));
	        }
	    }

	    return dtos;
	}
	
	
	/*
	 * ====
	 * KNOWN CERTIFICATES
	 * ====
	 */
	
	/**
	 * Saves a known X.509 certificate to the application's certificate store after prompting
	 * 
	 * @param cert the X.509 certificate to save
	 */
	public boolean saveKnownCertificate(X509Certificate cert) throws Exception {
		boolean ok = invokeConfirmationProvider();
		if(ok) {
			String alias = invokeAliasProvider();
			if(alias == null || alias.isEmpty()) return false;
            ctx.getKnownCerts().addCertificate(alias, cert);
            ctx.getKnownCerts().save();
            return true;
		}
		return false;
	}
	
	/*
	 * ====
	 * KEYPAIR
	 * ====
	 */
	
	/**
	 * Method to export a key pair to a PKCS12 keystore
	 * 
	 * @param row The key pair to export
	 */
	public boolean exportKeypair(CertificateTableRow row, File outputFile) throws Exception {
		if(outputFile == null) return false;
		if(row.location() == KeysLocations.PKCS12) {
			char[] keyPassword = null;
			try {
				keyPassword = invokePwdProvider();
	            if(keyPassword == null || keyPassword.length == 0) return false;
	            
				PrivateKey privk = ctx.getKeystore().getPrivateKey(row.keystoreAlias(), keyPassword);
				X509Certificate cert = ctx.getKeystore().getCertificate(row.keystoreAlias());
				
				AbstractKeystore newKeystore = new PKCS12Keystore(outputFile, keyPassword);
				newKeystore.load();
				newKeystore.addPrivateKey(
						row.keystoreAlias(), 
						privk, 
						keyPassword, 
						new X509Certificate[]{cert}
				);
				newKeystore.save();
				return true;
	            
			} finally {
				if(keyPassword != null) Arrays.fill(keyPassword, (char)0x00);
			}
			
		} else if(row.location() == KeysLocations.KNOWN_CERTIFICATES) {
			throw new UnsupportedOperationException("The key pair export operation cannot be performed on known certificates as they do not have a private key.");
		} else if(row.location() == KeysLocations.PKCS11) {
			throw new UnsupportedOperationException("Operation not supported for PKCS11");
		}
		
		return false;
	}
	
	/**
	 * Imports key pairs from an external keystore file into the application's current keystore.
	 * @throws Exception 
	 */
	public boolean importKeyPair(File inputFile) throws Exception {
		if(ctx.usePKCS11()) throw new UnsupportedOperationException("Operation not supported for PKCS11");
		if(inputFile == null) return false;
		
		
		char[] srcPwd, keyPwd; srcPwd = keyPwd = null;
		AbstractKeystore src = null;
		try {
			srcPwd = invokePwdProvider(); // Source keystore password
			if(srcPwd == null || srcPwd.length == 0) return false;
	    	src = new PKCS12Keystore(inputFile, srcPwd);
	    	
	    	src.load(); // Loads the source keystore
	    	
	    	List<String> srcAliases = Collections.list(src.listAliases());
	    	
	    	for(String alias : srcAliases) { // Import aliases
	    		keyPwd = invokePwdProvider(alias); // used for aliases password
	    		if(keyPwd == null || keyPwd.length == 0) return false;
			    X509Certificate crt = src.getCertificate(alias);
			    if(!invokeCertificateValidationProvider(crt)) return false;
			    PrivateKey key = src.getPrivateKey(alias, keyPwd);
			    ctx.getKeystore().addPrivateKey(alias, key, keyPwd, new X509Certificate[] {crt});
			    ctx.getKeystore().save();
	    	}
		}finally {
			if(srcPwd != null) Arrays.fill(srcPwd, (char)0x00);
			if(keyPwd != null) Arrays.fill(keyPwd, (char)0x00);
		}
		return false;
	}
	
	public boolean importSecretKeys(AbstractKeystore src,List<String> aliasesToImport) throws Exception {
	    if (ctx.usePKCS11()) throw new UnsupportedOperationException("Operation not supported for PKCS11");
	    if (src == null || aliasesToImport == null || aliasesToImport.isEmpty()) return false;
	    char[] keyPwd = null;
	    try {
	        for (String alias : aliasesToImport) {
	            keyPwd = invokePwdProvider(alias);
	            if (keyPwd == null || keyPwd.length == 0) return false;
	            SecretKey key = src.getSecretKey(alias, keyPwd);
	            if (key == null)return false;
	            ctx.getKeystore().addSecretKey(
	                alias,
	                key,
	                keyPwd
	            );
	        }
	        ctx.getKeystore().save();
	    } finally {
	        if (keyPwd != null)Arrays.fill(keyPwd, (char) 0x00);
	    }

	    return true;

	}
	
	/**
	 * Imports key pairs from a source keystore into the current keystore.
	 *
	 * @param src the source keystore
	 * @param aliasesToImport aliases of key pairs to import
	 * @return {@code true} if all imports succeed, {@code false} on invalid input, missing password, or failed validation
	 * @throws Exception if an error occurs during import or save
	 *
	 * <p>Not supported with PKCS#11. Saves the keystore after import and clears password data.</p>
	 */
	public boolean importKeyPair(
	        AbstractKeystore src,
	        List<String> aliasesToImport
	) throws Exception {

	    if (ctx.usePKCS11())
	        throw new UnsupportedOperationException("Operation not supported for PKCS11");

	    if (src == null || aliasesToImport == null || aliasesToImport.isEmpty())
	        return false;

	    char[] keyPwd = null;

	    try {
	        for (String alias : aliasesToImport) {

	            keyPwd = invokePwdProvider(alias);
	            if (keyPwd == null || keyPwd.length == 0)
	                return false;

	            X509Certificate crt = src.getCertificate(alias);

	            if (!invokeCertificateValidationProvider(crt))
	                return false;

	            PrivateKey key = src.getPrivateKey(alias, keyPwd);

	            ctx.getKeystore().addPrivateKey(
	                alias,
	                key,
	                keyPwd,
	                new X509Certificate[]{crt}
	            );
	        }

	        ctx.getKeystore().save();

	    } finally {
	        if (keyPwd != null)
	            Arrays.fill(keyPwd, (char) 0x00);
	    }

	    return true;
	}
	
	/**
	 * Changes the master password of the keystore.
	 */
	public boolean changeKeystoreMasterPassword() throws Exception {
		if(ctx.usePKCS11()) throw new UnsupportedOperationException("Operation not supported for PKCS11");

        char[] currPwd = null;
        char[] newPwd  = null;

        try {
            currPwd = invokePwdProvider();

            if(currPwd == null || currPwd.length == 0) return false;
            
            newPwd = passwordConfirm();
            if(newPwd == null || newPwd.length == 0) return false;
            
            
            ctx.changeKeystoreMasterPassword(currPwd, newPwd);
        } finally {
            if(currPwd != null) Arrays.fill(currPwd, (char)0x00);
            if(newPwd != null) Arrays.fill(newPwd, (char)0x00);
        }
        
	    return true;
	}
	
	/**
	 * Save the key pair in the keystore
	 * 
	 * @param priv the private key
	 * @param crt the x509 certificate
	 * @throws Exception
	 */
	public boolean saveToKeystore(PrivateKey priv, X509Certificate crt) throws Exception {
		//if(ctx.usePKCS11()) throw new UnsupportedOperationException("Operation not supported for PKCS11");

		String alias = invokeAliasProvider();
		if(alias == null || alias.isEmpty() || alias.isBlank()) return false;

		char[] pwd = invokePwdProvider(alias);
		if(pwd == null || pwd.length == 0) return false;
		
		try {
			if(ctx.getKeystore().containsAlias(alias)) throw new Exception("Unable to save, alias is already in use!");
	        ctx.getKeystore().addPrivateKey(alias, priv, pwd, new X509Certificate[]{crt});
	        ctx.getKeystore().save();
	        return true;
		}finally {
			if(pwd != null) Arrays.fill(pwd, (char)0x00);
		}
	}
	
	
	/**
	 * Saves a secret key into the keystore using a user-provided alias and password.
	 *
	 * @param key the secret key to store
	 * @return true if the key was successfully saved, false otherwise
	 * @throws Exception if the alias already exists or an error occurs
	 */
	public boolean saveToKeystore(SecretKey key) throws Exception {
	    if(ctx.usePKCS11()) throw new UnsupportedOperationException("Operation not supported for PKCS11");

	    String alias = invokeAliasProvider();
	    if(alias == null || alias.isEmpty() || alias.isBlank()) return false;

	    char[] pwd = invokePwdProvider(alias);
	    if(pwd == null || pwd.length == 0) return false;
	    
	    try {
	        if(ctx.getKeystore().containsAlias(alias)) throw new Exception("Unable to save, alias is already in use!");
	        ctx.getKeystore().addSecretKey(alias, key, pwd);
	        ctx.getKeystore().save();
	        return true;
	    } finally {
	        if(pwd != null) Arrays.fill(pwd, (char)0x00);
	    }
	}

	/**
	 * Exports a secret key from the keystore as a byte array.
	 *
	 * @param alias the alias of the key
	 * @return the encoded key bytes, or null
	 */
	public byte[] exportSecretKey(String alias) throws UnrecoverableKeyException, NoSuchAlgorithmException, KeyStoreException {
	    if(ctx.usePKCS11()) throw new UnsupportedOperationException("Operation not supported for PKCS11");
	    
	    char[] pwd = invokePwdProvider(alias);
	    if(pwd == null || pwd.length == 0) return null;
	    
	    if(ctx.getKeystore().containsAlias(alias)) {
	        return ctx.getKeystore().getSecretKey(alias, pwd).getEncoded();
	    }
	    
	    return null;
	}

	/**
	 * Imports a raw AES secret key into the keystore.
	 *
	 * @param key the encoded key bytes
	 * @return true if successfully imported, false otherwise
	 * @throws Exception if an error occurs during import
	 */
	public boolean importSecretKey(byte[] key) throws Exception {
	    if(ctx.usePKCS11()) throw new UnsupportedOperationException("Operation not supported for PKCS11");

	    String alias = invokeAliasProvider();
	    if (alias == null || alias.isBlank()) {
	        return false;
	    }

	    char[] pwd = null;

	    try {
	        pwd = invokePwdProvider(alias);
	        if (pwd == null || pwd.length == 0) return false;

	        SecretKey originalKey = new SecretKeySpec(key, 0, key.length, "AES");
	        ctx.getKeystore().addSecretKey(alias, originalKey, pwd);
	        ctx.getKeystore().save();
	        return true;

	    } finally {
	        if (pwd != null) Arrays.fill(pwd, (char) 0x00);
	    }
	}
	/**
	 * Retrieves the secret key associated with the given alias.
	 *
	 * @param alias the secret key alias
	 * @return the secret key, or {@code null} if no password is provided
	 * @throws Exception if key retrieval fails
	 */
	public SecretKey getSecretKey(String alias) throws Exception {
	    char[] pwd = invokePwdProvider(alias);
	    try {
	        if (pwd == null || pwd.length == 0) return null;
	        return ctx.getKeystore().getSecretKey(alias, pwd);
	    } finally {
	        if (pwd != null) Arrays.fill(pwd, (char) 0x00);
	    }
	}
	
	/**
	 * Generates a new AES SecretKey, stores it in the keystore under a provided alias,
	 * and returns the raw encoded key bytes.
	 *
	 * @return the generated key as a byte array, or null if alias/password are not provided
	 * @throws Exception if key generation or keystore operations fail
	 */
	public SecretKey generateAndStoreSecretKey() throws Exception {

	    String alias = invokeAliasProvider();
	    if (alias == null || alias.isBlank()) {
	        return null;
	    }

	    char[] pwd = invokePwdProvider(alias);
	    KeyGenerator keyGen = null;
	    try {
	        if (pwd == null || pwd.length == 0) return null;
		    if (ctx.usePKCS11()) {
		    	keyGen = KeyGenerator.getInstance("AES", ctx.getKeystore().getProvider());
		    }else {
		    	keyGen = KeyGenerator.getInstance("AES");
		    }
	        
	        keyGen.init(256);
	        SecretKey secretKey = keyGen.generateKey();

	        ctx.getKeystore().addSecretKey(alias, secretKey, pwd);
	        ctx.getKeystore().save();

	        return secretKey;

	    } finally {
	        if (pwd != null) Arrays.fill(pwd, (char) 0x00);
	    }
	}

	/**
	 * Deletes a secret key from the keystore.
	 *
	 * @param alias the alias of the key to delete
	 * @return true if the key was deleted, false if not found
	 * @throws Exception if keystore operation fails
	 */
	public boolean deleteSecretKey(String alias) throws Exception {
	    if(!ctx.getKeystore().containsAlias(alias)) return false;
	    
    	boolean ok = invokeConfirmationProvider();
    	if(!ok) return false;
    	
	    ctx.getKeystore().deleteSecretKey(alias);
	    ctx.getKeystore().save();
	    return true;
	}

	/**
	 * Renames the alias of a secret key entry.
	 *
	 * @param alias the current alias
	 * @return the new alias, or null if operation was cancelled/failed
	 * @throws Exception if renaming fails
	 */
	public String renameSecretKeyAlias(String alias) throws Exception {
	    if(ctx.usePKCS11()) throw new UnsupportedOperationException("Operation not supported for PKCS11");

	    String newAlias = invokeAliasProvider();
	    if (newAlias == null || newAlias.isBlank()) {
	        return null;
	    }

	    char[] pwd = null;

	    try {
	        pwd = invokePwdProvider(alias);
	        if (pwd == null || pwd.length == 0) return null;

	        ctx.getKeystore().renameEntry(alias, newAlias, pwd);
	        ctx.getKeystore().save();
	        
	        return newAlias;

	    } finally {
	        if (pwd != null) Arrays.fill(pwd, (char) 0x00);
	    }
	}

	/**
	 * Lists all secret key aliases stored in the keystore.
	 *
	 * @return list of symmetric key aliases
	 * @throws KeyStoreException if keystore access fails
	 */
	public List<String> getSecretKeys() throws KeyStoreException {
	    return ctx.getKeystore().listSymmetricKeyAliases();
	}
}
