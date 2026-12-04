package it.hackerinside.etk.core.Models;

import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * ApplicationPreferences enum defines configuration keys and their default values
 * used throughout the application.
 * 
 * @author Francesco Valentini
 */
public enum ApplicationPreferences {
    /**
     * Path to the keystore file used for storing cryptographic keys.
     * Default value: "keystore.pfx"
     */
    KEYSTORE_PATH("KEYSTORE_PATH", getHomeFilePath("keystore.pfx")),
    
    /**
     * Path to the keystore file containing known/trusted certificates.
     * Default value: "knowncerts.pfx"
     */
    KNOWN_CERTS_PATH("KNOWN_CERTS_PATH", getHomeFilePath("knowncerts.pfx")),
    
    /**
     * Path to the keystore file containing CA certificates.
     */
    TRUSTED_CERTS_PATH("TRUSTED_CERTS_PATH", getHomeFilePath("truststore.pfx")),
    
    /**
     * Trust Store toggle
     */
    USE_TRUST_STORE("USE_TRUST_STORE","false"),
    
    /**
     * Default hash algorithm used for cryptographic operations.
     * Default value: "SHA384" (from HashAlgorithm.SHA384)
     */
    HASH_ALGORITHM("DEFAULT_HASH_ALGORITHM", HashAlgorithm.SHA384.toString()),
    
    /**
     * Default symmetric cipher algorithm used for encryption/decryption.
     * Default value: "AES_256_GCM" (from SymmetricAlgorithms.AES_256_GCM)
     */
    CIPHER("DEFAULT_CIPHER", SymmetricAlgorithms.AES_256_GCM.getAlgorithmName()),
    
    /**
     * File system path to the PKCS#11 driver library (if using hardware security module).
     * Default value: "" (empty string, indicating not configured)
     */
    PKCS11_DRIVER("PKCS11_DRIVER_PATH", ""),
    
    /**
     * Flag indicating whether PKCS#11 (hardware security module) should be used.
     * Default value: "false" (disabled)
     */
    USE_PKCS11("USE_PKCS11", "false"),
	
	/**
	 * PEM encoding
	 */
	USE_PEM("USE_PEM","false"),
	
	/**
	 * UI Theme
	 */
	UI_THEME("UI_THEME","FlatLaf MacOS Dark"),
	
	/**
	 * I/O Buffer size
	 */
	BUFFER_SIZE("BUFFER_SIZE","8192"),
	
	/**
	 * Password cache
	 */
	CACHE_ENTRY_PASSWORDS("CACHE_ENTRY_PASSWORDS","false"),
	
	/**
	 * Cache entry timeout
	 */
	CACHE_ENTRY_TIMEOUT("CACHE_ENTRY_TIMEOUT","60"),
	
	/**
	 * Use only the recipient SKI for encryption
	 */
	USE_SKI("USE_SKI","false"),
	
	/**
	 * Hides expired or still invalid certificates
	 */
	HIDE_INVALID_CERTS("HIDE_INVALID_CERTS","true"),
	
	/**
	 * Enable or disable RSA OAEP
	 */
	USE_RSAOAEP("USE_RSAOAEP","true"),
	
	/**
	 * If true, the encrypt and decrypt options 
	 * will be disabled with PKCS11 tokens.
	 */
	PKCS11_SIGN_ONLY("PKCS11_SIGN_ONLY","true"),
	
	/** Enables validation of key usages in certificates. */
	VALIDATE_KEY_USAGES("VALIDATE_KEY_USAGES","true"),

	/** Defines the columns displayed in the certificate table. */
	CERTIFICATE_TABLE_COLUMNS("CERTIFICATE_TABLE_COLUMNS","ALIAS,COMMON_NAME,FINGERPRINT,LOCATION"),

	/** Enables the use of a remote keystore. */
	USE_REMOTE_KEYSTORE("USE_REMOTE_KEYSTORE","false"),

	/** URL of the remote keystore. */
	REMOTE_KEYSTORE_URL("REMOTE_KEYSTORE_URL",""),

	/** Username for accessing the remote keystore. */
	REMOTE_KEYSTORE_USER("REMOTE_KEYSTORE_USER",""),

	/** Password for accessing the remote keystore. */
	REMOTE_KEYSTORE_PWD("REMOTE_KEYSTORE_PWD",""),

	/** Synchronization key for the remote keystore. */
	REMOTE_KEYSTORE_SYNC_KEY("REMOTE_KEYSTORE_SYNC_KEY",""),
	
	/** Enables use of a custom certificate for the remote keystore. */
	REMOTE_KEYSTORE_USE_CUSTOM_CERT("REMOTE_KEYSTORE_USE_CUSTOM_CERT","false"),

	/** Custom certificate used for the remote keystore. */
	REMOTE_KEYSTORE_CUSTOM_CERT("REMOTE_KEYSTORE_CUSTOM_CERT",""),
	
	/** Prevents non-PQC keys from being used for signing and encryption. 
	 * They remain available for signature verification and decryption.
	 */
	DISABLE_NON_PQC_KEYS("DISABLE_NON_PQC_KEYS","false");

    
    private final String key;
    private final String value;
    
    /**
     * Constructs an ApplicationPreferences enum constant.
     *
     * @param key the configuration key name used in properties files
     * @param value the default value for this configuration setting
     */
    private ApplicationPreferences(String key, String value) {
        this.key = key;
        this.value = value;
    }

    /**
     * Returns the configuration key associated with this preference.
     *
     * @return the key string used to identify this preference
     */
    public String getKey() {
        return key;
    }

    /**
     * Returns the default value associated with this preference.
     *
     * @return the default value for this preference
     */
    public String getValue() {
        return value;
    }
    
    /**
     * Returns the full file path for a given file name located in the user's home directory.
     * 
     * @param fileName The name of the file for which the path is to be generated.
     * @return The full path as a string to the specified file in the user's home directory.
     */
    private static String getHomeFilePath(String fileName) {
        String userHome = System.getProperty("user.home");
        Path filePath = Paths.get(userHome,".ETK", fileName);
        return filePath.toString();
    }

}