## 🧭 Basic Usage

### 🧩 First Launch

On first startup, if the **PKCS#12 keystore** of trusted certificates is not present (or if the *PKCS#11* option is disabled and the personal keystore does not exist), the initial configuration window is automatically displayed.

In this window, you can:

- choose where to create and save the keystores;
- **Optional:** Choose your desired encryption and hashing algorithms 
- Generate a digital certificate. The certificate can be used either for signing or for encryption, these two purposes are not interchangeable. The default options are:
   - **Encryption certificate:** `ML-KEM-1024`
   - **Digital signature certificate:** `ML-DSA-87`

>[!NOTE]
> **Choice of algorithms:** By default the software chooses `AES-256-GCM` and `SHA-384` however alternative configurations are possible:
> 
> **Maximum security**
> - **Encryption:** `AES-256-GCM` or `ChaCha20-Poly1305`
> - **Hash:** `SHA-384` or `SHA-512`
> - **Asymmetric keys:** Encryption: `ML-KEM-1024`, Signature: `ML-DSA-87` o `SLH-DSA-SHAKE-256s`
>

---

### 🔐 Encryption (Encrypt)

1. Click **Encrypt** and select the file to encrypt.
2. Select the recipient: the drop-down menu displays the certificates available in your **Personal Keystore** and **Trusted Certificates** store.
   
   You can also open the **File** tab to import an external certificate, or use a **symmetric key**, if available, or a **password**.
3. Click **+** to add the recipient to the list
4. *(Optional)* The algorithm and encoding are automatically selected based on the default settings, but you can change them for this specific operation.
5. Click **Encrypt** and wait for confirmation.

---

### 🔓 Decryption (Decrypt)

1. Click **Decrypt** and select the file to decrypt (only files with the `.p7e` extension will be shown).
2. If the software automatically detects the correct private key (or symmetric key), it will be selected from the drop-down menu. Otherwise, you can choose it manually. 

   If the file was encrypted using a password, you will be prompted to enter it before the decryption process can continue.
3. Click **Decrypt**, enter the private key password (or symmetric key password), and wait for confirmation.

> [!WARNING]
> When using a symmetric key, its identifier (KID) is calculated from the alias in the keystore (using SHA-256).
>
> If the alias does not match, the key will not be automatically detected.
>
> The data will still be decryptable, but you will need to manually select the correct key.

---

### 🖋️ Signing (Sign)

> [!WARNING]
> Digital signatures use the **CAdES** (*CMS Advanced Electronic Signature*) standard.
> However, the software **is not intended for creating or verifying qualified electronic signatures**.
> Its use is purely technical and experimental.

1. Click **Sign** and select the file to sign.
2. Choose the certificate to use for signing.
3. *(Optional)* The hashing algorithm and encoding format are automatically set, but you can change them for this particular operation.
4. *(Optional)* By default, the signature type is **Enveloping**, meaning the resulting `.p7m` file will contain both the content and the signature.
   If you want a **Detached** signature instead, select the corresponding option.
5. Click **Sign**, enter the private key password, and wait for confirmation.

---

### ✔️ Verification (Verify)

1. Click **Verify** and select the file to verify (only files with `.p7m` or `.p7s` extensions will be shown).

   * For `.p7s` files (*Detached* signatures), a second dialog will appear to select the content to verify.
2. Wait for the verification process to complete and review the result displayed by the software.
   To export the content (only for *Enveloping* signatures), click **Export Content**.

## Legacy Cryptographic Algorithms

In light of recent developments and recommendations concerning the transition to Post-Quantum Cryptography (PQC), traditional elliptic-curve cryptographic algorithms are now considered **legacy algorithms** within this project.

This decision reflects the long-term direction of the cryptographic ecosystem and the need to progressively adopt quantum-resistant alternatives.

Existing support is retained for compatibility purposes. The software still supports key generation using the following elliptic curves:

- `secp384r1`
- `secp521r1`
- `brainpoolP384r1`
- `brainpoolP512r1`

These algorithms should not be considered the preferred choice for new deployments. Their availability is maintained primarily for interoperability and backward compatibility.

**References:**
- [NSA – Advises Immediate Transition to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [Google – Supporting the U.S. government's guidance on post-quantum cryptography](https://blog.google/innovation-and-ai/technology/safety-security/post-quantum-cryptography-statement/)



## 🧱 PKCS#11

The application supports devices compliant with the **PKCS#11** standard.
To use them, a configuration file following the *SunPKCS11* specification is required.
> [!NOTE]
> PKCS#11 configuration may vary depending on your operating system, PKCS#11 driver, and token.
>
> **For more information on configuring PKCS#11:** [SunPKCS11 Reference Guide](https://docs.oracle.com/en/java/javase/24/security/pkcs11-reference-guide1.html)

### 🔧 Example Configuration (Windows with OpenSC)
```text
name = OpenSC
library = C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll
slotListIndex = 0
allowLegacy=true
showInfo=true
```

### ⚠️ Limitations
> [!WARNING]
> The software **does not support** creating or deleting key pairs on PKCS#11 devices.

> [!WARNING]
> When using a PKCS#11 token, the software disables encryption and decryption operations (“encrypt” and “decrypt”) by default. 
> 
> You can enable them in the settings by unchecking:
> - "PKCS#11 sign-only mode"
> - "Use RSA OAEP" in the "Algorithms" section

> [!WARNING]
> In PKCS#11 mode, the software cannot decrypt contents encrypted with RSA OAEP or ECC.

> [!WARNING]
> The software doesn't explicitly limit support for PQC algorithms when using PKCS#11, but this has never been tested. Therefore, using PKCS#11 PQC tokens may not work properly.

## 🌐 Remote Keystore

The application supports storing a PKCS#12 keystore on a remote server, allowing the keystore to be accessed from multiple devices.

To use this feature, you must configure the connection parameters for the remote server and a shared **SYNC KEY** across all devices that need to access the keystore.

### 🔧 Configuration Parameters

- **Server:** endpoint of the remote service exposing the keystore. *(Example: https://127.0.0.1:8080/keystore.p12)*
- **Username (optional):** username used to authenticate with the remote service.
- **Password (optional):** password used to authenticate with the remote service.
- **SYNC KEY:** a randomly generated 256-bit key used to encrypt the keystore, independently of the encryption level provided by the PKCS#12 format. The **SYNC KEY must be identical on all devices** that need to access the same remote keystore.
- **SSL SETTINGS (optional):** settings used to validate the TLS/SSL certificate of the remote server. You can specify either the server certificate or the certificate of its corresponding Certification Authority (CA).

[Example server](ETK-RemoteKeystoreServerExample.md)

### ⚠️ Warnings

> [!WARNING]
> The Remote Keystore feature is neither designed nor tested for concurrent access. Therefore, using the same remote keystore simultaneously from multiple devices or application instances is **not recommended**.

> [!CAUTION]
> Losing the `SYNC KEY` results in **irreversible loss of access** to the remote keystore.
