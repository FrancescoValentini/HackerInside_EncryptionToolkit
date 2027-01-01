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

The application supports cryptographic devices compliant with the **PKCS#11** standard through the Java **SunPKCS11** provider.

To use a PKCS#11 device, a dedicated configuration file must be prepared in accordance with the specifications defined by SunPKCS11. This file allows you to specify the PKCS#11 module to use and the attributes of the generated keys.

> [!NOTE]
> PKCS#11 configuration may vary depending on the operating system, PKCS#11 driver, and cryptographic device being used (token or HSM).
>
> **Reference documentation:** [SunPKCS11 Reference Guide](https://docs.oracle.com/en/java/javase/24/security/pkcs11-reference-guide1.html)

### 🔧 Configuration example (Windows with OpenSC)

The following is an example configuration for using a PKCS#11 device through the OpenSC driver on Windows.

````text
name = OpenSC
library = C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll
slotListIndex = 0
allowLegacy=true
showInfo=true

# PKCS#11 ATTRIBUTES

# Ephemeral secret keys (needed for ECDH)
attributes(generate, CKO_SECRET_KEY, CKK_GENERIC_SECRET) = {
    CKA_TOKEN = false
    CKA_SENSITIVE = false
    CKA_EXTRACTABLE = true
}

# ECC Keys generation
attributes(generate, CKO_PRIVATE_KEY, CKK_EC) = {
    CKA_TOKEN = true
    CKA_PRIVATE = true
    CKA_SENSITIVE = true
    CKA_EXTRACTABLE = false
    CKA_SIGN = true
    CKA_DERIVE = true
}

# AES Keys generation
attributes(generate, CKO_SECRET_KEY, CKK_AES) = {
    CKA_TOKEN = true
    CKA_PRIVATE = true
    CKA_SENSITIVE = true
    CKA_EXTRACTABLE = false
    CKA_ENCRYPT = true
    CKA_DECRYPT = true
    CKA_WRAP = true
    CKA_UNWRAP = true
}
````

### ⚠️ Limitations and operating modes

Although PKCS#11 support has been implemented, consistent behavior across all devices cannot be guaranteed. The features actually available depend on the PKCS#11 module, the SunPKCS11 provider, the firmware, and the capabilities of the device being used.

To ensure maximum compatibility, when a PKCS#11 token is used, the software enables **PKCS#11 sign-only** mode by default, restricting the available operations to digital signatures.

Encryption and decryption operations can be enabled by disabling the **"PKCS#11 sign-only mode"** option. However, their actual availability still depends on the features exposed by the device and its provider.

> [!WARNING]
> **Key generation and management**
>
> The software supports the creation and deletion of asymmetric key pairs and symmetric keys directly on PKCS#11 devices.
>
> The availability of these operations depends on the features implemented by the device and the SunPKCS11 configuration.
>
> In particular, when using the configuration proposed above, the following keys can be generated:
>
> - **AES keys:** usable as KEKs (Key Encryption Keys) for encryption, decryption, wrapping, and unwrapping operations.
> - **ECC keys:** usable for digital signatures through ECDSA and for key agreement through ECDH.
>
> The attributes actually assigned to keys are determined by the rules defined in the SunPKCS11 configuration file and by the capabilities of the device.

> [!WARNING]
> **Decryption through ECC (ECDH)**
>
> The software supports the decryption of content protected through ECC key agreement (ECDH).
>
> To ensure compatibility with PKCS#11 devices and allow the use of non-exportable private keys, the ECDH operation is delegated directly to the cryptographic device.
>
> Subsequent operations, namely key derivation through KDF and Content Encryption Key (CEK) unwrapping, are instead performed by the software.
>
> To ensure this mode works correctly, SunPKCS11 must be configured so that temporary secret keys generated during the ECDH process are extractable:
>
> ````text
> # Ephemeral secret keys (needed for ECDH)
> attributes(generate, CKO_SECRET_KEY, CKK_GENERIC_SECRET) = {
>     CKA_TOKEN = false
>     CKA_SENSITIVE = false
>     CKA_EXTRACTABLE = true
> }
> ````
>
> Additionally, the ECC private key stored on the device must have the `CKA_DERIVE` attribute enabled.
>
> **Note:** the original private key remains non-exportable. Extractability applies exclusively to the temporary secret key resulting from the ECDH operation.

> [!WARNING]
> **Decryption through KEK (non-extractable AES keys)**
>
> The software supports decryption through symmetric KEKs stored on the PKCS#11 device, even when they are configured as non-extractable (`CKA_EXTRACTABLE = false`).
>
> To ensure compatibility with SunPKCS11 providers, the cryptographic operations required for wrapping and unwrapping are delegated to the device using exclusively the AES primitive in ECB mode.
>
> The standard `RFC 3394` algorithm (AES Key Wrap) is instead implemented and handled directly by the software.
>
> This approach is necessary because SunPKCS11 does not expose the PKCS#11 mechanisms dedicated to AES Key Wrap uniformly, particularly `CKM_AES_KEY_WRAP`.
>
> Therefore, `AES/ECB/NoPadding` is used as the AES primitive to implement the RFC 3394 algorithm in Java, keeping the KEK non-exportable while delegating AES operations to the device.
>
> This ensures that the secret KEK material remains confined within the cryptographic device.

> [!WARNING]
> **Decryption limitations**
>
> In PKCS#11 mode, the software does not support decrypting content protected through RSA OAEP.

> [!WARNING]
> **Post-Quantum Cryptography (PQC) algorithms**
>
> The software does not impose any explicit restrictions on the use of Post-Quantum Cryptography (PQC) algorithms in PKCS#11 mode.
>
> However, the Java SunPKCS11 provider does not currently expose standard and generalized support for PQC algorithms.
>
> Consequently, using PQC algorithms through PKCS#11 is unlikely to work, regardless of the cryptographic device being used, even if the token or HSM natively supports such algorithms.

### Tests performed

PKCS#11 functionality has been verified using several providers, both on real hardware devices and on software tokens and simulators.

The test results are reported in the following table.

| **PKCS#11 Provider** | **RSA Sign / Decrypt** | **ECC Sign / Decrypt** | **AES-256 KEK Encrypt / Decrypt** | **AES-256 KEK Generate / Delete** | **ECC Key Generate / Delete** |
|---|---|---|---|---|---|
| **OpenSC (ver 0.26)** (PicoKeys PicoHSM - Real Hardware) | OK (RSA-2048) | OK | FAIL (AES not exposed through SunPKCS11) | FAIL (AES KeyGenerator not exposed through SunPKCS11) | OK (NIST P-384) |
| **BouncyHSM (ver 2.4.0)** (Simulator) | OK (RSA-2048) | OK | OK | OK | OK (NIST P-384) |
| **SoftHSM2 (2.6.1)** (Software Token) | OK (RSA-2048) | OK | OK | OK | OK (NIST P-384) |
| **CratonHSM (ver 0.11.6)** (Software Token) | OK (RSA-2048) | OK | PATCH REQUIRED (Rust implementation requires AES-ECB support) | OK | OK (NIST P-384) |

> [!NOTE]
> The reported results reflect tests performed with the specific versions of the providers and devices listed. They do not constitute a guarantee of compatibility with different versions, other PKCS#11 devices, or alternative configurations.
>
> In particular, the limitations observed with OpenSC are related to the features actually exposed by the SunPKCS11 provider and do not necessarily imply that the underlying hardware lacks AES support.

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
