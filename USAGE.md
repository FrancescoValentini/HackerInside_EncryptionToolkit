## 🧭 Utilizzo di base
### 🧩 Primo avvio

Al primo avvio, se il **Keystore PKCS#12** dei certificati fidati non è presente (o se l'opzione PKCS#11 non è abilitata e il keystore personale non esiste), viene automaticamente mostrata la finestra di configurazione iniziale.

In questa finestra è possibile:
- scegliere i percorsi in cui creare e salvare i keystore;
- **Opzionale:** scegliere gli algoritmi di cifratura e di hashing desiderati
- generare un certificato digitale, il certificato può essere usato solo per firma o cifratura, i due usi non sono intercambiabili, le opzioni di default sono:
- **Certificato per cifratura:** `ML-KEM-1024`
- **Certificato di firma digitale:** `ML-DSA-87`

>[!NOTE]
> **Scelta degli algoritmi:** per default il software sceglie `AES-256-GCM` e `SHA-384` tuttavia sono possibili configurazioni alternative:
> 
> **Sicurezza elevata**
> - **Cifratura:** `AES-256-GCM` o `ChaCha20-Poly1305`
> - **Hash:** `SHA-384` o `SHA-512`
> - **Chiavi asimmetriche:** Cifratura: `ML-KEM-1024`, Firma: `ML-DSA-87` o `SLH-DSA-SHAKE-256s`
>

---

### 🔐 Cifratura (Encrypt)

1. Fai clic sul pulsante **Encrypt** e seleziona il file da cifrare.
2. Seleziona il destinatario: il menu a tendina mostra i certificati presenti nel **Keystore personale** e in quello dei **certificati fidati**.
   Puoi anche aprire la scheda **File** per importare un certificato esterno oppure utilizzare una **chiave simmetrica**, se disponibile, o una **password**.
3. Aggiungere il destinatario alla lista con il pulsante **+**
4. *(Opzionale)* L'algoritmo e l'encoding sono selezionati automaticamente in base alle impostazioni predefinite, ma puoi modificarli per questa singola operazione.
5. Premi **Encrypt** e attendi la conferma.

---

### 🔓 Decifratura (Decrypt)

1. Fai clic su **Decrypt** e seleziona il file da decifrare (verranno mostrati solo i file con estensione `.p7e`).
2. Se il software individua automaticamente la chiave privata (o la chiave simmetrica) corretta, questa verrà selezionata nel menu a tendina. In caso contrario, puoi sceglierla manualmente. Se il file è stato cifrato con una **password**, ti verrà richiesto di inserirla per procedere con la decifratura.
3. Premi **Decrypt**, inserisci la password della chiave privata (o della chiave simmetrica) e attendi la conferma.

> [!WARNING]
> Quando si utilizza una chiave simmetrica, il suo identificativo (KID) viene calcolato dall'alias nel keystore (tramite SHA-256).
>
> Se l'alias non coincide, la chiave non verrà rilevata automaticamente. 
> 
> I dati restano comunque decifrabili, ma sarà necessario selezionare manualmente la chiave corretta.


---

### 🖋️ Firma (Sign)

> [!WARNING]
> Le firme digitali utilizzano lo standard **CAdES** (*CMS Advanced Electronic Signature*).
> Tuttavia, il software **non è destinato all'apposizione o alla verifica di firme elettroniche qualificate**.
> L'uso è puramente tecnico e sperimentale.

1. Fai clic su **Sign** e seleziona il file da firmare.
2. Seleziona il certificato da utilizzare per la firma.
3. *(Opzionale)* L'algoritmo di hashing e il formato di codifica vengono impostati automaticamente; puoi comunque modificarli per questo caso specifico.
4. *(Opzionale)* Per impostazione predefinita la firma è di tipo **Enveloping**, cioè il file `.p7m` conterrà sia il contenuto che la firma.
   Se desideri una firma **Detached**, seleziona l'apposita opzione.
5. Premi **Sign**, inserisci la password della chiave privata e attendi la conferma.

---

### ✔️ Verifica (Verify)

1. Fai clic su **Verify** e seleziona il file da verificare (verranno mostrati solo file con estensione `.p7m` o `.p7s`).

   * In caso di file `.p7s` (firma *Detached*), verrà mostrato un secondo dialogo per selezionare il contenuto da verificare.
2. Attendi il completamento della verifica e consulta l'esito fornito dal software.
   Per esportare il contenuto (solo per firme *Enveloping*), premi **Export Content**.


## Algoritmi crittografici legacy
Alla luce dei recenti sviluppi e delle raccomandazioni relative alla transizione verso la **crittografia post-quantistica (Post-Quantum Cryptography, PQC)**, gli algoritmi crittografici tradizionali basati su curve ellittiche vengono considerati **legacy** all'interno di questo progetto.

Questa decisione riflette l'evoluzione del panorama crittografico e la necessità di adottare progressivamente soluzioni resistenti agli attacchi condotti mediante computer quantistici.

Il supporto agli algoritmi esistenti viene comunque mantenuto per ragioni di compatibilità. Il software continua a supportare la generazione di chiavi utilizzando le seguenti curve ellittiche:

- `secp384r1`
- `secp521r1`
- `brainpoolP384r1`
- `brainpoolP512r1`

Questi algoritmi non sono da considerarsi la scelta preferenziale per nuove implementazioni. La loro disponibilità viene mantenuta principalmente per garantire interoperabilità e compatibilità con sistemi preesistenti.

**Riferimenti:**
- [NSA – Advises Immediate Transition to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [Google – Supporting the U.S. government's guidance on post-quantum cryptography](https://blog.google/innovation-and-ai/technology/safety-security/post-quantum-cryptography-statement/)

## 🧱 PKCS#11

L'applicativo supporta dispositivi crittografici conformi allo standard **PKCS#11**, attraverso il provider Java **SunPKCS11**.

Per utilizzare un dispositivo PKCS#11 è necessario predisporre un apposito file di configurazione, conforme alle specifiche previste da SunPKCS11, che consenta di definire il modulo PKCS#11 da utilizzare e gli attributi delle chiavi generate.

> [!NOTE]
> La configurazione PKCS#11 può variare in funzione del sistema operativo, del driver PKCS#11 e del dispositivo crittografico utilizzato (token o HSM).
>
> **Documentazione di riferimento:** [SunPKCS11 Reference Guide](https://docs.oracle.com/en/java/javase/24/security/pkcs11-reference-guide1.html)

### 🔧 Esempio di configurazione (Windows con OpenSC)

Di seguito è riportato un esempio di configurazione per l'utilizzo di un dispositivo PKCS#11 tramite il driver OpenSC su Windows.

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

### ⚠️ Limitazioni e modalità operative

Sebbene il supporto PKCS#11 sia implementato, non è possibile garantire un comportamento uniforme su tutti i dispositivi. Le funzionalità effettivamente disponibili dipendono dal modulo PKCS#11, dal provider SunPKCS11, dal firmware e dalle caratteristiche del dispositivo utilizzato.

Per garantire la massima compatibilità, quando viene utilizzato un token PKCS#11, il software abilita per impostazione predefinita la modalità **PKCS#11 sign-only**, limitando le operazioni disponibili alla firma digitale.

Le operazioni di cifratura e decifratura possono essere abilitate disattivando l'opzione **"PKCS#11 sign-only mode"**. La loro effettiva disponibilità dipende comunque dalle funzionalità esposte dal dispositivo e dal relativo provider.

> [!WARNING]
> **Generazione e gestione delle chiavi**
>
> Il software supporta la creazione e la cancellazione di coppie di chiavi asimmetriche e di chiavi simmetriche direttamente sui dispositivi PKCS#11.
>
> La disponibilità di queste operazioni dipende dalle funzionalità implementate dal dispositivo e dalla configurazione di SunPKCS11.
>
> In particolare, utilizzando la configurazione proposta in precedenza, è possibile generare:
>
> - **Chiavi AES:** utilizzabili come KEK (Key Encryption Key) per le operazioni di cifratura, decifratura, wrapping e unwrapping.
> - **Chiavi ECC:** utilizzabili per la firma digitale tramite ECDSA e per l'accordo di chiave tramite ECDH.
>
> Gli attributi effettivamente assegnati alle chiavi sono determinati dalle regole definite nel file di configurazione SunPKCS11 e dalle capacità del dispositivo.

> [!WARNING]
> **Decifratura tramite ECC (ECDH)**
>
> Il software supporta la decifratura di contenuti protetti tramite accordo di chiave ECC (ECDH).
>
> Per garantire la compatibilità con i dispositivi PKCS#11 e consentire l'utilizzo di chiavi private non esportabili, l'operazione ECDH viene delegata direttamente al dispositivo crittografico.
>
> Le operazioni successive, ovvero la derivazione della chiave tramite KDF e l'unwrapping della Content Encryption Key (CEK), vengono invece eseguite dal software.
>
> Per consentire il corretto funzionamento di questa modalità è necessario configurare SunPKCS11 affinché le chiavi segrete temporanee generate durante il processo ECDH siano estraibili:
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
> Inoltre, la chiave privata ECC presente sul dispositivo deve avere l'attributo `CKA_DERIVE` abilitato.
>
> **Nota:** la chiave privata originale rimane non esportabile. L'estraibilità riguarda esclusivamente la chiave segreta temporanea risultante dall'operazione ECDH.

> [!WARNING]
> **Decifratura tramite KEK (chiavi AES non estraibili)**
>
> Il software supporta la decifratura tramite KEK simmetriche memorizzate sul dispositivo PKCS#11, anche quando queste sono configurate come non estraibili (`CKA_EXTRACTABLE = false`).
>
> Per garantire la compatibilità con i provider SunPKCS11, le operazioni crittografiche necessarie al wrapping e all'unwrapping vengono delegate al dispositivo utilizzando esclusivamente la primitiva AES in modalità ECB.
>
> L'algoritmo standard `RFC 3394` (AES Key Wrap) viene invece implementato e gestito direttamente dal software.
>
> Questa soluzione è necessaria perché SunPKCS11 non espone in modo uniforme i meccanismi PKCS#11 dedicati all'AES Key Wrap, in particolare `CKM_AES_KEY_WRAP`.
>
> Viene pertanto utilizzato `AES/ECB/NoPadding` come primitiva AES per implementare l'algoritmo RFC 3394 in Java, mantenendo la KEK non esportabile e delegando al dispositivo le operazioni AES.
>
> In questo modo, il materiale segreto della KEK rimane confinato all'interno del dispositivo crittografico.

> [!WARNING]
> **Limitazioni relative alla decifratura**
>
> In modalità PKCS#11, il software non supporta la decifratura di contenuti protetti tramite RSA OAEP.


> [!WARNING]
> **Algoritmi Post-Quantum Cryptography (PQC)**
>
> Il software non introduce limitazioni esplicite all'utilizzo di algoritmi Post-Quantum Cryptography (PQC) in modalità PKCS#11.
>
> Tuttavia, il provider Java SunPKCS11 non espone attualmente un supporto standard e generalizzato per gli algoritmi PQC.
>
> Di conseguenza, è probabile che l'utilizzo di algoritmi PQC tramite PKCS#11 non funzioni indipendentemente dal dispositivo crittografico utilizzato, anche nel caso in cui il token o l'HSM supporti nativamente tali algoritmi.


### Test effettuati

Le funzionalità PKCS#11 sono state verificate utilizzando diversi provider, sia su dispositivi hardware reali sia su token software e simulatori.

I risultati dei test sono riportati nella tabella seguente.

| **PKCS#11 Provider** | **RSA Sign / Decrypt** | **ECC Sign / Decrypt** | **AES-256 KEK Encrypt / Decrypt** | **AES-256 KEK Generate / Delete** | **ECC Key Generate / Delete** |
|---|---|---|---|---|---|
| **OpenSC (ver 0.26)** (PicoKeys PicoHSM - Real Hardware) | OK (RSA-2048) | OK | FAIL (AES not exposed through SunPKCS11) | FAIL (AES KeyGenerator not exposed through SunPKCS11) | OK (NIST P-384) |
| **BouncyHSM (ver 2.4.0)** (Simulator) | OK (RSA-2048) | OK | OK | OK | OK (NIST P-384) |
| **SoftHSM2 (2.6.1)** (Software Token) | OK (RSA-2048) | OK | OK | OK | OK (NIST P-384) |
| **CratonHSM (ver 0.11.6)** (Software Token) | OK (RSA-2048) | OK | PATCH REQUIRED (Rust implementation requires AES-ECB support) | OK | OK (NIST P-384) |

> [!NOTE]
> I risultati riportati rappresentano le verifiche effettuate con le specifiche versioni dei provider e dei dispositivi indicati. Non costituiscono una garanzia di compatibilità con versioni differenti, altri dispositivi PKCS#11 o configurazioni alternative.
>
> In particolare, le limitazioni riscontrate con OpenSC sono riconducibili alle funzionalità effettivamente esposte dal provider SunPKCS11 e non implicano necessariamente l'assenza del supporto AES da parte dell'hardware sottostante.

## 🌐 Remote Keystore

L'applicativo supporta l'archiviazione di un keystore PKCS#12 su un server remoto, consentendo di accedere al keystore da più dispositivi.

Per utilizzare questa funzionalità è necessario configurare i parametri di connessione al server remoto e una SYNC KEY condivisa tra tutti i dispositivi che dovranno accedere al keystore.

### 🔧 Parametri di configurazione
- **Server:** endpoint del servizio remoto che espone il keystore. (Es: https://127.0.0.1:8080/keystore.p12)
- **Username (opzionale):** username utilizzato per l'autenticazione al servizio remoto.
- **Password (opzionale):** password utilizzata per l'autenticazione al servizio remoto.

- **SYNC KEY:** chiave casuale di 256 bit utilizzata per cifrare il keystore, indipendentemente dal livello di cifratura fornito dal formato PKCS#12.
La SYNC KEY deve essere identica su tutti i dispositivi che devono accedere al medesimo keystore remoto.

- **SSL SETTINGS (opzionale):** impostazioni per la validazione del certificato TLS/SSL del server remoto. È possibile specificare il certificato del server oppure quello della relativa Certification Authority (CA).

[Server di esempio](ETK-RemoteKeystoreServerExample.md)

### ⚠️ Avvertenze

> [!WARNING]
> La funzionalità Remote Keystore non è progettata né testata per l'accesso concorrente. Si sconsiglia pertanto di utilizzare lo stesso keystore remoto contemporaneamente da più dispositivi o istanze dell'applicativo.

> [!CAUTION]
> La perdita della `SYNC KEY` comporta la perdita irreversibile dell'accesso al keystore remoto.