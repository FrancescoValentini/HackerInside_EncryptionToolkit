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

L'applicativo supporta dispositivi conformi allo standard **PKCS#11**.
Per utilizzarli è necessario predisporre un file di configurazione conforme alle specifiche *SunPKCS11*.
> [!NOTE]
> La configurazione PKCS#11 potrebbe variare in base al proprio sistema operativo, driver PKCS#11 e token.
>
> **Per maggiori informazioni sulla configurazione di PKCS#11:** [SunPKCS11 Reference Guide](https://docs.oracle.com/en/java/javase/24/security/pkcs11-reference-guide1.html)
### 🔧 Esempio di configurazione (Windows con OpenSC)

```text
name = OpenSC
library = C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll
slotListIndex = 0
allowLegacy=true
showInfo=true
```

### ⚠️ Limitazioni
> [!WARNING]
> Il software **non supporta** la creazione o la cancellazione di coppie di chiavi sui dispositivi PKCS#11

> [!WARNING]
>Quando si utilizza un token PKCS#11, per impostazione predefinita il software disabilita le operazioni di cifratura e decifratura ("encrypt" e "decrypt"). 
> 
> È possibile abilitarle nelle impostazioni togliendo la spunta su:
> - "PKCS#11 sign-only mode"
> - "Use RSA OAEP" nella sezione "Algorithms"

> [!WARNING]
> In modalità PKCS#11, il software non può decifrare contenuti cifrati con RSA OAEP o ECC.

> [!WARNING]
> Il software non limita esplicitamente il supporto per algoritmi PQC quando si utilizza PKCS#11, ma questo caso non è mai stato testato. L'utilizzo di token PKCS#11 PQC potrebbe quindi non funzionare correttamente.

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