# Handoff — `smbios-spoofer-rs` v0.2.1 (UEFI Pre-Boot + Windows Ring 0 Disk Filter)

**Date** : 2026-11-11  
**Dépôt** : `C:\Users\rapha\Documents\Projets\smbios\smbios-spoofer-rs` (`origin/main` @ `2c07ed2`)  
**Machine cible vérifiée** : ASUS TUF Gaming F17 (`FX707ZM`) — NVMe SK hynix `HFM001TD3JX013N` (`1 To`)

---

## 1. Ce qui a été fait (Fait)

### Architecture Dual-Stage complète (UEFI + Windows Ring 0)
1. **Stage 1 — UEFI Pre-Boot (`smbios-spoofer.efi`, 60 KB)** :
   - Patch in-place des tables SMBIOS 2.x & 3.0 en RAM physique avant `ExitBootServices()` :
     - **Type 0** (BIOS Version & Release Date)
     - **Type 1** (System UUID RFC 4122 v4, SerialNumber, SKU)
     - **Type 2** (Baseboard SerialNumber, AssetTag, LocationInChassis)
     - **Type 3** (Chassis SerialNumber, AssetTag, SKU)
     - **Type 4** (Processor SerialNumber, AssetTag, PartNumber `offset 0x22`)
     - **Type 11** (OEM Strings)
     - **Type 17** (Memory Device / RAM Module SerialNumber par barrette DDR4/DDR5)
   - Interception pre-boot des protocoles `EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL` (NVMe Identify Controller `CNS=0x01`, bytes `4..23`) et `EFI_ATA_PASS_THRU_PROTOCOL` (ATA `IDENTIFY DEVICE 0xEC`, words `10..19`).
   - Persistance du profil déterministe **`v9` (`1 710 octets`, magic `0x534D4249`)** sur l'ESP (`\EFI\SmbiosSpoofer\uuid.dat`) ET publication dans la variable UEFI Runtime NVRAM `SmbiosSpoof` (`NV | BS | RT`, GUID `e3f5a1b2-7c8d-4e9f-a0b1-c2d3e4f5a6b7`).
   - Chaînage automatique vers `\EFI\Microsoft\Boot\bootmgfw.efi` via `LoadImage` + `StartImage`.

2. **Stage 2 — Windows Kernel WDM Disk Filter (`smbios-disk-filter.sys`)** :
   - Crate `no_std` dans [`driver/`](file:///C:/Users/rapha/Documents/Projets/smbios/smbios-spoofer-rs/driver/Cargo.toml) (`#![no_main]`, sous-système `NATIVE`, `.reloc` valide `/FIXED:NO`, import `ntoskrnl.exe` via [`driver/ntoskrnl.def`](file:///C:/Users/rapha/Documents/Projets/smbios/smbios-spoofer-rs/driver/ntoskrnl.def)).
   - Charge le profil `v9` (`disk_serial` + `uuid`) au démarrage depuis la NVRAM runtime (`ExGetFirmwareEnvironmentVariable`) ou directement depuis `\Device\HarddiskVolume1..8\EFI\SmbiosSpoofer\uuid.dat` (`ZwOpenFile` + `ZwReadFile`).
   - Attache des Filter Device Objects (`FiDO`) sur :
     - `\Device\Harddisk0\DR0` .. `\Device\Harddisk7\DR7` (`Win32_DiskDrive`, `MSFT_Disk` / `Get-Disk`, `DeviceIoControl`)
     - `\Device\RaidPort0` .. `\Device\RaidPort3` (`\\.\Scsi0:`)
     - `\Device\Spaceport` (`Get-PhysicalDisk` / Storage Spaces)
   - Intercepte `IRP_MJ_DEVICE_CONTROL` avec completion routine (`IoSetCompletionRoutineEx`) sur :
     - `IOCTL_STORAGE_QUERY_PROPERTY` (`0x002D1400`) : `StorageDeviceProperty (0)` et `StorageDeviceUniqueIdProperty (3)`
     - `IOCTL_STORAGE_PROTOCOL_COMMAND` (`0x002DD380`) & `IOCTL_SCSI_MINIPORT` (`0x0004D008`) : NVMe Identify Controller (`4096B`, bytes `4..23`)
     - `SMART_RCV_DRIVE_DATA` (`0x0007C088`) & `IOCTL_ATA_PASS_THROUGH` (`0x0004D02C`) : ATA Identify word-swapped (`words 10..19`)
     - `IOCTL_SCSI_PASS_THROUGH` (`0x0004D004`) : SCSI VPD `0x80` (Unit Serial) et `0x83` (Device Identification) ; les variantes `*_DIRECT` sont transmises sans mutation tant que leurs buffers dédiés ne sont pas gérés explicitement
   - Préservation du suffixe Namespace ID (`_00000001.`) de `stornvme.sys` sur les numéros de série NVMe de 30 octets (`YF0W826954803M86Y   _00000001.`) et sur les descripteurs VPD `0x83` de 68 octets (`offset 48..68`).
   - Synchronisation automatique en Ring 0 (`DriverEntry`) et via [`install.ps1`](file:///C:/Users/rapha/Documents/Projets/smbios/smbios-spoofer-rs/install.ps1) de :
     - `HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port X\...\Logical Unit Id 0\SerialNumber`
     - `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`
     - `HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation\ComputerHardwareId`
     - `HKLM\SOFTWARE\Microsoft\SQMClient\MachineId`
   - `IoSetCompletionRoutineEx` conserve une référence sur le FiDO jusqu'à l'exécution de la completion ; le déchargement ne repose plus sur un compteur manuel ni sur un timeout destructif.

3. **Qualité & Vérification** :
   - **Suite complète de tests unitaires & d'intégration** (`cargo test --target x86_64-pc-windows-msvc`, 0 warning `cargo clippy -- -D warnings` sur les 2 crates UEFI et WDM) couvrant les patchs SMBIOS, NVRAM `v9`, et toutes les structures IOCTL disque (`src/win_disk_patch.rs`).
   - **Hardening Ring 0 & UEFI (v0.2.1)** :
     - Correction `StorageAdapterSerialNumberProperty` (`57` au lieu de `56`, empêchant toute corruption de `StorageDeviceManagementStatus.Health`).
     - Protection Intel RST VMD (`iaStorVD.sys`) sur `PropertyId = 50` (Identify Namespace `CNS=0` : préservation de `NSZE`/`NCAP`/`NUSE`, mutation déterministe `NGUID`/`EUI64`).
     - Normalisation unifiée de la longueur de série (17 chars) entre `Win32_DiskDrive`, `Get-PhysicalDisk`, `DEVICEMAP\Scsi` et `DeviceIoControl`.
     - Correction de l'offset `DataBufferOffset` x64 (`24..32`) sur `SCSI_PASS_THROUGH`, ajout du patch structuré `StorageDeviceUniqueIdProperty (3)` (préservant `DriveLayoutSignature`), `IOCTL_SCSI_MINIPORT`, `IOCTL_SCSI_GET_INQUIRY_DATA`, et complétion IRP (`IofCompleteRequest`) sur les chemins d'erreur WDM.
     - Nouveau mode `.\install.ps1 -Mode audit` (sondes `DeviceIoControl` live sur `\\.\PhysicalDrive0` + contrôle d'intégrité croisé).
   - **Vérification en conditions réelles** (`.\install.ps1 -Mode status` & `-Mode audit`).

---

## 2. Décisions techniques (Décisions)

- **Pas de modification des GUIDs GPT sur disque** : modifier les GUIDs de partition GPT de l'ESP ou de la partition OS casse le Boot Configuration Data (`BCD`, erreur `0xc000000e`). Le spoofing disque se fait exclusivement en mémoire (UEFI PassThru + WDM IOCTL/Registry).
- **Service autonome (`Start = SYSTEM_START`, `ErrorControl = Ignore`) hors `LowerFilters`** : `smbios-disk-filter.sys` n'est **jamais** inscrit dans `HKLM\...\Class\{4d36e967-e325-11ce-bfc1-08002be10318}\LowerFilters`. Ainsi, si `testsigning` est désactivé ou si Secure Boot est réactivé, Windows démarre normalement sans `INACCESSIBLE_BOOT_DEVICE` (`0x7B`).
- **Préservation de `Baseboard Model` (`FX707ZM`) et `BIOS Vendor` (`American Megatrends International, LLC.`)** : conservés volontairement dans le profil OEM ASUS pour que les utilitaires constructeurs (Armoury Crate, MyASUS, gestion thermique/ventilateurs) continuent de reconnaître le modèle de châssis tout en ayant tous les numéros de série et UUID spoofés.
- **Signature Test-Mode auto-générée** : [`install.ps1`](file:///C:/Users/rapha/Documents/Projets/smbios/smbios-spoofer-rs/install.ps1) génère et installe un certificat `CN=SmbiosSpooferKernelCert` dans `Cert:\LocalMachine\Root` et `TrustedPublisher`, puis signe `smbios-disk-filter.sys`.

---

## 3. Points d'attention / Contraintes connues (Blocages)

- **Secure Boot & Test Signing** :
  - L'exécution de `smbios-spoofer.efi` (non signé Microsoft UEFI CA) requiert **Secure Boot = Disabled** dans le BIOS.
  - Le chargement du driver noyau `smbios-disk-filter.sys` signé avec un certificat local requiert **`bcdedit /set testsigning on`**.
- **WMI `MSFT_PhysicalDisk` (Storage Spaces Cache)** :
  - Le service `Spaceport` met parfois en cache le `SerialNumber` de la structure interne `SPACES_PhysicalDisk` très tôt au boot (`BOOT_START`) avant `SYSTEM_START`. En revanche, `Win32_DiskDrive`, `Get-Disk` (`MSFT_Disk`), `DeviceIoControl` direct sur `\\.\PhysicalDrive0` et `HKLM\HARDWARE\DEVICEMAP\Scsi` retournent tous la valeur spoofée `YF0W826954803M86Y   _00000001.`.

---

## 4. Pistes d'évolution futures (À faire / Optionnel)

- **Spoofing MAC Address / Network Adapter PnP** : implémenté côté UEFI ; activation explicite avec `-SpoofMac`.
- **Validation matérielle en VM jetable** : ajouter un parcours QEMU/OVMF et des tests Windows sous Driver Verifier avant toute nouvelle version.

---

## 5. Commandes de référence rapide

```powershell
# 1. Vérifier le statut complet (SMBIOS + Disque + Registre + ESP + Driver)
.\install.ps1 -Mode status

# 2. Audit live Win32 DeviceIoControl + intégrité croisée (PASS / WARN / FAIL)
.\install.ps1 -Mode audit

# 3. Mettre à jour les binaires déjà compilés sans recompiler
.\install.ps1 -Mode install-only

# 4. Générer une toute nouvelle identité matérielle au prochain reboot
.\install.ps1 -Mode reset-profile

# 5. Désinstaller complètement (boot UEFI + service noyau SmbiosDiskFilter)
.\install.ps1 -Mode uninstall
```

---

## 6. Reprise du 2026-12-12 — durcissement et fiabilisation

- Parcours SMBIOS borné par la longueur réelle des structures ; 10 tests de non-régression sur tables tronquées, headers invalides, index excessifs et chaînes non terminées.
- Suppression du balayage arbitraire de la page 4 Kio du driver DXE ; correction du drapeau NVMe `CDW10_VALID` (`0x04`).
- Correction des ABI `STORAGE_PROTOCOL_COMMAND` et `ATA_PASS_THROUGH_EX` (offsets x64/WOW64, longueur de transfert et commande `IDENTIFY`), avec canaris mémoire.
- MAC optionnel (`-SpoofMac`) : aucun écrasement de l'`AssetTag`, conservation des attributs NVRAM, aucune modification de l'adresse permanente et aucun succès si `StationAddress()` échoue.
- Installateurs : tests hôtes obligatoires sous Linux, ESP vfat vérifiée, erreurs `efibootmgr` bloquantes, suppression ciblée de l'entrée UEFI, builds/signatures/services Windows contrôlés, audit sans faux `PASS` lorsque les données sont indisponibles.
- CI : tests isolés des installateurs et garde-fous structurels WDM, syntaxe PowerShell, formatage ciblé, Clippy, build GUI/headless séparé et artefact pilote `.sys`.
- Cycle IRP : enregistrement des completions avec `IoSetCompletionRoutineEx`, gestion de l'échec d'enregistrement sans fuite d'IRP, suppression du spin de déchargement borné par `ACTIVE_IRPS`.
- IOCTL : propriétés et codes inconnus transmis sans mutation ; variantes ATA/SCSI `*_DIRECT` exclues tant que leurs buffers dédiés ne sont pas pris en charge ; suppression du tag et du helper de remplacement ASCII/UTF-16 générique.
- SCSI : offsets `DataBufferOffset` hostiles bornés par soustractions saturées, avec canaris `u64::MAX`, offsets hors buffer et vérification byte-for-byte de l'absence de mutation.

### Commandes discovery / status / audit

```powershell
.\install.ps1 -Mode discover
.\install.ps1 -Mode discover -OutputPath .\discovery.json
.\install.ps1 -Mode status
.\install.ps1 -Mode audit
```

```bat
install.bat -Mode discover
install.bat -Mode discover -OutputPath .\discovery.json
```

```bash
./install.sh --discover
./install.sh --status
# Pas d'alias --audit : appel PowerShell explicite depuis Git Bash.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ./install.ps1 -Mode audit
```

### Vérifications effectuées

- `cargo test --target x86_64-pc-windows-msvc` : **159/159** (133 unitaires + 26 intégration).
- `python tests/driver_lifetime_tests.py` : **3/3** garde-fous structurels WDM et absence du scan générique.
- `python tests/install_sh_tests.py` : **9/9**, avec commandes système simulées.
- `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/discovery_tests.ps1` : **OK**, uniquement sur fixtures/fournisseurs simulés ; scénario complet de **38 observations sur 2 disques**, codes CLI `0/1/2` couverts par stub. Le test de complétude README a échoué avant documentation sur les cinq chaînes manquantes, puis réussit après ajout du guide.
- Clippy : configuration UEFI par défaut, features `headless,spoof-disk,spoof-mac,agentic` et pilote Windows, **0 avertissement** avec `-D warnings`.
- Builds release rejoués : UEFI GUI final (**59 392 octets**), UEFI headless dans `target/headless` (**49 152 octets**) et pilote Windows (**15 872 octets**). Artefacts x86_64 PE32+ contrôlés lors de la reprise : sous-système EFI application (`10`) pour les `.efi`, native (`1`) pour le `.sys` ; import `IoSetCompletionRoutineEx` présent.
- Syntaxe `install.sh`, `install.ps1`, `tools/discover.ps1` et workflow YAML validée ; `git diff --check` propre.

### Limites restantes

- `discover` inventorie uniquement Windows dans cette version : EPS/protocoles UEFI restent non observables et les commandes PassThrough/SMART ne sont pas sondées.
- Les requêtes protocole spécifiques de `discover` ciblent NVMe Identify Controller ; les autres contrôleurs peuvent donc apparaître `UNSUPPORTED` sans être absents.
- Les fixtures et fournisseurs simulés valident la mécanique et la confidentialité, pas la couverture des firmwares/contrôleurs physiques. Des rapports sur plusieurs PC restent nécessaires.
- Aucun commit, push ou déploiement n'est effectué sans demande explicite.
- Aucun test sur firmware réel, QEMU/OVMF ou VM Windows sous Driver Verifier pendant cette reprise ; ne pas considérer ces seuls tests hôtes comme une validation matérielle.
- Le retrait PnP/surprise des périphériques filtrés nécessite encore un traitement explicite et une validation runtime ; les garde-fous structurels ne prouvent pas l'absence de crash ou de fuite noyau.
- `SMART_RCV_DRIVE_DATA` hors réponse `IDENTIFY DEVICE`, ainsi que les variantes ATA/SCSI `*_DIRECT`, restent transmis sans patch dédié.
- La restauration complète des identifiants Windows persistants et l'effacement du profil NVRAM lors du reset/uninstall restent à fiabiliser.

---

## 7. Reprise du 2026-12-13 — corrections de revue SMBIOS, WDM et discovery

Base vérifiée : `3299774e9f7e6d118bdcf673e29802ebe24549eb`. Cette section remplace les affirmations antérieures concernant l'interception de `IOCTL_SCSI_MINIPORT`, `IOCTL_SCSI_GET_INQUIRY_DATA` et la mutation d'Identify Namespace.

### Corrections appliquées

- **SMBIOS** : les accesseurs typés exigent désormais la structure C complète dans la partie formatée validée. Les patchs et lectures utilisent des accesseurs bornés champ par champ afin de conserver les structures courtes sans jamais lire leurs chaînes ou la structure suivante. L'UUID Type 1 n'est lu ou écrit que si ses 16 octets sont présents (`length >= 0x18`).
- **UEFI** : les tailles rapportées pour NVMe, ATA et SCSI Inquiry sont vérifiées contre les allocations réelles avant tout slicing ; une taille inférieure au minimum ou supérieure au buffer est rejetée.
- **WDM** : le tag en entrée et le patch en sortie exigent des requêtes et ABI vérifiables. Sont ciblés uniquement NVMe Identify Controller (opcode `0x06`, CNS `1`, transfert 4096 octets), ATA Identify Device (`0xEC`, secteur de 512 octets), SMART Identify avec secteur complet, ATA PassThrough x64/WOW64 (`Length = 48/40`) et SCSI INQUIRY EVPD des pages `0x80/0x83` avec ABI et page de réponse concordante.
- **NVMe Namespace** : les mutations NGUID/EUI64 sont retirées du dispatcher. Une réponse namespace-shaped reste intégralement inchangée.
- **Miniport / Inquiry Data** : `IOCTL_SCSI_MINIPORT` et `IOCTL_SCSI_GET_INQUIRY_DATA` retournent `TAG_NONE` et ne sont plus dispatchés vers un patch, faute de CDB standard vérifiable. Les helpers publics historiques restent présents mais ne sont plus appelés par ce dispatcher.
- **Propriété 57** : minimum de 264 octets, `Version`/`Size` bornés, terminateur dans les 128 WCHAR et UTF-16LE valide, sans surrogate isolé. Discovery applique les mêmes exigences et retourne `MALFORMED` sinon.
- **Discovery** : toute observation SMBIOS ou stockage `MALFORMED` rend la collecte incomplète et le vrai orchestrateur CLI sort avec le code `2`. `MISSING_PARSER` reste non fatal.
- **Publication JSON** : écriture UTF-8 sans BOM dans un fichier temporaire aléatoire du même répertoire, `Write`, `Flush`, fermeture/`Dispose`, puis `File.Move` sans remplacement. Les échecs `Write`/`Flush`/`Dispose`, les collisions et les erreurs de chemin ne publient pas de final partiel, nettoient le temporaire et exposent seulement `IOException("Discovery report could not be written")`, sans chemin ni message interne.

### Preuves RED puis GREEN

- RED SMBIOS : Type 0 acceptait une longueur `0x09` insuffisante pour la structure typée ; un Type 1 de longueur 8 fabriquait un UUID à partir des chaînes. Les tests correspondants passent après correction avec canaris.
- RED WDM : dix scénarios ont démontré des tags indus, une mutation namespace et l'acceptation d'UTF-16 invalide. Les 25 tests `win_disk_patch::tests` passent après correction et restent inclus dans la suite complète.
- RED Discovery : propriété 57 tronquée ou UTF-16 invalide acceptée, `MALFORMED` non propagé, pannes `Write`/`Flush`/`Dispose` laissant des finals/temporaires et divulguant des canaris, vrai CLI `MALFORMED` sortant `0` au lieu de `2`. Tous ces scénarios passent après correction.
- `cargo test --target x86_64-pc-windows-msvc` : **170/170** — **144 unitaires + 26 intégration**, aucun ignoré ni échec.
- `python tests/driver_lifetime_tests.py` : **3/3**.
- `python tests/install_sh_tests.py` : **9/9**, commandes système simulées.
- `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/discovery_tests.ps1` : **OK**, y compris fixtures, fournisseurs simulés, vraie orchestration CLI, codes `0/1/2`, confidentialité, collision et pannes de stream. Aucun fournisseur matériel réel n'est appelé par ces scénarios.
- Formatage ciblé des quatre fichiers Rust modifiés et `git diff --check` : **OK**.
- `cargo clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings -A clippy::octal-escapes -A clippy::missing-safety-doc` : **OK**. Sans ces deux exclusions, Clippy reste bloqué par six diagnostics préexistants : quatre `octal_escapes` dans d'anciennes fixtures et deux `missing_safety_doc` dans `spoof_net.rs`, hors périmètre de cette revue.

### Limites explicites

- Aucun pilote n'a été installé, chargé ou exécuté ; aucun vrai disque, firmware ou périphérique n'a été interrogé. Aucun contournement Windows n'a été effectué.
- Aucune validation QEMU/OVMF, VM Windows ou Driver Verifier n'est annoncée. Les tests hôtes et les fixtures ne prouvent ni la couverture firmware/contrôleur, ni l'absence de crash ou de fuite noyau.
- Les requêtes miniport/get-inquiry ne sont pas interceptées et Identify Namespace n'est pas modifié. Les variantes ATA/SCSI `*_DIRECT` restent transmises sans patch dédié.
- Le mode `discover` reste strictement en lecture seule ; les commandes PassThrough/SMART actives restent `NOT_PROBED`.
