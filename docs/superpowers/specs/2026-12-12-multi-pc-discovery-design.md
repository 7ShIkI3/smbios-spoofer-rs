# Conception — découverte multi-PC en lecture seule

Date : 2026-12-12  
Statut : conception validée oralement, en attente de revue écrite  
Périmètre : Windows d’abord, sans nouveau binaire UEFI ni instrumentation WDM

## 1. Objectif

Ajouter un mode `discover` qui inventorie les formats SMBIOS et de stockage réellement observés sur un PC Windows afin d’identifier les parseurs pris en charge, partiels ou manquants.

Le mode doit fonctionner sans installer le spoofer ou son pilote. Il ne modifie ni le matériel, ni les tables, ni le registre, ni les services, ni la configuration de démarrage.

## 2. Non-objectifs de cette version

- Aucun audit des protocoles UEFI pré-boot : ils seront marqués `NOT_OBSERVABLE_FROM_WINDOWS`.
- Aucun envoi de commandes ATA, SCSI, NVMe ou SMART génériques.
- Aucune journalisation ou modification du pilote WDM.
- Aucune preuve que le spoof fonctionne : ce contrôle reste du ressort du mode `audit`.
- Aucune collecte ou publication automatique des rapports.
- Aucune prise en charge native Linux de la découverte dans cette itération.

## 3. Différence entre les modes de lecture

| Mode | Question à laquelle il répond | Effets attendus |
|---|---|---|
| `discover` | Quels formats ce PC expose-t-il et quels parseurs manquent ? | Lecture seule, sans installation ni élévation demandée |
| `status` | Quels identifiants Windows sont actuellement visibles ? | Lecture WMI/CIM et état du projet ; le comportement historique de montage ESP doit être documenté séparément |
| `audit` | Les vecteurs actuellement pris en charge sont-ils cohérents après spoof ? | Sondes live et contrôles d’intégrité, principalement sur le disque 0 |

`discover` ne produit pas de verdict `PASS` ou `FAIL` sur le spoof. La présence d’un parseur manquant est un résultat utile, pas une erreur d’exécution.

## 4. Commandes utilisateur

### PowerShell

Inventaire affiché dans la console, sans créer de rapport :

```powershell
.\install.ps1 -Mode discover
```

Inventaire affiché et écriture explicite d’un rapport JSON :

```powershell
.\install.ps1 -Mode discover -OutputPath .\discovery.json
```

Le chemin relatif est résolu depuis la racine du projet. Si le fichier existe déjà, la commande échoue sans l’écraser. Aucun autre fichier de rapport n’est créé.

### Batch Windows

Le batch transmet déjà les arguments à PowerShell :

```bat
install.bat -Mode discover
install.bat -Mode discover -OutputPath .\discovery.json
```

### Git Bash, MSYS2 ou Cygwin

```bash
./install.sh --discover
```

Cette commande transmet `-Mode discover` à PowerShell. Pour produire un JSON dans cette première version, utiliser directement la commande PowerShell avec `-OutputPath`.

### Linux natif

```bash
./install.sh --discover
```

La commande s’arrête avec le message explicite « discover nécessite Windows dans cette version » et le code de sortie `2`. Elle ne doit jamais retomber sur le mode `install`.

### Aide

```powershell
.\install.ps1 -Mode discover -?
```

```bash
./install.sh --help
```

L’aide liste `discover`, sa finalité et la différence avec `status` et `audit`.

## 5. Documentation de tous les modes existants

Le README et le commentaire d’aide de `install.ps1` présenteront un tableau unique des commandes :

| Mode | Rôle | Modifie le système ? |
|---|---|---|
| `install` | Teste, compile et installe le parcours UEFI | Oui |
| `status` | Affiche l’état Windows/projet | Principalement lecture ; documenter le montage ESP existant |
| `audit` | Contrôle l’intégrité live et la cohérence des vecteurs | Sondes de lecture |
| `discover` | Inventorie les formats et parseurs multi-PC | Non |
| `build-only` | Teste et compile sans déployer | Artefacts de build seulement |
| `install-only` | Déploie un binaire déjà compilé | Oui |
| `install-driver` | Installe le pilote Windows | Oui |
| `uninstall-driver` | Retire le pilote Windows | Oui |
| `reset-profile` | Prépare une nouvelle identité au prochain démarrage | Oui |
| `backup-profile` | Sauvegarde le profil persistant | Fichier de sauvegarde |
| `restore-profile` | Restaure le profil persistant | Oui |
| `uninstall` | Retire l’installation UEFI | Oui |

Les options existantes `-Headless`, `-SpoofMac`, `-SkipTests`, `-UsbDrive`, `-NoElevate` et `-PauseOnExit`, ainsi que les équivalents shell, resteront documentées dans leurs sections actuelles. Leur combinaison avec `discover` n’aura aucun effet sur la collecte et ne déclenchera aucun build.

## 6. Architecture et responsabilités

### `install.ps1`

- Ajouter `discover` à `ValidateSet`.
- Ajouter le paramètre optionnel `[string]$OutputPath = ""`.
- Aiguiller `discover` vers la fonction de découverte.
- Charger le module de découverte sans exécuter de code au chargement.
- Ne demander ni élévation, ni build, ni snapshot, ni montage ESP dans cette branche.

### Nouveau `tools/discover.ps1`

Le fichier contient des fonctions à responsabilité unique, sans code exécuté lors du dot-sourcing :

- `Invoke-MultiPcDiscovery` : orchestration et résumé.
- `Read-RawSmbiosInventory` : appel `GetSystemFirmwareTable('RSMB')` et métadonnées EPS.
- `Read-SmbiosStructureInventory` : itérateur séquentiel borné des structures.
- `Get-SmbiosParserSupport` : correspondance type/longueur/champs réellement lisibles.
- `Get-PhysicalDiskInventory` : énumération de tous les `PhysicalDriveN` accessibles.
- `Read-StoragePropertyInventory` : propriétés `0, 2, 3, 49, 50, 56, 57, 67, 68` avec la taille réellement retournée.
- `Get-ObservedStorageFormat` : reconnaissance par signatures et offsets bornés.
- `New-DiscoveryReport` : schéma JSON versionné et suppression des champs sensibles.
- `Write-DiscoveryReport` : écriture uniquement sur demande explicite et sans écrasement.

Les déclarations Win32 nécessaires sont réutilisées ou chargées une seule fois. Une compilation CLR temporaire éventuelle ne constitue pas une modification du système ciblé ; aucun fichier de projet ou rapport supplémentaire n’est créé sans `-OutputPath`.

### `install.sh`

- Ajouter `--discover` à la branche Git Bash/MSYS/Cygwin et à l’aide.
- Ajouter `*)` pour refuser toute option inconnue dans cette branche.
- Ajouter `--discover` à la branche Linux avec arrêt explicite, code `2`.
- Ne créer aucune option de sortie JSON shell dans cette itération.

### `install.bat`

Aucun changement requis pour la ligne de commande. L’aide du menu pourra mentionner la commande non interactive sans ajouter un nouveau parcours interactif.

## 7. Collecte SMBIOS

L’API Win32 `GetSystemFirmwareTable('RSMB')` retourne un en-tête `RawSMBIOSData`, suivi des structures SMBIOS. Elle ne retourne pas l’Entry Point `_SM_` ou `_SM3_`.

Le rapport distingue :

- `Used20CallingMethod`, version SMBIOS majeure/mineure et révision DMI ;
- longueur annoncée dans `RawSMBIOSData` et longueur réellement retournée ;
- ancre EPS et checksum EPS : `NOT_OBSERVABLE_FROM_WINDOWS` ;
- source `RSMB` ;
- adresses non collectées dans le JSON pour préserver un rapport strictement descriptif ;
- structures : type, handle, longueur formatée, longueur totale calculée et statut du parseur ;
- Type 127 et fin de table ;
- structure tronquée, chaîne non terminée ou longueur incohérente avec offset borné.

La présence d’un type ne suffit pas à déclarer `SUPPORTED`. Par exemple, un Type 1 trop court pour contenir l’UUID est `PARTIAL` ou `MALFORMED`, selon la longueur annoncée.

Les types reconnus sont ceux pour lesquels le projet possède un accesseur : `0, 1, 2, 3, 4, 11, 17, 22, 39 et 127`. Tout autre type observé est `MISSING_PARSER`, sans bloquer le parcours.

## 8. Collecte stockage Windows

Tous les disques `\\.\PhysicalDriveN` énumérés sont traités indépendamment.

Pour chaque disque :

- ouverture avec accès minimal ;
- requêtes `IOCTL_STORAGE_QUERY_PROPERTY` en `PropertyStandardQuery` ;
- propriétés `0, 2, 3, 49, 50, 56, 57, 67, 68` ;
- taille demandée bornée et taille retournée enregistrée ;
- reconnaissance du format par structure, jamais par recherche générique de sérial ;
- distinction NVMe Identify Controller et Namespace, ATA Identify, VPD `0x80`/`0x83`, descripteur d’identifiant unique et statut de santé ;
- aucune modification du buffer retourné par l’inspection.

Les requêtes suivantes sont listées `NOT_PROBED` :

- `IOCTL_STORAGE_PROTOCOL_COMMAND` ;
- `SMART_RCV_DRIVE_DATA` ;
- `IOCTL_ATA_PASS_THROUGH` et variante Direct ;
- `IOCTL_SCSI_PASS_THROUGH` et variante Direct ;
- `IOCTL_SCSI_MINIPORT` ;
- `IOCTL_SCSI_GET_INQUIRY_DATA` si son exécution dépasse la collecte par propriétés standard prévue.

Une propriété refusée ou absente produit `ACCESS_DENIED`, `UNSUPPORTED` ou `UNAVAILABLE`, jamais un succès.

## 9. États et code de sortie

| État | Signification |
|---|---|
| `OBSERVED` | Une donnée a été retournée, avant conclusion sur le parseur |
| `SUPPORTED` | Le format et les champs nécessaires sont reconnus et bornés par l’inspection ; cela ne signifie pas que le champ est destiné à être modifié par le spoofer |
| `PARTIAL` | Le format est connu mais certains champs sont absents ou non couverts |
| `MISSING_PARSER` | Une structure ou signature valide est observée sans parseur du projet |
| `MALFORMED` | Longueurs, checksum ou structure incohérents |
| `UNSUPPORTED` | La source indique que la propriété ou la variante n’est pas prise en charge |
| `ACCESS_DENIED` | L’accès est refusé par Windows |
| `UNAVAILABLE` | La donnée ou l’API est absente |
| `NOT_PROBED` | La requête n’a volontairement pas été envoyée |
| `NOT_OBSERVABLE_FROM_WINDOWS` | La capacité pré-boot ne peut pas être observée depuis ce contexte |

Codes de sortie :

- `0` : collecte terminée, y compris avec `MISSING_PARSER`, `PARTIAL` ou `NOT_PROBED` ;
- `2` : collecte partielle à cause d’une source inaccessible ou d’une erreur native, ou mode demandé sur Linux ;
- `1` : erreur interne, schéma impossible à produire ou écriture du rapport impossible.

Le résumé console affiche les compteurs par état sans transformer les absences en réussites.

Exemple de console documenté :

```text
DISCOVER scope=WINDOWS_LIVE read_only=true
SMBIOS source=RSMB version=3.7 length=1842
  EPS checksum=NOT_OBSERVABLE_FROM_WINDOWS
  type=1 handle=0x0001 formatted_len=27 parser=SUPPORTED
  type=42 handle=0x002A formatted_len=12 parser=MISSING_PARSER
DISK[0] path=\\.\PhysicalDrive0
  property=50 format=NVME_IDENTIFY_CONTROLLER parser=SUPPORTED bytes=4144
  property=49 status=UNSUPPORTED
  ATA_PASS_THROUGH status=NOT_PROBED
UEFI protocols=NOT_OBSERVABLE_FROM_WINDOWS
SUMMARY supported=8 partial=1 missing_parser=1 unavailable=2
```

Exemple de forme JSON documentée :

```json
{
  "schema_version": 1,
  "captured_at": "2026-12-12T20:00:00+01:00",
  "source": "WINDOWS_LIVE",
  "read_only": true,
  "observations": [
    {
      "domain": "SMBIOS",
      "structure_type": 42,
      "parser_status": "MISSING_PARSER",
      "reason": "No parser registered for this SMBIOS type",
      "raw_length": 12,
      "raw_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  ]
}
```

## 10. Confidentialité et schéma JSON

Aucun numéro de série, UUID, MachineGuid, adresse MAC ou identifiant GPT en clair n’est inclus par défaut.

Chaque observation contient, selon son domaine :

```text
schema_version, captured_at, source, read_only,
domain, device, structure_type/property/ioctl,
observed_format, format_version, parser_status, reason,
raw_length, raw_sha256
```

`raw_sha256` est calculé sur les octets retournés pour permettre de comparer deux captures sans exposer leur contenu. Aucun buffer brut n’est enregistré dans cette version.

Le nom complet de la machine n’est pas inclus. Un `host_label` ne pourra être ajouté que par une future option explicite.

## 11. Garanties de non-modification

Le chemin `discover` ne doit appeler aucune des opérations suivantes :

- `mountvol`, `bcdedit`, service ou tâche planifiée ;
- `Set-ItemProperty`, `New-ItemProperty`, suppression de clé ou de valeur ;
- copie ou suppression sur l’ESP ;
- écriture NVRAM ou profil `uuid.dat` ;
- build Rust, installation du pilote ou création de certificat ;
- fonction de patch Rust ou PowerShell.

Les tests vérifieront également que les buffers de fixtures sont identiques byte-for-byte avant et après inspection.

## 12. Tests et validation

### Tests PowerShell avec fixtures

- En-tête `RawSMBIOSData` valide, tronqué et longueur annoncée incohérente.
- Ancre et checksum EPS marqués `NOT_OBSERVABLE_FROM_WINDOWS`, sans simulation d’une valeur lue.
- Types connus, inconnus, Type 127, chaîne non terminée et structure tronquée.
- Longueurs minimales, notamment Type 1 sans UUID complet.
- Propriétés allowlistées et refusées, requêtes non standard.
- NVMe Controller/Namespace, ATA x64/WOW64, VPD et offsets invalides.
- Variantes Direct marquées `NOT_PROBED`.
- Absence de séries et d’UUID en clair dans la console et le JSON.
- Refus d’écraser un rapport existant.
- Appels natifs simulés : aucun matériel requis pour les tests unitaires.

### Tests shell

- `--discover` sous Git Bash transmet `-Mode discover`, jamais `install`.
- Option inconnue refusée sous Git Bash.
- `--discover` sous Linux natif retourne `2` sans build ni installation.
- `--help` mentionne `discover`.

### Garde-fous structurels

- Aucun appel mutateur dans le chemin `discover`.
- Aucun montage ESP, élévation ou build avant la fonction de découverte.
- Validation de la syntaxe PowerShell, shell et du schéma JSON.

### Validation matérielle restante

Les fixtures prouvent les parseurs et la non-mutation des entrées, pas la couverture réelle de chaque firmware ou contrôleur. Des rapports devront être collectés sur plusieurs PC : NVMe, SATA, RAID/RST et configurations USB. Aucune exécution live ne sera prétendue sans preuve.

## 13. Critères d’acceptation

- Les commandes documentées fonctionnent sans installer le projet.
- Tous les disques énumérés apparaissent séparément.
- Les formats inconnus sont visibles sans arrêter le parcours.
- Aucune donnée indisponible n’est présentée comme supportée.
- Aucun secret matériel en clair n’apparaît dans la sortie par défaut.
- Aucun effet d’installation, de configuration ou de patch n’est possible dans ce mode.
- Le README explique toutes les commandes et tous les états avec exemples.
- Les tests hôtes, tests d’installateurs, Clippy et builds existants restent verts.
