# Rapport global de correction

- **Statut : DONE**
- **Base :** `3299774e9f7e6d118bdcf673e29802ebe24549eb`
- **Commit des corrections et du handoff :** `024348bd55eaeb9c217210f646e358b5528cc375`
- **Commit documentaire final :** HEAD après ajout de ce rapport ; SHA communiqué dans le résultat final.
- **Push :** non effectué.
- **Désaccords techniques avec la revue :** aucun.

## Périmètre corrigé

1. Accesseurs SMBIOS typés et champs partiels bornés ; UUID Type 1 jamais lu dans les chaînes.
2. Tailles NVMe/ATA/Inquiry UEFI validées contre les allocations avant slicing.
3. Ciblage WDM vérifié avant tag et avant patch : NVMe Identify Controller, ATA Identify Device, SMART Identify, ATA/SCSI PassThrough avec ABI et commande exactes.
4. Suppression du dispatch miniport/get-inquiry et des mutations NVMe Identify Namespace.
5. Propriété 57 : 264 octets minimum, descripteur borné, terminateur et UTF-16LE valides.
6. Discovery : `MALFORMED` rend la collecte incomplète ; vrai CLI `MALFORMED` -> exit `2`, `MISSING_PARSER` non fatal.
7. Rapport JSON : temporaire dans le même répertoire, UTF-8 sans BOM, Write/Flush/Dispose, puis Move sans remplacement ; nettoyage et erreur publique générique sur toute panne.

## Preuves RED observées

- **SMBIOS :** Type 0 acceptait `length = 0x09` ; Type 1 de longueur 8 produisait un UUID `[85, 78, 65, 77, ...]` depuis les chaînes.
- **WDM :** dix scénarios ont montré des tags indus, une mutation namespace-shaped et l'acceptation d'UTF-16 invalide.
- **Discovery :** propriété 57 minimum−1, surrogate isolé et absence de terminateur étaient `SUPPORTED` ; `MALFORMED` SMBIOS/stockage restait complet ; les pannes Write/Flush/Dispose laissaient des artefacts et exposaient des canaris ; le vrai CLI `MALFORMED` sortait `0` au lieu de `2`.

## Preuves GREEN finales

Exécutées sur l'arborescence nettoyée du commit `024348bd55eaeb9c217210f646e358b5528cc375` :

| Commande | Résultat |
| --- | --- |
| `cargo test --target x86_64-pc-windows-msvc` | **170/170** : 144 unitaires + 26 intégration ; 0 échec, 0 ignoré |
| `python tests/driver_lifetime_tests.py` | **3/3 OK** |
| `python tests/install_sh_tests.py` | **9/9 OK**, commandes système simulées |
| `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/discovery_tests.ps1` | **Discovery tests: OK** |
| `rustfmt --check --edition 2021` sur les quatre fichiers Rust modifiés | **OK** |
| `git diff --check` | **OK** |
| `cargo clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings -A clippy::octal-escapes -A clippy::missing-safety-doc` | **OK** |

Discovery couvre notamment les fixtures et fournisseurs simulés, le scénario de 38 observations sur deux faux disques, les codes CLI réels `0/1/2`, la collision de destination, la confidentialité, l'absence de final partiel et le nettoyage après Write/Flush/Dispose.

Le Clippy strict sans exclusion retourne encore six diagnostics **préexistants** et hors périmètre : quatre `octal_escapes` dans d'anciennes fixtures de `patch.rs`/`smbios.rs`, deux `missing_safety_doc` dans `spoof_net.rs`. Ils n'ont pas été masqués dans le code ni corrigés par élargissement de tâche.

## Fichiers du commit de correction

- `src/smbios.rs`
- `src/patch.rs`
- `src/spoof_disk.rs`
- `src/win_disk_patch.rs`
- `tools/discover.ps1`
- `tests/discovery_tests.ps1`
- `docs/superpowers/specs/2026-12-12-multi-pc-discovery-design.md`
- `handoff.md`

Le formatage accidentel de dix fichiers Rust hors périmètre a été retiré avant les validations finales. Aucun ancien test n'a été supprimé ; les fixtures modifiées renforcent les limites attendues.

## Limites et sécurité

- Aucun matériel réel, disque physique ou firmware n'a été utilisé.
- Aucun pilote n'a été installé, chargé ou exécuté ; aucun contournement Windows n'a été effectué.
- Aucune validation QEMU/OVMF ou Driver Verifier n'est revendiquée.
- `IOCTL_SCSI_MINIPORT` et `IOCTL_SCSI_GET_INQUIRY_DATA` ne sont plus interceptés par le dispatcher ; Identify Namespace reste inchangé ; les variantes `*_DIRECT` restent sans patch dédié.
- Discovery reste strictement en lecture seule et les commandes PassThrough/SMART actives restent `NOT_PROBED`.
