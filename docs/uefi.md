# UEFI

The operating system is started through UEFI. `uefi/` is a UEFI firmware of
its own, written in Rust for this board and nothing else: the boot services
and the protocols a distribution's shim, GRUB and Linux's EFI stub use, with
Secure Boot always on. `start4.elf` carries it, as `pi4-uefi.bin`, and the
board's device tree, and starts the ARM in them:

1. It puts `pi4-uefi.bin` at ARM physical 0, where the cores come out of
   reset, and the device tree at `0xF0_0000`, filled in with the board's
   memory, TPM, Ethernet address and identity ([Device tree](#what-it-provides)).
   The ARM gets everything below `0x3EC0_0000`, where the VPU firmware's own
   memory starts, and all the memory above 1 GiB.
2. `pi4-uefi.bin` (`uefi/stub/`) starts with an armstub: each core sets up
   the local timer, the generic timer, the GIC and EL3's controls, and drops
   to non-secure EL2. EL3 stays as the PSCI 1.0 implementation the ACPI tables
   name (`CPU_ON`, `CPU_OFF`, `AFFINITY_INFO`, `SYSTEM_OFF` and `SYSTEM_RESET`).
   The secondary cores wait on the spin table at `0xd8` that the device tree
   names, and on `CPU_ON`.
3. The primary core decompresses the payload, coded with xz's ARM64 filter
   and LZMA, to `0x100_0000` and enters it with `x0` holding the device tree.
4. The payload sets up an identity map, builds the memory map from the
   device tree, finds the SD card and any USB drive, and boots
   `\EFI\BOOT\BOOTAA64.EFI` off the first FAT partition that has one. With
   none, the boot watchdog resets the board.

The UEFI firmware logs through `src/log.rs` like the rest of the firmware,
on the same console and the same system-timer clock, so its records carry on
from `start4.elf`'s:

```text
   0.559890 INFO  uefi     UEFI firmware started  commit=1a2b3c4 version=1792000000 tree=0xf00000
   0.567376 INFO  mem      memory map ready  ram_mib=8108 free_mib=8104 regions=10
   0.574586 INFO  secboot  Secure Boot enforced  db=1 dbx=26 owner_db=false
   0.961838 INFO  sd       card ready  mib=258 kind=SDHC/SDXC
   0.961845 INFO  disk     disk found  name=sd mib=258 partitions=1 path=VenHw/SD(0)
   1.661885 INFO  usb      USB ready  devices=1 registers=0x602000000
   1.685224 INFO  secboot  image verified  signer="nuboot signing key" db="nuboot signing key" path=VenHw/SD(0)/HD(1)\EFI\BOOT\BOOTAA64.EFI
   1.698267 INFO  boot     booting  path=VenHw/SD(0)/HD(1)\EFI\BOOT\BOOTAA64.EFI
```

## What it provides

| | |
|---|---|
| Memory | An identity map: RAM below `0xFC00_0000` and from 4 to 8 GiB normal write-back, the 2 MiB at `0x20_0000` non-cacheable for DMA, the rest device. The memory map is `/memory` from the device tree, less `/memreserve/`, `/reserved-memory`, the armstub's page at 0, the tree and the firmware itself |
| Boot services | Memory, pools, events and timers (polled; there are no interrupts), protocol handlers, `LoadImage`/`StartImage`/`Exit` for PE32+ AArch64 images, `ExitBootServices` |
| Runtime services | `GetVariable`, `GetNextVariableName`, `SetVariable`, `QueryVariableInfo` and `ResetSystem` after `ExitBootServices`; `GetTime` before `ExitBootServices` as well, from the time of the commit the firmware was built from, counting the time since power on, as the board has no clock; every other one returns `EFI_UNSUPPORTED`. `SetVirtualAddressMap` is refused for an OS that keeps the runtime regions where they are, as Linux does, and accepted for one that moves them, as Windows does: every runtime service is then the one stub page at its new address and returns `EFI_UNSUPPORTED`, because the code in the image is linked where it is. The firmware image is typed as runtime services code and data, the variables are a 128 KiB table in it, the DMA arena is runtime data, and the pages of the mailbox, the power manager, the SD host and the VL805's windows are typed as memory-mapped I/O for the OS to map. The OS reads the variables the firmware holds and creates or changes others, and the writes outlast a reset ([below](#variables-the-os-writes)). `PK` and the Secure Boot state refuse writes. The `EFI_RT_PROPERTIES_TABLE` lists only these five, so `SetVirtualAddressMap` is not offered and the OS maps the runtime regions where they are |
| `ResetSystem` | The power manager's watchdog (`PM_RSTC`/`PM_WDOG`): every kind but a shutdown resets the board, and a shutdown resets it with `PM_RSTS` partition 63 set, where the bootloader halts ([boot.md](boot.md#wake-on-lan)). The same after `ExitBootServices`, which is how Linux resets and powers off |
| Console | `SimpleTextOutput` and `SimpleTextInput` on the PL011 at `0xFE20_1000`, with VT100 keys |
| Storage | The SD card on EMMC2 (`0xFE34_0000`), and USB drives (bulk-only mass storage, and UAS on a SuperSpeed port, [below](#usb-attached-scsi)) on the VL805's root ports or behind a hub. `BlockIo`, `DiskIo`, MBR and GPT partitions, and a FAT12/16/32 `SimpleFileSystem` that is read-only except for boot counting ([below](#boot-counting)) |
| USB | The VL805's xHCI behind the PCIe root complex, which `start4.elf` has brought up and given its firmware |
| `EFI_TCG2_PROTOCOL` | The TPM on the VPU ([tpm2.md](tpm2.md)) |
| `EFI_RNG_PROTOCOL` | RNG200's FIFO, raw |
| `SetWatchdogTimer`, `ExitBootServices` | UEFI beats the board's watchdog from the hypervisor timer's interrupt and hands it back to `start4.elf` at `ExitBootServices` ([boot.md](boot.md#boot-watchdog)) |
| Firmware setup | `OsIndicationsSupported` offers `EFI_OS_INDICATIONS_BOOT_TO_FW_UI`, so `bootctl` shows Boot into FW as supported and `systemctl reboot --firmware-setup` works. At the next boot the firmware clears the bit and prints a screen on the serial console: the firmware's commit and version, the board, the memory, Secure Boot and whose `db` it holds, the medium the firmware was loaded from, and the boot option. There is nothing to set. A key, or 30 s without one, goes on with the boot |
| Firmware revision | The system table's `FirmwareRevision` is the release's major number in its upper half and its minor number in its lower one (`0.3.1` is `0.03`, which `bootctl` shows as `nuboot 0.03`), and 0 for a build that is no release |
| ESRT | Three resources in the `EFI_SYSTEM_RESOURCE_TABLE`: the firmware as an update bundle, the firmware as an image the owner signs, and the EEPROM bootloader, the first two with the commit's time as their version. `OsIndicationsSupported` offers file capsule delivery, and `OsIndications` takes the OS's write |
| Device tree | Passed on to the OS as the `EFI_DTB_TABLE` configuration table. On top of the stock tree: `/memory@0` from the board's SDRAM; a `vpu-tpm` node ([os-image.md](os-image.md)) and the reserved pages of the TPM's command response buffer ([tpm2.md](tpm2.md#the-command-response-buffer)) and of the watchdog's registers; the Ethernet controller's `local-mac-address`, the address in the OTP's MAC rows, or on a board whose rows are blank a locally administered one from a hash of the serial number, the same at every boot; and the board's identity, `serial-number` and `rusty-pi,board-revision`, in the root. The wireless chip's SD host (`/soc/mmcnr`) and Bluetooth are disabled, and on BCM2711 C0 the SD host's bus (`/emmc2bus`) has its DMA window of the low 4 GiB, as the stock firmware gives it |
| SMBIOS | Version 3.1.1, as the `EFI_SMBIOS3_TABLE` configuration table, whichever way the OS describes the board: the firmware (its vendor, the commit and its date), the system (maker, the board's name from its revision code, the revision code, the serial number and a UUID made from it), the board and its enclosure, the processor and the memory. `/sys/class/dmi/id`, `dmidecode`, `hostnamectl` and fwupd's hardware IDs read them, and an OS on the ACPI tables has no device tree to get the model and serial number from |
| GOP (`hdmi` build only) | `EFI_GRAPHICS_OUTPUT_PROTOCOL` with one mode, the XRGB8888 framebuffer of HDMI0 at `0x3E30_0000` in the display's own resolution, which the device tree reserves ([logging.md](logging.md#on-hdmi)). `Blt` is not implemented |
| ACPI | The tables of the [next section](#acpi), as the `EFI_ACPI_20_TABLE_GUID` configuration table |
| Variables | Held in RAM, with the non-volatile ones also in the variable store on the boot disk ([below](#the-variable-store)) |

The SD card is tried before USB.

## ACPI

The firmware also offers ACPI tables: the RSDP is the
`EFI_ACPI_20_TABLE_GUID` configuration table, and the tables are built at every
boot from the board and the VPU's own state. A kernel that is given both them
and the device tree uses the device tree, and uses the tables when its command
line says `acpi=on` or when the device tree it is given has nothing in it. With
them the OS finds the TPM on the VPU through its own driver, with no module
([os-image.md](os-image.md#with-the-acpi-tables)).

| table | holds |
|---|---|
| FADT | Hardware-reduced ACPI 6.3, PSCI compliant over SMC: the cores start through `CPU_ON` |
| MADT | The four cores, each with the interrupt of its performance monitor (`perf` works), and the GIC-400 |
| GTDT | The generic timers |
| SPCR | The PL011 on GPIO 14 and 15 as the console, at 115200 baud |
| DBG2 | The PL011 as the debug port, for the kernel debugger an OS starts on it |
| PPTT | Each core's caches (48 KiB for instructions, 32 KiB for data) and the 1 MiB they share |
| IORT | How much memory the USB controller reaches: the lower 2 GiB |
| WDAT | The watchdog: four words of a reserved page of memory below the TPM's, which the VPU serves, so the generic `wdat_wdt` driver arms, pings and stops the board's dog ([boot.md](boot.md#boot-watchdog)) |
| TPM2 | The TPM on the VPU, as a command response buffer device with the ACPI start method ([tpm2.md](tpm2.md#the-command-response-buffer)) |
| DSDT | The devices below |

The DSDT has a device for each of:

| device | `_HID` | what takes it |
|---|---|---|
| each core | `ACPI0007` | the kernel's processor driver |
| the console | `ARMH0011` | the SBSA UART driver, which keeps the line at the baud rate the SPCR names |
| the TPM | `MSFT0101` | `tpm_crb`; its start method writes the doorbell to the mailbox |
| the random number generator | `PRP0001`, with the `compatible` of the device tree's node | `iproc-rng200` |
| the temperature sensor | a thermal zone, `_TMP` reading the sensor's register and `_CRT` giving 85 °C, the SoC's rating, since nothing here slows the cores down before then | the kernel's ACPI thermal driver (`acpitz`); the VPU starts the sensor's clock, which the zone and the device tree's thermal driver both need |
| the SD host | `BRCME88C` | `sdhci-iproc`, with the card at 3.3 V and no DMA: a sequential read of 64 MiB takes about 3.4 s (19 MB/s) on a Raspberry Pi 4B d03115, where stock Raspberry Pi OS reads the same card at 44 MB/s |
| the network interface | `BCM6E4E` | `genet`, with the address the device tree gives it |
| the USB controller | `PNP0D10`, in a container device (`ACPI0004`) that says what it reaches | the kernel's generic xHCI driver (`xhci-plat-hcd`) | and, for Windows' xHCI driver, a `_DSM` that answers function 6 (register access width) with 32 bits, which the VL805 needs |
| the VideoCore mailbox | `BCM2849` | nothing in Linux; the property mailbox driver of Windows (`RPIQ`) |

The secondary cores wait in the armstub on the spin table the device tree names
and on PSCI's `CPU_ON`, which the OS calls with an SMC: the core takes the entry
point and the context the call gave it. The MADT does not name the ACPI parking
protocol's mailboxes, as Windows clears the mailbox page of a core that has one.

The USB controller, the VL805 behind the PCIe root complex, is a platform
xHCI device: UEFI has brought the link up, given the controller its firmware
and put its registers in the root complex's window, and the tables name that
address and the interrupt line the root complex raises for it, so the OS needs
no driver for the root complex. The controller reaches the lower 2 GiB of
memory, from the container's `_DMA` and from the IORT, which the kernel reads
early enough to keep the memory a driver asks for in reach and to copy
transfers through a buffer below it for the rest. UEFI turns off the
controller's MSI as the OS takes over.

Reset and power off are not in the tables: the kernel takes them from the runtime services' `ResetSystem`.

What the device tree has and the tables leave out is what the kernel's driver
reads from the device tree only, or what the board does not offer under either
description:

- the GPIO controller, I2C, SPI and PWM: the drivers are device tree only, and
  HATs are out of scope;
- the PCIe root complex, whose configuration space is not ECAM: the USB
  controller behind it is described as a device of its own, so `lspci` lists
  nothing, and a CM4's PCIe slot has no driver on the tables;
- Wi-Fi and Bluetooth: the chip's power switches are lines of the GPIO
  expander, which Raspberry Pi's VPU firmware serves over the mailbox and this
  firmware does not;
- CPU frequency scaling, which Linux does through the VPU's clock services over
  the same mailbox: the ARM runs at the board's rate and only the VPU changes
  it ([boot.md](boot.md#arm-clock-and-core-voltage));
- the display, camera and audio.

`scripts/test-acpi.sh` builds the table code for the host (`tools/acpi-check`)
and checks the tables' links and checksums, then disassembles each with the
ACPICA tools' `iasl` and compiles the DSDT again to the same bytes, evaluates the
TPM's start method and the thermal zone's `_TMP` with `acpiexec`, and reads the
SMBIOS tables with `dmidecode`. `scenarios/linux-acpi.yaml` boots Debian's arm64
kernel on the tables in pimu, and `scenarios/linux-no-dt.yaml` the same kernel
with a device tree that has nothing in it.

## Secure Boot

Secure Boot is always on. `LoadImage` runs an image only when an
Authenticode signature on it chains to a certificate in `db` and its hash is
not in `dbx`; otherwise it refuses it with `EFI_SECURITY_VIOLATION` and logs
why:

```text
   1.661962 WARN  secboot  image refused  reason="not signed by a key in db" path=VenHw/SD(0)/HD(1)\EFI\BOOT\BOOTAA64.EFI
```

The keys are built in, from `keys/` ([Keys](#keys)) and `uefi/keys/dbx-aarch64.txt`:

| variable | holds |
|---|---|
| `PK` | The platform key, `keys/pk` |
| `KEK` | `keys/kek` |
| `db` | This firmware's signing key, `keys/db`; with an `owner-db.der` in the `boot.img`, that certificate alone ([The owner's db](#the-owners-db)) |
| `dbx` | The AArch64 image hashes in Microsoft's revocation list (`dbx-aarch64.txt`, from [microsoft/secureboot_objects](https://github.com/microsoft/secureboot_objects)) |
| `SecureBoot`, `SetupMode`, `AuditMode`, `DeployedMode` | 1, 0, 0, 1 |

`PK` and the state variables cannot be written, and `KEK`, `db` and `dbx`
change only through signed updates ([Updating the keys](#updating-the-keys)).
`db` holds none of Microsoft's UEFI CAs: they sign a shim for anyone who
asks, so trusting them runs every loader Microsoft has signed that `dbx` does
not list ([security.md](security.md#what-is-not-protected)).

The firmware measures what it verifies and offers `EFI_TCG2_PROTOCOL` to the
loaders that follow: the Secure Boot configuration, each image's hash and the
certificate that verified it, the tables handed to the OS, and the boot
disk's GPT go to the PCRs of the TPM on the VPU ([tpm2.md](tpm2.md)).

Signatures are checked with SHA-256 and RSA keys up to 4096 bits.

### Booting a distribution

A distribution's shim is signed by Microsoft, and this firmware refuses it as
it ships. Either of these boots it:

1. Sign the shim with `keys/db` as well. `sbsign` adds the signature beside
   Microsoft's, and the firmware takes the one that chains to `db`:

   ```bash
   sbsign --key keys/db.key --cert keys/db.crt --output BOOTAA64.EFI shimaa64.efi
   ```

   Shim then checks GRUB and the kernel against the distribution's keys and the
   MOK list, and its SBAT revocations apply as on any other machine. A shim
   update has to be signed again.
2. Enrol Microsoft's UEFI CAs in `db` with a signed update, which trusts every
   shim they have signed, the distribution's own updates included.
   `uefi/keys/` holds Microsoft Corporation UEFI CA 2011 and Microsoft UEFI CA
   2023. `--microsoft` gives the entries Microsoft's owner GUID, so that they
   do not sign firmware capsules:

   ```bash
   scripts/mkauth.py --microsoft keys/kek.key keys/kek.crt db uefi/keys/microsoft-uefi-ca-2011.der db-ms-2011.auth
   scripts/mkauth.py --microsoft keys/kek.key keys/kek.crt db uefi/keys/microsoft-uefi-ca-2023.der db-ms-2023.auth
   ```

   Write them from the OS ([Updating the keys](#updating-the-keys)), for example
   with `efi-updatevar -f db-ms-2011.auth db`.

A unified kernel image or systemd-boot signed with `keys/db` boots without
shim.

### Boot counting

systemd-boot's automatic boot assessment (the UAPI boot loader specification's
`+TRIES_LEFT-TRIES_DONE` suffix, as in `\EFI\Linux\system_1+3-0.efi`) counts
a boot attempt by renaming the entry's file with `EFI_FILE_PROTOCOL.SetInfo`,
and then sets `LoaderBootCountPath`. The OS's `systemd-bless-boot` drops the
counter when the boot is good, and an entry with no tries left is skipped, so
the previous one boots. This firmware accepts that one rename and nothing else
that writes to the file system:

- The file is a regular file of `\EFI\Linux` or `\loader\entries`, opened
  with `EFI_FILE_MODE_WRITE` (no other file opens for writing; creating a file
  is refused, and so is opening a file that has the FAT read-only attribute).
  `Write`, `Delete` and every other `SetInfo` return `EFI_WRITE_PROTECTED`:
  another information type, a size or attribute that differs from the file's.
  Times in the information are ignored. A handle opened read-only gets
  `EFI_ACCESS_DENIED`.
- A refused open for writing and a refused `SetInfo` are logged on the serial
  console (`open for writing refused`, `SetInfo refused`, with the reason and
  the path), so an entry whose counter does not move can be told from one that
  is never asked.
- The new name keeps everything of the old one but the counter: the same stem
  and extension, both with a counter (`+N` or `+N-M`, `+N` meaning `+N-0`),
  the tries left no larger and the tries done no smaller than before. A name
  with a path, a name without a counter, and any other change are refused with
  `EFI_WRITE_PROTECTED`; a name that exists gets `EFI_ACCESS_DENIED`.
- The directory entry and its long-name entries are rewritten in place in one
  directory update: the file's clusters, size and times stay, the new entries
  take the old ones' slots, and the 8.3 alias is chosen to be unique. The
  write has reached the medium when `SetInfo` returns, on the SD card and on
  a USB drive alike. The handle that was renamed reads and reports the new
  name; other handles of the file keep the old name.

systemd-boot 262 and later leave the counter of an entry whose file has the
read-only attribute alone, as a hint from the OS that the entry is not to be
counted. On a vfat file system Linux sets that attribute on a file with no
write permission bit, which is what `Mode=0444` in a systemd-sysupdate
transfer for `\EFI\Linux` creates. With `Mode=0644` the attribute is not set
and the entry is counted. A read-only entry boots by its own name, with no rename and no
`LoaderBootCountPath`.

Secure Boot does not matter here: the rename changes no content, and an image's
signature covers its bytes, not its name, so an entry verifies the same
by its new name. The rule keeps the rename from being more than that: a
payload cannot use it to move a file to a name that something else reads.

`scenarios/bootcount.yaml` (SD card) and `scenarios/bootcount-usb.yaml` do the
renames and the refusals from an EFI application and read the directory again
after a reset; `scenarios/systemd-boot-counting.yaml` has systemd-boot itself
bump the counter of an entry and start it by the new name, and
`scenarios/systemd-boot-counting-262.yaml` does the same with systemd-boot 262
from a 512 MiB FAT32 partition of a USB drive.
`scenarios/systemd-boot-read-only-entry.yaml` has systemd-boot 262 find the
entry read-only: the open for writing is refused and logged, and the entry
starts by its own name.

### The owner's db

A machine's owner can have the firmware trust the owner's certificate for the
images it runs, and the builder's key not at all, without holding `KEK`. On a
board with signed boot the bootloader runs `start4.elf` out of `boot.img` only
after the owner's key has signed it ([boot.md](boot.md#signed-boot)), so a file
in that image is the owner's word.

`owner-db.der` in the root directory of `boot.img` is one X.509 certificate in
DER: RSA, SHA-256, at most 4096 bytes, and nothing after it. It can be a CA
(`basicConstraints` `CA:TRUE`, `keyUsage` `keyCertSign`), and then a leaf it
issues, such as a dm-verity signing certificate, chains to it in the kernel's
`.platform` keyring, which the kernel fills from `db`. The firmware reads
neither the extensions nor the dates.

```bash
scripts/mkbootimg.py customer-private.pem out/start4.elf out --add owner.der:owner-db.der
```

`start4.elf` finds the file through the bootloader's handover block (the
`RDSK` tag, the `boot.img` in RAM), reads it from the FAT volume before the ARM
starts, and the UEFI firmware asks for it over the property mailbox (tag
`0x000300a8`: a status word, a length and the bytes). Then:

- `db` is an `EFI_SIGNATURE_LIST` of that certificate alone. The built-in `db`
  key, the test key of a test build and every `db` write in the variable store
  are left out, and `db` takes no writes (`EFI_WRITE_PROTECTED`). `KEK`, `dbx`
  and `PK` are unchanged, so `dbx` can still grow.
- `start4.elf` extends PCR 7 with an `EV_EFI_ACTION` event, `owner-db
  sha256=<hex of the file>`, ahead of the firmware's own PCR 7 events. UEFI
  measures `db` as it is, so its event holds the owner's certificate, and each
  image's `EV_EFI_VARIABLE_AUTHORITY` event names it as the certificate that
  verified the image.
- A file that is there and cannot be used leaves `db` empty, and no image runs:
  one over 4096 bytes, an empty one, a directory, one whose cluster chain is
  broken (`start4.elf` logs `owner-db.der cannot be used` and measures `owner-db
  invalid`), or one that is not a single RSA certificate (UEFI logs `owner-db.der
  is not one RSA certificate`). The builder's `db` never takes its place.
- A `boot.img` with no `owner-db.der`, a firmware that did not start out of a
  `boot.img`, and a `boot.img` that is not a FAT volume `start4.elf` reads
  (a partition table in front of it, say, which logs a warning) leave `db` as
  it was. The file on an SD card next to an unsigned `start4.elf` is ignored.
- Capsules. A capsule for the firmware or the EEPROM bootloader has to be signed
  by the owner's certificate itself, not by a leaf it issued, which signs
  images and not firmware. A capsule for the update class, whose bundle an
  update key signs, takes the builder's `db` key instead and nothing else, so
  firmware updates keep arriving whatever the owner trusts
  ([updates.md](updates.md#updates-the-owner-does-not-sign)). The update keys
  are checked by `start4.elf` and are not in `db`.

A `tryboot.img` is read the same way, so an update capsule's `boot.img` has to
carry the `owner-db.der` the owner wants after it. Changing the owner's
certificate is a new signed `boot.img`; no variable write does it.

Without signed boot in the OTP anyone who can write the boot medium replaces
`start4.elf` and the file with it ([security.md](security.md#what-is-trusted)).

### Keys

`scripts/genkeys.sh` generates `keys/pk`, `keys/kek` and `keys/db` (a `.key`,
a `.crt` and the `.der` the firmware embeds) for any that is missing, and
`scripts/build-uefi.sh` runs it. `keys/` is never committed. The platform key
is built in and cannot be replaced, so it is valid for 50 years. A build
that has the certificates but not the keys, such as CI, names them in
`PI4_PK_CERT`, `PI4_KEK_CERT` and `PI4_DB_CERT` (DER files) instead, and
`PI4_UPDATE_PUB` for the update key's public half (`keys/update.pub`, the 64
bytes of a P-256 point, which `genkeys.sh` makes with `keys/update.key`;
[updates.md](updates.md#updates-the-owner-does-not-sign)). Sign
what the firmware boots with `keys/db.key` and `keys/db.crt`, for example
`sbsign --key keys/db.key --cert keys/db.crt`.

### Updating the keys

`PK` cannot be written. `KEK`, `db` and `dbx` take time-based authenticated
writes, the way `efi-updatevar` and `sign-efi-sig-list` make them: `KEK` is
signed by the key in `PK`, `db` and `dbx` by that key or one in `KEK`, with a
timestamp later than the variable's last, and the value an `EFI_SIGNATURE_LIST`
of X.509 certificates or SHA-256 hashes. A write without a signature gets
`EFI_SECURITY_VIOLATION`. `scripts/mkauth.py` builds one:

```bash
scripts/mkauth.py keys/kek.key keys/kek.crt db customer.crt db-customer.auth
```

An accepted write takes effect for the next `LoadImage` and is kept in the
variable store.

### The variable store

Non-volatile variables are kept in a window of 512 KiB on the boot disk, from
byte offset 512 KiB, and come back at the next boot. The window is two banks of
256 KiB, each a log of records. The firmware only reads the EEPROM, so an EEPROM
update leaves the store as it is.

**Where.** On the disk the firmware came from, the one that holds `start4.elf`
or the `boot.img` the bootloader started it out of. The bootloader says which
medium: the SD card, or a drive on the VL805. A `boot.img` in RAM says only
that, so the disk is the one that holds a `boot.img` of its length. A board
that came off the network, or from a drive on the USB-C socket, or whose boot
disk cannot hold the store, keeps its variables in memory.

Only a GPT disk holds the store. The window is in the gap that partitioning
tools leave in front of the first partition. The firmware lists it in the
disk's partition table as a partition of its own (type
`0ca9cdc0-6c28-49a6-a041-eeec6123df3a`), so that a tool which discards the gap
(`systemd-repart` does) leaves it alone and an OS sees a partition of a type it
has no use for. The listing is made once, when all of these hold, and changes
nothing else on the disk:

- The GPT is intact: its two headers and entry arrays pass their checksums
  and agree.
- No partition overlaps the window, the partition entry array ends before it,
  and the table has a free entry.
- The window is blank: all zeros, or all ones.

The first block partitions may use is moved down to the window if it was above
it, in both headers. A disk that does not hold these is left alone and logged
with the reason (`this disk cannot hold the store`). With no disk that holds
the store, variables stay in RAM and a signed update of `KEK`, `db` or `dbx`
lasts until reset. The store partition is not published to the EFI
applications.

**Records.**

- `KEK`, `db` and `dbx` are stored as the signed writes that made them. Every
  boot starts from the built-in keys and checks each stored write again against
  the keys as they were when it was made.
- Every other non-volatile variable (boot entries, shim's MOK list) is stored
  with a seal: the device private key's HMAC-SHA256
  ([keystore.md](keystore.md#the-firmware-cryptography-service)) of the SHA-256
  of its attributes, name, value and a counter, which the VPU computes, so the
  firmware never hands the key to the ARM. A record whose seal does not match, or
  whose counter is not above the one before it, is ignored. A variable is at
  most 16 KiB.
- The TPM's NV indices ([tpm2.md](tpm2.md#nv-indices)) are stored as one record
  per change, filed under a GUID of their own and named `NV` and the handle in
  hex, whose value is the record the VPU made of the index (or of its removal).
  UEFI gives them back to the VPU in the order of the log and keeps the newest
  of each index for the next bank; it cannot read them. A record the VPU did
  not make, or that is older than one it took, is ignored and goes with what the
  boot refused. The OS's variable services neither write nor read them.
- A record is intact when its framing and SHA-256 are. One that is not, such as
  a write a power loss cut short, is stepped over to the next intact one, and
  the store moves to the other bank without it at that boot.
- A bank more than half full at boot is replaced by the other, started with
  the records the variables still need, when that frees room: nothing can make
  room once UEFI is gone, and the OS's writes fail when the bank is full.
  What the boot refused goes with what the writes replaced: a write signed by
  keys the board does not hold, and a variable that is not the OS's. A board
  with no device private key keeps its bank, since it read none of the plain
  records, and so does a boot in which the VPU did not answer for a record,
  which may be sound.

The OS owns the disk after `ExitBootServices`. It can drop or replace records,
but not make one: the device key seals for it only through the VPU's runtime
tag, in a domain UEFI accepts for a variable of the OS's own and nothing else
(below). UEFI forbids the device key to sign and to HMAC at `ExitBootServices`,
and stops the boot when the VPU does not say it is locked. Dropping the newest
record of a variable returns it to its previous value, which for a `dbx` update
is to revoke less, and putting back an older copy of the window returns the
whole store to that time, as does erasing both banks, which returns the keys
the firmware was built with. Nothing outside the disk says how many records
there should be, so the store cannot tell a rollback from an older state; the
keys are measured into PCR 7 ([tpm2.md](tpm2.md#what-is-measured)), which is
what a TPM policy notices it by. Where no disk holds the store, or no device
private key is fused, there is no seal and a variable other than `KEK`, `db`
and `dbx` lasts until reset.

### Variables the OS writes

After `ExitBootServices` the OS owns the SD card and the USB controller, so the
runtime services cannot write the store as the OS makes its writes. They keep a
write in their table and in a queue of records, and append the queue to the
store when the OS calls `ResetSystem`, which Linux does for `reboot`,
`poweroff` and the reboot after a panic. A write is lost with a power cut, a
watchdog reset, a restart that does not go through `ResetSystem`, or a VPU that
does not answer.

- A non-volatile variable no signature guards is sealed by the VPU, over the
  mailbox on a channel of its own (7) that the OS's mailbox driver does not
  listen on, so that nothing is posted back to disturb it: the VPU answers in
  the message's own buffer. It seals, in a domain of its own, only a write or a
  deletion with the attributes non-volatile, boot services and runtime, a name
  without a NUL and at most 16 KiB of value: what the OS asks it to seal is the
  OS's word. The record is numbered by the runtime services, from the number
  after the last one UEFI read. At the next boot UEFI takes such a record only
  for a variable the OS owns, one that the table holds with those attributes, or
  none. A `SecureBoot`, `PK` or other variable the firmware keeps, or one the
  boot chain keeps from the OS (non-volatile without runtime access, such as
  shim's MOK lists and the update records), is left as it is, and a variable
  under the firmware's own class, where its update state is kept, is refused to
  the OS. A board with no device key keeps the write in the table until reset.
- A write of `KEK`, `db` or `dbx` is a signed update (what `efi-updatevar` and
  fwupd's `uefi-db`, `uefi-dbx` and `uefi-kek` plugins write). The runtime
  services cannot check the signature, so they keep the record as it is, and
  UEFI checks it against `PK` and the `KEK`s at the next boot like every stored
  write. The table keeps the old value until then; the update takes effect at
  the restart fwupd asks for.
- At `ResetSystem` the runtime services also ask the VPU for the changes the OS
  made to the TPM's NV indices, and queue each as a record with the writes of
  variables; they are lost in the same ways.
- At `ResetSystem` the firmware brings the disk back as the boot had it, on a
  stack of its own, and writes the records after the end of the log in the
  active bank. The OS's context has no console: the ARM tells the VPU how it
  went and the VPU logs it (`the OS's variable changes are on the disk`, or
  `variable changes lost at ResetSystem` with a code).
  - An SD card: the VPU switches it off and on, signalling at 3.3 V, and gives
    its host back to the ARM as it was when the ARM started, whatever the OS
    made of them. The firmware starts the card again.
  - A drive on the VL805: the VPU resets the PCIe link and the chip and gives it
    its firmware again. The firmware brings the controller up the way the boot
    did, with the same driver on a heap and a DMA arena of its own, finds the
    drive by what the store's active bank starts with and writes through the
    drive's own transport, bulk-only or UAS. The arena is typed as runtime data
    and the OS maps it cacheable, so the driver cleans and invalidates it
    around every transfer.
- A write the queue cannot take (64 KiB of records since boot, or no room left
  in the bank) returns `EFI_OUT_OF_RESOURCES`, and the variable lasts until
  reset. A board with no store the runtime services reach (it came off the
  network, or from a drive on the USB-C socket, which this firmware does not
  drive) takes a write of a non-volatile variable and keeps it until reset,
  and a signed update of `KEK`, `db` or `dbx` returns `EFI_DEVICE_ERROR`. The
  OS can write only variables with the attributes non-volatile, boot services
  and runtime access, and at most 16 KiB of value; any other write is refused.

### The test build

`scripts/build.sh --test-keys` (the `test-keys` cargo feature) builds
`out/start4-test.elf`, whose UEFI firmware also has a test key in `db` and `KEK`: a
self-signed certificate `scripts/build-uefi.sh` generates in
`out/test-keys/` on first use, which is never committed.
`scripts/build-uefi.sh --test-apps` signs the scenarios' EFI applications
with it. The test build logs a warning at every boot; it is not for a real
board.

## USB attached SCSI

A drive that offers a UAS alternate setting (`bInterfaceProtocol` `0x62`) is driven through it when it is on a SuperSpeed root port, the controller does streams (the VL805 does) and the interface has all four pipes (command, status, data in, data out) with streams on the last three. Every other drive, and any drive when the `SET_INTERFACE` for the UAS alternate fails, keeps the bulk-only transport.

One command is in flight at a time, on stream 1 of the status and data pipes: the command IU goes to the command pipe, a read's data is queued with it, a write's when the device's write ready IU arrives, and the sense IU on the status pipe ends the command. A command that times out resets the endpoints' streams. The log says `drive driven through UAS` when a drive was set up this way; `debug` records name the interfaces and pipes.

A drive set up for UAS that then fails its first command is not attached: there is no fall back to bulk-only on the same attach.

## Firmware capsules

fwupd's `uefi-capsule` plugin updates the ESRT's resources by putting a capsule
in `\EFI\UpdateCapsule` on the EFI system partition. At every boot, before the
boot option runs, each `.cap` file there, on any file system, is checked; a boot
reads at most 8 of them, within 30 s. For the firmware and the EEPROM
bootloader:

1. The header's GUID is the ESRT class of the firmware or of the EEPROM
   bootloader, and the sizes fit the file.
2. A `WIN_CERTIFICATE_UEFI_GUID` holds a detached PKCS #7 signature over the
   image after it. The signer has to chain to a `db` entry whose owner is not
   Microsoft, whose CAs sign for anyone, and the image's SHA-256 must not
   be in `dbx`.
3. The image is `P4FW`, the class GUID of the header again, a little-endian
   `u32` version, the length of `boot.sig` as one, `boot.sig`, and `boot.img`
   ([boot.md](boot.md#signed-boot)). The class is part of what is signed, so a
   capsule made for one resource is refused as the other. `boot.sig` names the
   SHA-256 of that `boot.img`.
4. The version is newer than the running firmware's.

A capsule for the update resource, class `b4c1e7a2-6d39-4f58-8e10-72a9c5d3f0b6`,
carries a bundle after the version (`P4FW`, the class, the version, the
bundle) in place of `boot.sig` and `boot.img`. It is checked the same way, and
its bundle must have the layout `src/update.rs` reads, and the version the
capsule names. It is not staged as a tryboot: UEFI keeps it under its
version in the root of the file system it boots from and leaves it in RAM for the VPU firmware ([updates.md](updates.md#updates-the-owner-does-not-sign)).

A capsule that fails sets the ESRT's last attempt version and status
(`4` invalid format, `5` authentication error, `3` incorrect version, `2`
image empty or too large) and is logged with the reason. `scripts/mkcapsule.py` builds
one.

A capsule that passes is staged as a tryboot, when the board has a device key
and the variable store is on a disk, so that the update can be recorded. The update
takes three boots:

1. The firmware that finds the capsule writes `tryboot.img` and `tryboot.sig`
   next to `boot.img` and `boot.sig` on the file system that has them (with
   a `boot.img` on the card and on a USB drive, the one the size of the image
   the bootloader started the firmware from), reads them back, removes the
   capsule, records the update as pending in a signed variable the OS cannot
   see, and resets with the bootloader's tryboot request set (bit 1 of
   `PM_RSTS`).
2. The bootloader checks `tryboot.sig` against the EEPROM's key and starts the
   new firmware out of `tryboot.img`. That firmware finds the record, reports
   success in the ESRT, and records the update as proven when it reaches
   `ExitBootServices`. The request is one-shot: a boot that fails before then
   is followed by one from `boot.img`.
3. The firmware that starts from `boot.img` finds the update proven, checks
   that the pair belongs together, and makes `tryboot.img` and `tryboot.sig` the
   `boot.img` and `boot.sig` in one directory update, and resets into the new
   firmware. Finding it unproven, it removes `tryboot.img` and `tryboot.sig` and
   reports failure in the ESRT.

A capsule for the EEPROM bootloader carries, in its `boot.img`, a `pieeprom.upd`
and a `pieeprom.sig`, which the stock bootloader writes to the EEPROM when it
boots them, if the time in `pieeprom.sig` is later than its own. The capsule's
version is that time. It is staged like a firmware update's, with a different end:

- The bootloader stamps the update's time into the last 8 bytes of the flash.
  The ESRT's version for the EEPROM is that time.
- At the next start the record says an update of the EEPROM was pending: the
  flash is as new as the capsule said, and the ESRT reports success, or it is
  not, and the ESRT reports failure. Either way the staged pair goes. The
  variable store is on the disk, so the update leaves it as it is.

The configuration, signature and public key the EEPROM holds are part of the
image the capsule's builder prepares (`rpi-eeprom-config`), so the update keeps
them.

The result stays in the variable store for the OS to read in the ESRT until the
next update.

## Building

```bash
scripts/build-uefi.sh               # out/pi4-uefi.bin, and the bare payload as out/pi4-uefi-payload.bin
scripts/build-uefi.sh --test-keys   # out/pi4-uefi-test.bin, which also trusts the test key
scripts/build-uefi.sh --test-apps   # also the EFI applications the scenarios run, signed with the test key,
                                    # and Ubuntu's shim and GRUB: out/shimaa64-stock.efi as Ubuntu signs it,
                                    # out/shimaa64.efi also signed with the test key, and out/grubaa64.efi
```

`cargo build` in the repository runs `scripts/build-uefi.sh` itself.
`uefi/rust-toolchain.toml` pins the nightly the firmware builds with. The
build also needs `xz` and `openssl`, and `--test-apps` needs `sbsign`
(sbsigntool). `pi4-uefi.bin` goes into `start4.elf` ([boot.md](boot.md)); it is
about 120 KiB, and the payload it unpacks about 265 KiB.

## Running it in pimu

[README.md](../README.md#running-it-in-pimu) has the build steps. The scenarios
for the loader and Secure Boot:

```bash
pimu boot --scenario scenarios/uefi-hello.yaml           # a signed EFI application off the SD card
pimu boot --scenario scenarios/usb-hello.yaml            # the same off a USB drive
pimu boot --scenario scenarios/bootcount.yaml            # systemd-boot's boot counting: the counter in a boot entry's name is renamed through SetInfo
pimu boot --scenario scenarios/shim-grub.yaml            # Ubuntu's shim, signed with the test key, checks and starts GRUB, which reads grub.cfg
pimu boot --scenario scenarios/shim-refused.yaml         # Ubuntu's shim as it ships, signed by Microsoft alone, is refused
pimu boot --scenario scenarios/secure-boot-refused.yaml  # an image not signed by a key in db is refused
pimu boot --scenario scenarios/owner-db.yaml             # a boot.img with owner-db.der: a leaf of the owner's CA boots
```

The other `owner-db-*.yaml` scenarios cover a stranger's key, the builder's
test key, a file that is no certificate or is too long, a `boot.img` without
the file, capsules in the owner's mode, and an update capsule the builder
signs.

## Known limitations

- `pi4-uefi.bin` is linked at 0 and the payload at `0x100_0000`; neither is
  relocatable.
- The device tree and the ACPI tables describe a Raspberry Pi 4B's devices
  whatever the board, and the SMBIOS tables a Pi 4's processor and memory, with
  the board named by its revision code.
- Nothing reads `BootOrder`: the boot is always the removable-media path.
- `dbx` holds image hashes only; a certificate in it is ignored.
- Storage is read-only to EFI applications except for the boot counter in the
  name of a boot entry ([above](#boot-counting)), whose name is at most 64
  characters. The firmware itself writes only the store's window, its entry in
  the partition table, and the files an update needs.
- The OS's writes reach the variable store when it calls `ResetSystem`, and only
  when the store is on the SD card or on a drive on the VL805 ([above](#variables-the-os-writes)).
  A write after 64 KiB of records since boot, or with no room left in the bank,
  fails.
- No NVMe, no network protocols, no USB keyboards. The graphics output protocol has one mode and no `Blt`, and the console of the boot services is the serial line only.
