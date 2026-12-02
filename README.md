# Cloud Image Forge

Cloud Image Forge is a self-hosted web application for preparing Linux images for Oracle Cloud Infrastructure (OCI). Inspect a source disk, resize filesystems, configure SSH access, or update the kernel before exporting an image for an OCI VM or bare-metal instance. Every build starts from a preserved source, so you can produce several variants from one import.

Forge supports x86_64 and ARM64 Linux guests. Its FastAPI service runs QEMU and libguestfs in a Linux worker. Guest filesystems are inspected and edited inside an appliance, without mounting them on the host.

## Quick start

On a Linux x86_64 or ARM64 host with Docker Engine and Docker Compose, run the following from the repository root.

```sh
cp .env.example .env
docker compose up --build -d
```

Open [Image studio](http://localhost:8080). The default deployment listens on loopback and uses software emulation. The `forge-data` volume stores sources, jobs, and exports across restarts. Allow enough disk space for the source, working image, and output.

**Choose a worker for the changes you plan to make.** Either architecture can inspect images, edit files, resize supported filesystems, and convert formats. Use a worker matching the guest architecture for actions that run guest programs, including installing packages, changing SSH access, and regenerating boot files. [Worker architecture guide](docs/image-architectures.md)

## Build an image

1. **Import.** Shut down the source VM. In **Image studio → Import image**, choose a local disk file or enter an S3 URI, public HTTPS URL, or presigned HTTPS URL.
2. **Inspect.** Review the detected distribution, CPU architecture, partitions, filesystems, and boot mode. Use **Refresh inspection** to rescan an existing source.
3. **Customize.** Use the editor steps below for the changes you need. For a format conversion alone, continue to **Destination**.
4. **Configure the OCI destination.** In **Destination**, choose an output format. Enable **Hardware compatibility** to select a VM or bare-metal profile, then review the launch options and shape list under **OCI compatibility**.
5. **Review and build.** Check the proposed changes in **Review**, then select **Build image**. Follow the job in **Activity**. When it finishes, open **Exports** to download the artifact, view its manifest and SHA-256 checksum, or upload it to S3-compatible storage.

### Supported inputs

Import a standalone QCOW2, RAW, fixed or dynamic VHD, or single-file sparse VMDK (`monolithicSparse` or `streamOptimized`). Forge also accepts an OCI image archive with exactly two root-level files named `image_metadata.json` and `output.QCOW2`.

The guest must fit on one unencrypted disk. Flatten snapshot chains and disks with backing files before importing. Convert VHDX, OVA, and split VMDK sources to a supported disk format first.

### Guest customization

| Editor step | What you can change |
| --- | --- |
| **Storage** | Grow partitions and logical volumes, shrink supported ext filesystems, or rebuild an eligible GPT/UEFI disk at a smaller size. For XFS, Forge creates a new filesystem and verifies the restored contents. |
| **Startup** | Inspect systemd dependencies and start order, change unit enablement, edit custom services, and manage cron entries. |
| **Access** | Add SSH public keys to an existing or new account and configure password authentication. Select **Grant administrator access** for each user who should have passwordless sudo. |
| **Mounts** | Edit `/etc/fstab` and reconcile mount references with filesystem UUIDs or labels. |
| **Boot & kernel** | Manage packages and kernel modules, select a default kernel, edit boot arguments, and regenerate GRUB and initramfs where the guest supports them. |

For storage layout requirements, account verification, and firmware migration details, see [Storage and machine preparation](docs/storage-and-platform.md), [SSH access](docs/ssh-access.md), and [BIOS-to-UEFI migration](docs/architecture.md#bios-to-uefi-migration).

## Export to OCI

Choose **QCOW2** for a standalone disk or **OCI archive (.oci)** to package the disk and its OCI image metadata together. Forge verifies the converted disk and records its SHA-256 checksum. After import, boot the image on the intended OCI shape to check its firmware, drivers, and network configuration.

### OCI shapes and launch settings

Choose the profile that lists your intended shape. Shapes with the same boot configuration appear together. Use **Preview changes** to see which firmware, storage, or network changes your image needs for that profile. Direct bare-metal preparation is experimental. [OCI compatibility guide](docs/oci-compatibility.md)

After uploading an artifact to Object Storage, download and extract its **OCI configuration** ZIP. With the OCI CLI configured and the object and compartment fields filled in, run `python3 apply-oci.py --import-image` from the extracted directory. For an image already imported through the OCI Console, use `python3 apply-oci.py --image-id IMAGE_OCID` to apply the selected shape associations. [OCI import and shape configuration](docs/oci-compatibility.md#applying-the-selected-public-shapes-in-oci)

## Deployment settings

| Setting | Default | Purpose |
| --- | --- | --- |
| `FORGE_BIND_ADDRESS` / `FORGE_PORT` | `127.0.0.1` / `8080` | Host address and port published by Compose |
| `API_TOKEN` | Empty | Shared sign-in token for a single-operator deployment |
| `FORGE_MAX_UPLOAD_GIB` | `64` | Maximum size of the uploaded file or remote object |
| `FORGE_MAX_VIRTUAL_GIB` | `2048` | Maximum virtual capacity of the guest disk |
| `FORGE_ALLOW_PRIVATE_ENDPOINTS` | `false` | Allow access to a trusted private object-storage endpoint |

Run one API process and one replica per data directory. For remote access, set a long random `API_TOKEN` and use an HTTPS reverse proxy with upload limits and timeouts suitable for your images. Run `docker compose down` to stop Forge and retain its data volume.

**S3-compatible storage.** Configure object-storage credentials on the worker. Enter the bucket URI in the browser and set the endpoint and region under **S3 connection options** when needed. See the [environment template](.env.example) for server-side settings.

**Optional KVM acceleration.** On a Linux host with an accessible `/dev/kvm`, set `FORGE_KVM_GID` in `.env` to the group ID printed by `stat -c '%g' /dev/kvm`. Start the worker with the KVM override.

```sh
docker compose -f compose.yaml -f compose.kvm.yaml up --build -d
```

## Development and testing

For API and UI development, use Python 3.11 or later. Run the following from the repository root.

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
FORGE_DATA_DIR=./data .venv/bin/uvicorn forge.main:app --host 127.0.0.1 --port 8080
```

Open the [interactive API reference](http://localhost:8080/docs) on the running server. To run the browser-logic tests with Node.js, use `node --test tests/*.cjs`.

Real disk operations require Linux, QEMU, libguestfs, and its Python bindings. On a configured Linux worker, run `./scripts/smoke-image.sh /path/to/source.qcow2 /path/to/new-output-directory` to exercise an import, edit, and export. The script checks the output and verifies that the source checksum is unchanged. [Architecture and validation](docs/architecture.md) · [Tested guest configurations](docs/image-architectures.md#validation-record)
