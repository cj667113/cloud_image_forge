"""OCI BIOS/IDE/E1000 with the installed EL5 GRUB Legacy + nash boot chain."""
import io
import re

from .architecture import normalize_arch
from .initramfs import parse_file
from .legacy_virtio import (MIB, MODPROBE, SUFFIX, _boot_entry, _digest, _file, _modules, _network,
                            _text, _unpack)


# The original PIIX IDE driver and the libata driver are distinct kernel stacks.
IDE = (("ide_core", "CONFIG_BLK_DEV_IDE"), ("piix", "CONFIG_BLK_DEV_PIIX"),
       ("ide_disk", "CONFIG_BLK_DEV_IDEDISK"))
LIBATA = (("scsi_mod", "CONFIG_SCSI"), ("sd_mod", "CONFIG_BLK_DEV_SD"),
          ("libata", "CONFIG_ATA"), ("ata_piix", "CONFIG_ATA_PIIX"))
E1000_DEVICE = {"e1000": ("pci:v00008086d0000100Esv00001AF4sd00001100bc02sc00i00",)}


def _boot_drivers(archive, config, root):
    if any(archive._regular_target(path) not in archive.executables for path in ("init", "bin/nash")):
        raise ValueError("The selected initrd needs an executable nash interpreter and init script.")
    init = archive.initrd_cat(archive.path, "init").decode()
    vg = root.split("/")[2]
    activate = re.search(r"^lvm vgchange -ay(?: --ignorelockingfailure)?[ \t]+" + re.escape(vg) + r"[ \t]*$", init, re.M)
    mkroot = re.search(r"^mkrootdev -t (\w+)[^\n]* " + re.escape(root) + r"[ \t]*$", init, re.M)
    if (not init.startswith("#!/bin/nash\n") or not activate or not mkroot or activate.start() >= mkroot.start()
            or not re.search(r"^mount /sysroot[ \t]*$", init[mkroot.end():], re.M) or not init.rstrip().endswith("\nswitchroot")):
        raise ValueError("The selected initrd must activate and mount the GRUB-selected LVM root.")
    loads = {}
    for match in re.finditer(r"^insmod (/lib/([\w-]+)\.ko)(?:[ \t].*)?$", init[:activate.start()], re.M):
        if archive._regular_target(match[1].lstrip("/")):
            loads[match[2].replace("-", "_")] = match.start()
    def available(stack):
        order = -1
        for driver, symbol in stack:
            if config.get(symbol) == "y":
                continue
            if config.get(symbol) != "m" or loads.get(driver, -1) <= order:
                return False
            order = loads[driver]
        return True
    fs = mkroot[1]
    if fs not in {"ext2", "ext3", "ext4"} or not available([("dm_mod", "CONFIG_BLK_DEV_DM")]) or not available([(fs, "CONFIG_" + fs.upper() + "_FS")]):
        raise ValueError("The selected initrd lacks the device-mapper or filesystem driver for its LVM root.")
    for stack in (IDE, LIBATA):
        if available(stack):
            return [name for name, symbol in stack]
    raise ValueError("The selected kernel/initrd cannot drive a PIIX IDE disk using IDE or libata.")


def _network_service(g):
    default = re.findall(r"^id:([235]):initdefault:[ \t]*$", _text(g, "/etc/inittab"), re.M)
    service = "/etc/rc.d/init.d/network"
    if (len(default) != 1 or not g.is_file(service) or not g.statns(service)["st_mode"] & 0o111
            or not any(g.realpath(p) == service for p in g.glob_expand("/etc/rc.d/rc" + default[0] + ".d/S[0-9][0-9]network"))):
        raise ValueError("The network service must start in the installed default SysV runlevel.")
    for path in g.glob_expand("/etc/sysconfig/network-scripts/ifcfg-*"):
        if re.fullmatch(r"ifcfg-[\w:-]+", path.rsplit("/", 1)[-1]) and not path.endswith(("/ifcfg-lo", "/ifcfg-eth0")):
            if not re.search(r"^ONBOOT=no$", _text(g, path), re.M):
                raise ValueError("The legacy VM profile requires one active eth0 network configuration.")


def _inspect(g, root, partitions, boot, kernel_inventory):
    grub, kernel, version, alternate, _, _ = _boot_entry(g, root, partitions, boot, {})
    initrd = "/boot/initrd-" + version + (SUFFIX if alternate else ".img")
    image = _file(g, initrd, 32*MIB)
    archive = parse_file(io.BytesIO(_unpack(image)))
    config = dict(re.findall(r"^(CONFIG_\w+)=(y|m)$", _text(g, "/boot/config-" + version), re.M))
    drivers = _boot_drivers(archive, config, root)
    if config.get("CONFIG_E1000") == "m":
        nic = _modules(g, version, ("e1000",), E1000_DEVICE)["e1000"]
    elif config.get("CONFIG_E1000") == "y":
        nic = b"builtin"
    else:
        raise ValueError("The selected kernel lacks the Intel E1000 network driver.")
    _network_service(g)
    edits = _network(g, "e1000")
    kernel_record = kernel_inventory.get(version, {})
    installed = set(kernel_record.get("modules", [])) | set(kernel_record.get("builtin", []))
    disabled = re.findall(r"^[ \t]*(?:blacklist|install)[ \t]+([\w-]+)\b", _text(g, MODPROBE), re.M)
    return ({"version": 1, "errors": [], "selected_kernel": version, "boot_drivers": drivers,
             "scsi_data": {"sym53c8xx", "scsi_mod", "sd_mod"} <= installed and not {"sym53c8xx", "scsi_mod", "sd_mod"}.intersection(disabled),
             "kernel_sha256": g.checksum("sha256", kernel), "menu_sha256": g.checksum("sha256", grub),
             "initrd_sha256": _digest(image), "nic_sha256": _digest(nic), "network_ready": not edits}, edits)


def inspect_emulated_ide(g, root, partitions, boot, kernels):
    try:
        return _inspect(g, root, partitions, boot, kernels)[0]
    except (ValueError, RuntimeError, AttributeError, OSError) as exc:
        return {"version": 1, "errors": [str(exc)]}


def _evidence_errors(inspection):
    from .oci_shapes import emulation_os_error
    platform = inspection.get("platform") or {}
    evidence = platform.get("emulated_ide") or {}
    os = inspection.get("os", {})
    if os_error := emulation_os_error(os.get("distro"), os.get("name")):
        return [os_error]
    if evidence.get("errors"):
        return list(evidence["errors"])
    if (normalize_arch(inspection.get("os", {}).get("arch")) != "x86_64" or
            inspection.get("boot", {}).get("mode") != "bios" or
            evidence.get("version") != 1 or not all(evidence.get(key) for key in
            ("selected_kernel", "boot_drivers", "kernel_sha256", "initrd_sha256", "menu_sha256", "nic_sha256"))):
        return ["Refresh inspection to check the installed x86 BIOS kernel, IDE initrd and E1000 driver."]
    if platform.get("persistent_network_files") or set(platform.get("blacklisted_modules", [])) & {
            *evidence["boot_drivers"], "e1000", "dm_mod"}:
        return ["Resolve persistent network naming or disabled boot/network drivers before using emulated hardware."]
    return []


def _settings_errors(inspection, config):
    from .oci_guest import _values, _flag
    required = {"Compute.Firmware": "BIOS", "Compute.LaunchMode": "EMULATED",
                "Storage.BootVolumeType": "IDE", "Network.AttachmentType": "E1000"}
    if (config.get("import_options", {}).get("launch_mode") != "EMULATED"
            or any(set(_values(config, key)) != {value} for key, value in required.items())):
        return ["Select EMULATED import and launch with BIOS, an IDE boot disk and E1000 networking."]
    types = set(_values(config, "Storage.LocalDataVolumeType")) | set(_values(config, "Storage.RemoteDataVolumeType"))
    if not types <= {"IDE", "SCSI"}:
        return ["Use emulated IDE or SCSI data volumes for the EL5 profile."]
    if "SCSI" in types and not scsi_data_available(inspection):
        return ["The selected EL5 kernel needs sym53c8xx and sd_mod for emulated SCSI data volumes."]
    if any(_flag(config, key) for key in ("Compute.SecureBoot", "Compute.AMD_SecureEncryptedVirtualization",
            "Storage.Iscsi.MultipathDeviceSupported", "Storage.ConsistentVolumeNaming", "Network.IPv6Only",
            "Storage.ParaVirtualization.EncryptionInTransit")):
        return ["The EL5 emulated profile requires ordinary BIOS, IPv4 DHCP and emulated volume capabilities."]
    return []


def scsi_data_available(inspection):
    platform = inspection.get("platform", {})
    return (platform.get("emulated_ide", {}).get("scsi_data") is True
            and not {"sym53c8xx", "scsi_mod", "sd_mod"}.intersection(platform.get("blacklisted_modules", [])))


def uses_el5_emulation(inspection):
    return bool(inspection.get("boot", {}).get("grub_legacy") and
                (inspection.get("oci_evidence", {}).get("os_version", {}).get("major") == 5
                 or inspection.get("platform", {}).get("emulated_ide", {}).get("selected_kernel")))


def emulated_hardware_errors(inspection, config):
    return _evidence_errors(inspection) + _settings_errors(inspection, config)


def guided_ide_eligible(inspection):
    return not _evidence_errors(inspection) and scsi_data_available(inspection)


def oci_guest_plan(inspection, config):
    evidence = inspection.get("platform", {}).get("emulated_ide", {})
    errors = emulated_hardware_errors(inspection, config)
    guest = config.get("guest", {})
    if (guest.get("prepare", True) or guest.get("configure_cloud_init", True)
            or guest.get("configure_serial_console", True) or guest.get("install_packages")):
        errors.append("Select OCI guest validation only and disable cloud-init, serial console and package installation for EL5.")
    if not evidence.get("network_ready"):
        errors.append("Select the emulated IDE/E1000 hardware profile with DHCP preparation to remove the previous NIC binding.")
    return {"changes": [], "blockers": errors,
            "warnings": ["The EL5 guest uses its existing login configuration. This profile does not install OCI metadata SSH keys."],
            "required_modules": [*evidence.get("boot_drivers", []), "e1000"],
            "packages": [], "architecture": "x86_64", "initramfs_backend": "nash", "network_backend": "network-scripts",
            "iscsi_boot": False, "multipath": False}


def plan_emulated_ide(inspection, options, plan, provider, config, migration):
    from .storage import plan_mounts
    evidence = inspection.get("platform", {}).get("emulated_ide", {})
    errors = plan["blockers"]
    errors.extend(_evidence_errors(inspection))
    if (provider != "oci" or options.get("target") != "vm" or options.get("network_attachment") != "e1000"
            or options.get("configure_serial_console", False) or options.get("install_packages") or (migration or {}).get("enabled")):
        errors.append("Select an OCI BIOS VM with IDE boot, E1000 networking and the installed guest console and packages.")
    if config is not None:
        from .oci import OciConfig
        normalized = config if isinstance(config, OciConfig) else OciConfig.model_validate(config)
        errors.extend(_settings_errors(inspection, normalized.model_dump()))
    if not evidence.get("network_ready"):
        if options.get("strategy") == "preserve" or not options.get("configure_network", True):
            errors.append("Enable network preparation to release the previous MAC binding and use E1000 for DHCP on eth0.")
        else:
            plan["actions"].append("Configure eth0 for DHCP on E1000 and remove its previous MAC binding.")
    errors.extend(plan_mounts(inspection, plan["mount_policy"], require_original=True).get("errors", []))
    plan.update(ready=not errors, effective_firmware="BIOS", initramfs_backend="nash", network_backend="network-scripts",
                required_modules=[*evidence.get("boot_drivers", []), "e1000"])
    return plan


def verify_emulated_ide(inspection, plan, receipt=None):
    evidence = inspection.get("platform", {}).get("emulated_ide", {})
    if not evidence.get("network_ready"):
        plan["blockers"].append("The exported E1000 DHCP configuration is missing or still bound to the previous interface.")
    if receipt is not None and receipt.get("emulated_ide") != evidence:
        plan["blockers"].append("The selected kernel, GRUB menu, initrd or E1000 configuration changed after preparation.")
    plan.update(verified=not plan["blockers"], ready=not plan["blockers"])
    return plan


def prepare_emulated_ide(work, inspection, options, plan, log):
    from .engine import EngineError, ImageEngine, _guest, _mount, _roots
    baseline = inspection["platform"]["emulated_ide"]
    with _guest(work, "qcow2", readonly=options.get("strategy") == "preserve") as g:
        root = _roots(g)
        _mount(g, root, options.get("strategy") == "preserve")
        current, edits = _inspect(g, root, inspection["partitions"], inspection["boot"], inspection["oci_evidence"]["kernels"])
        if current != baseline:
            raise EngineError("Emulated boot or network evidence changed on the working disk after planning.")
        if edits and (options.get("strategy") == "preserve" or not options.get("configure_network", True)):
            raise EngineError("Network edits are disabled for this emulated hardware recipe.")
        for action in plan["actions"]:
            log(action)
        for path, contents in edits.items():
            if g.statns(path)["st_nlink"] != 1:
                raise EngineError(f"Cannot update hard-linked network configuration {path}.")
            # In-place writes preserve the original owner, mode and SELinux label.
            g.write(path, contents)
    after = ImageEngine().inspect(work, include_editor=False) if edits else inspection
    expected = {**baseline, "network_ready": True}
    checked = verify_emulated_ide(after, plan, {"emulated_ide": expected})
    if not checked["ready"]:
        raise EngineError("Emulated hardware verification failed: " + " ".join(checked["blockers"]))
    return {**checked, "emulated_ide": expected, "_inspection": after}
