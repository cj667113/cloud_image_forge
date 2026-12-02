'use strict';

const destinationState={catalog:null,error:null,requestId:0,scheduledRequest:0};
async function loadDestinationCatalog() {
  const authGeneration=state.authGeneration,requestId=destinationState.catalogRequest=(destinationState.catalogRequest||0)+1;
  const current=()=>authGeneration===state.authGeneration&&requestId===destinationState.catalogRequest;
  try{const result=await api('/destinations/catalog');if(!Array.isArray(result.profiles))throw new Error('Destination profiles are unavailable.');if(current()){destinationState.catalog=result;destinationState.error=null;}}
  catch(error){if(current())destinationState.error=errorText(error);}
}
function destinationProfileEligible(profile) {
  const arch = sourceArchitecture();
  if (profile.architecture !== arch) return false;
  const inspection = studioImage()?.inspection, boot = inspection?.boot, legacy = inspection?.platform?.legacy_virtio;
  if (profile.kernel_profile) {
    if (profile.kernel_profile === 'el5_uek6') return inspection?.platform?.modern_kernel_uek6_eligible === true;
    if (profile.kernel_profile === 'el5_uek6_bm') {
      if (inspection?.platform?.modern_kernel_uek6_bm_eligible !== true) return false;
      if (profile.confirm_nic_driver) return nativePhysicalNicDrivers().length > 0;
      return !profile.required_nic_driver || nativeNicDrivers().includes(profile.required_nic_driver);
    }
    return false;
  }
  if (profile.boot_attachment === 'ide') return inspection?.platform?.emulated_ide_eligible === true;
  if (profile.boot_attachment === 'virtio_blk_legacy') return Boolean(legacy?.selected_kernel && legacy.errors?.length === 0);
  if (!profile.shapes?.length) return true;
  if (!boot?.grub_legacy && !(boot?.bios_evidence || []).some(line => line.includes('GRUB Legacy'))) return true;
  if (profile.firmware === 'UEFI_64' && !boot.supported_firmware?.includes('UEFI_64')) return false;
  if (profile.boot_attachment !== 'paravirtualized') return true;
  const platformKernels = inspection.platform?.kernels || {};
  const kernels = Object.keys(platformKernels).length ? platformKernels : inspection.oci_evidence?.kernels || {};
  if (legacy?.selected_kernel && !Object.hasOwn(kernels, legacy.selected_kernel)) return false;
  const required = ['virtio_pci', 'virtio_scsi', 'sd_mod'];
  if (['paravirtualized', 'accelerated'].includes(profile.network_attachment)) required.push('virtio_net');
  const inventory = Object.values(kernels);
  return inventory.length > 0 && inventory.every(kernel => {
    const installed = new Set([...(kernel.modules || []), ...(kernel.builtin || [])]);
    return required.every(driver => installed.has(driver));
  });
}
function destinationProfiles() {
  return (destinationState.catalog?.profiles||[]).filter(profile => !profile.group_id && destinationProfileEligible(profile));
}
function destinationPickerRows() {
  const profiles = destinationProfiles();
  const routesByShape = new Map();
  for (const profile of profiles) {
    if (profile.provider !== 'oci') continue;
    for (const shape of profile.shapes) {
      if (!routesByShape.has(shape)) routesByShape.set(shape,[]);
      routesByShape.get(shape).push(profile);
    }
  }
  // Shapes can share one boot configuration while offering different alternatives.
  const groups = new Map();
  for (const [shape,routes] of routesByShape) {
    const key = routes.map(profile => profile.id).join(',');
    if (!groups.has(key)) groups.set(key,{shapes:[],routes,group:routes[0].target});
    groups.get(key).shapes.push(shape);
  }
  const rows = new Map();
  for (const group of groups.values()) {
    const names = group.shapes.join(', ');
    rows.set(names,{...group,value:names,label:names});
  }
  for (const profile of destinationState.catalog?.profiles || []) {
    if (profile.shapes?.length || !destinationProfileEligible(profile)) continue;
    if (profile.group_id && !profiles.some(p => p.id === profile.group_id)) continue;
    rows.set(profile.id,{value:profile.id,label:profile.label,group:'other',shapes:[],routes:[profile]});
  }
  return rows;
}
function destinationBootLabel(profile) {
  if (profile.kernel_profile) return 'Oracle UEK6' + (profile.target === 'bare_metal' ? ' · firmware iSCSI' : ' · VirtIO');
  if (profile.boot_attachment === 'ide') return 'Existing kernel · emulated IDE and E1000';
  return profile.target === 'bare_metal' ? 'Guest kernel · firmware iSCSI' : 'Guest kernel · paravirtualized';
}
function setDestinationShape(value, savedProfileId) {
  const shape = $('#destination-shape'), select = $('#destination-profile');
  if (!shape || !select) return;
  const profiles = destinationState.catalog?.profiles || [];
  const saved = profiles.find(profile => profile.id === savedProfileId);
  const rows = destinationPickerRows();
  const members = value.split(', ');
  const row = rows.get(value);
  const family = row || [...rows.values()].find(item => item.shapes.includes(members[0]));
  const routes = row?.routes || (family?.routes || []).filter(p => members.every(name => p.shapes.includes(name)));
  // A draft may name a single member of a group or a previous grouping.
  // Keep its shape constraint until the user explicitly chooses another row.
  shape.querySelector('option[hidden]')?.remove();
  if (!row && routes.length) {
    const option = new Option(value,value);
    option.hidden = true;
    shape.add(option);
  }
  const legacy = routes.length && saved && members.every(name => saved.shapes.includes(name)) &&
    !routes.some(p => p.id === saved.id) && destinationProfileEligible(saved);
  if (!routes.length && !['auto','custom'].includes(value)) value = 'auto';
  shape.value = value;
  select.replaceChildren();
  for (const route of routes) select.add(new Option(destinationBootLabel(route), route.id));
  if (legacy) {
    const option = new Option(destinationBootLabel(saved), saved.id);
    option.hidden = true;
    select.add(option);
  }
  if (!routes.length) select.add(new Option(value === 'auto' ? 'Automatic' : 'Custom settings',value));
  select.value = legacy || routes.some(p => p.id === savedProfileId) ? savedProfileId : (routes[0]?.id || value);
  $('#destination-boot-options').hidden = routes.length < 2;
}
function restoreDestinationProfile(shapeValue, profileId) {
  const profile = destinationState.catalog?.profiles.find(p => p.id === profileId);
  setDestinationShape(shapeValue || profile?.shapes.join(', ') || profileId || 'custom', profileId);
}
function automaticDestinationProvider() { return ($('input[name="target"]:checked')?.value||'oci')==='oci'?'oci':'generic'; }
function automaticDestinationId() {
  const provider=automaticDestinationProvider(), arch=sourceArchitecture();
  const emulated = destinationState.catalog?.profiles.find(p => p.id === 'oci:intel-emulated');
  if (provider === 'oci' && emulated && destinationProfileEligible(emulated)) {
    const kernels = studioImage().inspection.platform.kernels || {};
    const selected = kernels[studioImage().inspection.platform.emulated_ide.selected_kernel];
    if (selected && ![...(selected.builtin || []), ...(selected.modules || [])].includes('virtio_scsi')) return emulated.id;
  }
  const evidence=studioImage()?.inspection?.platform?.legacy_virtio;
  if (provider==='generic' && $('input[name="target"]:checked')?.value==='generic' &&
      arch==='x86_64' && evidence?.selected_kernel && evidence.errors?.length===0) {
    return 'generic:x86_64:legacy-virtio-blk';
  }
  return `${provider}:${arch}:vm`;
}
function renderDestinationProfile() {
  const rows = [...destinationPickerRows().values()], arch=sourceArchitecture();
  const groups=[['vm','Virtual machines'],['bare_metal','Bare metal'],['other','Other destinations']].map(([target,label])=>{
    const options=rows.filter(row=>row.group===target).map(row=>
      `<option value="${esc(row.value)}">${esc(row.label)}</option>`);
    return options.length ? `<optgroup label="${label}">${options.join('')}</optgroup>` : '';
  });
  const boot=studioImage()?.inspection?.boot;
  const explainBareMetal=arch==='x86_64' && boot?.supported_firmware?.includes('BIOS') &&
    !boot.supported_firmware.includes('UEFI_64') && !rows.some(row=>row.group==='bare_metal');
  return `<label class="field destination-profile-field">Destination profile<select id="destination-shape"><option value="auto" selected>Automatic</option>${groups.join('')}<option value="custom">Custom settings</option></select>${helpHint('Shapes that share the same boot configurations appear together. You can narrow the export shapes in OCI compatibility.','Destination profiles')}</label>
    ${explainBareMetal?'<p class="destination-profile-status">This disk boots with BIOS. A bare-metal profile needs UEFI, firmware iSCSI and a boot-time driver for the destination network adapter. Refresh inspection to check which profiles this image can use. <a href="https://docs.oracle.com/en-us/iaas/Content/Compute/References/bringyourownimage.htm" target="_blank" rel="noopener">Oracle BYOI support</a></p>':''}
    <label class="field destination-profile-field" id="destination-boot-options" hidden>Boot configuration<select id="destination-profile"><option value="auto" selected>Automatic</option></select></label>
    <div id="destination-nic-choice"></div>
    <p class="destination-profile-status" id="destination-profile-loading" role="status" hidden>Applying destination defaults…</p>
    <div class="destination-profile-actions"><button type="button" class="button secondary small" id="destination-profile-apply" data-destination-action="apply" hidden>Reapply profile</button></div>
    <div id="destination-profile-summary" class="destination-profile-summary" hidden></div><div id="destination-resolved-shapes"></div>
    <div id="destination-profile-error" class="notice error" role="alert" hidden></div><div id="destination-profile-warnings" hidden></div>
    ${destinationState.error?`<div class="notice warning">Destination catalog unavailable. Custom settings are available. <button type="button" class="button ghost small" data-destination-action="reload">Retry</button></div>`:''}`;
}
function selectedDestinationProfileId() {
  const value=$('#destination-profile')?.value;
  return value==='auto'?automaticDestinationId():value==='custom'?null:value;
}
function selectedDestinationProfile() {
  const id = selectedDestinationProfileId();
  return destinationState.catalog?.profiles.find(profile => profile.id === id);
}
function destinationSelection() {
  const target = {};
  const value = $('#destination-shape')?.value;
  if (/^(BM|VM)\./.test(value)) {
    const shapes = value.split(', ');
    if (shapes.length === 1) target.target_shape = shapes[0];
    else target.target_shapes = shapes;
  }
  return {profile_id:selectedDestinationProfileId(),...target,source:$('#platform-source').value,strategy:'auto',nic_driver:$('#platform-nic').value||null};
}
function applyDestinationNicDefault({changedProfile=false}={}) {
  const profile=selectedDestinationProfile(),input=$('#platform-nic');
  if (!input || !profile) return;
  if (profile.network_attachment !== 'vfio' || (profile.confirm_nic_driver && changedProfile)) input.value = '';
  else if ((!input.value || profile.kernel_profile === 'el5_uek6_bm') && profile.nic_driver &&
           [...input.options].some(option => option.value === profile.nic_driver)) input.value = profile.nic_driver;
  updateDestinationNicControl(profile);
}
function nativeNicDrivers() {
  return studioImage()?.inspection?.platform?.modern_kernel_uek6_bm?.nic_drivers ??
    destinationState.catalog?.native_nic_drivers ?? ['mlx5_core','virtio_net'];
}
function nativePhysicalNicDrivers(kitDrivers = nativeNicDrivers()) {
  return (destinationState.catalog?.nic_drivers || []).filter(driver => driver !== 'auto' && kitDrivers.includes(driver));
}
function updateDestinationNicControl(profile) {
  const field = $('#platform-nic-field'), input = $('#platform-nic');
  const confirm = Boolean(profile?.confirm_nic_driver);
  const host = $(confirm ? '#destination-nic-choice' : '#platform-nic-advanced');
  if (field.parentElement !== host) host.append(field);
  const result = confirm && studioSession().destination;
  const current = result && result.profile?.id === profile.id && result.snapshot === studioInspectionKey();
  const drivers = confirm ? nativePhysicalNicDrivers(current ? result.nic_drivers : undefined) : [];
  for (const option of input.options) {
    option.hidden = confirm && Boolean(option.value) && !drivers.includes(option.value);
    option.disabled = option.hidden;
  }
  if (confirm && input.selectedOptions[0]?.disabled) input.value = '';
  input.setAttribute('aria-required', String(confirm));
  input.disabled = profile?.kernel_profile === 'el5_uek6_bm' && !confirm;
  field.hidden = !confirm && $('#platform-network').value !== 'vfio';
}
function destinationOciForRegion(defaults) {
  if (!defaults?.capabilities[ociPvVersionKey]) return defaults;
  const capability = state.ociCatalog?.capabilities.find(item => item.key === ociPvVersionKey);
  const names = defaults.import_options.shape_compatibility.map(row => row.shape);
  const setting = ociPvVersionDefaults(capability, names);
  const capabilities = {...defaults.capabilities};
  if (setting) capabilities[ociPvVersionKey] = setting;
  else delete capabilities[ociPvVersionKey];
  return {...defaults, capabilities};
}
function destinationOciIssue(defaults) {
  if(!defaults)return '';
  const versionIssue = ociPvVersionSchemaError(defaults.import_options.shape_compatibility.map(row => row.shape));
  if (versionIssue) return versionIssue;
  const missing=Object.entries(defaults.capabilities||{}).filter(([key,setting])=>{
    const node=$$('[data-oci-default]').find(input=>input.dataset.ociDefault===key);
    if(!node)return true;
    if(typeof setting.default_value==='boolean')return node.type!=='checkbox'||(node.disabled&&node.checked!==setting.default_value);
    return !node.options||![...node.options].some(option=>option.value===JSON.stringify(setting.default_value));
  });
  return missing.length?`This OCI schema cannot represent ${missing.map(([key,setting])=>`${setting.default_value} for ${key}`).join(', ')}. Load a compatible regional schema or use Custom settings. Existing OCI choices were kept.`:'';
}
function applyDestinationOci(defaults,strategy) {
  if(!defaults)return;
  studioSession().ociPvVersionEdited = false;
  for(const [key,setting] of Object.entries(defaults.capabilities||{})) {
    setOciCapability(key, setting);
    if(key==='Compute.Firmware'){state.ociFirmwareEdited=true;if($('#oci-firmware-confirm'))$('#oci-firmware-confirm').checked=true;}
  }
  $('#oci-launch-mode').value=defaults.import_options.launch_mode;
  $('#oci-shape-mode').value=defaults.import_options.shape_compatibility_mode||'auto';
  for(const [field,key] of [['oci-operating-system','operating_system'],['oci-os-version','operating_system_version']])$(`#${field}`).value=defaults.import_options[key]||'';
  $('#oci-shapes').innerHTML='';
  for(const shape of defaults.import_options.shape_compatibility||[])appendOciShape(shape.shape);
  const prepare=typeof defaults.guest?.prepare==='boolean'?defaults.guest.prepare:strategy!=='preserve';
  const prior = studioSession().destination?.profile;
  for (const [option, id] of [['configure_network','network'],['configure_cloud_init','cloud-init'],['configure_serial_console','serial']]) {
    if (typeof defaults.guest?.[option] === 'boolean' || prior?.boot_attachment === 'ide' || prior?.kernel_profile) {
      $('#oci-configure-'+id).checked = defaults.guest?.[option] ?? true;
    }
  }
  studioSession().destinationOciPrepare={profileId:selectedDestinationProfileId(),prepare,manual:false};
  $('#oci-enabled').checked=true;$('#oci-prepare').checked=prepare;markOciChanged();
}
function renderDestinationIssues(issues) {
  notice('#destination-profile-error',issues.join(' '));
  if(issues.length>1)$('#destination-profile-error').innerHTML=`<strong>Review these destination requirements</strong><ul class="destination-issue-list">${issues.map(issue=>`<li>${esc(issue)}</li>`).join('')}</ul>`;
}
function setDestinationLoading(loading) {
  $('#destination-profile-loading').hidden=!loading;
  $('#destination-profile-summary').setAttribute('aria-busy',String(loading));
}
function destinationFirmwareLabel(result) {
  const decision = result?.firmware_action;
  if (!decision) return '';
  const firmware = {BIOS:'BIOS',UEFI_64:'UEFI'}[decision.firmware];
  const verb = {keep:'Keep',prepare:'Prepare',required:'Requires'}[decision.action];
  return verb && firmware ? `${verb} ${firmware}` : 'Firmware unknown';
}
function renderDestinationResult(result) {
  const profile=result?.profile,summary=$('#destination-profile-summary');if(!summary)return;
  summary.hidden=!profile;
  if(profile){
    const attachment={ide:'IDE',e1000:'E1000',paravirtualized:'PV',accelerated:'Accelerated PV',vfio:'Physical NIC',iscsi:'Firmware iSCSI',virtio_blk_legacy:'Legacy VirtIO block'};
    const firmware = destinationFirmwareLabel(result);
    const network = profile.target === 'bare_metal' && profile.network_attachment === 'paravirtualized' ? 'Paravirtualized CNIC' :
      profile.network_attachment === 'vfio' ? 'Physical NIC' : `${attachment[profile.network_attachment] || profile.network_attachment} network`;
    const kernel = profile.kernel_profile ? '<span>Install Oracle UEK6</span>' : '';
    const driver = profile.required_nic_driver || (profile.confirm_nic_driver && result.platform_migration?.nic_driver);
    summary.innerHTML=`<span><strong>${esc(architectureName(profile.architecture))}</strong></span><span>${profile.target==='bare_metal'?'Bare metal':'Virtual machine'}</span>${kernel}${firmware?`<span>${esc(firmware)}</span>`:''}<span>${esc(attachment[profile.boot_attachment]||profile.boot_attachment)} boot</span><span>${esc(network)}${driver?` · <code>${esc(driver)}</code>`:''}</span>${$('#platform-strategy')?.value==='auto'&&result.platform_migration?`<span>Hardware: <strong>${result.platform_migration.strategy==='preserve'?'preserve':'prepare'}</strong></span>`:''}`;
  }
  const blockers=[...(result?.blockers||[]),...(result?.schema_error?[result.schema_error]:[])];renderDestinationIssues(blockers);
  $('#destination-profile-apply').hidden=!result?.schema_error && !result?.oci_defaults?.import_options?.shape_compatibility?.length;
  const warnings=$('#destination-profile-warnings'),notesOpen=$('details',warnings)?.open??state.editorDrafts[state.selected]?.disclosures?.['destination-notes'];warnings.hidden=!result?.warnings?.length;warnings.innerHTML=result?.warnings?.length?`<details class="editor-disclosure" data-disclosure="destination-notes"${notesOpen?' open':''}><summary>Profile notes <span class="disclosure-meta">${result.warnings.length}</span></summary><div class="details-content"><ul>${result.warnings.map(item=>`<li>${esc(item)}</li>`).join('')}</ul></div></details>`:'';
}
function applyDestinationPackageRequirements(result,strategy) {
  // OCI guest preparation has a separate package choice from hardware preparation.
  const required=strategy!=='preserve'&&Array.isArray(result?.required_packages)&&result.required_packages.length>0;
  if(result?.profile?.provider==='oci'&&$('#oci-install-packages'))$('#oci-install-packages').checked=required&&Boolean($('#oci-prepare')?.checked);
}
function destinationConfigurationIssue() {
  if($('#destination-profile')?.value==='custom')return '';
  const session=studioSession();if(session.destinationPending)return 'Wait for the destination defaults to finish loading.';
  if(!destinationState.catalog?.profiles?.some(profile=>profile.id===selectedDestinationProfileId()))return 'The destination profile is unavailable for this catalog. Retry the catalog or use Custom settings.';
  const result=session.destination;
  if(!result||result.selection!==JSON.stringify(destinationSelection())||result.snapshot!==studioInspectionKey())return 'Apply the destination profile before checking compatibility.';
  const issue=[...(result.blockers||[]),...(result.schema_error?[result.schema_error]:[])];return issue.join(' ')||(result.ready!==true?'Destination defaults could not be resolved. Reapply the profile or use Custom settings.':'');
}
async function resolveDestinationProfile({apply=true,syncOci=true}={}) {
  if($('#destination-profile').value==='custom'){useCustomDestination();updatePlatformStudio();return;}
  if(typeof updateDestinationFirmwareControls==='function')updateDestinationFirmwareControls();
  const imageId=state.selected,revision=state.editorRevision,selection=destinationSelection(),snapshot=studioInspectionKey(),session=studioSession(),requestId=++destinationState.requestId;
  let appliedShapes;
  session.destinationPending=requestId;notice('#destination-profile-error','');setDestinationLoading(true);
  try{
    const result=await api(`/images/${encodeURIComponent(imageId)}/destination/resolve`,{method:'POST',body:JSON.stringify(selection)});
    if(state.selected!==imageId||state.editorRevision!==revision||studioInspectionKey()!==snapshot||session.destinationPending!==requestId)return;
    if(!result||typeof result.ready!=='boolean'||!Array.isArray(result.blockers))throw new Error('The destination resolver returned an invalid response. Retry or use Custom settings.');
    const config=result.platform_migration;
    if(config&&apply){
      for(const [key,id] of Object.entries({source:'platform-source',target:'platform-target',boot_attachment:'platform-boot',network_attachment:'platform-network',nic_driver:'platform-nic'}))$(`#${id}`).value=config[key]||'';
      if(config.boot_attachment==='virtio_blk_legacy'){
        $('#target-generic').checked=true;
        $('#platform-serial-console').checked=false;
        updateExport();
      }
      if(result.profile?.provider==='generic' && $('input[name="target"]:checked')?.value==='oci'){
        $('#target-generic').checked=true;
        updateExport();
      }
      if(result.profile?.provider==='oci'){
        $('#target-oci').checked=true;
        if(config.kernel_profile==='el5_uek6_bm')$('#oci-output-format').value='oci';
        if(config.boot_attachment==='ide'||config.kernel_profile){
          $('#platform-serial-console').checked=config.configure_serial_console;
          $('#platform-configure-network').checked=config.configure_network;
        }
        updateExport();
      }
      const regionalDefaults = destinationOciForRegion(result.oci_defaults);
      result.schema_error=destinationOciIssue(regionalDefaults);
      if(!result.schema_error&&syncOci)applyDestinationOci(regionalDefaults,config.strategy);
      else if(!result.schema_error&&result.oci_defaults&&session.destinationOciPrepare?.profileId===selection.profile_id) {
        const managed=session.destinationOciPrepare;
        if(!managed.manual)managed.prepare=typeof result.oci_defaults.guest?.prepare==='boolean'?result.oci_defaults.guest.prepare:config.strategy!=='preserve';
        $('#oci-prepare').checked=selection.strategy==='preserve'?false:managed.prepare;
      }
      if(selection.strategy==='preserve')preservePlatformConfiguration();
      applyDestinationPackageRequirements(result,config.strategy);
      state.editorRevision++;invalidateStudioPlans('platform');
    }
    result.selection=JSON.stringify(destinationSelection());result.snapshot=snapshot;session.destination=result;renderDestinationResult(result);updatePlatformStudio();
    if(apply && syncOci && result.ready && !result.schema_error)appliedShapes=result.shape_compatibility_resolution;
  }catch(error){if(state.selected===imageId&&state.editorRevision===revision&&studioInspectionKey()===snapshot){notice('#destination-profile-error',errorText(error));$('#destination-profile-apply').hidden=false;}}
  finally {
    if(session.destinationPending===requestId) {
      delete session.destinationPending;
      if(state.selected===imageId) {
        if(appliedShapes) {
          updateOciShapeChoices(appliedShapes);
          rememberOciShapeResolution(appliedShapes);
        }
        setDestinationLoading(false);syncDestinationEditor();wizardUpdate();
      }
    }
  }
}
function syncDestinationEditor() {
  if(!$('#destination-profile'))return;
  if(typeof updateDestinationFirmwareControls==='function')updateDestinationFirmwareControls();
  const result=studioSession().destination;if(result?.selection===JSON.stringify(destinationSelection())&&result.snapshot===studioInspectionKey())renderDestinationResult(result);
  else if($('#destination-profile').value!=='custom'){$('#destination-profile-summary').hidden=true;$('#destination-profile-apply').hidden=false;if(!$('#destination-profile-error').textContent)notice('#destination-profile-error','Reapply the profile to check its defaults against this inspection.');}
  $('#platform-advanced').open=$('#destination-profile').value==='custom'||$('#platform-advanced').open;
}
function useCustomDestination() {
  if(!$('#destination-profile'))return;
  setDestinationShape('custom');delete studioSession().destination;delete studioSession().destinationPending;renderDestinationResult(null);setDestinationLoading(false);$('#platform-advanced').open=true;
  if(typeof updateDestinationFirmwareControls==='function')updateDestinationFirmwareControls();
}
function scheduleDestinationResolution(options) {
  const imageId=state.selected,requestId=++destinationState.scheduledRequest;
  // Native events can run microtasks between listeners; capture the revision after the event finishes.
  setTimeout(()=>{if(requestId===destinationState.scheduledRequest&&imageId===state.selected)resolveDestinationProfile(options);},0);
}
document.addEventListener('change',event=>{
  const input=event.target;
  if(input.name==='target'){
    const picker = $('#destination-shape'), profile = selectedDestinationProfile();
    const current = $('#destination-profile').value;
    if (current !== 'custom') {
      if (current !== 'auto' && input.value !== 'oci' && profile?.provider === 'oci') {
        const genericId = profile.variants?.find(id => id.startsWith('generic:'));
        picker.dataset.ociShape = picker.value;
        picker.dataset.ociRoute = profile.id;
        setDestinationShape(genericId || 'auto');
      } else if (input.value === 'oci' && profile?.provider === 'generic') {
        const saved = destinationState.catalog.profiles.find(p => p.id === picker.dataset.ociRoute);
        setDestinationShape(saved?.variants?.includes(profile.id) ? picker.dataset.ociShape : 'auto', saved?.id);
      } else if (input.value !== 'generic' && profile?.boot_attachment === 'virtio_blk_legacy') {
        setDestinationShape('auto');
      }
      scheduleDestinationResolution({syncOci:studioSession().destinationOciPrepare?.profileId!==selectedDestinationProfileId()});
    }
  }
  if(input.id==='oci-prepare'&&studioSession().destinationOciPrepare?.profileId===selectedDestinationProfileId()){studioSession().destinationOciPrepare.prepare=input.checked;studioSession().destinationOciPrepare.manual=true;}
  if(input.id==='destination-shape')setDestinationShape(input.value);
  if(input.id==='destination-shape'||input.id==='destination-profile'){applyDestinationNicDefault({changedProfile:true});scheduleDestinationResolution();syncDestinationEditor();}
  if(['platform-strategy','platform-source','platform-nic'].includes(input.id)&&$('#destination-profile')?.value!=='custom')
    scheduleDestinationResolution({syncOci:input.id==='platform-nic' && Boolean(selectedDestinationProfile()?.confirm_nic_driver)});
  if(['platform-target','platform-boot','platform-network'].includes(input.id)){useCustomDestination();syncOciPlatformChoices();updatePlatformStudio();invalidateStudioPlans('platform');}
});
document.addEventListener('click',async event=>{
  if(event.target.closest('[data-destination-action="apply"]')){resolveDestinationProfile();return;}
  if(!event.target.closest('[data-destination-action="reload"]'))return;
  const imageId=state.selected;await loadDestinationCatalog();if(imageId===state.selected)renderImages(true);
});
