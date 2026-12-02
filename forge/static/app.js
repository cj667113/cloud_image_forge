'use strict';
const ociDefaultShapesHint = 'With no shapes selected, OCI assigns shape compatibility when you import the image.';
const ociPvVersionKey = 'Storage.ParaVirtualization.AttachmentVersion';
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const icon = name => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const state = {editorRevision:0,buildSubmitting:false,editorDrafts:{},migrationAutoFirmware:null,ociFirmwareEdited:false,inspectionRefreshing:null,ociCatalog:null,ociBaseCatalog:null,ociCatalogError:null,ociLoadedSchema:null,images:[], jobs:[], artifacts:[], health:null, selected:null, renderedImage:null, view:'images', importMode:'file', selectedFile:null, s3Artifact:null, uploadXhr:null, uploadCancelled:false, polling:false, authPending:false, authGeneration:0, authLoading:false, busy:false};
const profiles = {
  oci:{label:'Oracle Cloud',format:'qcow2',description:'QCOW2 uses 128 KiB clusters. Enable zlib compression in Output options to reduce file size. Review firmware and launch options during OCI import.'},
  aws:{label:'Amazon AWS',format:'raw',description:'A raw disk image for the EC2 VM Import/Export workflow. Your guest OS, drivers, and boot configuration must meet AWS requirements.'},
  azure:{label:'Microsoft Azure',format:'vhd',description:'A fixed-size VHD with virtual capacity aligned to 1 MiB. Match the Azure VM generation to your source firmware.'},
  gcp:{label:'Google Cloud',format:'gcp',description:'A gzip-compressed tar archive containing disk.raw for the Compute Engine image import workflow.'},
  generic:{label:'Other / generic',format:'qcow2',description:'Export a standalone QCOW2, RAW disk, or fixed VHD for a compatible hypervisor or cloud import service.'}
};
function normalizeArchitecture(value) { const arch=String(value||'').toLowerCase();return ({arm64:'aarch64',amd64:'x86_64'})[arch]||arch; }
function sourceArchitecture() { return normalizeArchitecture(state.images.find(image=>image.id===state.selected)?.inspection?.os?.arch); }
function architectureName(value=sourceArchitecture()) { return ({aarch64:'ARM64 (aarch64)',x86_64:'x86_64'})[normalizeArchitecture(value)]||value||'Not inspected'; }
function updateArchitectureHints() {
  const arch=sourceArchitecture(),engine=state.health?.engine||{},worker=normalizeArchitecture(engine.worker_arch);
  const executable=(engine.guest_execution_architectures||[worker]).map(normalizeArchitecture);
  const restricted=Boolean(['aarch64','x86_64'].includes(arch)&&worker&&!executable.includes(arch));
  const note=$('#architecture-worker-notice');
  if(note){note.hidden=!restricted;const signature=JSON.stringify([arch,worker,restricted]);if(note.dataset.signature!==signature){note.dataset.signature=signature;note.innerHTML=`Guest commands require an ${esc(architectureName(arch))} worker.${helpHint(`Current worker: ${architectureName(worker)}. Inspection, file edits, storage changes, legacy VirtIO block preparation and export can run here. Package installation, guest-native bootloader and initramfs commands, service actions and SSH access changes require a matching worker. Your draft is kept. CPU architecture is not converted.`, 'Guest execution architecture')}`;}}
  const source=$('#oci-source-architecture');if(source)source.textContent=arch?`${architectureName()} source`:'Architecture not inspected';
  $$('[data-shape-field="shape"]').forEach(input=>input.placeholder=arch==='aarch64'?'VM.Standard.A1.Flex':arch==='x86_64'?'VM.Standard.E5.Flex':'Exact OCI shape name');
  updateDestinationFirmwareControls();
}
function bytes(value) { const size = Number(value); if (!Number.isFinite(size)) return '—'; if (size === 0) return '0 B'; const n = Math.min(Math.floor(Math.log(size) / Math.log(1024)), 4); return `${(size / 1024 ** n).toLocaleString(undefined,{maximumFractionDigits:n ? 2 : 0})} ${['B','KiB','MiB','GiB','TiB'][n]}`; }
function badge(status) { return `<span class="badge ${['ready','succeeded','failed','running','importing','queued'].includes(status) ? status : ''}">${esc(status || 'unknown')}</span>`; }
function errorText(error) { return error?.message || String(error); }
function notice(id, message) { const node = $(id); if (!node) return; node.textContent = message || ''; node.hidden = !message; }
function editorError(message, field) { const error = new Error(message); error.field = typeof field === 'string' ? $(field) : field; return error; }
function revealEditorField(field) {
  if (!field) return;
  for (let parent = field.parentElement; parent; parent = parent.parentElement) if (parent.tagName === 'DETAILS') parent.open = true;
  field.focus({preventScroll:true});
  field.scrollIntoView({block:'center',behavior:matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth'});
}
function updateOciVisibility() { const settings = $('#oci-settings'); if (settings) settings.hidden = !$('#oci-enabled').checked; }
function ociValueLabel(value) { return value === 'ACCELERATEDPV' ? 'Accelerated PV' : value; }
function ociAcceleratedKeys(capabilities = readOciCapabilities(false)) {
  const keys = new Set(['Compute.LaunchMode','Network.AttachmentType'].filter(key => capabilities[key]?.default_value === 'ACCELERATEDPV' || capabilities[key]?.values?.includes('ACCELERATEDPV')));
  if ($('#platform-network')?.value === 'accelerated') keys.add('Network.AttachmentType');
  return [...keys];
}
function ociAcceleratedSchemaError(catalog = state.ociCatalog, capabilities) {
  const missing = ociAcceleratedKeys(capabilities).filter(key => !catalog?.capabilities?.find(item => item.key === key)?.values?.includes('ACCELERATEDPV'));
  return missing.length ? `This OCI schema does not allow Accelerated PV for ${missing.join(', ')}. Use a regional schema that supports it or change the accelerated selections.` : '';
}
function updateDisclosureSummaries() {
  updateOciVisibility();
  updatePlatformPreserveConflict();
  updateArchitectureHints();
  syncSshAccess();
  updateMountPolicy();
  const serviceSummary=$('[data-service-change-count]');
  if(serviceSummary) { const count=$$('.rule-row').length;serviceSummary.textContent=count?`${count} ${count===1?'action':'actions'}`:'None'; }
  const firmwareAlert = $('#oci-firmware-alert');
  if (firmwareAlert) firmwareAlert.hidden = studioImage()?.inspection?.boot?.mode === 'dual' && state.ociFirmwareEdited;
  $$('[data-oci-group]').forEach(group => {
    const controls = $$('[data-oci-default]',group);
    const choices = Object.fromEntries(controls.map(node => [node.dataset.ociDefault,node.type === 'checkbox' ? node.checked : node.selectedOptions?.[0]?.textContent || node.value]));
    const friendly = value => ({UEFI_64:'UEFI',PARAVIRTUALIZED:'PV',NATIVE:'Native',EMULATED:'Emulated',CUSTOM:'Custom',ACCELERATEDPV:'Accelerated PV',ISCSI:'iSCSI',IDE:'IDE',SCSI:'SCSI',VFIO:'VFIO'}[value] || value);
    let values;
    if ('Compute.Firmware' in choices) values = [friendly(choices['Compute.Firmware']),...(choices['Compute.LaunchMode'] ? [friendly(choices['Compute.LaunchMode'])+' launch'] : [])];
    else if ('Network.AttachmentType' in choices) values = [friendly(choices['Network.AttachmentType']),...(choices['Network.IPv6Only'] ? ['IPv6-only'] : [])];
    else if ('Storage.BootVolumeType' in choices) {
      const boot = choices['Storage.BootVolumeType'];
      values = [friendly(boot)+' boot',...['Local','Remote'].filter(kind => choices[`Storage.${kind}DataVolumeType`] && choices[`Storage.${kind}DataVolumeType`] !== boot).map(kind => `${friendly(choices[`Storage.${kind}DataVolumeType`])} ${kind.toLowerCase()}`)];
    } else values = controls.slice(0,2).map(node => {
      const label = node.closest('.oci-capability')?.querySelector('h4')?.textContent || node.dataset.ociDefault;
      const value = node.type === 'checkbox' ? node.checked ? 'On' : 'Off' : friendly(node.selectedOptions?.[0]?.textContent || node.value);
      return `${label}: ${value}`;
    });
    const summary = $('.oci-group-summary',group); if (summary) summary.textContent = values.join(' · ');
  });
  $$('[data-allowed-summary]').forEach(node => {
    node.textContent = $$('[data-oci-allowed]',node.closest('details')).filter(input => input.checked).map(input => ociValueLabel(JSON.parse(input.value))).join(', ') || 'None selected';
  });
  const accelerated = $('#oci-accelerated-note'); if (accelerated) { const issue=ociAcceleratedSchemaError(); accelerated.hidden=!ociAcceleratedKeys().length&&$('#oci-launch-mode')?.value!=='ACCELERATEDPV'; accelerated.className=`notice ${issue?'error':'warning'}`; accelerated.textContent=issue||'Accelerated PV requires a supported Acceleron shape and compatible image. Advertised image capabilities must match the regional schema. Validate with an OCI test launch.'; }
  updateOciShapeResolution();
  const preparation = $('#oci-preparation-summary'); if (preparation) preparation.textContent = $('#oci-prepare').checked ? 'Enabled' : 'Validate only';
}
function toast(message) { const node = $('#toast'); node.textContent = message; node.hidden = false; clearTimeout(toast.timer); toast.timer = setTimeout(() => node.hidden = true, 5000); }
async function api(path, options = {}) {
  const authGeneration = state.authGeneration || 0;
  const conditional=['/images','/jobs','/artifacts'].includes(path)&&(!options.method||options.method.toUpperCase()==='GET');
  const records=state.listValidators ||= {},cached=conditional&&records[path]?.authGeneration===authGeneration?records[path]:null;
  const response = await fetch(`/api${path}`, {credentials:'same-origin',...options,headers:{...(cached?.etag?{'If-None-Match':cached.etag}:{}),...(options.body && !(options.body instanceof FormData) ? {'Content-Type':'application/json'} : {}),...options.headers}});
  if(response.status===304) {
    if(authGeneration!==state.authGeneration)return api(path,options);
    if(cached)return cached.value;
    throw new Error('The server returned unchanged data without a cached workspace list. Refresh the workspace.');
  }
  if (response.status === 401) {
    // Startup reads may finish after a new session was established. Retry them with that session.
    if (authGeneration !== state.authGeneration && ['GET','HEAD'].includes((options.method||'GET').toUpperCase())) return api(path,options);
    if (authGeneration === state.authGeneration) { state.authPending = true; if (!$('#auth-dialog').open) $('#auth-dialog').showModal(); }
    throw new Error('Connect with your server access token to continue.');
  }
  if (!response.ok) { let detail; try { detail = (await response.json()).detail; } catch { /* plain response */ } if (Array.isArray(detail)) detail = detail.map(item => `${item.loc?.slice(1).join('.') || 'Request'}: ${item.msg}`).join('; '); throw Object.assign(new Error(typeof detail === 'string' ? detail : `Request failed (${response.status}).`), {status:response.status}); }
  if (response.status === 204) return null;
  const value=await response.json();
  if(conditional&&authGeneration===state.authGeneration) { const etag=response.headers.get('ETag');if(etag)records[path]={authGeneration,etag,value};else delete records[path]; }
  return value;
}
function previewContextKey(imageId=state.selected) {
  const image=state.images.find(item=>item.id===imageId);
  return JSON.stringify([state.authGeneration,imageId,image?.inspected_at,image?.inspection_status,image?.inspection,state.health?.engine,state.health?.limits]);
}
async function requestPreview(kind,body,reuse=false) {
  const imageId=state.selected,revision=state.editorRevision,context=previewContextKey(imageId),signature=JSON.stringify(body),session=studioSession();
  const cache=session.previews ||= {},pending=session.previewRequests ||= {},previous=cache[kind],image=studioImage();
  const reusable=reuse&&!state.authPending&&!state.authLoading&&image?.status==='ready'&&!wizardInspectionPending();
  if(reusable&&previous?.context===context&&previous.signature===signature&&Date.now()-previous.checkedAt<60000)return previous.plan;
  if(reusable&&pending[kind]?.context===context&&pending[kind].signature===signature)return pending[kind].promise;
  const entry={context,signature,promise:api(`/images/${encodeURIComponent(imageId)}/${kind}/plan`,{method:'POST',body:signature})};pending[kind]=entry;
  try {
    const plan=await entry.promise;
    if(pending[kind]===entry&&state.selected===imageId&&state.editorRevision===revision&&previewContextKey(imageId)===context)cache[kind]={context,signature,checkedAt:Date.now(),plan};
    return plan;
  } finally { if(pending[kind]===entry)delete pending[kind]; }
}

function setView(view, fromLocation = false) {
  if (!['images','jobs','artifacts'].includes(view)) view = 'images';
  const changed = state.view !== view;
  if (state.view==='jobs' && view!=='jobs') captureActivityView();
  state.view = view;
  $$('.view').forEach(el => el.hidden = el.id !== `view-${view}`);
  $$('.nav-item').forEach(el => {
    el.classList.toggle('active',el.dataset.view===view);
    if(el.dataset.view===view) el.setAttribute('aria-current','page');
    else el.removeAttribute('aria-current');
  });
  document.title = `${{images:'Image studio',jobs:'Activity',artifacts:'Exports'}[view]} · Cloud Image Forge`;
  if (location.hash !== `#${view}`) {
    if (fromLocation) history.replaceState(null,'',`#${view}`);
    else history.pushState(null,'',`#${view}`);
  }
  if (changed) {
    closeHelp();
    const heading = $(`#view-${view} h1`);
    heading.tabIndex = -1;
    heading.focus({preventScroll:true});
    window.scrollTo({top:0,behavior:'instant'});
  }
  if(view==='jobs') renderActivity();
  if(view==='images') wizardOpenCompletedExport();
}
function updateHealth(health) {
  state.health = health;
  const available = Boolean(health.engine?.available);
  $('#engine-label').textContent = available ? 'Engine connected' : 'Engine unavailable';
  $('#engine-dot').className = `status-dot${available ? '' : ' unavailable'}`;
  const missing = health.engine?.missing || [];
  const warning = $('#engine-notice');
  warning.hidden = available;
  if (!available) {
    const details = 'Image processing requires QEMU and libguestfs in the Linux container.' + (missing.length ? ' Missing tools: ' + missing.join(', ') + '.' : '');
    warning.innerHTML = 'Start the Docker service to import or build images. ' + helpHint(details, 'Image engine requirements');
  }
  $('#upload-limit').textContent = health.limits?.max_upload_gib ? `Up to ${health.limits.max_upload_gib} GiB` : '';
  $('#connection-button').hidden = health.auth_required === false;
  updateArchitectureHints();
}
function renderEmpty() { renderWizardEmpty(); }
function fileEditor(path, label, description = '', rows = 8) {
  const image = state.images.find(item => item.id === state.selected);
  const content = image?.inspection?.files?.[path] || '';
  return `<label class="field"><span>${esc(label)}</span><span class="code-label">${esc(path)}</span><textarea class="code-editor" data-file="${esc(path)}" rows="${rows}" spellcheck="false" aria-label="${esc(label)}">${esc(content)}</textarea>${description ? `<span class="field-help">${esc(description)}</span>` : ''}</label>`;
}
function partitionTable(partitions, editable = false) {
  if (!partitions?.length) return '<p class="muted">No partition layout was reported by the image inspection.</p>';
  return `<div class="table-wrap"><table><thead><tr><th>Device</th><th>Filesystem</th><th>Mount</th><th>Current size</th>${editable ? '<th>New size (MiB)</th>' : ''}</tr></thead><tbody>${partitions.map(partition => `<tr><td><code>${esc(partition.device)}</code></td><td>${esc(partition.filesystem || '—')}</td><td>${esc(partition.mountpoint || '—')}</td><td>${bytes(partition.size)}</td>${editable ? `<td>${/^\/dev\/sda\d+$/.test(partition.device) ? `<input class="table-input" type="number" min="32" step="1" data-partition="${esc(partition.device)}" aria-label="New size of ${esc(partition.device)} in MiB" placeholder="Unchanged">` : '<span class="field-help">Use LVM expansion below</span>'}</td>` : ''}</tr>`).join('')}</tbody></table></div>`;
}
function renderGuestDetails(inspection) {
  const os = inspection.os || {};
  const sysv = inspection.sysv;
  const init = sysv ? 'SysV init' : inspection.systemd?.available ? 'systemd' : null;
  const rows = [
    ['Operating system', os.name || os.distro || 'Unknown'],
    ['Architecture', architectureName(os.arch)],
    ['Root device', os.root],
    ['Init system', init],
    ['Default runlevel', sysv?.default_runlevel],
    ['Default target', inspection.systemd?.default_target],
  ];
  return `<details class="editor-disclosure" data-disclosure="source-guest" open><summary>Guest details <span class="disclosure-meta">${esc(os.name || os.distro || '')}</span></summary><div class="details-content"><dl class="detail-list">${rows.filter(([,value]) => value != null && value !== '').map(([label,value]) => `<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl></div></details>`;
}
function renderImportedOciMetadata(metadata) {
  if (!metadata) return '';
  const launch = metadata.launch_options || {};
  const rows = [
    ['Operating system', metadata.operating_system], ['OS version', metadata.operating_system_version],
    ['Launch mode', launch.launch_mode], ['Firmware', launch.firmware],
    ['Boot volume', launch.boot_volume_type], ['Network', launch.network_type],
    ['Local data volume', launch.local_data_volume_type], ['Remote data volume', launch.remote_data_volume_type],
    ['Image capabilities', metadata.capability_count],
  ];
  const facts = rows.filter(([,value]) => value != null && value !== '').map(([label,value]) => `<div><dt>${label}</dt><dd>${esc(value)}</dd></div>`);
  if (metadata.shapes?.length) {
    const omitted = (metadata.shape_count || metadata.shapes.length) - metadata.shapes.length;
    const names = metadata.shapes.map(esc).join(', ');
    facts.push(`<div><dt>Shape identifiers</dt><dd>${names}${omitted > 0 ? ` (+${omitted} more)` : ''}</dd></div>`);
  }
  const content = metadata.error ? `<p class="notice warning">${esc(metadata.error)}</p>` : `<dl class="detail-list">${facts.join('')}</dl>`;
  return `<details class="editor-disclosure" data-disclosure="source-oci-metadata"><summary>Imported OCI archive metadata <span class="disclosure-meta">image_metadata.json</span></summary><div class="details-content">${content}</div></details>`;
}
function renderStartup(inspection) {
  const sysv = inspection.sysv;
  const files = Object.keys(inspection.files || {}).filter(path => path.startsWith('/etc/cron.d/') || (!sysv && /^\/etc\/systemd\/system\/[^/]+\.service$/.test(path)));
  const serviceChanges = sysv ? '' : `<details class="editor-disclosure" id="service-changes" data-disclosure="startup-service-actions"><summary>Service changes <span class="disclosure-meta" data-service-change-count>None</span></summary><div class="details-content"><div id="service-rules"></div><datalist id="known-services">${(inspection.services || []).map(name => `<option value="${esc(name)}">`).join('')}</datalist><button type="button" class="button secondary small" data-action="add-service">${icon('plus')}Add service action</button>${helpHint('Enable, disable, mask or unmask services in the exported image. These actions do not change the source tree.','Service changes')}</div></details>`;
  const existing = files.length ? `<details class="editor-disclosure" data-disclosure="startup-existing"><summary>${sysv ? 'Existing cron files' : 'Existing units & cron files'} <span class="disclosure-meta">${files.length} files</span></summary><div class="details-content">${files.map(path => `<details class="startup-file" data-disclosure="${esc(path)}"><summary class="code-label">${esc(path)}</summary><div class="details-content">${fileEditor(path,'File contents','Only modified contents are applied to the new image.',9)}</div></details>`).join('')}</div></details>` : '';
  return `${sysv ? renderSysvStartup(sysv) : renderSystemdExplorer(inspection)}${serviceChanges}<details class="editor-disclosure" data-disclosure="startup-crontab"><summary>System crontab</summary><div class="details-content">${fileEditor('/etc/crontab','Scheduled jobs','System crontab lines must include a username after the schedule.')}</div></details>${existing}
    <details class="editor-disclosure" data-disclosure="startup-custom"><summary>${sysv ? 'Add a cron file' : 'Add a unit or cron file'} <span class="disclosure-meta">Optional</span></summary><div class="details-content">
    <label class="field">Guest file path<input id="custom-file-path" placeholder="${sysv ? '/etc/cron.d/my-job' : '/etc/systemd/system/my-app.service'}"><span class="field-help">${sysv ? 'Use a file under /etc/cron.d/.' : 'A .service file under /etc/systemd/system/ or a file under /etc/cron.d/. Add an enable action above to start a new service at boot.'}</span></label><label class="field">File contents<textarea id="custom-file-content" class="code-editor" rows="9" spellcheck="false" placeholder="${sysv ? '# minute hour day month weekday user command' : '[Unit]&#10;Description=My application'}"></textarea></label></div></details>`;
}
function renderSysvStartup(sysv) {
  const level = sysv.default_runlevel;
  const services = [...(sysv.services || [])].sort((a,b) => (a.start_order ?? Infinity) - (b.start_order ?? Infinity) || a.name.localeCompare(b.name));
  const order = service => !Number.isInteger(service.start_order) ? '—' : 'S' + String(service.start_order).padStart(2,'0');
  const table = `<div class="table-wrap"><table><thead><tr><th>Service script</th><th>Start order${level ? ' in runlevel ' + esc(level) : ''}</th></tr></thead><tbody>${services.map(service => `<tr><td><code>${esc(service.name)}</code></td><td>${order(service)}</td></tr>`).join('')}</tbody></table></div>`;
  return `<section aria-labelledby="sysv-title"><h3 id="sysv-title">SysV startup</h3><p>${level ? 'Default runlevel ' + esc(level) : 'Default runlevel unavailable'}</p><details class="editor-disclosure" data-disclosure="startup-sysv"><summary>Service scripts <span class="disclosure-meta">${services.length}</span></summary><div class="details-content">${services.length ? table : '<p>No service scripts found.</p>'}${sysv.truncated ? '<p class="notice warning">Inspection reached the service inventory limit.</p>' : ''}</div></details></section>`;
}
function bootModeLabel(boot) {
  if (!boot) return 'Not inspected';
  return {uefi:'UEFI',bios:'Legacy BIOS',dual:'UEFI + legacy BIOS',unknown:'Unknown'}[boot.mode] || 'Unknown';
}
function bootSummary(inspection, location) {
  const boot = inspection.boot;
  const image = state.images.find(item => item.id === state.selected);
  const refreshing = ['queued','running'].includes(image?.inspection_status);
  let refreshNotice = '';
  if (refreshing) {
    refreshNotice = '<div class="notice info boot-refresh-notice" role="status">Refresh in progress. Build and OCI preview are available after inspection.</div>';
  } else if (image?.inspection_status === 'failed') {
    refreshNotice = `<div class="notice warning boot-refresh-notice" role="alert">Inspection refresh failed: ${esc(image.inspection_error || 'See Activity for details.')} Previous findings were retained.</div>`;
  } else if (image?.inspected_at) {
    const completed = activityDate(image.inspected_at);
    if (completed.iso) refreshNotice = `<p class="boot-description" role="status">Last inspected <time datetime="${completed.iso}">${esc(completed.full)}</time></p>`;
  }
  const mode = boot?.mode || 'missing';
  const message = !boot ? 'Refresh inspection to detect boot support.' : mode === 'dual' ? 'Choose a firmware mode when configuring the destination.' : mode === 'unknown' ? 'Review the detection evidence before choosing cloud firmware.' : '';
  const rows = (boot?.efi_loaders || []).map(loader => `<tr><td><code>${esc(loader.device)}</code></td><td><code>${esc(loader.path)}</code></td><td>${esc(loader.architecture || 'Unknown')}</td><td>${loader.fallback ? 'Yes' : 'No'}</td></tr>`).join('');
  const evidence = boot?.evidence || [];
  return `<div class="boot-card ${mode === 'unknown' || mode === 'missing' ? 'boot-uncertain' : ''}" data-boot-summary="${esc(location)}"><div class="boot-card-heading"><div class="boot-card-title"><span class="boot-icon">${icon('settings')}</span><div><span class="eyebrow">DETECTED BOOT SUPPORT</span><h3>${esc(bootModeLabel(boot))}</h3></div></div><button type="button" class="button secondary small" data-action="refresh-inspection" aria-label="Refresh inspection" title="Refresh source inspection"${refreshing ? ' disabled' : ''}>${icon('refresh')}${refreshing ? 'Refreshing…' : 'Refresh'}</button></div>${refreshNotice}${message ? `<p class="boot-description">${esc(message)}</p>` : ''}${boot ? `<p class="boot-scope">Detected offline · boot not verified. ${helpHint("Detection checks installed boot files and disk structures. It does not identify the last VM firmware or prove the image boots.","About boot detection")}</p><details class="boot-evidence"><summary>Detection evidence</summary><div class="details-content"><dl class="detail-list"><div><dt>Partition table</dt><dd>${esc(boot.partition_table || 'Unknown')}</dd></div><div><dt>Supported firmware</dt><dd>${esc((boot.supported_firmware || []).join(', ') || 'Not established')}</dd></div><div><dt>Recommended firmware</dt><dd>${esc(boot.recommended_firmware || (mode === 'dual' ? 'Choose a firmware mode' : 'Not established'))}</dd></div></dl>${evidence.length ? `<ul>${evidence.map(item => `<li>${esc(item)}</li>`).join('')}</ul>` : '<p class="field-help">No detailed boot evidence was recorded.</p>'}${boot.bios_evidence?.length ? `<h4>Legacy BIOS evidence</h4><ul>${boot.bios_evidence.map(item => `<li>${esc(item)}</li>`).join('')}</ul>` : ''}${rows ? `<h4>EFI boot loaders</h4><div class="table-wrap"><table><thead><tr><th>Device</th><th>Loader</th><th>Architecture</th><th>Fallback path</th></tr></thead><tbody>${rows}</tbody></table></div>` : ''}${(boot.warnings || []).map(warning => `<div class="notice warning">${esc(warning)}</div>`).join('')}</div></details>` : ''}</div>`;
}
function captureEditorDraft() {
  const form = $('#recipe-form'); if (!form || !state.images.some(image => image.id === form.dataset.imageId)) return;
  captureSystemdExplorerState(form.dataset.imageId);
  const fields = [];
  for (const node of $$('input,select,textarea',form)) {
    if (node.type === 'file' || node.closest('.ssh-user-row')) continue;
    let key;
    if (node.dataset.ociDefault) key = ['oci-default',node.dataset.ociDefault];
    else if (node.dataset.ociAllowed) key = ['oci-allowed',node.dataset.ociAllowed,node.value];
    else if (node.dataset.file) { if (node.value === node.defaultValue) continue; key = ['file',node.dataset.file]; }
    else if (node.dataset.partition) key = ['partition',node.dataset.partition];
    else if (node.dataset.rebuildDevice) key = ['rebuild',node.dataset.rebuildDevice];
    else if (node.id) key = ['id',node.id];
    else continue;
    if (!state.ociFirmwareEdited && ['oci-default','oci-allowed'].includes(key[0]) && key[1] === 'Compute.Firmware') continue;
    fields.push({key,value:node.value,checked:node.checked});
  }
  const disclosures = Object.fromEntries($$('details[data-disclosure]',form).map(node => [node.dataset.disclosure,node.open]));
  state.editorDrafts[form.dataset.imageId] = {fields,disclosures,sshUsers:captureSshAccessDraft(),tab:wizardCurrentStep(form.dataset.imageId),catalog:state.ociCatalog,loadedSchema:state.ociLoadedSchema,firmwareEdited:state.ociFirmwareEdited,migrationAutoFirmware:state.migrationAutoFirmware,services:$('#service-rules')?.innerHTML || '',serviceValues:$$('.rule-row').map(row => ({name:$('.service-name',row).value,action:$('.service-action',row).value})),shapes:$('#oci-shapes').innerHTML,shapeValues:$$('[data-shape-field]').map(input => input.value || input.dataset.requestedShape || '')};
}
function restoreEditorDraft(draft) {
  if (!draft) return;
  restoreSshAccessDraft(draft.sshUsers);
  const serviceRules = $('#service-rules');
  if (serviceRules) serviceRules.innerHTML = draft.services;
  $$('.rule-row').forEach((row,index) => { $('.service-name',row).value = draft.serviceValues[index].name; $('.service-action',row).value = draft.serviceValues[index].action; });
  $('#oci-shapes').innerHTML = draft.shapes;
  $$('[data-shape-field]').forEach((input,index) => {
    if (input.dataset.shapeField === 'shape') input.dataset.requestedShape = draft.shapeValues[index] || '';
    input.value = draft.shapeValues[index];
  });
  const fields = $$('input,select,textarea',$('#recipe-form'));
  for (const item of draft.fields) {
    const [kind,key,value] = item.key;
    const node = fields.find(element => kind === 'id' ? element.id === key : kind === 'file' ? element.dataset.file === key : kind === 'partition' ? element.dataset.partition === key : kind === 'rebuild' ? element.dataset.rebuildDevice === key : kind === 'oci-default' ? element.dataset.ociDefault === key : element.dataset.ociAllowed === key && element.value === value);
    if (!node || node.type === 'file') continue;
    if (node.type === 'checkbox' || node.type === 'radio') node.checked = item.checked;
    else if (node.id === 'destination-profile' || node.id === 'destination-shape') continue;
    else if (node.tagName !== 'SELECT' || [...node.options].some(option => option.value === item.value)) node.value = item.value;
  }
  const legacyMountPolicy=draft.fields.find(item=>item.key[0]==='id'&&item.key[1]==='mount-policy-auto');
  if(legacyMountPolicy&&!draft.fields.some(item=>item.key[0]==='id'&&item.key[1]==='mount-policy'))$('#mount-policy').value=legacyMountPolicy.checked?'auto':'preserve';
  const savedField = id => draft.fields.find(item=>item.key[0]==='id'&&item.key[1]===id)?.value;
  restoreDestinationProfile(savedField('destination-shape'), savedField('destination-variant') || savedField('destination-profile'));
  $('#platform-strategy').value='auto';
  if(!$('input[name="target"]:checked'))$('#target-oci').checked=true;
  if(!draft.fields.some(item=>item.key[0]==='id'&&item.key[1]==='oci-shape-mode'))$('#oci-shape-mode').value='manual';
  $('#oci-schema-status').textContent = state.ociLoadedSchema ? 'Current OCI schema loaded' : 'Bundled catalog';
  $$('details[data-disclosure]').forEach(node => { if (node.dataset.disclosure in (draft.disclosures || {})) node.open = draft.disclosures[node.dataset.disclosure]; });
  setTab(draft.tab);
}
function detectedOciFirmware() {
  const boot = state.images.find(image => image.id === state.selected)?.inspection?.boot;
  if (!boot || !['uefi','bios'].includes(boot.mode) || boot.supported_firmware?.length !== 1 || boot.supported_firmware[0] !== boot.recommended_firmware) return null;
  return boot.recommended_firmware;
}
function ociFirmwareHint() {
  const boot = state.images.find(image => image.id === state.selected)?.inspection?.boot;
  if (!boot) return '<p class="oci-firmware-hint">Refresh inspection in the Inspect step to detect firmware support.</p>';
  if (boot.mode === 'dual') return `<p class="oci-firmware-hint">Both boot modes are available.</p><label class="check-field"><input type="checkbox" id="oci-firmware-confirm"${state.ociFirmwareEdited ? ' checked' : ''}><span>Use these firmware choices for this dual-mode image</span></label>`;
  if (boot.mode === 'unknown') return '<p class="oci-firmware-hint">Firmware support is unknown. Review the catalog default against the inspection evidence.</p>';
  return `<p class="oci-firmware-hint">Detected source support: ${esc(bootModeLabel(boot))}. ${helpHint('When the catalog allows it, the initial choice follows the detected firmware. You can change the preferred and allowed modes.', 'Firmware defaults')}</p>`;
}
async function refreshInspection() {
  if (state.inspectionRefreshing || ['queued','running'].includes(state.images.find(image => image.id === state.selected)?.inspection_status)) return;
  const imageId = state.selected;
  state.inspectionRefreshing = imageId;
  $$('[data-action="refresh-inspection"]').forEach(button => button.disabled = true);
  captureEditorDraft();
  try {
    const result = await api(`/images/${encodeURIComponent(imageId)}/inspect`,{method:'POST'});
    toast('Refreshing source inspection. Your customization draft is preserved.');
    await refresh({supersede:true});
    return result;
  } catch (error) { notice('#global-error',errorText(error)); }
  finally { state.inspectionRefreshing = null; const pending = ['queued','running'].includes(state.images.find(image => image.id === state.selected)?.inspection_status); $$('[data-action="refresh-inspection"]').forEach(button => button.disabled = pending); }
}

function renderImages(force = false) {
  if (!state.images.length) {
    state.selected = null;
    if (force || state.renderedImage !== 'empty') {
      state.renderedImage = 'empty';
      renderEmpty();
    }
    return;
  }
  if (!state.images.some(image => image.id === state.selected)) state.selected = state.images[0].id;
  const image = state.images.find(item => item.id === state.selected);
  const revision = image.inspected_at || image.updated_at;
  const signature = JSON.stringify([image.id,image.status,revision,image.inspection_status,image.inspection_error,
    image.status === 'ready' ? null : libraryName('image', image),Boolean(image.inspection),image.inspection?.boot]);
  if (!force && signature === state.renderedImage) {
    const selector = $('#image-select');
    if (selector && (selector.options.length !== state.images.length || state.images.some((record, index) => {
      const option = selector.options[index];
      return option.value !== record.id || option.textContent !== `${libraryName('image', record)} · ${record.status}`;
    }))) {
      selector.replaceChildren(...state.images.map(record =>
        new Option(`${libraryName('image', record)} · ${record.status}`, record.id, false, record.id === state.selected)));
    }
    const title = $('.image-banner h2');
    const name = libraryName('image', image);
    if (title && title.textContent !== name) title.textContent = name;
    for (const button of $$('#panel-source [data-library-action]')) {
      button.setAttribute('aria-label', `${button.textContent} import ${name}`);
    }
    return;
  }
  captureEditorDraft();
  state.renderedImage = signature;
  // The mounted form owns its outstanding destination request.
  delete studioSession().destinationPending;
  const draft = state.editorDrafts[image.id];
  state.ociCatalog = draft?.catalog || state.ociBaseCatalog; state.ociLoadedSchema = draft?.loadedSchema || null; state.ociFirmwareEdited = draft?.firmwareEdited || false; state.migrationAutoFirmware = draft?.migrationAutoFirmware || null;
  const inspection = image.inspection || {}, os = inspection.os || {}, partitions = inspection.partitions || [];

  const banner = `<div class="image-banner"><span class="image-banner-icon">${icon('image')}</span><div><h2>${esc(libraryName('image', image))}</h2><p>${esc(os.name || os.distro || 'Linux disk image')}${os.arch ? ` · ${esc(architectureName(os.arch))}` : ''} · ${esc((inspection.format || 'inspecting').toUpperCase())}</p></div>${badge(image.status)}</div>`;
  if (image.status !== 'ready') { renderWizardEmpty(image); return; }
  $('#image-workspace').innerHTML = banner + `<div id="architecture-worker-notice" class="notice warning compact-notice" hidden></div><form id="recipe-form" data-image-id="${esc(image.id)}" novalidate><div class="editor-tabs" role="tablist" aria-label="Image customization">${[['overview','Overview'],['storage','Storage'],['startup','Startup & cron'],['access','Access'],['mounts','Mounts'],['boot','Boot & kernel'],['oci','OCI compatibility'],['export','Export']].map(([key,label],i) => `<button type="button" role="tab" aria-selected="${!i}" aria-controls="panel-${key}" id="tab-${key}" tabindex="${i ? -1 : 0}" class="editor-tab${i ? '' : ' selected'}" data-tab="${key}">${label}</button>`).join('')}</div><div class="editor-body">
  <section class="editor-panel" role="tabpanel" aria-labelledby="tab-overview" id="panel-overview">${renderGuestDetails(inspection)}${renderImportedOciMetadata(inspection.oci_archive_metadata)}${bootSummary(inspection,'overview')}<div class="metric-grid"><div class="metric"><span class="metric-label">Disk capacity ${helpHint('Virtual disk capacity seen by the guest, independent of the compressed file length.','Disk capacity')}</span><strong class="metric-value">${bytes(inspection.virtual_size)}</strong></div><div class="metric"><span class="metric-label">File size ${helpHint('Source file length: the amount transferred when downloading the imported file.','Source file size')}</span><strong class="metric-value">${bytes(inspection.actual_size)}</strong></div></div><details class="editor-disclosure" data-disclosure="source-layout"><summary>Disk layout <span class="disclosure-meta">${partitions.length} devices</span></summary><div class="details-content">${partitionTable(partitions)}</div></details>${(inspection.warnings || []).filter(warning => warning.trim() !== 'Bootability and cloud-agent compatibility require a test launch after export.').map(warning => `<div class="notice warning compact-notice">${esc(warning)}</div>`).join('')}</section>
  <section class="editor-panel" role="tabpanel" aria-labelledby="tab-storage" id="panel-storage" hidden><label class="field">Target disk capacity (GiB)<input id="disk-size" type="number" min="0.001" step="any" placeholder="Current: ${(Number(inspection.virtual_size || 0)/1073741824).toFixed(2)} GiB"></label></section>
  <section class="editor-panel" role="tabpanel" aria-labelledby="tab-startup" id="panel-startup" hidden>${renderStartup(inspection)}</section>
  <section class="editor-panel" role="tabpanel" aria-labelledby="tab-access" id="panel-access" hidden>${renderSshAccess(inspection)}</section>
  <section class="editor-panel" role="tabpanel" aria-labelledby="tab-mounts" id="panel-mounts" hidden>${renderMountPolicy()}<details class="editor-disclosure" data-disclosure="mount-fstab"><summary>Edit fstab <span class="disclosure-meta">Advanced</span></summary><div class="details-content"><p class="field-help">Invalid root, boot or EFI entries can prevent boot.</p>${fileEditor('/etc/fstab','Filesystem table','Manual edits are applied before the mount policy.',13)}</div></details><details class="editor-disclosure" data-disclosure="mount-identifiers"><summary>Filesystem identifiers <span class="disclosure-meta">Labels &amp; UUIDs</span></summary><div class="details-content">${renderMountIdentifiers(partitions)}</div></details></section>
  <section class="editor-panel" role="tabpanel" aria-labelledby="tab-boot" id="panel-boot" hidden>${bootSummary(inspection,'boot')}<div class="form-grid"><label class="field">Default kernel<select id="kernel-default"><option value="">Keep current default</option>${(inspection.kernels || []).map(kernel => `<option value="${esc(kernel)}">${esc(kernel)}</option>`).join('')}</select><span class="field-help">Selecting a default requires grubby in the guest.</span></label><label class="field">Kernel arguments<input id="kernel-args" placeholder="Unchanged"><span class="field-help">Sets GRUB_CMDLINE_LINUX and updates installed kernels with grubby. Existing unrelated entry arguments are retained; leave blank for no change.</span></label></div><details class="editor-disclosure" data-disclosure="boot-grub"><summary>GRUB configuration <span class="disclosure-meta">Bootloader defaults</span></summary><div class="details-content">${fileEditor('/etc/default/grub','GRUB defaults','Enable regeneration below to apply changes.',8)}<label class="check-field"><input type="checkbox" id="regenerate-grub"><span>Regenerate GRUB configuration<small>Apply /etc/default/grub changes using the guest’s supported GRUB tooling.</small></span></label></div></details><details class="editor-disclosure" data-disclosure="boot-packages"><summary>Packages <span class="disclosure-meta">Optional</span></summary><div class="details-content"><div class="form-grid"><label class="field">Install packages<input id="packages-install" placeholder="kernel cloud-init"><span class="field-help">Space- or comma-separated guest package names.</span></label><label class="field">Remove packages<input id="packages-remove" placeholder="unused-kernel-package"><span class="field-help" data-visible-help="true">Keep a bootable kernel and its storage drivers.</span></label></div></div></details><details class="editor-disclosure" data-disclosure="boot-modules"><summary>Kernel modules <span class="disclosure-meta">Drivers and options</span></summary><div class="details-content"><div class="form-grid">${fileEditor('/etc/modules-load.d/cloud-image-forge.conf','Modules to load','One module name per line.',6)}${fileEditor('/etc/modprobe.d/cloud-image-forge.conf','Module options and blacklists','Use modprobe.d options or blacklist directives.',6)}</div></div></details></section>
${renderOciPanel()}
  <section class="editor-panel" role="tabpanel" aria-labelledby="tab-export" id="panel-export" hidden><h3 class="subheading"><span id="export-target-label">Export target</span> <span id="export-format-help"></span></h3><div class="export-options" role="radiogroup" aria-labelledby="export-target-label">${Object.entries(profiles).filter(([key])=>!['aws','azure','gcp'].includes(key)).map(([key,p],i) => `<div class="export-option"><input type="radio" name="target" id="target-${key}" value="${key}"${i ? '' : ' checked'}><label for="target-${key}">${esc(p.label)}<small>${{oci:'QCOW2 or OCI archive',aws:'RAW disk',azure:'Fixed VHD',gcp:'tar.gz',generic:'Choose format'}[key]}</small></label></div>`).join('')}</div><label class="field" id="oci-format-wrap">Output format<select id="oci-output-format"><option value="qcow2">QCOW2 (.qcow2)</option><option value="oci">OCI archive (.oci)</option></select></label><label class="field" id="generic-format-wrap" hidden>Output format<select id="output-format"><option value="qcow2">QCOW2</option><option value="raw">RAW</option><option value="vhd">Fixed VHD</option></select></label><details class="editor-disclosure" data-disclosure="export-options"><summary>Output options <span class="disclosure-meta">Space and compression</span></summary><div class="details-content"><label class="check-field"><input type="checkbox" id="sparsify" checked><span>Reclaim unused filesystem space<small>Run offline sparsification on the working image before export.</small></span></label><label class="check-field"><input type="checkbox" id="compress" checked><span>Compress QCOW2 output with zlib<small>Reduces the file footprint without shrinking the virtual disk.</small></span></label></div></details></section>
  </div><div class="build-bar"><div><strong id="build-summary">OCI export · Original source preserved</strong><p>Only your chosen changes are applied. Follow progress in Activity.</p></div><button type="submit" id="build-button" class="button primary">${icon('stack')}Build image${icon('arrow')}</button></div><div id="build-error" class="notice error compact-notice" role="alert" hidden></div></form>`;
  $('#recipe-form').addEventListener('submit', buildImage);
  renderOciCapabilities();
  prepareStudioEditor();
  restoreEditorDraft(draft);
  updateArchitectureHints();
  updateExport();
  const refreshing = ['queued','running'].includes(image.inspection_status);
  $('#build-button').disabled = refreshing;
  $('#oci-plan-button').disabled = refreshing;
  $('#migration-plan-button').disabled = refreshing;
  wizardReady();
  syncStudioEditor();
  mountSystemdExplorer();
  if(!refreshing&&$('#destination-profile').value!=='custom'&&!studioSession().destinationPending&&destinationConfigurationIssue()) {
    applyDestinationNicDefault();
    scheduleDestinationResolution({syncOci:studioSession().destination?.profile?.id !== selectedDestinationProfileId()});
  }
}
function setTab(tab) { wizardShowStep(tab,{focus:false}); }
function selectedOutputFormat() {
  const target = $('input[name="target"]:checked')?.value || 'oci';
  return target === 'oci' ? $('#oci-output-format')?.value || 'qcow2' : target === 'generic' ? $('#output-format').value : profiles[target].format;
}
function updateExport() {
  const target = $('input[name="target"]:checked')?.value || 'oci', profile = profiles[target], format = selectedOutputFormat(), archive = format === 'oci';
  const description = archive ? 'Plain TAR containing output.QCOW2 and image_metadata.json at the archive root. OCI settings supply the import metadata. Compression applies to the QCOW2 disk.' : profile.description;
  $('#export-format-help').innerHTML = helpHint(description, `About ${profile.label} output`);
  $('#oci-format-wrap').hidden = target !== 'oci';
  $('#generic-format-wrap').hidden = target !== 'generic';
  $('#compress').disabled = !['qcow2','oci'].includes(format);
  const ociEnabled = $('#oci-enabled');
  if (ociEnabled) {
    if (archive && !ociEnabled.checked) { ociEnabled.checked = true; markOciChanged(); }
    ociEnabled.disabled = archive;
    $('#oci-archive-required').hidden = !archive;
    updateOciVisibility();
  }
  if ($('#oci-target-notice')) $('#oci-target-notice').hidden = target === 'oci';
  if ($('.wizard-stepper')) wizardUpdate();
}
function addService() { const row = document.createElement('div'); row.className = 'rule-row'; row.innerHTML = `<input class="service-name" list="known-services" placeholder="sshd.service" aria-label="Systemd service name"><select class="service-action" aria-label="Service action"><option value="enable">Enable</option><option value="disable">Disable</option><option value="mask">Mask</option><option value="unmask">Unmask</option></select><button type="button" class="icon-button" data-action="remove-service" aria-label="Remove service action">${icon('close')}</button>`; $('#service-rules').append(row); $('#service-changes').open=true; updateDisclosureSummaries(); revealEditorField($('.service-name',row)); }
function getRecipe() {
  const source = state.images.find(image => image.id === state.selected);
  const storage_resize = getStorageResizeConfig(), platform_migration = getPlatformMigrationConfig();
  const originalFiles = source.inspection?.files || {};
  const files = $$('[data-file]').filter(el => el.value !== (originalFiles[el.dataset.file] || '')).map(el => ({path:el.dataset.file,content:el.value}));
  const customPath = $('#custom-file-path').value.trim(), customContent = $('#custom-file-content').value;
  if (customPath || customContent) { if (!customPath || !customContent) throw new Error('Enter both a guest file path and content for the custom startup file.'); const existing = files.findIndex(file => file.path === customPath); if (existing >= 0) throw new Error('This path is already edited above. Use a different path for the new startup file.'); if (customContent !== (originalFiles[customPath] || '')) files.push({path:customPath,content:customContent}); }
  const services = $$('.rule-row').map(row => ({name:$('.service-name',row).value.trim(),action:$('.service-action',row).value})).filter(service => service.name);
  const target = $('input[name="target"]:checked').value, output_format = selectedOutputFormat();
  if (output_format === 'oci' && !$('#oci-enabled')?.checked) throw editorError('OCI archive output requires OCI settings.','#oci-enabled');
  const splitPackages = selector => $(selector).value.trim().split(/[\s,]+/).filter(Boolean);
  const packages_install = splitPackages('#packages-install');
  if (files.some(file => file.path === '/etc/default/grub') && !$('#regenerate-grub').checked) throw new Error('Enable GRUB regeneration in Boot & kernel to apply your GRUB defaults changes.');
  const boot_migration = getBootMigrationConfig();
  const ssh_access = getSshAccessConfig();
  return {mount_policy:getMountPolicy(),...(ssh_access ? {ssh_access} : {}),...(storage_resize ? {storage_resize} : {}),...(platform_migration ? {platform_migration} : {}),...(boot_migration ? {boot_migration} : {}),...(target === 'oci' && $('#oci-enabled')?.checked ? {oci:getOciConfig()} : {}),target,output_format,disk_size_gib:getDiskSizeGiB(),partition_changes:[],expand_partition:null,expand_lv:null,files,services,packages_install,packages_remove:splitPackages('#packages-remove'),kernel_default:$('#kernel-default').value || null,kernel_args:$('#kernel-args').value.trim() || null,regenerate_grub:$('#regenerate-grub').checked,sparsify:$('#sparsify').checked,compress:!$('#compress').disabled && $('#compress').checked,allow_network:requiredDownloadsEnabled()};
}
async function buildImage(event) {
  event.preventDefault();
  if (state.buildSubmitting) return;
  if (wizardBuildPending()) { wizardShowStep('result',{focus:true}); return; }
  const imageId = state.selected;
  state.buildSubmitting = true;
  notice('#build-error','');
  try {
    if (!await wizardBeforeBuild()) return;
    if (state.selected !== imageId) throw new Error('The selected source changed. Review this image before building.');
    wizardSetBusy(true);
    const recipe = getRecipe(), revision = state.editorRevision, recipeSignature = JSON.stringify(recipe);
    const unchanged = () => { if (state.selected !== imageId || state.editorRevision !== revision || JSON.stringify(getRecipe()) !== recipeSignature) throw new Error('The source or customization changed. Review the current choices before building.'); };
    if (recipe.storage_resize) { await previewStorage(recipe.storage_resize,true,recipe.disk_size_gib,recipe.mount_policy); unchanged(); }
    if (recipe.boot_migration) { await previewBootMigration(recipe.boot_migration,true,recipe.allow_network); unchanged(); }
    if (recipe.platform_migration) { await previewPlatform(recipe.platform_migration,true,recipe); unchanged(); }
    if (recipe.oci) { await previewOci(recipe.oci,true,recipe.boot_migration || null,recipe.allow_network,recipe.platform_migration || null,recipe.mount_policy); unchanged(); }
    unchanged();
    const job = await api(`/images/${encodeURIComponent(imageId)}/build`,{method:'POST',body:JSON.stringify(recipe)});
    wizardBuildQueued(imageId,job.job_id);
    toast('Image build queued. Follow its progress in the final step.');
    await refresh({supersede:true});
  } catch(error) { notice('#build-error',errorText(error)); }
  finally { state.buildSubmitting = false; wizardSetBusy(false); }
}
function renderArtifacts() { renderExports(); }
function renderJobs() { renderActivity(); }
function openJob(id) { return openActivityJob(id); }
function updateWorkspaceInventory(images, jobs, artifacts) {
  const ids = new Set(images.map(image => image.id));
  for (const image of state.images) {
    if (ids.has(image.id)) continue;
    delete state.editorDrafts[image.id];
    delete wizardState.sessions[image.id];
    delete studioState.plans[image.id];
    delete systemdExplorer.sessions[image.id];
  }
  if (state.selected && !ids.has(state.selected)) {
    state.editorRevision++;
    state.selected = images[0]?.id || null;
    wizardSession().step = 'source';
    if (state.editorDrafts[state.selected]) state.editorDrafts[state.selected].tab = 'source';
  }
  state.images = images;
  state.jobs = jobs;
  state.artifacts = artifacts;
  if (state.s3WizardImage && !ids.has(state.s3WizardImage)) state.s3WizardImage = null;
  if ($('#s3-dialog').open && !syncS3Artifact() && !$('#s3-form button[type="submit"]').disabled) {
    $('#s3-dialog').close();
    toast('This export was deleted from the workspace.');
  }
  $('#image-count').textContent = images.length;
  $('#artifact-count').textContent = artifacts.length;
  $('#job-count').textContent = jobs.filter(job => ['running','queued'].includes(job.status)).length || jobs.length;
  renderImages();
  renderArtifacts();
  renderJobs();
  wizardUpdate();
}
async function refresh({afterAuthentication=false, supersede=false}={}) {
  if(state.authLoading&&!afterAuthentication)return;
  const authGeneration=state.authGeneration;
  if (!supersede && state.polling && state.pollingGeneration===authGeneration) return;
  const requestId=state.refreshRequest=(state.refreshRequest||0)+1;
  const current=()=>authGeneration===state.authGeneration&&requestId===state.refreshRequest;
  state.polling = true;
  state.pollingGeneration=authGeneration;
  try { const [images,jobs,artifacts] = await Promise.all([api('/images'),api('/jobs'),api('/artifacts')]); if(!current())return;updateWorkspaceInventory(images, jobs, artifacts); notice('#global-error',''); if(!state.authLoading)state.authPending = false; }
  catch(error) { if(current())notice('#global-error',errorText(error)); }
  finally { if(requestId===state.refreshRequest)state.polling = false; }
}
function showImport() {
  notice('#import-error','');
  const formats = $('#import-format-help');
  if (!formats.hasChildNodes()) formats.innerHTML = helpHint('Use a standalone Linux disk image. VMDK must be a self-contained sparse disk. OCI archives must contain output.QCOW2 and image_metadata.json at the root. Allow server disk space for the source, working copy, and export.', 'Supported image formats');
  compactStudioHelp($('#import-dialog'));
  $('#import-dialog').showModal();
}
function setImportMode(mode) {
  state.importMode = mode;
  const remote = mode === 'url';
  $$('[data-import-mode]').forEach(button => {
    const selected = button.dataset.importMode === mode;
    button.classList.toggle('selected', selected);
    button.setAttribute('aria-pressed', String(selected));
  });
  $('#import-local').hidden = remote;
  $('#import-remote').hidden = !remote;
  $('#import-url').required = remote;
  $$('#import-remote input').forEach(input => input.disabled = !remote);
  notice('#import-error','');
}
function selectFile(file) { state.selectedFile = file || null; $('#file-label').textContent = file ? `${file.name} · ${bytes(file.size)}` : 'Choose a file or drop it here'; }
function uploadFile(file) {
  return new Promise((resolve,reject) => {
    const xhr = new XMLHttpRequest(); state.uploadXhr = xhr; xhr.open('POST','/api/images/upload'); xhr.responseType = 'json'; xhr.withCredentials = true;
    xhr.upload.addEventListener('progress',event => { if (event.lengthComputable) { const progress = Math.round(event.loaded / event.total * 100); $('#upload-progress').value = progress; $('#upload-percent').textContent = `${progress}%`; } });
    xhr.addEventListener('load',() => { if(xhr.status >= 200 && xhr.status < 300) resolve(xhr.response); else { if(xhr.status === 401 && !$('#auth-dialog').open) $('#auth-dialog').showModal(); const detail = xhr.response?.detail; reject(new Error(typeof detail === 'string' ? detail : `Upload failed (${xhr.status}).`)); } });
    xhr.addEventListener('abort',() => reject(new Error('Upload cancelled.')));
    xhr.addEventListener('error',() => reject(new Error('The upload connection was interrupted. Check your connection and try again.')));
    const data = new FormData(); data.append('file',file); xhr.send(data);
  });
}
$('#import-form').addEventListener('submit',async event => {
  event.preventDefault(); if(state.busy) return; state.uploadCancelled = false; notice('#import-error','');
  try { state.busy = true; $('#import-submit').disabled = true; let result;
    if (state.importMode === 'file') { if(!state.selectedFile) throw new Error('Choose a local disk image to import.'); const limit = Number(state.health?.limits?.max_upload_gib); if(limit && state.selectedFile.size > limit * 1073741824) throw new Error(`This file exceeds the ${limit} GiB upload limit.`); $('#upload-progress-wrap').hidden = false; $('#upload-progress').value = 0; $('#upload-percent').textContent = '0%'; result = await uploadFile(state.selectedFile); }
    else { const url = $('#import-url').value.trim(); if(!url) throw new Error('Enter an S3 URI or HTTPS URL.'); result = await api('/images/import',{method:'POST',body:JSON.stringify({url,endpoint_url:$('#import-endpoint').value.trim() || null,region:$('#import-region').value.trim() || null})}); }
    captureEditorDraft(); state.selected = result.image_id; state.editorRevision++; state.renderedImage = null; wizardImported(result.image_id,result.job_id); $('#import-dialog').close(); toast('Source imported. The engine will inspect the disk now.'); await refresh({supersede:true}); setView('images');
  } catch(error) { if(!state.uploadCancelled) notice('#import-error',errorText(error)); }
  finally { state.uploadXhr = null; state.busy = false; $('#import-submit').disabled = false; $('#upload-progress-wrap').hidden = true; }
});
$('#auth-form').addEventListener('submit',async event => { event.preventDefault(); notice('#auth-error',''); const button = $('button[type="submit"]',event.target); button.disabled = true; state.authLoading = true; try { await api('/session',{method:'POST',body:JSON.stringify({token:$('#auth-token').value})}); state.authGeneration++; $('#auth-token').value = ''; $('#auth-dialog').close(); state.authPending = false; toast('Connected to your workspace.'); updateHealth(await api('/health')); await Promise.all([loadOciCatalog().catch(error=>{if(currentOciCatalogOwner(error.catalogOwner))state.ociCatalogError=errorText(error);}),loadDestinationCatalog()]); await refresh({afterAuthentication:true}); } catch(error) { notice('#auth-error',errorText(error)); } finally { state.authLoading = false; button.disabled = false; } });
function syncS3Artifact() {
  const artifact = state.artifacts.find(item => item.id === state.s3Artifact);
  if (!artifact) return false;
  const name = libraryName('artifact', artifact);
  $('#s3-artifact-name').textContent = name;
  $('#s3-url').placeholder = `s3://my-bucket/images/${name}`;
  return true;
}
$('#s3-form').addEventListener('submit',async event => {
  event.preventDefault(); notice('#s3-error','');
  const button = $('button[type="submit"]',event.target), artifactId = state.s3Artifact, wizardImage = state.s3WizardImage;
  button.disabled = true;
  try {
    const result = await api(`/artifacts/${encodeURIComponent(artifactId)}/upload`,{method:'POST',body:JSON.stringify({url:$('#s3-url').value.trim(),endpoint_url:$('#s3-endpoint').value.trim() || null,region:$('#s3-region').value.trim() || null})});
    $('#s3-dialog').close(); toast('S3 upload queued.');
    await refresh({supersede:true});
    if (wizardImage && state.images.some(image => image.id === wizardImage)) wizardUploadQueued(wizardImage,result.job_id);
    else { setView('jobs'); openJob(result.job_id); }
  } catch(error) { notice('#s3-error',errorText(error)); }
  finally { button.disabled = false; }
});
$('#import-dialog').addEventListener('cancel',() => { if(state.uploadXhr) { state.uploadCancelled = true; state.uploadXhr.abort(); } });
$('#image-file').addEventListener('change',event => selectFile(event.target.files[0]));
const dropZone = $('#drop-zone');
['dragenter','dragover'].forEach(type => dropZone.addEventListener(type,event => { event.preventDefault(); dropZone.classList.add('dragging'); }));
['dragleave','drop'].forEach(type => dropZone.addEventListener(type,event => { event.preventDefault(); dropZone.classList.remove('dragging'); }));
dropZone.addEventListener('drop',event => { if(event.dataTransfer.files.length) selectFile(event.dataTransfer.files[0]); });
$('#connection-button').addEventListener('click',() => { notice('#auth-error',''); $('#auth-dialog').showModal(); });
document.addEventListener('click',event => {
  const button = event.target.closest('button,a'); if(!button) return;
  if(button.dataset.view) {
    if (button.matches('a') && (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey)) return;
    event.preventDefault(); setView(button.dataset.view);
  }
  if(button.dataset.close) { if(button.dataset.close === 'import-dialog' && state.uploadXhr) { state.uploadCancelled = true; state.uploadXhr.abort(); } $(`#${button.dataset.close}`).close(); }
  if(button.dataset.importMode) setImportMode(button.dataset.importMode);
  if(button.dataset.tab) wizardGo(button.dataset.tab);
  if (['add-service','remove-service','oci-add-shape','oci-remove-shape','oci-use-target'].includes(button.dataset.action)) state.editorRevision++;
  if (button.dataset.s3) {
    state.s3WizardImage = button.closest('#panel-result') ? state.selected : null;
    if (state.s3Artifact !== button.dataset.s3) $('#s3-url').value = '';
    state.s3Artifact = button.dataset.s3;
    if (!syncS3Artifact()) return;
    notice('#s3-error','');
    compactStudioHelp($('#s3-dialog'));
    $('#s3-dialog').showModal();
  }
  if(button.dataset.action === 'open-import') showImport();
  if(button.dataset.action === 'refresh') refresh();
  if(button.dataset.action === 'refresh-inspection') refreshInspection();
  if(button.dataset.action === 'add-service') addService();
  if(button.dataset.action === 'remove-service') { button.closest('.rule-row').remove(); updateDisclosureSummaries(); }
  if(button.dataset.action === 'migration-preview') previewBootMigration();
  if(button.dataset.action === 'oci-preview') previewOci();
  if(button.dataset.action === 'oci-add-shape') { const select=appendOciShape();markOciChanged();select.focus(); }
  if(button.dataset.action === 'oci-retry-shapes') { delete $('#oci-shapes').shapeRequest; updateOciShapeChoices(); }
  if(button.dataset.action === 'oci-remove-shape') { button.closest('.oci-shape-row').remove(); syncOciPvVersion(); markOciChanged(); }
  if(button.dataset.action === 'oci-load-schema') changeOciSchema();
  if(button.dataset.action === 'oci-load-metadata') $('#oci-metadata-file').click();
  if(button.dataset.action === 'oci-clear-metadata') { state.editorRevision++; $('#oci-image-caps-version').value = ''; notice('#oci-metadata-error',''); markOciChanged(); }
  if(button.dataset.action === 'oci-reset-schema' || button.dataset.action === 'oci-refresh-catalog') changeOciSchema(true);
  if(button.dataset.action === 'oci-use-target') { $('#target-oci').checked = true; updateExport(); }
});
document.addEventListener('change',event => { if(event.target.id === 'image-select' && event.target.value !== state.selected) { state.selected = event.target.value; state.editorRevision++; renderImages(true); } if(event.target.name === 'target' || ['output-format','oci-output-format'].includes(event.target.id)) updateExport(); });
document.addEventListener('input', event => {
  if (event.target.id !== 'image-select' && event.target.closest('#recipe-form')) state.editorRevision++;
  if (event.target.closest('#migration-controls')) invalidateMigrationPlan();
  if (event.target.closest('#panel-oci') && event.target.id !== 'oci-enabled') markOciChanged();
});
document.addEventListener('change', event => {
  if (event.target.id !== 'image-select' && event.target.closest('#recipe-form')) state.editorRevision++;
  const input = event.target;
  if (input.id === 'oci-enabled') updateOciVisibility();
  if (input.id === 'oci-metadata-file') loadOciMetadataReference(input);
  if (input.id === 'boot-migration-enabled') toggleBootMigration();

  if (input.dataset.ociDefault === ociPvVersionKey || input.dataset.ociAllowed === ociPvVersionKey) studioSession().ociPvVersionEdited = true;
  if (input.dataset.shapeField === 'shape') syncOciPvVersion();
  if (input.dataset.ociDefault === 'Compute.Firmware' || input.dataset.ociAllowed === 'Compute.Firmware' || input.id === 'oci-firmware-confirm') { state.migrationAutoFirmware = null; state.ociFirmwareEdited = input.id === 'oci-firmware-confirm' ? input.checked : true; if ($('#oci-firmware-confirm')) $('#oci-firmware-confirm').checked = state.ociFirmwareEdited; }
  if (input.dataset.ociDefault) { const allowed = $$('[data-oci-allowed]').find(node => node.dataset.ociAllowed === input.dataset.ociDefault && node.value === input.value); if (allowed) allowed.checked = true; }
  if (input.closest('#panel-oci') && input.id !== 'oci-enabled') markOciChanged();
});
document.addEventListener('invalid',event => { if (!event.target.closest('#recipe-form')) revealEditorField(event.target); },true);
document.addEventListener('keydown',event => { if(event.target.matches?.('.editor-tab') && ['ArrowLeft','ArrowRight','Home','End'].includes(event.key)) { event.preventDefault(); const tabs = $$('.editor-tab'), current = tabs.indexOf(event.target); const index = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length-1 : (current + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length; setTab(tabs[index].dataset.tab); tabs[index].focus(); } });
window.addEventListener('hashchange',() => setView(location.hash.slice(1),true));
function renderBootMigration() {
  return `<details class="editor-disclosure boot-migration" id="boot-migration-section" data-disclosure="boot-migration" hidden><summary id="boot-migration-title">BIOS → UEFI conversion <span class="disclosure-meta">Optional</span></summary><div class="details-content">
    <label class="check-field migration-enable"><input type="checkbox" id="boot-migration-enabled"><span>Convert this image to UEFI during the build<small>Install an EFI bootloader on the exported disk and retain BIOS boot support.</small></span></label>
    <div id="migration-controls" hidden><div class="form-grid"><label class="field">EFI System Partition size (MiB)<input type="number" id="migration-esp-size" min="512" max="2048" step="1" value="512"><span class="field-help">The plan shows whether an ESP can be created or reused and how much the virtual disk must grow.</span></label><div class="migration-options"><label class="check-field"><input type="checkbox" id="migration-install-packages"><span>Install or refresh bootloader packages<small>Allow required installation or reinstallation from the guest repositories.</small></span></label></div></div>
      <div class="notice info migration-firmware-note" id="migration-firmware-note">OCI firmware is set to UEFI_64. You can change it in OCI compatibility.</div>
      <div class="migration-plan-heading"><h4>Partition layout ${helpHint('The preview uses the source layout. The build checks the EFI partition location and disk size again after storage changes.', 'About the migration preview')}</h4><button type="button" class="button primary" id="migration-plan-button" data-action="migration-preview">${icon('check')}Preview migration</button></div>
      <div id="migration-error" class="notice error" role="alert" hidden></div><div id="migration-plan" class="oci-plan" aria-live="polite"></div>
      <p class="validation-note migration-validation">A firmware or cloud boot test is required after export.</p>
    </div></div></details>`;
}
function currentFirmwareDestination() {
  const profile = $('#destination-profile');
  if (!profile || profile.value === 'custom') return null;
  const session = studioSession(), result = session.destination;
  if (session.destinationPending || !result?.ready || result.schema_error ||
      result.snapshot !== studioInspectionKey() || result.selection !== JSON.stringify(destinationSelection())) return null;
  return result;
}
function manualFirmwareAvailable() {
  const boot = studioImage()?.inspection?.boot;
  return $('#destination-profile')?.value === 'custom' && sourceArchitecture() === 'x86_64' &&
    !['uefi','dual'].includes(boot?.mode) && !boot?.supported_firmware?.includes('UEFI_64');
}
function updateDestinationFirmwareControls() {
  const section = $('#boot-migration-section'), enabled = $('#boot-migration-enabled');
  if (!section || !enabled) return;
  const available = manualFirmwareAvailable();
  // Commit a focused Custom edit before a named profile captures the editor revision.
  // Hiding the section can otherwise deliver its change event during resolution.
  const focused = document.activeElement;
  if (!available && focused?.closest('#boot-migration-section') === section) focused.blur();
  if (!available && enabled.checked) {
    enabled.checked = false;
    restoreMigrationFirmware();
    invalidateMigrationPlan();
  }
  section.hidden = !available;
  enabled.disabled = !available;
  $('#migration-controls').hidden = !enabled.checked;
  $('#migration-firmware-note').hidden = $('input[name="target"]:checked')?.value !== 'oci';
}
function getBootMigrationConfig() {
  if ($('#destination-profile')?.value !== 'custom') return currentFirmwareDestination()?.boot_migration || null;
  if (!manualFirmwareAvailable() || !$('#boot-migration-enabled')?.checked) return null;
  const esp_size_mib = Number($('#migration-esp-size').value);
  if (!Number.isInteger(esp_size_mib) || esp_size_mib < 512 || esp_size_mib > 2048) throw editorError('EFI System Partition size must be a whole number from 512 to 2048 MiB.','#migration-esp-size');
  const install_packages = $('#migration-install-packages').checked;
  return {enabled:true,esp_size_mib,install_packages};
}
function invalidateMigrationPlan() {
  if ($('#migration-plan')) $('#migration-plan').innerHTML = '<p class="muted">Settings changed. Check the migration plan again.</p>';
  if ($('#oci-enabled')?.checked) setOciPlanMessage('Boot settings changed. Check compatibility again.');
}
function applyMigrationFirmware() {
  const firmware = $$('[data-oci-default]').find(node => node.dataset.ociDefault === 'Compute.Firmware');
  if (!firmware) return;
  const uefi = JSON.stringify('UEFI_64');
  if (![...firmware.options].some(option => option.value === uefi)) {
    $('#migration-firmware-note').textContent = 'The current OCI schema does not offer UEFI_64. Load a schema with UEFI support before creating an OCI configuration for this migration.';
    return;
  }
  state.migrationAutoFirmware = {setting:readOciCapabilities(false)['Compute.Firmware'],wasEdited:state.ociFirmwareEdited};
  firmware.value = uefi;
  $$('[data-oci-allowed]').filter(node => node.dataset.ociAllowed === 'Compute.Firmware').forEach(node => node.checked = node.value === uefi);
  state.ociFirmwareEdited = true;
  if ($('#oci-firmware-confirm')) $('#oci-firmware-confirm').checked = true;
  $('#migration-firmware-note').textContent = 'OCI firmware is set to UEFI_64. You can change it in OCI compatibility.';
}
function restoreMigrationFirmware() {
  const prior = state.migrationAutoFirmware;
  if (!prior) return;
  const firmware = $$('[data-oci-default]').find(node => node.dataset.ociDefault === 'Compute.Firmware');
  if (firmware && prior.setting) {
    const value = JSON.stringify(prior.setting.default_value);
    if ([...firmware.options].some(option => option.value === value)) firmware.value = value;
    $$('[data-oci-allowed]').filter(node => node.dataset.ociAllowed === 'Compute.Firmware').forEach(node => node.checked = (prior.setting.values || [prior.setting.default_value]).some(item => JSON.stringify(item) === node.value));
    state.ociFirmwareEdited = prior.wasEdited;
    if ($('#oci-firmware-confirm')) $('#oci-firmware-confirm').checked = state.ociFirmwareEdited;
  }
  state.migrationAutoFirmware = null;
}
function toggleBootMigration() {
  updateDestinationFirmwareControls();
  if ($('#boot-migration-enabled').checked) applyMigrationFirmware();
  else restoreMigrationFirmware();
  invalidateMigrationPlan();
}

function renderMigrationPlan(plan) {
  const source = state.images.find(image => image.id === state.selected)?.inspection || {};
  const layout = {...(plan.layout?.action === 'already_uefi' ? {disk_size_before:source.virtual_size,disk_size_after:source.virtual_size,partition_table:source.boot?.partition_table} : {}),...(plan.layout || {})};
  const ready = Boolean(plan.ready_to_migrate) && !(plan.blockers || []).length;
  const action = {append:'Create a new EFI System Partition',reuse:'Reuse the existing EFI System Partition',already_uefi:'UEFI is already present',blocked:'Migration is unavailable'}[layout.action] || 'Review the migration layout';
  const lines = values => (values || []).map(value => `<li>${esc(typeof value === 'string' ? value : JSON.stringify(value))}</li>`).join('');
  const packages = Array.isArray(plan.requires_packages) ? plan.requires_packages : [];
  const details = [['Partition table',layout.partition_table || 'Not established'],['EFI System Partition',layout.esp_device || (layout.action === 'already_uefi' ? 'No ESP changes required' : 'Determined during migration')],['ESP size',Number.isFinite(layout.esp_size_mib) ? `${layout.esp_size_mib} MiB` : layout.action === 'already_uefi' ? 'Unchanged' : 'Not established'],['Preserve BIOS boot structures',typeof layout.preserve_bios === 'boolean' ? layout.preserve_bios ? 'Yes' : 'No' : 'Not established']];
  if (layout.start_sector !== null && layout.start_sector !== undefined) details.push(['ESP start sector',String(layout.start_sector)]);
  if (layout.end_sector !== null && layout.end_sector !== undefined) details.push(['ESP end sector',String(layout.end_sector)]);
  $('#migration-plan').innerHTML = `<div class="oci-plan-status ${ready ? 'clear' : 'blocked'}">${icon(ready ? 'check' : 'info')}<strong>${ready ? layout.action === 'already_uefi' ? 'UEFI is already present' : 'Migration plan is ready' : 'Resolve the migration blockers'}</strong></div>${plan.blockers?.length ? `<div class="oci-plan-section"><h4>Blockers</h4><ul class="oci-blockers">${lines(plan.blockers)}</ul></div>` : !ready ? '<div class="notice warning">The planner could not establish a supported migration. Refresh inspection and review the source requirements.</div>' : ''}<div class="migration-capacity"><div><span>Current virtual disk</span><strong>${bytes(layout.disk_size_before)}</strong></div><div><span>Additional capacity</span><strong>${bytes(plan.growth_bytes)}</strong></div><div><span>Planned virtual disk</span><strong>${bytes(layout.disk_size_after)}</strong></div></div><details class="editor-disclosure migration-layout"><summary>${esc(action)}</summary><div class="details-content"><dl class="detail-list">${details.map(([label,value]) => `<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl></div></details>${plan.changes?.length ? `<details class="editor-disclosure"><summary>Planned changes <span class="disclosure-meta">${plan.changes.length}</span></summary><div class="details-content"><ul>${lines(plan.changes)}</ul></div></details>` : ''}${packages.length ? `<div class="oci-plan-section"><h4>Required packages</h4><p class="migration-package-list">${packages.map(esc).join(', ')}</p></div>` : ''}${plan.warnings?.length ? `<div class="oci-plan-section"><h4>Checks and limitations</h4><ul class="oci-warnings">${lines(plan.warnings)}</ul></div>` : ''}`;
}
async function previewBootMigration(config = null, beforeBuild = false, allowNetwork = undefined) {
  const imageId = state.selected, revision = state.editorRevision;
  const manual = $('#destination-profile')?.value === 'custom';
  const button = $('#migration-plan-button');
  if (button) button.disabled = true;
  if (manual) notice('#migration-error','');
  try {
    config = config || getBootMigrationConfig();
    if (!config) throw new Error('Select a UEFI conversion in Destination to preview the changes.');
    const plan = await requestPreview('uefi',{boot_migration:config,allow_network:allowNetwork ?? requiredDownloadsEnabled()},beforeBuild);
    if (state.selected !== imageId || state.editorRevision !== revision) throw new Error('The source or settings changed. Preview migration again for the current choices.');
    if (manual) renderMigrationPlan(plan);
    if (beforeBuild && (!plan.ready_to_migrate || plan.blockers?.length)) {
      setTab('export');
      const message = plan.blockers?.join(' ') || 'Review the UEFI conversion in Destination before building.';
      throw editorError(message, manual ? '#migration-plan-button' : '#destination-shape');
    }
    return plan;
  } catch (error) {
    if (manual && state.selected === imageId && state.editorRevision === revision) notice('#migration-error',errorText(error));
    revealEditorField(error.field);
    if (beforeBuild) throw error;
    return null;
  } finally {
    if (button?.isConnected) button.disabled = ['queued','running'].includes(state.images.find(image => image.id === state.selected)?.inspection_status);
  }
}

function renderOciPanel() {
  return `<section class="editor-panel" role="tabpanel" aria-labelledby="tab-oci" id="panel-oci" hidden>
    <label class="check-field oci-enable"><input type="checkbox" id="oci-enabled"><span>Apply OCI settings<small data-visible-help="true" id="oci-archive-required" hidden>Required for OCI archive output.</small></span>${helpHint('Include OCI capabilities and guest preparation choices in this export. You can review the compatibility plan before building.','About OCI settings')}</label>
    <div id="oci-target-notice" class="notice info" hidden>Select Oracle Cloud to apply these settings. <button type="button" class="button ghost small" data-action="oci-use-target">Use OCI export${icon('arrow')}</button></div>
    <div id="oci-catalog-error" class="notice error" role="alert"${state.ociCatalog ? ' hidden' : ''}>${esc(state.ociCatalogError || 'The OCI capability catalog is not available yet. Refresh the catalog to configure this image.')} <button type="button" class="button ghost small" data-action="oci-refresh-catalog">Refresh catalog</button></div>
    <div id="oci-settings" hidden><div id="oci-firmware-alert">${['dual','unknown'].includes(studioImage()?.inspection?.boot?.mode) ? `<div class="notice warning">${studioImage().inspection.boot.mode === 'dual' ? 'Both firmware modes are present. Confirm your firmware choice under Compute.' : 'Firmware support is unknown. Refresh inspection before choosing OCI firmware.'}</div>` : !studioImage()?.inspection?.boot ? '<div class="notice warning">Refresh inspection to detect firmware support.</div>' : ''}</div>
    <div id="oci-accelerated-note" class="notice warning" hidden></div>
    <div id="oci-platform-preserve-conflict" class="notice error" role="alert" hidden>Preserve &amp; validate requires OCI guest preparation off. <button type="button" class="button ghost small" data-studio-action="platform-validate-oci">Use validate-only</button></div>
    <div id="oci-capabilities"></div>
    <details class="editor-disclosure oci-section" data-disclosure="oci-preparation"><summary>Guest preparation <span class="disclosure-meta" id="oci-preparation-summary">Enabled</span></summary><div class="details-content">
      <label class="check-field"><input type="checkbox" id="oci-prepare" checked><span>Prepare this guest for the selected capabilities<small>Apply supported driver, initramfs, network, cloud-init, and console changes to the working image.</small></span></label>
      <div class="oci-preparation-grid">
        <label class="check-field"><input type="checkbox" id="oci-configure-network" checked><span>Configure guest networking<small>Prepare DHCP and OCI-compatible guest network configuration.</small></span></label>
        <label class="check-field"><input type="checkbox" id="oci-configure-cloud-init" checked><span>Configure cloud-init<small>Prepare the OCI data source and first-boot provisioning.</small></span></label>
        <label class="check-field"><input type="checkbox" id="oci-configure-serial" checked><span>Configure the serial console<small>Enable boot diagnostics through the OCI instance console.</small></span></label>
        <label class="check-field"><input type="checkbox" id="oci-install-packages"><span>Install missing preparation packages<small>Install required packages from the guest’s configured repositories.</small></span></label>
      </div>

      <label class="check-field"><input type="checkbox" id="oci-ipv6-ack"><span>I have validated this guest’s IPv6 configuration<small data-visible-help="true">IPv6 support requires a test launch in the destination network.</small></span></label>
    </div></details>
    <details class="editor-disclosure oci-details" data-disclosure="oci-import"><summary>Import settings, tags & shapes <span class="disclosure-meta" id="oci-import-shape-summary"></span></summary><div class="details-content">
      <p class="panel-intro">These settings are saved in the configuration download.</p>
      <div class="form-grid">
        <label class="field">Display name<input id="oci-display-name" placeholder="custom-linux-image"></label>
        <label class="field">Import launch mode<select id="oci-launch-mode"><option value="NATIVE">Native</option><option value="PARAVIRTUALIZED" selected>Paravirtualized</option><option value="EMULATED">Emulated</option><option value="CUSTOM">Custom</option><option value="ACCELERATEDPV">Accelerated PV</option></select>${helpHint('ACCELERATEDPV is an OCI API launch mode for supported Acceleron shapes and compatible images. Image capability choices are checked against the regional schema separately.','Import launch mode')}</label>
        <label class="field">Operating system<input id="oci-operating-system" placeholder="Oracle Linux"></label>
        <label class="field">Operating system version<input id="oci-os-version" placeholder="9"></label>
        <label class="field">Compartment OCID<input id="oci-compartment" placeholder="ocid1.compartment.oc1…" autocomplete="off"></label>
        <label class="field">Object Storage namespace<input id="oci-namespace" placeholder="your-namespace" autocomplete="off"></label>
        <label class="field">Bucket name<input id="oci-bucket" placeholder="custom-images" autocomplete="off"></label>
        <label class="field">Object name<input id="oci-object-name" placeholder="images/custom-image.qcow2" autocomplete="off"></label>
      </div>
      <label class="field">Object Storage URI <span class="optional">instead of namespace, bucket and object</span><input id="oci-object-uri" placeholder="https://objectstorage.region.oraclecloud.com/…" autocomplete="off"><span class="field-help" data-visible-help="true">The configuration download includes this URL, even if it is presigned.</span></label>
      <div class="form-grid"><label class="field">Freeform tags <span class="optional">JSON object</span><textarea id="oci-freeform-tags" rows="4" spellcheck="false" placeholder='{"environment": "development"}'></textarea></label><label class="field">Defined tags <span class="optional">JSON object</span><textarea id="oci-defined-tags" rows="4" spellcheck="false" placeholder='{"Operations": {"CostCenter": "42"}}'></textarea></label></div>
      <h3 class="subheading">Compatible shapes <span class="disclosure-meta" id="oci-source-architecture"></span> ${helpHint('Select a cataloged shape that matches this guest and the selected launch settings. CPU and memory limits are optional.','About shape names and limits')}</h3>
      <label class="field">Shape matching<select id="oci-shape-mode"><option value="auto">Automatic compatible shapes</option><option value="manual">Only listed shapes</option></select>${helpHint('Automatic includes documented compatible siblings of the listed shapes using the selected architecture, attachment capabilities and size limits. Only listed shapes keeps exactly the entries below. The compatibility check shows the resolved list; OCI availability and a successful boot still need validation.','Shape matching')}</label>
      <p id="oci-shape-status" class="field-help" role="status" hidden></p><button type="button" data-action="oci-retry-shapes" class="button ghost small" hidden>Retry shape lookup</button><div id="oci-shapes"></div><button type="button" class="button secondary small" data-action="oci-add-shape">${icon('plus')}Add compatible shape</button><div id="oci-resolved-shapes"></div>
    </div></details>
    <details class="editor-disclosure oci-details" data-disclosure="oci-schema"><summary>Metadata & custom schema <span class="disclosure-meta">Advanced</span></summary><div class="details-content">
      <label class="field" for="oci-image-caps-version">Metadata reference <span class="optional">OCI archive</span>${helpHint('A v2 image_metadata.json file (up to 1 MiB) supplies only the imageCapsFormatVersion UUID for embedding your chosen capabilities. Bare-metal exports use a built-in reference by default. Other exports without a reference include additional settings in the configuration ZIP.','Metadata reference')}<input id="oci-image-caps-version" readonly placeholder="No reference loaded" aria-label="Image capability format version"></label>
      <input type="file" id="oci-metadata-file" accept=".json,application/json" hidden>
      <div class="oci-inline-actions oci-metadata-actions"><button type="button" class="button secondary small" data-action="oci-load-metadata">${icon('upload')}Load metadata JSON</button><button type="button" class="button ghost small" data-action="oci-clear-metadata">Clear reference</button></div>
      <div id="oci-metadata-error" class="notice error" role="alert" hidden></div>
      <label class="field">Global schema version<input id="oci-schema-version" placeholder="Schema version from OCI"></label>
      <label class="field">Global capability schema <span class="optional">JSON object</span><textarea id="oci-schema-json" class="code-editor" rows="8" spellcheck="false" placeholder="Paste regional OCI schema JSON"></textarea><span class="field-help">Additional capabilities in a regional schema may require manual guest preparation.</span></label>
      <div class="oci-inline-actions"><button type="button" class="button secondary small" data-action="oci-load-schema">${icon('code')}Load schema</button><button type="button" class="button ghost small" data-action="oci-reset-schema">Use bundled catalog</button><span class="field-help" id="oci-schema-status">Bundled catalog</span></div>
    </div></details>
    <div class="oci-plan-heading"><button type="button" id="oci-plan-button" class="button primary" data-action="oci-preview">${icon('check')}Check compatibility</button></div>
    <div id="oci-form-error" class="notice error" role="alert" hidden></div><div id="oci-plan" class="oci-plan" aria-live="polite"></div>
    <details class="editor-disclosure" data-disclosure="oci-references"><summary>Catalog references</summary><div class="oci-sources details-content" id="oci-sources"></div></details></div>
  </section>`;
}
function ociIsSecureBoot(capability) { return /secure[._-]?boot/i.test(capability.key); }
function ociCapabilityType(capability) { return capability.descriptor_type?.toLowerCase() || (typeof capability.default_value === 'boolean' ? 'boolean' : Number.isInteger(capability.default_value) ? 'enuminteger' : 'enumstring'); }
function selectedOciShapeNames() {
  return $$('#oci-shapes [data-shape-field="shape"]').map(input => input.value.trim()).filter(Boolean);
}
function ociPvVersionDefaults(capability, shapes = selectedOciShapeNames()) {
  const settings = capability?.automatic_settings;
  if (!settings) return null;
  return shapes.some(name => settings.arm_bare_metal_shapes.includes(name)) ? settings.arm_bare_metal : settings.default;
}
function ociPvVersionSchemaError(shapes) {
  const findVersion = catalog => catalog?.capabilities.find(item => item.key === ociPvVersionKey);
  const regional = findVersion(state.ociCatalog);
  const armShapes = (regional || findVersion(state.ociBaseCatalog))?.automatic_settings?.arm_bare_metal_shapes || [];
  const targets = shapes.filter(name => armShapes.includes(name));
  return targets.length && !regional?.values.includes(1)
    ? `The selected OCI schema must allow PV attachment version 1 for ${targets.join(', ')}. Load a compatible regional schema or choose another destination.` : '';
}
function setOciCapability(key, setting) {
  const node = $$('[data-oci-default]').find(input => input.dataset.ociDefault === key);
  if (!node) return;
  if (node.type === 'checkbox') node.checked = setting.default_value;
  else node.value = JSON.stringify(setting.default_value);
  const values = setting.values || [setting.default_value];
  for (const input of $$('[data-oci-allowed]').filter(input => input.dataset.ociAllowed === key)) input.checked = values.includes(JSON.parse(input.value));
}
function syncOciPvVersion() {
  if (studioSession().ociPvVersionEdited) return;
  const setting = ociPvVersionDefaults(state.ociCatalog?.capabilities.find(item => item.key === ociPvVersionKey));
  if (setting) setOciCapability(ociPvVersionKey, setting);
}
function renderOciCapabilities(previous = {}) {
  const container = $('#oci-capabilities'); if (!container) return;
  const catalog = state.ociCatalog;
  if (!catalog?.capabilities?.length) { container.innerHTML = ''; return; }
  const groups = new Map();
  catalog.capabilities.forEach((capability,index) => { const group = capability.group || 'Image capabilities'; if (!groups.has(group)) groups.set(group,[]); groups.get(group).push({...capability,index}); });
  const opened = new Set($$('[data-oci-group][open]',container).map(node => node.dataset.ociGroup));
  container.innerHTML = [...groups].map(([group,capabilities]) => `<details class="editor-disclosure oci-section" data-oci-group="${esc(group)}" data-disclosure="oci-group-${esc(group)}"${opened.has(group) ? ' open' : ''}><summary><span>${esc(group)} <span class="disclosure-meta">${capabilities.length} settings</span></span><span class="oci-group-summary"></span></summary><div class="details-content oci-capability-grid">${capabilities.map(capability => {
    const key = capability.key, type = ociCapabilityType(capability), secure = ociIsSecureBoot(capability), label = capability.label || key;
    const options = capability.values || [];
    let saved = previous[key];
    if (key === ociPvVersionKey && (!studioSession().ociPvVersionEdited || !options.includes(saved?.default_value))) {
      saved = ociPvVersionDefaults(capability);
    }
    const recommended = key === 'Compute.Firmware' && !state.ociFirmwareEdited ? detectedOciFirmware() : null;
    const initial = recommended && options.includes(recommended) ? recommended : capability.default_value;
    const value = secure ? false : saved && !recommended && (type === 'boolean' || options.includes(saved.default_value)) ? saved.default_value : initial;
    const allowed = recommended && options.includes(recommended) ? [recommended] : saved?.values?.filter(item => options.includes(item)) || [value];
    const id = `oci-capability-${capability.index}`;
    let control;
    if (type === 'boolean') control = `<label class="check-field oci-boolean"><input type="checkbox" id="${id}" data-oci-default="${esc(key)}" aria-label="${esc(label)}"${value ? ' checked' : ''}${secure ? ' disabled' : ''}><span>${secure ? 'Unavailable for OCI custom images' : 'Enabled'}</span></label>`;
    else if (options.length) control = `<label class="field">Preferred value<select id="${id}" data-oci-default="${esc(key)}" aria-label="Preferred ${esc(label)}">${options.map(option => `<option value="${esc(JSON.stringify(option))}"${option === value ? ' selected' : ''}>${esc(ociValueLabel(option))}</option>`).join('')}</select></label><details class="oci-allowed-options" data-disclosure="oci-allowed-${esc(key)}"><summary>Allowed values <span class="disclosure-meta" data-allowed-summary></span></summary><fieldset class="oci-allowed"><legend class="sr-only">Allowed values for ${esc(label)}</legend>${options.map(option => `<label><input type="checkbox" data-oci-allowed="${esc(key)}" value="${esc(JSON.stringify(option))}"${allowed.includes(option) ? ' checked' : ''}><span>${esc(ociValueLabel(option))}</span></label>`).join('')}</fieldset></details>`;
    else control = `<label class="field">Preferred value<input id="${id}" data-oci-default="${esc(key)}" type="${type.includes('integer') ? 'number' : 'text'}"${type.includes('integer') ? ' step="1"' : ''} value="${esc(value)}"></label>`;
    const guidance = [capability.description, capability.guest_action].flat().filter(Boolean);
    const details = [...new Set(guidance), `Schema key: ${key}`].join(' ');
    return `<article class="oci-capability" data-oci-capability="${esc(key)}"><div class="oci-capability-title"><h4>${esc(label)}</h4>${helpHint(details,label)}</div>${control}${key === 'Compute.Firmware' ? ociFirmwareHint() : ''}</article>`;
  }).join('')}</div></details>`).join('');
  updateDisclosureSummaries();
  $('#oci-sources').innerHTML = `<span>Catalog checked ${esc(catalog.checked_on || 'at build time')}</span>${(catalog.sources || []).filter(source => /^https:\/\//.test(source.url || '')).map(source => `<a href="${esc(source.url)}" target="_blank" rel="noopener noreferrer">${esc(source.title || 'OCI documentation')}</a>`).join('')}`;
}
function readOciCapabilities(validate = true) {
  const capabilities = {};
  for (const capability of state.ociCatalog?.capabilities || []) {
    const node = $$('[data-oci-default]').find(element => element.dataset.ociDefault === capability.key);
    if (!node) continue;
    const type = ociCapabilityType(capability);
    const value = ociIsSecureBoot(capability) ? false : type === 'boolean' ? node.checked : capability.values?.length ? JSON.parse(node.value) : type.includes('integer') ? Number(node.value) : node.value;
    const values = capability.values?.length ? $$('[data-oci-allowed]').filter(element => element.dataset.ociAllowed === capability.key && element.checked).map(element => JSON.parse(element.value)) : null;
    if (validate && values && (!values.length || !values.includes(value))) throw editorError(`${capability.label || capability.key}: choose at least one allowed value and include the preferred value.`,$$('[data-oci-allowed]').find(input => input.dataset.ociAllowed === capability.key) || node);
    if (validate && type.includes('integer') && !Number.isInteger(value)) throw editorError(`${capability.label || capability.key} must be an integer.`,node);
    capabilities[capability.key] = {default_value:value,values};
  }
  return capabilities;
}
function parseOciJson(selector, label, fallback = {}) {
  const content = $(selector).value.trim(); if (!content) return fallback;
  let parsed; try { parsed = JSON.parse(content); } catch { throw editorError(`${label} must be valid JSON.`,selector); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw editorError(`${label} must be a JSON object.`,selector);
  return parsed;
}
function getOciConfig() {
  if (!state.ociCatalog?.capabilities?.length) throw new Error('Load the OCI capability catalog before building with OCI settings.');
  if(platformPreserveConflict())throw editorError('Turn off OCI guest preparation to preserve the existing hardware configuration.','#oci-prepare');
  const acceleratedIssue=ociAcceleratedSchemaError(); if(acceleratedIssue)throw editorError(acceleratedIssue,'#oci-schema-json');
  const versionIssue = ociPvVersionSchemaError(selectedOciShapeNames());
  if (versionIssue) throw editorError(versionIssue, '#oci-schema-json');
  const boot = state.images.find(image => image.id === state.selected)?.inspection?.boot;
  if (boot?.mode === 'dual' && !state.ociFirmwareEdited && state.ociCatalog.capabilities.some(capability => capability.key === 'Compute.Firmware')) throw editorError('Confirm the OCI firmware choice for this dual-mode image.','#oci-firmware-confirm');
  const global_schema = parseOciJson('#oci-schema-json','Global capability schema',null);
  if (JSON.stringify(global_schema) !== JSON.stringify(state.ociLoadedSchema || null)) throw editorError('Load the edited global capability schema before previewing or building.','#oci-schema-json');
  const import_options = {launch_mode:$('#oci-launch-mode').value,freeform_tags:parseOciJson('#oci-freeform-tags','Freeform tags'),defined_tags:parseOciJson('#oci-defined-tags','Defined tags'),shape_compatibility:[],shape_compatibility_mode:$('#oci-shape-mode').value};
  const fields = {compartment_id:'oci-compartment',namespace:'oci-namespace',bucket:'oci-bucket',object_name:'oci-object-name',object_uri:'oci-object-uri',display_name:'oci-display-name',operating_system:'oci-operating-system',operating_system_version:'oci-os-version'};
  for (const [key,id] of Object.entries(fields)) { const value = $(`#${id}`).value.trim(); if (value) import_options[key] = value; }
  for (const row of $$('.oci-shape-row')) {
    const shape = $('[data-shape-field="shape"]',row).value.trim();
    if (!shape) throw editorError('Choose a matching OCI shape or remove this entry.', $('[data-shape-field="shape"]',row));
    const entry = {shape};
    for (const key of ['min_ocpus','max_ocpus','min_memory_gbs','max_memory_gbs']) { const input = $(`[data-shape-field="${key}"]`,row); if (input.value.trim()) { entry[key] = Number(input.value); if (!Number.isInteger(entry[key]) || entry[key] <= 0) throw editorError('Shape CPU and memory limits must be positive integers.',input); } }
    if (entry.min_ocpus && entry.max_ocpus && entry.min_ocpus > entry.max_ocpus) throw editorError(`${shape}: minimum OCPUs must not exceed the maximum.`,$('[data-shape-field="min_ocpus"]',row));
    if (entry.min_memory_gbs && entry.max_memory_gbs && entry.min_memory_gbs > entry.max_memory_gbs) throw editorError(`${shape}: minimum memory must not exceed the maximum.`,$('[data-shape-field="min_memory_gbs"]',row));
    import_options.shape_compatibility.push(entry);
  }
  if (import_options.object_uri && ['namespace','bucket','object_name'].some(key => import_options[key])) throw editorError('Choose either an Object Storage URI or namespace, bucket, and object name for OCI import.','#oci-object-uri');
  const guest = {prepare:$('#oci-prepare').checked,install_packages:$('#oci-install-packages').checked,configure_network:$('#oci-configure-network').checked,configure_cloud_init:$('#oci-configure-cloud-init').checked,configure_serial_console:$('#oci-configure-serial').checked,acknowledge_ipv6_validation:$('#oci-ipv6-ack').checked};
  const image_caps_format_version = $('#oci-image-caps-version').value.trim() || null;
  if (image_caps_format_version && !ociMetadataUuid(image_caps_format_version)) throw editorError('Load a metadata reference with a valid imageCapsFormatVersion UUID.','#oci-image-caps-version');
  return {capabilities:readOciCapabilities(),guest,import_options,image_caps_format_version,global_schema_version:$('#oci-schema-version').value.trim() || null,global_schema};
}
function ociMetadataUuid(value) { return typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value); }
async function loadOciMetadataReference(input) {
  const file = input.files?.[0]; if (!file) return;
  const imageId = state.selected, revision = state.editorRevision, output = $('#oci-image-caps-version');
  const current = () => input.isConnected && output?.isConnected && state.selected === imageId && state.editorRevision === revision;
  notice('#oci-metadata-error','');
  try {
    if (file.size > 1024 * 1024) throw new Error('Metadata references must be 1 MiB or smaller.');
    const text = await file.text(); if (!current()) return;
    let metadata; try { metadata = JSON.parse(text); } catch { throw new Error('The metadata reference must be valid JSON.'); }
    if (!metadata || Array.isArray(metadata) || metadata.version !== 2) throw new Error('Use an OCI image_metadata.json reference with version 2.');
    if (!ociMetadataUuid(metadata.imageCapsFormatVersion)) throw new Error('The reference must contain a valid imageCapsFormatVersion UUID.');
    output.value = metadata.imageCapsFormatVersion.toLowerCase(); state.editorRevision++; markOciChanged();
    toast('Metadata format reference loaded. Your image settings are unchanged.');
  } catch (error) { if (current()) notice('#oci-metadata-error',errorText(error)); }
  finally { if (input.isConnected) input.value = ''; }
}
function ociShapeResolutionKey() {
  try { return JSON.stringify([getOciConfig(), getPlatformMigrationConfig(), getBootMigrationConfig()]); } catch { return null; }
}
function rememberOciShapeResolution(resolution) {
  if(!resolution||!Array.isArray(resolution.effective_shapes))return;
  const signature = ociShapeResolutionKey();
  if (!signature) return;
  studioSession().shapeResolution={resolution,signature,context:previewContextKey()};
  updateOciShapeResolution();
}
function currentOciShapeResolution() {
  const cached=studioSession().shapeResolution;
  return cached?.signature&&cached.signature===ociShapeResolutionKey()&&cached.context===previewContextKey()?cached.resolution:null;
}
function compactShapeNames(names) {
  if (!names.length) return 'No shapes selected';
  if (names.length <= 4) return names.join(', ');
  return names.slice(0, 3).join(', ') + ` · +${names.length - 3} more`;
}
function shapeResolutionMarkup(resolution,location) {
  const names = resolution.effective_shapes.map(item => item.shape);
  const bounds=shape=>[['OCPUs',shape.min_ocpus,shape.max_ocpus],['GiB',shape.min_memory_gbs,shape.max_memory_gbs]].filter(([,min,max])=>min||max).map(([unit,min,max])=>`${min||'default'}–${max||'default'} ${unit}`).join(' · ');
  const added=new Map((resolution.added_shapes||[]).map(item=>[item.shape,item.reason]));
  return `<details class="editor-disclosure oci-resolved-details" data-disclosure="${location}-resolved-shapes"><summary>Compatible shapes <span class="disclosure-meta" title="${esc(names.length ? names.join(', ') : ociDefaultShapesHint)}">${esc(compactShapeNames(names))}</span></summary><div class="details-content"><ul class="oci-resolved-list">${resolution.effective_shapes.map(item=>`<li><code>${esc(item.shape)}</code>${bounds(item)?`<span>${esc(bounds(item))}</span>`:''}${added.has(item.shape)?helpHint(added.get(item.shape),'Why this shape was added'):''}</li>`).join('')}</ul>${!resolution.effective_shapes.length?'<p class="field-help">Select a matching shape to include it in the export.</p>':''}${resolution.skipped_shapes?.length?`<details><summary>Excluded shapes (${resolution.skipped_shapes.length})</summary><ul>${resolution.skipped_shapes.map(item=>`<li><code>${esc(item.shape)}</code>: ${esc(item.reason)}</li>`).join('')}</ul></details>`:''}${resolution.warnings?.length?`<ul class="oci-warnings">${resolution.warnings.map(item=>`<li>${esc(item)}</li>`).join('')}</ul>`:''}<p class="field-help">Offline matching. Availability and a successful OCI launch are still unverified.</p></div></details>`;
}
function updateOciShapeResolution() {
  if(!$('#oci-shape-mode'))return;
  updateOciShapeChoices();
  const resolution=currentOciShapeResolution();
  const names = resolution?.effective_shapes.map(row => row.shape) ?? selectedOciShapeNames();
  const summary = $('#oci-import-shape-summary');
  if (summary) {
    summary.textContent = compactShapeNames(names);
    summary.title = names.length ? names.join(', ') : ociDefaultShapesHint;
  }
  for(const location of ['oci','destination']) {
    const host=$(`#${location}-resolved-shapes`);if(!host)continue;
    const visible=$('#oci-enabled')?.checked||location==='oci';
    const selected=location==='destination' && visible && !resolution && !studioSession().destinationPending ? names : [];
    const signature=JSON.stringify([visible,resolution,location,selected]);
    if(host.dataset.signature===signature)continue;
    const markup=visible && resolution ? shapeResolutionMarkup(resolution,location)
      : selected.length ? `<p class="field-help"><strong>Selected OCI shapes</strong> ${selected.map(name=>`<code>${esc(name)}</code>`).join(', ')}</p>` : '';
    const opened=$('details',host)?.open??state.editorDrafts[state.selected]?.disclosures?.[`${location}-resolved-shapes`];
    host.innerHTML=markup;host.dataset.signature=signature;if($('details',host))$('details',host).open=Boolean(opened);
  }
}
function setOciPlanMessage(message, status = 'stale') {
  const panel = $('#oci-plan');
  if (!panel) return;
  panel.dataset.state = status;
  panel.setAttribute('aria-busy', String(status === 'loading'));
  panel.innerHTML = `<p class="muted">${esc(message)}</p>`;
}
function markOciChanged() { if ($('#oci-enabled')) $('#oci-enabled').checked = true; updateDisclosureSummaries(); setOciPlanMessage('Settings changed. Check compatibility again.'); }
function renderOciShapeChoices(host, request) {
  const {names,status} = request;
  const hint = $('#oci-shape-status'), add = $('[data-action="oci-add-shape"]');
  hint.hidden = !status;
  hint.textContent = status;
  $('[data-action="oci-retry-shapes"]').hidden = !request.failed;
  add.disabled = !names?.length;
  for (const [index,select] of $$('[data-shape-field="shape"]',host).entries()) {
    const choices = request.rows?.[index] ?? names ?? request.profileShapes ?? null;
    const selected = select.dataset.requestedShape || select.value;
    const value = choices?.includes(selected) ? selected : '';
    const signature = JSON.stringify(choices);
    if (select.dataset.options !== signature) {
      select.replaceChildren(new Option(choices?.length === 0 ? 'No matching shapes' : 'Choose a matching shape',''), ...(choices || []).map(name => new Option(name,name)));
      select.dataset.options = signature;
    }
    if (select.value !== value) select.value = value;
    if (names) delete select.dataset.requestedShape;
    else if (selected) select.dataset.requestedShape = selected;
    select.disabled = !names || !choices?.length;
  }
}
function updateOciShapeChoices(profileResolution) {
  const host = $('#oci-shapes'), image = studioImage();
  if (!host || !image) return;
  let body = null;
  if (state.ociCatalog?.capabilities?.length && $('#platform-studio') && !wizardInspectionPending()) {
    try {
      const platform = getPlatformMigrationConfig(), migration = getBootMigrationConfig();
      const row_limits = $$('.oci-shape-row',host).map(row => Object.fromEntries(
        $$('input[data-shape-field]',row).filter(input => input.value).map(input => [input.dataset.shapeField,Number(input.value)])));
      body = {row_limits, allow_network:requiredDownloadsEnabled(), oci:{capabilities:readOciCapabilities(), global_schema:state.ociLoadedSchema || null,
                   import_options:{launch_mode:$('#oci-launch-mode').value}}, platform_migration:platform, boot_migration:migration};
    } catch { /* Finish selecting valid hardware and schema defaults first. */ }
  }
  const key = JSON.stringify([image.id,image.inspected_at || image.updated_at,state.authGeneration,body]);
  if (host.shapeRequest?.key === key) {
    renderOciShapeChoices(host,host.shapeRequest);
    return;
  }
  const request = {key,names:null,status:body ? 'Checking matching shapes…' : 'Select valid launch and hardware settings to choose shapes.'};
  // The destination resolver has already checked these defaults. Keep them selected
  // while the separate catalog request finds the other choices for each row.
  if (body && profileResolution && (!body.boot_migration || body.boot_migration === currentFirmwareDestination()?.boot_migration)) {
    request.profileShapes = profileResolution.effective_shapes.map(row => row.shape);
  }
  host.shapeRequest = request;
  renderOciShapeChoices(host,request);
  if (!body) return;
  api(`/images/${encodeURIComponent(image.id)}/oci/shapes`,{method:'POST',body:JSON.stringify(body)}).then(result => {
    if (!Array.isArray(result.shapes) || !Array.isArray(result.row_shapes) || result.row_shapes.length !== body.row_limits.length) throw new Error('The shape catalog could not be read.');
    request.names = result.shapes;
    request.rows = result.row_shapes;
    request.status = result.shapes.length ? '' : result.reason || 'No OCI shapes match these settings.';
  }).catch(error => { delete request.profileShapes; request.failed = true; request.status = errorText(error); }).finally(() => {
    if (!host.isConnected || host.shapeRequest !== request) return;
    renderOciShapeChoices(host,request);
    updateOciShapeResolution();
  });
}
function appendOciShape(initial='') {
  const row = document.createElement('div'); row.className = 'oci-shape-row';
  row.innerHTML = `<div class="oci-shape-heading"><label class="field">OCI shape<select data-shape-field="shape" aria-label="OCI shape"></select></label><button type="button" class="icon-button" data-action="oci-remove-shape" aria-label="Remove shape">${icon('close')}</button></div><div class="oci-shape-limits">${[['min_ocpus','Minimum OCPUs'],['max_ocpus','Maximum OCPUs'],['min_memory_gbs','Minimum memory (GiB)'],['max_memory_gbs','Maximum memory (GiB)']].map(([key,label]) => `<label class="field">${label}<input type="number" data-shape-field="${key}" min="1" step="1" placeholder="OCI default"></label>`).join('')}</div>`;
  const select = $('select',row);
  if (initial) select.dataset.requestedShape = initial;
  $('#oci-shapes').append(row);
  return select;
}
function renderOciPlan(plan) {
  const items = value => (value || []).map(item => `<li>${esc(typeof item === 'string' ? item : JSON.stringify(item))}</li>`).join('');
  const blocked = Boolean(plan.blockers?.length);
  $('#oci-plan').dataset.state = blocked ? 'blocked' : 'ready';
  $('#oci-plan').setAttribute('aria-busy', 'false');
  $('#oci-plan').innerHTML = `<div class="oci-plan-status ${blocked ? 'blocked' : 'clear'}">${icon(blocked ? 'info' : 'check')}<strong>${blocked ? 'Resolve these blockers before building' : 'Compatibility plan is ready'}</strong></div>${blocked ? `<div class="oci-plan-section"><h4>Blockers</h4><ul class="oci-blockers">${items(plan.blockers)}</ul></div>` : ''}${plan.changes?.length ? `<details class="editor-disclosure"><summary>Planned changes <span class="disclosure-meta">${plan.changes.length}</span></summary><div class="details-content"><ul>${items(plan.changes)}</ul></div></details>` : ''}${plan.warnings?.length ? `<div class="oci-plan-section"><h4>Checks and limitations</h4><ul class="oci-warnings">${items(plan.warnings)}</ul></div>` : ''}<p class="validation-note">OCI import and a test launch are still required.</p>`;
}
async function previewOci(config = null, beforeBuild = false, migrationOverride = undefined, networkOverride = undefined, platformOverride = undefined, mountPolicyOverride = undefined) {
  const imageId = state.selected, revision = state.editorRevision;
  const button = $('#oci-plan-button'), panel = $('#oci-plan'), owner = Symbol('oci-preview');
  if (panel) panel.previewOwner = owner;
  const ownsPanel = () => panel?.isConnected && panel.previewOwner === owner && state.selected === imageId;
  if (button) { button.disabled = true; button.setAttribute('aria-busy', 'true'); }
  notice('#oci-form-error','');
  try {
    if (!config) { $('#oci-enabled').checked = true; updateOciVisibility(); config = getOciConfig(); }
    const migration = migrationOverride === undefined ? getBootMigrationConfig() : migrationOverride;
    const platform = platformOverride === undefined ? getPlatformMigrationConfig() : platformOverride;
    setOciPlanMessage('Checking compatibility…', 'loading');
    const plan = await requestPreview('oci',{oci:config,mount_policy:mountPolicyOverride ?? getMountPolicy(),allow_network:networkOverride ?? requiredDownloadsEnabled(),...(migration ? {boot_migration:migration} : {}),...(platform ? {platform_migration:platform} : {})},beforeBuild);
    if (state.selected !== imageId || state.editorRevision !== revision) throw new Error('The source or settings changed. Preview the OCI settings again for the current choices.');
    if (ownsPanel()) { rememberOciShapeResolution(plan.shape_compatibility_resolution); renderOciPlan(plan); }
    if (beforeBuild && plan.blockers?.length) { setTab('oci'); $('#oci-plan').scrollIntoView({behavior:'smooth',block:'center'}); throw new Error('The OCI compatibility plan has blockers. Resolve them in the OCI compatibility step before building.'); }
    return plan;
  } catch (error) {
    if (ownsPanel()) {
      notice('#oci-form-error',errorText(error));
      if (panel.dataset.state === 'loading') setOciPlanMessage('Compatibility check incomplete. Try again.', 'error');
      revealEditorField(error.field);
    }
    if (beforeBuild) throw error;
    return null;
  } finally {
    if (ownsPanel() && button?.isConnected) {
      button.disabled = ['queued','running'].includes(state.images.find(image => image.id === state.selected)?.inspection_status);
      button.setAttribute('aria-busy', 'false');
    }
  }
}
async function loadOciCatalog(schema = null, commit = true) {
  const owner={authGeneration:state.authGeneration,requestId:state.ociCatalogRequest=(state.ociCatalogRequest||0)+1};
  try {
    const catalog = await api('/oci/catalog',schema ? {method:'POST',body:JSON.stringify({schema})} : {});
    if (!Array.isArray(catalog.capabilities) || !catalog.capabilities.length) throw new Error('The OCI catalog did not contain any capabilities.');
    if (commit&&currentOciCatalogOwner(owner)) { state.ociCatalog = catalog; if (!schema) state.ociBaseCatalog = catalog; state.ociCatalogError = null; }
    return catalog;
  }catch(error){error.catalogOwner=owner;throw error;}
}
function currentOciCatalogOwner(owner) { return !owner||(owner.authGeneration===state.authGeneration&&owner.requestId===state.ociCatalogRequest); }
async function changeOciSchema(reset = false) {
  const imageId = state.selected, revision = state.editorRevision;
  notice('#oci-form-error','');
  try {
    const previous = readOciCapabilities(false);
    const schema = reset ? null : parseOciJson('#oci-schema-json','Global capability schema',null);
    if (!reset && !schema) throw new Error('Paste a global capability schema before loading it.');
    const catalog = await loadOciCatalog(schema,false);
    if (state.selected !== imageId || state.editorRevision !== revision) throw new Error('The source or settings changed while loading the schema. Load it again for the current image.');
    const acceleratedIssue=ociAcceleratedSchemaError(catalog,previous); if(acceleratedIssue)throw editorError(acceleratedIssue,'#oci-schema-json');
    state.ociCatalog = catalog; if (!schema) state.ociBaseCatalog = catalog; state.ociCatalogError = null; state.ociLoadedSchema = schema; state.editorRevision++;
    if (reset) { $('#oci-schema-json').value = ''; $('#oci-schema-version').value = ''; }
    $('#oci-schema-status').textContent = schema ? 'Current OCI schema loaded' : 'Bundled catalog';
    $('#oci-catalog-error').hidden = true; renderOciCapabilities(previous); compactStudioHelp($('#panel-oci'));  if ($('#boot-migration-enabled')?.checked && !state.ociFirmwareEdited) applyMigrationFirmware(); markOciChanged();
    const session = studioSession();
    if (session.destination || session.destinationPending) scheduleDestinationResolution({syncOci:Boolean(session.destination?.schema_error || session.destinationPending)});
    toast(schema ? 'OCI schema loaded. Review the capability choices and preview the plan.' : 'Bundled OCI catalog restored.');
  } catch (error) { if (state.selected === imageId) notice('#oci-form-error',errorText(error)); }
}

async function start() {
  const authGeneration=state.authGeneration;
  const ownsStartup=()=>authGeneration===state.authGeneration&&!state.authPending&&!state.authLoading;
  setView(location.hash.slice(1),true);
  $('#image-workspace').innerHTML = '<div class="loading-surface"><div class="spinner" aria-hidden="true"></div>Connecting to your image workspace…</div>';
  try {
    updateHealth(await api('/health'));
    if(ownsStartup()) {
      await Promise.all([loadOciCatalog().catch(error=>{if(ownsStartup()&&currentOciCatalogOwner(error.catalogOwner))state.ociCatalogError=errorText(error);}),loadDestinationCatalog()]);
      if(ownsStartup())await refresh();
    }
  } catch(error) { if(ownsStartup()){notice('#global-error',errorText(error));renderEmpty();} }
  setInterval(() => { if(!document.hidden&&!state.authPending&&!state.authLoading&&!state.busy)refresh(); },4000);
}
start();
