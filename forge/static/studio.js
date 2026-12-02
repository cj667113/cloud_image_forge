'use strict';
const studioState = {plans:{},helpId:0,requestId:0,helpOpenTimer:null,helpCloseTimer:null,dismissedHelp:new WeakSet()};
const MiB = 1024 ** 2, GiB = 1024 ** 3;
function studioImage() { return state.images.find(image => image.id === state.selected); }
function studioSession() { return studioState.plans[state.selected] ||= {}; }
function studioInspectionKey() { const image=studioImage();return JSON.stringify([image?.inspected_at||image?.updated_at,image?.inspection?.storage,image?.inspection?.platform,image?.inspection?.boot]); }
function helpHint(text,label='More information') {
  const id = `help-${++studioState.helpId}`;
  return `<span class="help-anchor"><button type="button" class="help-toggle" aria-label="${esc(label)}" aria-expanded="false" aria-controls="${id}" aria-describedby="${id}">?</button><span class="help-popover" role="tooltip" id="${id}">${esc(text)}</span></span>`;
}
function closeHelp(except=null) {
  clearTimeout(studioState.helpOpenTimer); clearTimeout(studioState.helpCloseTimer);
  document.querySelectorAll('.help-anchor.open').forEach(anchor => {
    if(anchor!==except) { anchor.classList.remove('open','pinned'); anchor.querySelector('.help-toggle')?.setAttribute('aria-expanded','false'); }
  });
}
function positionHelp(anchor) {
  const button=anchor.querySelector('.help-toggle'),popover=anchor.querySelector('.help-popover'),box=button.getBoundingClientRect();
  popover.style.left=`${Math.max(14,Math.min(innerWidth-popover.offsetWidth-14,box.right-popover.offsetWidth))}px`;
  popover.style.top=`${box.bottom+6+popover.offsetHeight>innerHeight?Math.max(14,box.top-popover.offsetHeight-6):box.bottom+6}px`;
}
function openHelp(anchor) {
  if(!anchor?.isConnected)return;
  closeHelp(anchor); anchor.classList.add('open');
  $('.help-toggle',anchor).setAttribute('aria-expanded','true'); positionHelp(anchor);
}
function scheduleHelpClose(anchor) {
  clearTimeout(studioState.helpOpenTimer); clearTimeout(studioState.helpCloseTimer);
  studioState.helpCloseTimer=setTimeout(()=>{
    if(!anchor.matches(':hover')&&!anchor.classList.contains('pinned')&&!anchor.contains(document.activeElement))closeHelp();
  },160);
}
function alignFieldHints(root) {
  $$('label.field > .help-anchor',root).forEach(hint => {
    const field = hint.parentElement;
    const control = $('input,select,textarea',field);
    if (!control) return;
    const wrapper = document.createElement('div');
    for (const attr of field.attributes) {
      if (attr.name !== 'for') wrapper.setAttribute(attr.name,attr.value);
    }
    const heading = document.createElement('span');
    heading.className = 'field-label';
    const label = document.createElement('label');
    control.id ||= `${hint.querySelector('.help-popover').id}-field`;
    label.htmlFor = control.id;
    for (const node of [...field.childNodes]) {
      if (node === control || node.contains(control)) break;
      if (node !== hint && !node.matches?.('.code-label')) label.append(node);
    }
    heading.append(label,hint);
    wrapper.append(heading,...field.childNodes);
    field.replaceWith(wrapper);
  });
}
function compactStudioHelp(root=document) {
  $$('.field-help,.check-field small',root).forEach(node => {
    if (node.dataset.visibleHelp || node.dataset.compacted || node.closest('.help-anchor') || node.closest('#storage-studio,#platform-studio')) return;
    const owner = node.closest('label'); if (!owner || !node.textContent.trim()) return;
    const text=node.textContent.trim(),label=[...owner.childNodes].find(child=>child.nodeType===3&&child.textContent.trim())?.textContent.trim()||$(':scope > span',owner)?.firstChild?.textContent?.trim()||'this setting';node.dataset.compacted='true';
    const holder=document.createElement('span');holder.innerHTML=helpHint(text,`Help: ${label.slice(0,90)}`);
    owner.classList.add('has-help');owner.append(holder.firstElementChild);node.remove();
  });
  alignFieldHints(root);
  $$('.oci-capability',root).forEach(card => {
    const description=$(':scope > p',card),action=$('.oci-guest-action',card);if(description && !$('.oci-capability-title .help-anchor',card)) { $('.oci-capability-title',card).insertAdjacentHTML('beforeend',helpHint(description.textContent+(action?' '+action.textContent:''),'Capability details'));description.remove();action?.remove(); }
  });
}
function storageFilesystems() {
  const inspection=studioImage()?.inspection || {};
  if (Array.isArray(inspection.storage?.filesystems)) return inspection.storage.filesystems;
  return (inspection.partitions || []).filter(part => part.filesystem && !['LVM2_member','unknown'].includes(part.filesystem)).map(part => ({...part,kind:part.device.split('/').length>3?'lv':/vfat|fat/.test(part.filesystem)?'efi':'partition',editable:false,used:null,free:null}));
}
function getDiskCapacityBytes(unit=null) { const raw=$('#disk-size')?.value;if(!raw)return null;const value=Number(raw),scale=(unit||$('#disk-size-unit')?.value)==='gb'?1e9:GiB;return Math.ceil(value*scale/512)*512; }
function getDiskSizeGiB() { const value=getDiskCapacityBytes();return value===null?null:value/GiB; }
function storageSizeInputs() { return $$('[data-rebuild-device]'); }
function getStorageResizeConfig() {
  const explicit=$('#storage-rebuild-enabled')?.checked;
  if (!explicit) return getDiskSizeGiB()===null?null:{enabled:true,sizes:[]};
  for(const field of $$('[data-fs-size-input]')) {
    const unit=$('[data-fs-size-unit]',field.closest('[data-fs-device]')).value;
    field.min=String(unit==='gib'?32/1024:32);field.step=unit==='gib'?'any':'1';
    if(!field.checkValidity()) { const error=new Error(field.validationMessage||'Enter a valid partition capacity.');error.field=field;throw error; }
  }
  const originals = new Map(storageFilesystems().map(fs => [fs.device, fs.size]));
  // A whole-MiB display cannot represent a sector-aligned legacy partition exactly.
  // Keep an untouched fractional partition at its inspected size.
  const sizes = storageSizeInputs().map(input => ({device: input.dataset.rebuildDevice, size_mib: Number(input.value)}))
    .filter(({device, size_mib}) => {
      const before = originals.get(device);
      return !Number.isFinite(before) || before % MiB === 0 || size_mib !== Math.ceil(before / MiB);
    });
  if(sizes.some(item=>!Number.isInteger(item.size_mib)||item.size_mib<32)) throw new Error('Filesystem capacities must be whole MiB of at least 32.');
  return {enabled:true,sizes};
}
function storagePlanBody(config=undefined,disk=undefined,mountPolicy=undefined) {
  return {storage_resize:config===undefined?(getStorageResizeConfig()||{enabled:false,sizes:[]}):config,disk_size_gib:disk===undefined?getDiskSizeGiB():disk,mount_policy:mountPolicy??getMountPolicy()};
}
function storageDisplayUnit(mib) { return mib>=1024&&mib%256===0?'gib':'mib'; }
function storageCapacityText(value) {
  const mib=Number(value)/MiB;
  if(!Number.isFinite(mib)||mib<=0)return bytes(value);
  return Number.isInteger(mib)&&storageDisplayUnit(mib)==='mib'?`${mib.toLocaleString()} MiB`:bytes(value);
}
function storageRows() {
  return [...storageFilesystems()].sort((a,b)=>(a.mountpoint==='/'?-1:b.mountpoint==='/'?1:0)).map((fs,index)=>{
    const current=Math.ceil(Number(fs.size||0)/MiB),known=Number.isFinite(fs.used),minimum=Number(fs.minimum_size_mib)||32;
    const unit=storageDisplayUnit(current),name=fs.mountpoint||fs.device;
    const description=fs.mountpoint==='/'?'System':fs.kind==='efi'?'EFI boot':fs.mountpoint==='/boot'?'Boot':fs.kind==='lv'?'Logical volume':'Partition';
    const deviceDetails = [fs.mountpoint && fs.device, fs.editable && (fs.kind === 'lv' ? 'LVM growth rounds up to whole volume group extents.' : 'Enter new capacities in whole MiB.')].filter(Boolean).join('. ');
    return `<article class="filesystem-row" data-fs-device="${esc(fs.device)}">
      <div class="filesystem-heading"><div><span class="filesystem-dot color-${index%5}"></span><strong>${esc(name)}</strong>${deviceDetails ? helpHint(deviceDetails,`Device details for ${name}`) : ''}</div><span class="filesystem-kind">${esc(description)} · ${esc(fs.filesystem||'Unknown')}</span></div>
      <div class="filesystem-size-choice"><span class="filesystem-original"><small>Current</small><strong>${storageCapacityText(fs.size)}</strong></span><span class="filesystem-auto-target" hidden><small>Planned</small><strong data-fs-auto-size></strong></span>${fs.editable?`<label class="filesystem-target" data-rebuild-controls hidden><span>New size</span><span class="size-field"><input type="number" id="fs-size-${encodeURIComponent(fs.device)}" data-fs-size-input="${esc(fs.device)}" value="${unit==='gib'?current/1024:current}" min="${unit==='gib'?32/1024:32}" step="${unit==='gib'?'any':'1'}" required aria-label="New capacity of ${esc(name)}"><select id="fs-unit-${encodeURIComponent(fs.device)}" data-fs-size-unit="${esc(fs.device)}" aria-label="Capacity unit for ${esc(name)}"><option value="gib"${unit==='gib'?' selected':''}>GiB</option><option value="mib"${unit==='mib'?' selected':''}>MiB</option></select></span></label><input type="hidden" value="${current}" data-rebuild-device="${esc(fs.device)}">`:`<span class="filesystem-locked"><small>New size</small><span>Fixed${helpHint(fs.kind==='efi'?'The EFI partition keeps its original size and boot files.':'This filesystem is not supported for resizing. Refresh inspection if storage evidence is missing.',`Why ${name} is fixed`)}</span></span>`}</div>
      <div class="filesystem-meter"><div class="filesystem-visual"><div class="fs-track" role="img"><span class="fs-original-capacity"></span><span class="fs-capacity"><i class="fs-used"></i></span><span class="fs-size-marker"></span></div><div class="filesystem-usage"><span>${known?`${bytes(fs.used)} used`:'Usage unavailable'}</span><span data-fs-difference></span><span class="sr-only" data-fs-planned>${bytes(fs.size)}</span></div></div>
      ${fs.editable?`<div class="filesystem-resize" data-rebuild-controls hidden><label class="slider-field"><span class="sr-only">Resize ${esc(name)} in MiB</span><input type="range" min="${Math.min(current,minimum)}" max="${Math.max(current*2,minimum+1024)}" step="1" value="${current}" data-rebuild-slider="${esc(fs.device)}"></label><span class="filesystem-minimum">Rebuild min. ${storageCapacityText(minimum*MiB)} ${helpHint(`Estimated minimum: ${minimum.toLocaleString()} MiB, including data and headroom. The server checks the layout before building; the estimate is not a guarantee.`,'Minimum size estimate')}</span></div>`:''}</div>
      <div class="filesystem-alert" data-fs-alert role="status" hidden></div></article>`;
  }).join('') || '<p class="muted">No filesystems were reported.</p>';
}
function renderStorageStudio() {
  const evidence=studioImage()?.inspection?.storage;
  return `<div id="storage-studio">
    <section class="storage-sizing-card" aria-labelledby="storage-sizing-title">
      <div class="storage-card-heading"><h3 id="storage-sizing-title">Disk &amp; filesystems</h3><label class="check-field"><input type="checkbox" id="storage-rebuild-enabled"><span>Resize filesystems</span>${helpHint('Adjust supported XFS, ext and LVM filesystems on a new disk. Containing partitions and LVM grow automatically. Shrinking uses the verified filesystem rebuild workflow. The imported source stays unchanged.','Partition resizing')}</label></div>
      <div class="storage-capacity-editor">
        <div class="storage-summary"><div><span>Current disk</span><strong id="storage-before"></strong></div><span class="storage-summary-arrow" aria-hidden="true">→</span><div><span>Planned disk</span><strong id="storage-after"></strong></div><div class="storage-saving"><strong id="storage-reduction"></strong></div><div class="storage-capacity-rail" role="img"><span id="storage-capacity-original"></span><span id="storage-capacity-target"></span></div></div>
        <div class="storage-capacity-controls"><fieldset class="storage-capacity-modes"><legend>Disk capacity</legend><div><label><input type="radio" name="storage-capacity-mode" id="storage-capacity-keep" value="keep" checked><span>Automatic</span></label><label><input type="radio" name="storage-capacity-mode" id="storage-capacity-custom" value="custom"><span>Custom size</span></label></div></fieldset><div id="storage-capacity-field" hidden></div><div class="storage-fit-action"><button type="button" class="button secondary small" id="storage-fit-button" data-studio-action="storage-fit" hidden>${icon('image')}Fit to filesystems</button><span id="storage-fit-help" hidden>${helpHint('Checks the server’s layout plan and sets the disk to its minimum capacity, rounded up to two decimal places in your selected unit. Refit after changing filesystem sizes.','Fit disk to filesystems')}</span></div></div>
      </div>
      ${!evidence?'<div class="notice warning storage-evidence-notice">Resizing requires a new inspection. <button type="button" class="button ghost small" data-action="refresh-inspection">Refresh inspection</button></div>':''}
      <div class="storage-filesystems-heading"><h4>Filesystems</h4><span class="storage-usage-key">Used / capacity${helpHint('The dark bar shows used data; the lighter area is filesystem capacity. Hatched space marks a reduction from the source size. The downloaded file size is measured after export.','Reading the size bars')}</span></div>
      <div class="filesystem-list">${storageRows()}</div>
      <div id="filesystem-reduction" class="filesystem-total-change"></div>
      <div id="storage-plan-controls" hidden><div class="plan-action-row"><button type="button" class="button secondary" id="storage-plan-button" data-studio-action="storage-preview">${icon('check')}Check sizes</button>${helpHint('Sizes and available space are also checked when you choose Next. The plan reports layout limits before any image is built.','Sizing validation')}</div><div id="storage-plan-error" class="notice error" role="alert" hidden></div><div id="storage-plan" class="studio-plan"></div></div>
    </section>
    <details class="editor-disclosure storage-layout-details" data-disclosure="storage-layout"><summary>Partition layout</summary><div class="details-content" id="storage-advanced-content">
      <div class="storage-disk-facts"><span>Source file <strong id="storage-file-size"></strong></span><span>Target capacity <strong id="storage-exact-capacity"></strong></span></div>
      <div class="disk-comparison"><div class="disk-caption"><span>Current</span><span id="storage-current-size"></span></div><div class="disk-track" id="storage-current-map" role="img"></div><div class="disk-caption"><span>Planned</span><span id="storage-planned-size"></span></div><div class="disk-track" id="storage-planned-map" role="img"></div><div id="storage-map-note" class="storage-note"></div></div>
    </div></details>
  </div>`;
}
function prepareStudioEditor() {
  const panel=$('#panel-storage');if(!panel||$('#storage-studio'))return;
  const capacity=$('#disk-size').closest('label');capacity.remove();
  panel.innerHTML=renderStorageStudio();$('#storage-capacity-field').append(capacity);
  const disk=$('#disk-size');disk.setAttribute('aria-label','Target disk capacity');disk.step='any';disk.placeholder='Automatic';const title=[...capacity.childNodes].find(node=>node.nodeType===3&&node.textContent.trim());if(title)title.textContent='Target capacity';const units=document.createElement('div');units.className='capacity-input';disk.replaceWith(units);units.append(disk);units.insertAdjacentHTML('beforeend','<select id="disk-size-unit" aria-label="Capacity unit" data-previous-unit="gib"><option value="gib">GiB</option><option value="gb">GB</option></select>');const oldHelp=$('.field-help',capacity);if(oldHelp)oldHelp.remove();capacity.insertAdjacentHTML('beforeend',helpHint('Keeps current capacity unless filesystem targets require more space. Custom size sets a fixed disk capacity. Fit to filesystems chooses the smallest verified layout. A larger custom disk fills the verified root only when filesystem sizes are not explicitly selected. GiB uses 1024³ bytes; GB uses 1000³.','Target disk capacity'));
  $('#panel-export').insertAdjacentHTML('beforeend',renderPlatformStudio());
  compactStudioHelp($('#recipe-form'));
}
function partitionMap(partitions,capacity,scale) {
  let total=0;const segments=[];
  for(const [index,part] of partitions.entries()) {
    const size=Number(part.size)||0;if(size<=0)continue;total+=size;
    const label=`${part.device}: ${bytes(size)}`;
    segments.push(`<span class="disk-segment color-${index%5}" style="width:${Math.max(.2,size/scale*100)}%" title="${esc(label)}"><span>${size/scale>.07?esc(part.device):''}</span></span>`);
  }
  const free=Math.max(0,capacity-total);if(free)segments.push(`<span class="disk-unallocated" style="width:${free/scale*100}%" title="${esc(bytes(free)+' unallocated or metadata')}"></span>`);
  return segments.join('');
}
function reductionText(before,after) {
  if(!Number.isFinite(after)||after<=0||!before)return '—';const delta=before-after,pct=Math.abs(delta)/before*100;
  return delta===0?'Unchanged':`${bytes(Math.abs(delta))} · ${pct.toLocaleString(undefined,{maximumFractionDigits:1})}% ${delta>0?'less':'more'}`;
}
function updateStorageStudio() {
  if(!$('#storage-studio'))return;
  const inspection=studioImage()?.inspection||{},enabled=$('#storage-rebuild-enabled').checked;
  const requested=enabled||getDiskSizeGiB()!==null;$('#storage-plan-controls').hidden=!requested;
  $('#storage-fit-button').hidden=!enabled;$('#storage-fit-help').hidden=!enabled;
  $('#storage-studio').classList.toggle('resizing',enabled);
  $$('[data-rebuild-controls]').forEach(node=>node.hidden=!enabled);
  let plan;try { const body=storagePlanBody();const cached=studioSession().storage;if(cached?.signature===JSON.stringify(body)&&cached.snapshot===studioInspectionKey())plan=cached.plan;}catch{}
  const before=Number(inspection.virtual_size)||0,raw=$('#disk-size').value,custom=Boolean(raw)||$('#storage-capacity-custom').checked,after=custom?(getDiskCapacityBytes()??NaN):(plan?.layout?.disk_size_after||before);
  $('#storage-capacity-keep').checked=!custom;$('#storage-capacity-custom').checked=custom;$('#storage-capacity-field').hidden=!custom;$('#disk-size').required=custom;
  $('#storage-before').textContent=bytes(before);$('#storage-after').textContent=after>0?bytes(after):'Enter a valid size';$('#storage-reduction').textContent=reductionText(before,after);$('#storage-file-size').textContent=bytes(inspection.actual_size);$('#storage-exact-capacity').textContent=after>0?`${after.toLocaleString('en-US')} bytes`:'Enter a positive disk capacity.';
  $('.storage-saving').hidden = !(after > 0 && before > 0 && before !== after);
  const diskScale=Math.max(before,after||0,1);
  $('#storage-capacity-original').style.width=`${before/diskScale*100}%`;
  $('#storage-capacity-target').style.width=`${Math.max(0,(after||0)/diskScale*100)}%`;
  $('.storage-capacity-rail').setAttribute('aria-label',`Disk capacity: ${bytes(before)} current, ${bytes(after)} planned. ${reductionText(before,after)}`);
  $('#storage-studio').classList.toggle('disk-shrinking',after>0&&after<before);
  const sourceParts=(inspection.partitions||[]).filter(part=>/^\/dev\/sda\d+$/.test(part.device));
  let proposed=sourceParts.map(part=>({...part}));
  if(plan?.layout?.partitions)proposed=plan.layout.partitions;
  const scale=Math.max(before,after||0,1);
  $('#storage-current-map').innerHTML=partitionMap(sourceParts,before,scale);$('#storage-current-map').setAttribute('aria-label',`Current disk ${bytes(before)}. ${sourceParts.map(part=>part.device+' '+bytes(part.size)).join(', ')}`);
  $('#storage-planned-map').innerHTML=partitionMap(proposed,after,scale);$('#storage-planned-map').setAttribute('aria-label',`Planned disk ${bytes(after)}. ${requested&&!plan?'Partition positions require plan validation.':proposed.map(part=>part.device+' '+bytes(part.size)).join(', ')}`);
  $('#storage-planned-map').classList.toggle('unvalidated',requested&&!plan);$('#storage-current-size').textContent=bytes(before);$('#storage-planned-size').textContent=after>0?bytes(after):'Invalid capacity';
  $('#storage-map-note').textContent=`Scale: ${bytes(scale)}. `+(requested&&!plan?'Check sizes to update this layout.':requested&&plan?.ready?'Validated layout.':requested?'Resolve the size blockers.':'Hatched areas are unallocated.');
  let fsBefore=0,fsAfter=0;
  for(const fs of storageFilesystems()) {
    const row=$$('[data-fs-device]').find(node=>node.dataset.fsDevice===fs.device);if(!row)continue;
    const field=storageSizeInputs().find(node=>node.dataset.rebuildDevice===fs.device);
    const planned=plan?.filesystems?.find(item=>item.device===fs.device);
    const current=Number(fs.size)||0, used=Number.isFinite(fs.used)?fs.used:null;
    const changed=enabled&&field&&Number(field.value)!==Math.ceil(current/MiB);
    const next=planned?.selected_size ?? (Number.isFinite(planned?.selected_size_mib) ? planned.selected_size_mib*MiB : changed ? Number(field.value)*MiB : current);
    fsBefore+=current;fsAfter+=Number.isFinite(next)?next:current;
    $('[data-fs-planned]',row).textContent=next>0?bytes(next):'Invalid';
    const automatic=$('.filesystem-auto-target',row);automatic.hidden=enabled||!planned||next===current;$('[data-fs-auto-size]',row).textContent=next>0?storageCapacityText(next):'Invalid';
    const max=Math.max(current,next||0,1);
    const track=$('.fs-track',row),bar=$('.fs-capacity',track);
    bar.style.width=`${Math.max(0,Math.min(100,(next||0)/max*100))}%`;
    $('.fs-original-capacity',row).style.width=`${current/max*100}%`;
    $('.fs-size-marker',row).style.left=`${Math.min(100,current/max*100)}%`;
    $('.fs-used',track).style.width=used===null?'0%':`${Math.min(100,used/Math.max(next||0,1)*100)}%`;
    track.setAttribute('aria-label',`${bytes(current)} current, ${bytes(next)} planned${used===null?', usage unavailable':', '+bytes(used)+' used'}`);
    $('[data-fs-difference]',row).textContent=next>0&&next!==current?`${bytes(Math.abs(current-next))} ${next<current?'less':'more'}`:'';
    row.classList.toggle('size-changed',next>0&&next!==current);
    const slider=$('[data-rebuild-slider]',row);if(slider&&field) { slider.max=Math.max(Number(slider.max),Number(field.value)||0);slider.value=field.value;slider.setAttribute('aria-valuetext',`${field.value} MiB`); }
    const minimum=Number(fs.minimum_size_mib);const tooSmall=changed&&next<current&&minimum&&Number(field.value)<minimum;
    const alert=$('[data-fs-alert]',row);alert.hidden=!tooSmall;alert.textContent=tooSmall?`Enter at least ${minimum.toLocaleString()} MiB.`:'';row.classList.toggle('size-blocked',Boolean(tooSmall));
  }
  $('#filesystem-reduction').textContent=fsBefore===fsAfter?'':`Filesystems: ${reductionText(fsBefore,fsAfter)}`;
  if(requested&&plan)renderStoragePlan(plan);
  for(const button of [$('#storage-plan-button'),$('#storage-fit-button')])if(button)button.disabled=wizardInspectionPending()||Boolean(studioSession().storageFitPending)||button.getAttribute('aria-busy')==='true';
}
function renderStoragePlan(plan) {
  const container=$('#storage-plan'),signature=JSON.stringify(plan);
  if(container.dataset.renderedPlan===signature&&$('.plan-status',container))return;
  container.dataset.renderedPlan=signature;
  const lines=items=>(items||[]).map(item=>`<li>${esc(item)}</li>`).join('');
  const estimate=value=>Number.isFinite(value)&&value>0?bytes(value):'Not determined';
  $('#storage-plan').innerHTML=`<div role="status" class="plan-status ${plan.ready?'ready':'blocked'}">${icon(plan.ready?'check':'info')}<strong>${plan.ready?'Storage plan ready':'Resolve storage blockers'}</strong></div>${plan.blockers?.length?`<ul class="plan-blockers" role="alert">${lines(plan.blockers)}</ul>`:''}<div class="plan-facts"><span>Method <strong>${plan.mode==='growth'?'Grow in place on a copy':plan.mode==='unchanged'?'Keep current sizes':plan.mode==='rebuild'?'Rebuild filesystems':'Not determined'}</strong></span><span>Minimum disk <strong>${estimate(plan.layout?.minimum_disk_size)}</strong></span><span>Working space <strong>${plan.ready&&plan.estimated_temporary_bytes===0?'Not needed':estimate(plan.estimated_temporary_bytes)}</strong></span></div>${plan.changes?.length?`<details><summary>Planned changes</summary><ul>${lines(plan.changes)}</ul></details>`:''}${plan.warnings?.length?`<details><summary>Checks & limitations (${plan.warnings.length})</summary><ul>${lines(plan.warnings)}</ul></details>`:''}`;
}
function beginStudioPlan(button) {
  const requestId=String(++studioState.requestId);
  if(button) {
    button.dataset.requestId=requestId;button.disabled=true;button.setAttribute('aria-busy','true');
    button.innerHTML='<span class="spinner" aria-hidden="true"></span>Checking…';
  }
  return requestId;
}
function finishStudioPlan(button,requestId,kind) {
  if(!button?.isConnected||button.dataset.requestId!==requestId)return;
  button.removeAttribute('aria-busy');button.disabled=wizardInspectionPending()||(kind==='storage'&&Boolean(studioSession().storageFitPending));
  button.innerHTML=icon('check')+(kind==='storage'?'Check sizes':'Check compatibility');
}
async function previewStorage(config=undefined,beforeBuild=false,disk=undefined,mountPolicy=undefined) {
  const imageId=state.selected,revision=state.editorRevision,snapshot=studioInspectionKey(),button=$('#storage-plan-button'),requestId=beginStudioPlan(button);notice('#storage-plan-error','');
  try {
    const body=storagePlanBody(config,disk,mountPolicy),signature=JSON.stringify(body);
    const plan=await requestPreview('storage',body,beforeBuild);
    if(state.selected!==imageId||state.editorRevision!==revision||studioInspectionKey()!==snapshot){if(beforeBuild)throw new Error('Storage choices changed. Check the current plan again.');return null;}
    studioSession().storage={signature,plan,snapshot};updateStorageStudio();renderStoragePlan(plan);
    if(beforeBuild&&(!plan.ready||plan.blockers?.length)){setTab('storage');throw new Error('Resolve the storage plan blockers before continuing.');}return plan;
  }catch(error){if(state.selected===imageId&&state.editorRevision===revision)notice('#storage-plan-error',errorText(error));if(beforeBuild){if(state.selected===imageId)setTab('storage');throw error;}return null;}
  finally{finishStudioPlan(button,requestId,'storage');}
}
async function fitStorageDisk() {
  const session=studioSession(),button=$('#storage-fit-button');
  if(session.storageFitPending||wizardInspectionPending()||!$('#storage-rebuild-enabled').checked)return;
  const imageId=state.selected,revision=state.editorRevision,snapshot=studioInspectionKey();
  session.storageFitPending=true;button.disabled=true;button.setAttribute('aria-busy','true');
  button.innerHTML='<span class="spinner" aria-hidden="true"></span>Calculating…';updateStorageStudio();wizardUpdate();
  try {
    // A bounded undersized preview selects the safe packing/rebuild planner.
    const plan=await previewStorage(undefined,false,1/1024);
    if(!plan||state.selected!==imageId||state.editorRevision!==revision||studioInspectionKey()!==snapshot)return;
    const minimum=plan.layout?.minimum_disk_size;
    if(!Number.isFinite(minimum)||minimum<=0)return;
    const field=$('#disk-size'),scale=$('#disk-size-unit').value==='gb'?1e9:GiB;
    field.value=String(Math.ceil(minimum/scale*100)/100);field.dispatchEvent(new Event('input',{bubbles:true}));
    await previewStorage();
  } finally {
    session.storageFitPending=false;
    if(button.isConnected) {button.removeAttribute('aria-busy');button.innerHTML=icon('image')+'Fit to filesystems';}
    updateStorageStudio();wizardUpdate();
  }
}
function setStorageCapacityMode(mode) {
  const field=$('#disk-size'),unit=$('#disk-size-unit').value,session=studioSession();
  if(mode==='keep') {
    if(field.value)session.customCapacity={value:field.value,unit};
    field.value='';
  } else if(!field.value) {
    const saved=session.customCapacity;
    field.value=saved?(saved.unit===unit?saved.value:String(Number(saved.value)*(saved.unit==='gb'?1e9:GiB)/(unit==='gb'?1e9:GiB))):String(Number(studioImage()?.inspection?.virtual_size||0)/(unit==='gb'?1e9:GiB));
  }
  field.dispatchEvent(new Event('input',{bubbles:true}));
  if(mode==='custom')field.focus({preventScroll:true});
}
function syncFilesystemInput(device,fromDisplay=false,fromSlider=false) {
  const row=$$('[data-fs-device]').find(node=>node.dataset.fsDevice===device);if(!row)return;
  const field=$('[data-rebuild-device]',row),display=$('[data-fs-size-input]',row),unit=$('[data-fs-size-unit]',row);
  if(!field||!display)return;
  if(fromSlider&&unit.value==='gib'&&storageDisplayUnit(Number(field.value))==='mib')unit.value='mib';
  const scale=unit.value==='gib'?1024:1;
  display.min=String(32/scale);
  display.step=unit.value==='gib'?'any':'1';
  if(fromDisplay)field.value=display.value&&Number.isFinite(display.valueAsNumber)?String(Math.ceil(display.valueAsNumber*scale)):'';
  else display.value=field.value?String(Number(field.value)/scale):'';
}
function renderPlatformStudio() {
  return `<section id="platform-studio" class="platform-studio">
    <div class="studio-section-heading"><h3>Hardware compatibility</h3>${helpHint('Hardware compatibility is checked automatically. Existing guest drivers are preserved when they support the destination; preparation runs only when needed.','Hardware compatibility')}</div>
    <div id="platform-controls">
      ${!studioImage()?.inspection?.platform?'<div class="notice warning">Hardware checks require a new inspection. <button type="button" class="button ghost small" data-action="refresh-inspection">Refresh inspection</button></div>':''}
      <input type="hidden" id="platform-strategy" value="auto">
      ${renderDestinationProfile()}
      ${renderBootMigration()}
      <div class="notice warning" id="platform-provider-warning"></div>
      <details class="editor-disclosure platform-advanced-options" id="platform-advanced" data-disclosure="platform-advanced"><summary>Hardware overrides <span class="disclosure-meta">Advanced</span></summary><div class="details-content"><div class="platform-direction"><label class="field">Previous platform<select id="platform-source"><option value="unknown" selected>Not specified</option><option value="vm">Virtual machine</option><option value="bare_metal">Bare metal</option></select>${helpHint('Leave unspecified when the previous platform is unknown. Preparation follows the destination; inspection does not establish where the image last ran.','Source type')}</label><span class="direction-arrow" aria-hidden="true">${icon('arrow')}</span><label class="field">Target type<select id="platform-target"><option value="bare_metal">Bare metal</option><option value="vm" selected>Virtual machine</option></select></label></div>
      <div class="form-grid"><label class="field">Boot attachment<select id="platform-boot"><option value="iscsi">Firmware iSCSI</option><option value="paravirtualized" selected>Paravirtualized</option>${sourceArchitecture()==='x86_64'?'<option value="ide">Emulated IDE (Intel OCI VM)</option><option value="virtio_blk_legacy">Transitional VirtIO block (legacy BIOS VM)</option>':''}</select>${helpHint('Choose the target attachment. Firmware iSCSI uses target-provided iBFT; optional firmware discovery alone does not mean the guest requires network root.','Boot attachment')}</label><label class="field">Network attachment<select id="platform-network"><option value="vfio">Physical / VFIO</option><option value="paravirtualized" selected>Paravirtualized</option><option value="accelerated">Accelerated PV</option>${sourceArchitecture()==='x86_64'?'<option value="e1000">Emulated E1000</option>':''}</select>${helpHint('CNIC bare metal uses Paravirtualized. Supported Ax VMs default to Accelerated PV. Physical / VFIO requires a matching NIC driver.','Network attachment')}</label></div>
      <div id="platform-nic-advanced"><label class="field" id="platform-nic-field">Target NIC driver<select id="platform-nic"><option value="">Select target driver</option><option value="auto">Automatic (available drivers)</option>${['ixgbe','ixgbevf','i40e','iavf','mlx4_en','mlx5_core','bnxt_en'].map(driver=>`<option value="${driver}">${driver}</option>`).join('')}</select>${helpHint('Choose the Linux driver for the physical network adapter on the destination. Where available, Automatic includes the drivers found across every guest kernel.','Target NIC driver')}</label></div>
      </div></details>
      <div id="platform-accelerated-note" class="notice warning" hidden>Accelerated PV is shape-dependent. Confirm image and regional schema support, then test the OCI launch.</div>

      <details class="editor-disclosure" id="platform-write-options" data-disclosure="platform-options" hidden><summary>Preparation options <span class="disclosure-meta">Network, console & packages</span></summary><div class="details-content platform-options">
        <label class="check-field"><input type="checkbox" id="platform-configure-network" checked><span>Configure network startup${helpHint('Replaces machine-bound network profiles with portable DHCP and prepares early networking when required.','Network startup')}</span></label>
        <label class="check-field"><input type="checkbox" id="platform-serial-console" checked><span>Enable serial console${helpHint(sourceArchitecture()==='aarch64'?'Enables ttyAMA0 at 115200 baud and a serial login service for ARM64.':sourceArchitecture()==='x86_64'?'Enables ttyS0 at 115200 baud and a serial login service for x86_64.':'Enables the guest-supported serial console after architecture checks.','Serial console')}</span></label>
        <label class="check-field"><input type="checkbox" id="platform-install-packages" checked><span>Install required packages${helpHint('Install missing hardware preparation tools from the guest’s repositories during the build.','Package installation')}</span></label>
      </div></details>
      <div class="notice error" id="platform-preserve-conflict" role="alert" hidden>Preserve &amp; validate requires OCI guest preparation off. <button type="button" class="button ghost small" id="platform-preserve-validate-button" data-studio-action="platform-validate-oci">Use validate-only</button></div>
      <div class="platform-oci-note" id="platform-oci-note" hidden></div>
      <div class="plan-action-row"><button type="button" class="button secondary" id="platform-plan-button" data-studio-action="platform-preview">${icon('check')}Check compatibility</button></div>
      <div id="platform-plan-error" class="notice error" role="alert" hidden></div><div id="platform-plan" class="studio-plan"></div>
    </div></section>`;
}
function effectivePlatformStrategy() {
  // OCI summaries also render while the hardware controls are unmounted.
  const profile = $('#destination-profile');
  if (!profile) return null;
  // Custom hardware settings explicitly request preparation.
  if (profile.value === 'custom') return 'reconfigure';
  const result = studioSession().destination;
  if (!result || result.snapshot !== studioInspectionKey() || result.selection !== JSON.stringify(destinationSelection())) return null;
  return result.platform_migration?.strategy ?? null;
}
function getPlatformMigrationConfig() {
  const destinationIssue=destinationConfigurationIssue();if(destinationIssue)throw editorError(destinationIssue,'#destination-shape');
  const strategy=effectivePlatformStrategy(),preserve=strategy==='preserve';
  if(!['preserve','reconfigure'].includes(strategy))throw editorError('Resolve the automatic destination behavior before continuing.','#destination-shape');
  const packages=$('#platform-install-packages');
  const config={enabled:true,strategy,source:$('#platform-source').value,target:$('#platform-target').value,boot_attachment:$('#platform-boot').value,network_attachment:$('#platform-network').value,nic_driver:$('#platform-network').value==='vfio'?($('#platform-nic').value||null):null,install_packages:!preserve&&!packages.disabled&&packages.checked,configure_network:!preserve&&$('#platform-configure-network').checked,configure_serial_console:!preserve&&$('#platform-serial-console').checked};
  const guided = $('#destination-profile').value !== 'custom' && studioSession().destination?.platform_migration;
  if (guided?.kernel_profile) config.kernel_profile = guided.kernel_profile;
  if (guided?.native_nic_shape) config.native_nic_shape = guided.native_nic_shape;
  if(platformPreserveConflict())throw editorError('Turn off OCI guest preparation to preserve the existing hardware configuration.','#platform-preserve-validate-button');
  if ((config.boot_attachment==='ide' || config.network_attachment==='e1000') &&
      (config.target!=='vm' || config.boot_attachment!=='ide' || config.network_attachment!=='e1000')) {
    throw editorError('Select a VM with an IDE boot disk and E1000 networking for emulated mode.','#platform-boot');
  }
  if(config.network_attachment==='vfio'&&!config.nic_driver)throw editorError('Choose Automatic or the NIC driver for the destination hardware.','#platform-nic');
  return config;
}
function platformPreserveConflict() { return Boolean(effectivePlatformStrategy()==='preserve'&&$('input[name="target"]:checked')?.value==='oci'&&$('#oci-enabled')?.checked&&$('#oci-prepare')?.checked); }
function updatePlatformPreserveConflict() { for(const id of ['platform-preserve-conflict','oci-platform-preserve-conflict']) { const node=$(`#${id}`);if(node)node.hidden=!platformPreserveConflict(); } }
function preservePlatformConfiguration() {
  if($('#oci-prepare'))$('#oci-prepare').checked=false;
  studioSession().pendingOciPlatformSync=false;
  if($('#oci-enabled')?.checked)markOciChanged();else updateDisclosureSummaries();
}
function syncOciPlatformChoices() {
  if($('#destination-profile')?.value!=='custom')return;
  if(effectivePlatformStrategy()==='preserve'){studioSession().pendingOciPlatformSync=false;return;}
  if($('input[name="target"]:checked')?.value!=='oci'){studioSession().pendingOciPlatformSync=true;return;}
  studioSession().pendingOciPlatformSync=false;
  const boot={iscsi:'ISCSI',ide:'IDE',paravirtualized:'PARAVIRTUALIZED'}[$('#platform-boot').value],network={e1000:'E1000',vfio:'VFIO',paravirtualized:'PARAVIRTUALIZED',accelerated:'ACCELERATEDPV'}[$('#platform-network').value];
  const settings={'Storage.BootVolumeType':boot,'Network.AttachmentType':network,'Compute.LaunchMode':boot==='ISCSI'&&network==='VFIO'?'NATIVE':boot==='PARAVIRTUALIZED'&&['PARAVIRTUALIZED','ACCELERATEDPV'].includes(network)?network:'CUSTOM'};
  if (!boot) return;
  if (boot==='IDE' && network==='E1000') {
    Object.assign(settings, {'Compute.LaunchMode':'EMULATED','Compute.Firmware':'BIOS','Storage.LocalDataVolumeType':'SCSI','Storage.RemoteDataVolumeType':'SCSI'});
  }
  if($('#platform-target').value==='bare_metal')settings['Compute.Firmware']='UEFI_64';
  const unavailable=Object.entries(settings).filter(([key,value])=>{const input=$$('[data-oci-default]').find(node=>node.dataset.ociDefault===key);return !input||![...input.options].some(option=>option.value===JSON.stringify(value));}).map(([key])=>key);
  if(unavailable.length) {
    const customKept=unavailable.length===1&&unavailable[0]==='Compute.LaunchMode'&&$$('[data-oci-default]').find(node=>node.dataset.ociDefault==='Compute.LaunchMode')?.value===JSON.stringify('CUSTOM');
    const note=$('#platform-oci-note');note.className=`notice ${customKept?'warning':'error'}`;
    note.textContent=`Automatic sync could not select ${unavailable.map(key=>`${settings[key]} for ${key}`).join(', ')}. Existing OCI choices were kept.${customKept?' CUSTOM remains selected; review the attachments under OCI compatibility.':' Review the OCI choices or load a regional schema that supports these preferences.'}`;
    if($('#oci-enabled')?.checked)markOciChanged();else updateDisclosureSummaries();return;
  }
  for(const [key,value] of Object.entries(settings)) {
    const input=$$('[data-oci-default]').find(node=>node.dataset.ociDefault===key);
    input.value=JSON.stringify(value);$$('[data-oci-allowed]').filter(node=>node.dataset.ociAllowed===key).forEach(node=>node.checked=node.value===JSON.stringify(value));
    if(key==='Compute.Firmware'){state.ociFirmwareEdited=true;if($('#oci-firmware-confirm'))$('#oci-firmware-confirm').checked=true;}
  }
  if($('#oci-launch-mode'))$('#oci-launch-mode').value=settings['Compute.LaunchMode'];
  if (settings['Compute.LaunchMode']==='EMULATED') {
    for (const key of ['Storage.ConsistentVolumeNaming','Storage.ParaVirtualization.EncryptionInTransit']) {
      setOciCapability(key, {default_value:false});
    }
    for (const id of ['oci-prepare','oci-install-packages','oci-configure-cloud-init','oci-configure-network','oci-configure-serial']) {
      $('#'+id).checked=false;
    }
  }
  $('#platform-oci-note').className='platform-oci-note';$('#platform-oci-note').textContent='Attachments synced with OCI.';
  if($('#oci-enabled')?.checked)markOciChanged();else updateDisclosureSummaries();
}
function updatePlatformStudio() {
  if(!$('#platform-studio'))return;
  const preserve=effectivePlatformStrategy()==='preserve',bare=$('#platform-target').value==='bare_metal',oci=$('input[name="target"]:checked')?.value==='oci';
  const legacy=['virtio_blk_legacy','ide'].includes($('#platform-boot').value);
  const profile=selectedDestinationProfile();
  const nativeEl5=profile?.kernel_profile==='el5_uek6_bm',installKernel=Boolean(profile?.kernel_profile);
  const serial=$('#platform-serial-console');
  serial.disabled=legacy||nativeEl5;
  if(serial.disabled)serial.checked=nativeEl5;
  const packages=$('#platform-install-packages');
  packages.disabled=preserve||legacy||installKernel;
  packages.closest('label').hidden=packages.disabled;
  $('#platform-configure-network').disabled=nativeEl5;
  updateDestinationNicControl(profile);
  if(nativeEl5)$('#platform-configure-network').checked=true;
  $('#platform-write-options').hidden=preserve;
  updatePlatformPreserveConflict();
  $('#platform-provider-warning').hidden=!bare;
  $('#platform-provider-warning').textContent=oci?'Experimental: OCI BYOI does not support bare metal. Test the output on the target hardware.':'Experimental hardware preparation. A destination boot test is required.';
  const accelerated=$('#platform-accelerated-note'),issue=oci?ociAcceleratedSchemaError():'';
  accelerated.hidden=$('#platform-network').value!=='accelerated';accelerated.className=`notice ${issue?'error':'warning'}`;accelerated.textContent=issue||'Accelerated PV is shape-dependent. Confirm image and regional schema support, then test the destination launch.';
  const note=$('#platform-oci-note');note.hidden=preserve||!oci||!note.textContent;
  const button=$('#platform-plan-button');button.disabled=wizardInspectionPending()||button.getAttribute('aria-busy')==='true';
}
function platformPlanBody(config=undefined,recipe=null) {
  const selected=config===undefined?getPlatformMigrationConfig():config;
  return {target:recipe?recipe.target:($('input[name="target"]:checked')?.value||'oci'),platform_migration:selected,mount_policy:recipe?recipe.mount_policy:getMountPolicy(),allow_network:recipe?recipe.allow_network:requiredDownloadsEnabled(),...((recipe?recipe.boot_migration:getBootMigrationConfig())?{boot_migration:recipe?recipe.boot_migration:getBootMigrationConfig()}:{}),...((recipe?recipe.oci:($('input[name="target"]:checked')?.value==='oci'&&$('#oci-enabled').checked?getOciConfig():null))?{oci:recipe?recipe.oci:getOciConfig()}:{} )};
}
function renderPlatformPlan(plan) {
  const container=$('#platform-plan'),signature=JSON.stringify(plan);
  if(container.dataset.renderedPlan===signature&&$('.plan-status',container))return;
  container.dataset.renderedPlan=signature;
  const lines=items=>(items||[]).map(item=>`<li>${esc(typeof item==='string'?item:JSON.stringify(item))}</li>`).join('');
  const preserve=(plan.strategy||$('#platform-strategy').value)==='preserve',assessment=plan.portability,ready=plan.ready&&!plan.blockers?.length;
  const rootLabel={local:'Local root',optional_firmware_iscsi:'Local root · optional iSCSI discovery',mandatory_network:'Network root required',unknown:'Not established'}[assessment?.root_transport]||'Not established';
  const assessmentDetails=assessment?`<details class="platform-portability-evidence"><summary>Offline evidence${assessment.checks?.length?` · ${assessment.checks.length} checks`:''}</summary><ul>${(assessment.checks||[]).map(check=>`<li><strong>${esc(check.label||check.id)} · ${esc(check.status)}</strong>${check.evidence?.length?`<ul>${lines(check.evidence)}</ul>`:''}</li>`).join('')}</ul>${assessment.kernels?.length?`<div class="table-wrap"><table><thead><tr><th>Kernel</th><th>Offline status</th><th>Missing drivers</th></tr></thead><tbody>${assessment.kernels.map(kernel=>`<tr><td><code>${esc(kernel.version)}</code></td><td>${esc(kernel.status)}</td><td>${esc([...(kernel.missing_installed||[]),...(kernel.missing_initramfs||[])].filter((value,index,list)=>list.indexOf(value)===index).join(', ')||'None reported')}</td></tr>`).join('')}</tbody></table></div>`:''}${assessment.dual_environment?`<p class="module-list"><strong>VM + bare metal prerequisites</strong> ${esc(assessment.dual_environment.status||'unknown')} ${helpHint('Offline evidence only. A target may need a matching physical NIC driver; an available driver bundle does not identify that hardware or prove either environment boots.','Cross-environment evidence')}</p>`:''}</details>`:'';
  $('#platform-plan').innerHTML=`<div role="status" class="plan-status ${ready?'ready':'blocked'}">${icon(ready?'check':'info')}<strong>${ready?(preserve?'Offline prerequisites met':'Reconfiguration plan ready'):'Resolve hardware blockers'}</strong></div>${plan.blockers?.length?`<ul class="plan-blockers" role="alert">${lines(plan.blockers)}</ul>`:''}${assessment?.status==='unknown'?`<button type="button" class="button secondary small" data-action="refresh-inspection">${icon('activity')}Refresh inspection</button>`:''}<div class="plan-facts"><span>Firmware <strong>${esc(Array.isArray(plan.effective_firmware)?plan.effective_firmware.join(', '):plan.effective_firmware||'Not established')}</strong></span>${assessment?`<span>Root boot <strong>${esc(rootLabel)}</strong>${helpHint('Optional firmware iSCSI discovery can coexist with local root. Mandatory network-root arguments are assessed separately.','Root boot')}</span>`:`<span>Initramfs <strong>${esc(plan.initramfs_backend||'Not established')}</strong></span>`}<span>Boot verification <strong>Not tested</strong></span></div>${assessmentDetails}${plan.fstab_changes?.length?`<details class="editor-disclosure"><summary>Mount identifier changes <span class="disclosure-meta">${plan.fstab_changes.length}</span></summary><div class="details-content">${mountChangeList(plan.fstab_changes)}</div></details>`:''}${plan.required_modules?.length||plan.packages?.length?`<details><summary>Drivers & packages</summary>${plan.required_modules?.length?`<p class="module-list"><strong>Drivers</strong> ${plan.required_modules.map(esc).join(', ')}</p>`:''}${plan.packages?.length?`<p class="module-list"><strong>Packages</strong> ${plan.packages.map(esc).join(', ')}</p>`:''}</details>`:''}${plan.actions?.length?`<details><summary>${preserve?'Validation actions':'Planned changes'}</summary><ul>${lines(plan.actions)}</ul></details>`:''}${plan.warnings?.length?`<details><summary>Checks & limitations (${plan.warnings.length})</summary><ul>${lines(plan.warnings)}</ul></details>`:''}`;
}
async function previewPlatform(config=undefined,beforeBuild=false,recipe=null) {
  const imageId=state.selected,revision=state.editorRevision,snapshot=studioInspectionKey(),button=$('#platform-plan-button'),requestId=beginStudioPlan(button);notice('#platform-plan-error','');
  try {
    const body=platformPlanBody(config,recipe);if(!body.platform_migration)throw new Error('Enable platform preparation to check its prerequisites.');
    const plan=await requestPreview('platform',body,beforeBuild);
    if(state.selected!==imageId||state.editorRevision!==revision||studioInspectionKey()!==snapshot){if(beforeBuild)throw new Error('Platform choices changed. Check the current plan again.');return null;}
    studioSession().platform={signature:JSON.stringify(body),plan,snapshot};renderPlatformPlan(plan);
    if(beforeBuild&&(!plan.ready||plan.blockers?.length)){setTab('export');throw new Error('Resolve the platform plan blockers before continuing.');}return plan;
  }catch(error){if(state.selected===imageId&&state.editorRevision===revision)notice('#platform-plan-error',errorText(error));if(beforeBuild){if(state.selected===imageId)setTab('export');throw error;}return null;}
  finally{finishStudioPlan(button,requestId,'platform');}
}
function syncStudioEditor() { syncDestinationEditor(); if($('#disk-size-unit'))$('#disk-size-unit').dataset.previousUnit=$('#disk-size-unit').value;updateStorageStudio();updatePlatformStudio();try { const cached=studioSession().platform;if(cached?.signature===JSON.stringify(platformPlanBody())&&cached.snapshot===studioInspectionKey())renderPlatformPlan(cached.plan); }catch{}compactStudioHelp($('#recipe-form')||document); }
function invalidateStudioPlans(kind) {
  const node=$(`#${kind}-plan`);
  if(node)node.innerHTML=studioSession()[kind]?'<p class="storage-note">Settings changed. Recheck the plan.</p>':'';
  if(kind==='storage')updateStorageStudio();
  if(kind==='platform'&&$('#oci-enabled')?.checked)markOciChanged();
}
document.addEventListener('click',event=>{
  const help=event.target.closest('.help-toggle');if(help){event.preventDefault();const anchor=help.closest('.help-anchor'),pinned=anchor.classList.contains('pinned');closeHelp();if(!pinned){studioState.dismissedHelp.delete(anchor);openHelp(anchor);anchor.classList.add('pinned');}return;}
  if(event.target.closest('.help-popover')){event.preventDefault();return;}
  if(!event.target.closest('.help-anchor'))closeHelp();
  const button=event.target.closest('[data-studio-action]');if(!button)return;
  if(button.dataset.studioAction==='storage-preview')previewStorage();
  if(button.dataset.studioAction==='storage-fit')fitStorageDisk();
  if(button.dataset.studioAction==='platform-preview')previewPlatform();
  if(button.dataset.studioAction==='platform-validate-oci'){const preference=studioSession().destinationOciPrepare;if(preference){preference.prepare=false;preference.manual=true;}preservePlatformConfiguration();state.editorRevision++;invalidateStudioPlans('platform');updatePlatformStudio();}
});
document.addEventListener('mouseover',event=>{
  const anchor=event.target.closest('.help-anchor');if(!anchor)return;
  clearTimeout(studioState.helpCloseTimer);
  if(anchor.contains(event.relatedTarget)||studioState.dismissedHelp.has(anchor))return;
  clearTimeout(studioState.helpOpenTimer);
  studioState.helpOpenTimer=setTimeout(()=>{if(anchor.matches(':hover'))openHelp(anchor);},140);
});
document.addEventListener('mouseout',event=>{
  const anchor=event.target.closest('.help-anchor');
  if(anchor&&!anchor.contains(event.relatedTarget)){studioState.dismissedHelp.delete(anchor);scheduleHelpClose(anchor);}
});
document.addEventListener('focusin',event=>{const anchor=event.target.closest('.help-anchor');if(anchor&&!studioState.dismissedHelp.has(anchor))openHelp(anchor);});
document.addEventListener('focusout',event=>{
  const anchor=event.target.closest('.help-anchor');
  if(anchor&&!anchor.contains(event.relatedTarget)){
    anchor.classList.remove('pinned');
    studioState.dismissedHelp.delete(anchor);
    scheduleHelpClose(anchor);
  }
});
document.addEventListener('keydown',event=>{
  if(event.key!=='Escape')return;
  const anchor=$('.help-anchor.open');
  if(!anchor||!anchor.getClientRects().length)return;
  event.preventDefault();
  event.stopPropagation();
  studioState.dismissedHelp.add(anchor);
  closeHelp();
},true);
document.addEventListener('close',event=>{
  if(event.target.matches?.('dialog'))closeHelp();
},true);
document.addEventListener('input',event=>{
  const input=event.target;
  if(input.dataset.rebuildSlider){const field=storageSizeInputs().find(node=>node.dataset.rebuildDevice===input.dataset.rebuildSlider);if(field)field.value=input.value;syncFilesystemInput(input.dataset.rebuildSlider,false,true);}
  if(input.dataset.fsSizeInput)syncFilesystemInput(input.dataset.fsSizeInput,true);
  if(input.dataset.rebuildDevice)syncFilesystemInput(input.dataset.rebuildDevice);
  if(input.closest('#panel-storage')&&input.name!=='storage-capacity-mode')invalidateStudioPlans('storage');
  if(input.closest('#platform-controls'))invalidateStudioPlans('platform');
});
document.addEventListener('change',event=>{
  const input=event.target;
  if(input.name==='target'){if(input.value==='oci'&&studioSession().pendingOciPlatformSync)syncOciPlatformChoices();updatePlatformStudio();invalidateStudioPlans('platform');}
  if(input.name==='storage-capacity-mode')setStorageCapacityMode(input.value);
  if(input.id==='disk-size-unit'){const previous=input.dataset.previousUnit||'gib',value=getDiskCapacityBytes(previous);if(value!==null)$('#disk-size').value=String(value/(input.value==='gb'?1e9:GiB));input.dataset.previousUnit=input.value;invalidateStudioPlans('storage');}
  if(input.dataset.fsSizeUnit){syncFilesystemInput(input.dataset.fsSizeUnit);invalidateStudioPlans('storage');}
  if(input.id==='storage-rebuild-enabled'){updateStorageStudio();invalidateStudioPlans('storage');}
  if(['platform-source','platform-target'].includes(input.id)) {
    updatePlatformStudio();invalidateStudioPlans('platform');
  }
  if(['platform-boot','platform-network'].includes(input.id)){syncOciPlatformChoices();updatePlatformStudio();invalidateStudioPlans('platform');}
  if(['oci-enabled','oci-prepare'].includes(input.id)){updatePlatformPreserveConflict();invalidateStudioPlans('platform');}
  if(input.closest('#panel-storage'))updateStorageStudio();
});

window.addEventListener('scroll',event=>{
  const anchor=$('.help-anchor.open');
  if(!anchor||event.target.closest?.('.help-popover'))return;
  const button=$('.help-toggle',anchor), bounds=button.getBoundingClientRect();
  if(!button.getClientRects().length||bounds.bottom<0||bounds.top>innerHeight)closeHelp();
  else positionHelp(anchor);
},{capture:true,passive:true});
window.addEventListener('resize',()=>closeHelp());
