'use strict';

const exportsView = {rows:new Map(),open:new Set(),warnings:new Set()};
function exportWarnings(artifact) {
  return [...new Set((artifact.warnings||[]).map(value=>typeof value==='string'?value.trim():JSON.stringify(value)).filter(Boolean))];
}
function exportDate(value) {
  if(!value)return null;const date=new Date(value);if(!Number.isFinite(date.getTime()))return null;
  return {short:date.toLocaleString(undefined,{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}),full:date.toLocaleString(),iso:date.toISOString()};
}
function exportFileActions(artifact, compact=false) {
  if (artifact.format === 'oci' && artifact.oci_archive_blocker) return '';
  const upload = compact
    ? `<button type="button" class="button secondary small export-upload" data-s3="${esc(artifact.id)}" data-export-focus="upload" aria-label="Upload to S3 for ${esc(artifact.name)}">${icon('upload')}Upload to S3</button>`
    : `<button type="button" class="button secondary" data-s3="${esc(artifact.id)}" data-wizard-s3="${esc(state.selected)}">${icon('upload')}Upload to S3</button>`;
  return `<div class="${compact ? 'export-row-actions' : 'wizard-result-actions'}">${exportDownloadLinks(artifact, compact)}${upload}</div>`;
}
function exportDownloadLinks(artifact, compact=false) {
  const base = `/api/artifacts/${encodeURIComponent(artifact.id)}`;
  const name = libraryName('artifact', artifact);
  const label = {qcow2:'Download .qcow2', oci:'Download .oci'}[artifact.format] || 'Download';
  const link = (path, text, style, focus, hint='') => {
    const accessible = text === 'Download' ? `Download ${name}` : `${text} for ${name}`;
    return `<a class="button ${style}${compact ? ' small' : ''} export-download" href="${base}/${path}" download data-export-focus="${focus}" aria-label="${esc(accessible)}"${hint ? ` title="${esc(hint)}"` : ''}>${icon('download')}${esc(text)}</a>`;
  };
  const original = link('download', label, 'primary', 'download');
  if (artifact.format === 'qcow2' && artifact.oci_archive_available === true && !artifact.oci_archive_blocker) {
    return original + link('oci-archive', 'Download .oci', 'secondary', 'download-oci', 'The first download packages and verifies the exported disk.');
  }
  return original;
}
function exportOciConfigurationLink(artifact) {
  if (!artifact.oci_config || artifact.oci_config_blocker) return '';
  const shapes = artifact.shapeSelection ?? exportShapeSelection(artifact);
  const canReconcile = shapes?.shapes.length && !shapes.blocker
    && ['aarch64', 'x86_64'].includes(shapes.architecture)
    && (artifact.format === 'oci' || artifact.oci_archive_available === true);
  const hint = canReconcile
    ? 'After import, run apply-oci.py --image-id IMAGE_OCID --exact-shapes from this ZIP to keep only the selected shapes in OCI.'
    : 'Includes OCI CLI settings and image shape compatibility.';
  return `<span class="export-config-action"><a class="button secondary small" href="/api/artifacts/${encodeURIComponent(artifact.id)}/oci-bundle" download data-export-focus="oci">${icon('code')}OCI configuration (.zip)</a>${helpHint(hint, 'About the OCI configuration ZIP')}</span>`;
}
function exportShapeSelection(artifact) {
  const resolution = artifact.shape_compatibility_resolution;
  const configured = artifact.recipe?.oci?.import_options?.shape_compatibility;
  if (!resolution && !configured && !artifact.oci_config && artifact.target !== 'oci' && artifact.format !== 'oci') return null;
  const rows = Array.isArray(resolution?.effective_shapes) ? resolution.effective_shapes : configured;
  const shapeNames = items => Array.isArray(items)
    ? items.map(row => typeof row === 'string' ? row : row?.shape).filter(name => typeof name === 'string' && name.length)
    : [];
  const added = new Set(shapeNames(resolution?.added_shapes));
  const names = [...new Set(shapeNames(rows))];
  return {
    architecture: normalizeArchitecture(artifact.architecture),
    known: Array.isArray(rows) || artifact.oci_config?.compatible_shape_count === 0,
    shapes: names.map(name => ({name, matched: added.has(name)})),
    blocker: artifact.oci_archive_blocker || artifact.oci_config_blocker,
    applyAfterImport: artifact.oci_config && !artifact.oci_archive_blocker && !artifact.oci_config_blocker && names.some(name => name.startsWith('BM.')) ? artifact.id : null,
  };
}
function exportShapeMarkup(selection) {
  if (!selection) return '';
  const {architecture, known, shapes, blocker} = selection;
  const arch = architecture === 'aarch64' ? 'ARM64' : architecture;
  const badge = shape => `<li${shape.matched ? ' title="Automatically matched to the selected hardware profile"' : ''}>${esc(shape.name)}${shape.matched ? '<span class="export-shape-match">Matched</span>' : ''}</li>`;
  const list = rows => `<ul class="export-shape-list" aria-label="Selected OCI shapes">${rows.map(badge).join('')}</ul>`;
  const rest = shapes.slice(4);
  const afterImport = selection.applyAfterImport
    ? `<details class="export-more-shapes"><summary>Missing a shape after OCI import?</summary><p>To register the selected shapes and verify their limits, extract the <a href="/api/artifacts/${encodeURIComponent(selection.applyAfterImport)}/oci-bundle" download>OCI configuration ZIP</a> and run this command with the imported image’s OCID.</p><code>python3 apply-oci.py --image-id IMAGE_OCID</code></details>`
    : '';
  return `<div class="export-shapes"><p class="export-shapes-heading">Selected OCI shapes${arch ? ` <span>· ${esc(arch)}</span>` : ''}</p>${shapes.length
    ? list(shapes.slice(0,4)) + (rest.length ? `<details class="export-more-shapes"><summary>View ${rest.length} more ${rest.length === 1 ? 'shape' : 'shapes'}</summary>${list(rest)}</details>` : '')
    : `<p class="export-shapes-empty">${known ? `None selected ${helpHint(ociDefaultShapesHint, 'Default OCI shape compatibility')}` : 'Selection unavailable for this export'}</p>`}${blocker ? `<p class="export-shape-blocker"><strong>.oci unavailable.</strong> ${esc(blocker)}</p>` : ''}${afterImport}</div>`;
}
function exportModel(artifact) {
  const source=state.images.find(image=>image.id===artifact.image_id);
  return {id:artifact.id,name:libraryName('artifact',artifact),target:artifact.target,format:artifact.format,size:artifact.size,virtual_size:artifact.virtual_size,sha256:artifact.sha256,created_at:artifact.created_at,image_id:artifact.image_id,source:source?.name||artifact.source_name||null,shapeSelection:exportShapeSelection(artifact),oci_config:Boolean(artifact.oci_config),oci_config_blocker:artifact.oci_config_blocker,oci_archive_available:artifact.oci_archive_available===true,oci_archive_blocker:artifact.oci_archive_blocker,warnings:exportWarnings(artifact),error:artifact.error||null};
}
function exportEntryMarkup(item) {
  const key=encodeURIComponent(item.id),date=exportDate(item.created_at),provider=profiles[item.target]?.label||item.target||'Generic',format={gcp:'TAR.GZ',vhd:'VHD',qcow2:'QCOW2',raw:'RAW',oci:'OCI'}[item.format]||(item.format||'Image').toUpperCase();
  const isOpen=exportsView.open.has(item.id),warningsOpen=exportsView.warnings.has(item.id);
  const sourceShown = item.source && item.source !== item.name;
  const warningLabel = `${item.warnings.length} ${item.warnings.length === 1 ? 'warning' : 'warnings'}`;
  return `<div class="export-row-main">
    <div class="export-identity">
      <div class="export-name-line"><h2 id="export-title-${key}" class="export-name" tabindex="-1" data-export-focus="name">${esc(item.name)}</h2><span class="export-format">${esc(format)}</span></div>
      ${sourceShown ? `<p class="export-source-name">From ${esc(item.source)}</p>` : ''}
      <div class="export-meta">
        <span>${esc(provider)}</span><span aria-label="File size: ${esc(bytes(item.size))}">${bytes(item.size)}</span>
        ${date ? `<time datetime="${date.iso}" title="${esc(date.full)}">${esc(date.short)}</time>` : ''}
        <button type="button" class="export-toggle" data-export-toggle="${esc(item.id)}" data-export-focus="details" aria-expanded="${isOpen}" aria-controls="export-details-${key}" aria-label="Details for ${esc(item.name)}">Details<span class="export-chevron">${icon('arrow')}</span></button>
        ${item.warnings.length ? `<button type="button" class="export-warning-count" data-export-warnings="${esc(item.id)}" data-export-focus="warnings" aria-expanded="${warningsOpen}" aria-controls="export-warnings-${key}" aria-label="${warningLabel} for ${esc(item.name)}">${icon('info')}${warningLabel}</button>` : ''}
      </div>
      ${exportShapeMarkup(item.shapeSelection)}
    </div>
    ${exportFileActions(item,true)}
  </div>
  ${item.error ? `<div class="notice error export-error" role="alert">${esc(item.error)}</div>` : ''}
  <section class="export-detail-panel" id="export-details-${key}" aria-labelledby="export-title-${key}"${isOpen ? '' : ' hidden'}>
    <div class="export-detail-heading">
      <div class="export-secondary-actions">${exportOciConfigurationLink(item)}<a class="button secondary small" href="/api/artifacts/${key}/manifest" download data-export-focus="manifest">${icon('download')}Manifest</a></div>
      ${libraryActions('artifact',item)}
    </div>
    <dl class="export-properties">
      ${!sourceShown && (item.source || item.image_id) ? `<div><dt>Source image</dt><dd>${esc(item.source || item.image_id)}</dd></div>` : ''}
      ${date ? `<div><dt>Created</dt><dd><time datetime="${date.iso}">${esc(date.full)}</time></dd></div>` : ''}
      ${Number.isFinite(item.virtual_size) ? `<div><dt>Disk capacity</dt><dd>${bytes(item.virtual_size)}</dd></div>` : ''}
      ${Number.isFinite(item.size) ? `<div><dt>File size in bytes</dt><dd>${item.size.toLocaleString()}</dd></div>` : ''}
      <div class="export-checksum"><dt>SHA-256</dt><dd><code>${esc(item.sha256 || 'Not available')}</code></dd></div>
    </dl>
  </section>
  ${item.warnings.length ? `<ul class="export-warnings" id="export-warnings-${key}" aria-label="Warnings for ${esc(item.name)}"${warningsOpen ? '' : ' hidden'}>${item.warnings.map(warning=>`<li>${esc(warning)}</li>`).join('')}</ul>` : ''}`;
}
function exportEntry(id) { return exportsView.rows.get(id)?.element; }
function updateExportDisclosure(id,open) {
  const row=exportEntry(id);if(!row)return;
  if(open)exportsView.open.add(id);else exportsView.open.delete(id);
  $('[data-export-toggle]',row).setAttribute('aria-expanded',String(open));$('.export-detail-panel',row).hidden=!open;
}
function renderExports() {
  const host=$('#artifacts-content');if(!host)return;
  if(!state.artifacts.length){
    if(!$('.exports-empty',host))host.innerHTML=`<div class="exports-empty"><span class="large-icon">${icon('download')}</span><h2>No exports yet</h2><p>Build an image in the studio to create an export.</p><button type="button" class="button secondary" data-view="images">Open image studio</button></div>`;
    exportsView.rows.clear();exportsView.open.clear();exportsView.warnings.clear();return;
  }
  let list=$('.export-library',host);if(!list){host.innerHTML='<div class="export-library" role="list" aria-label="Exported images"></div>';list=$('.export-library',host);exportsView.rows.clear();}
  const active=document.activeElement,activeRow=active?.closest('[data-export-id]'),focus=activeRow?{id:activeRow.dataset.exportId,key:active.dataset.exportFocus}:null;
  const ids=new Set();
  state.artifacts.forEach((artifact,index)=>{
    const item=exportModel(artifact),signature=JSON.stringify(item);ids.add(item.id);let entry=exportsView.rows.get(item.id);
    if(!entry){const element=document.createElement('article');element.className='export-entry';element.dataset.exportId=item.id;element.setAttribute('role','listitem');element.setAttribute('aria-labelledby',`export-title-${encodeURIComponent(item.id)}`);entry={element,signature:null};exportsView.rows.set(item.id,entry);}
    if(entry.signature!==signature){entry.element.innerHTML=exportEntryMarkup(item);entry.signature=signature;}
    if(list.children[index]!==entry.element)list.insertBefore(entry.element,list.children[index]||null);
  });
  for(const [id,entry]of exportsView.rows)if(!ids.has(id)){entry.element.remove();exportsView.rows.delete(id);exportsView.open.delete(id);exportsView.warnings.delete(id);}
  if(focus?.key&&document.activeElement!==active){const row=exportEntry(focus.id);if(row)$$('[data-export-focus]',row).find(node=>node.dataset.exportFocus===focus.key)?.focus({preventScroll:true});}
}
function openExportArtifact(id, {details=true} = {}) {
  setView('artifacts');renderExports();const row=exportEntry(id);if(!row)return false;
  updateExportDisclosure(id,details);$('.export-name',row).focus({preventScroll:true});row.scrollIntoView({block:'start',behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth'});return true;
}
document.addEventListener('click',event=>{
  const button=event.target.closest('button');if(!button||button.disabled)return;
  if(button.dataset.exportToggle){const id=button.dataset.exportToggle;updateExportDisclosure(id,!exportsView.open.has(id));}
  if (button.dataset.exportWarnings) {
    const id = button.dataset.exportWarnings, row = exportEntry(id);
    if (!row) return;
    const warnings = $('.export-warnings', row);
    const open = warnings.hidden;
    if (open) exportsView.warnings.add(id);
    else exportsView.warnings.delete(id);
    warnings.hidden = !open;
    button.setAttribute('aria-expanded', String(open));
  }
});
