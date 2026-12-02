const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const physicalBmShapes = ['BM.Standard.E4.128', 'BM.Standard.E5.192', 'BM.Standard.E6.256', 'BM.Standard3.64'];
const cnicBmShapes = ['BM.Standard.E6.Ax.192', 'BM.Standard4.Ax.120'];

test('OCI preservation warning follows the mounted destination and its current resolution', () => {
  const warning = {hidden: false};
  const elements = {
    '#oci-platform-preserve-conflict': warning,
    '#oci-enabled': {checked: true},
    '#oci-prepare': {checked: true},
    'input[name="target"]:checked': {value: 'oci'},
  };
  const context = vm.createContext({
    document: {addEventListener() {}},
    window: {addEventListener() {}},
    state: {selected: 'arm', images: [{id: 'arm', inspected_at: 'first'}]},
    sourceArchitecture: () => 'aarch64',
    $: selector => elements[selector] ?? null,
  });
  for (const script of ['studio.js', 'destinations.js']) {
    const filename = join(__dirname, '../forge/static', script);
    vm.runInContext(readFileSync(filename, 'utf8'), context, {filename});
  }

  // OCI summaries can update before the hardware controls exist.
  context.updatePlatformPreserveConflict();
  assert.equal(warning.hidden, true);

  Object.assign(elements, {
    '#platform-studio': {},
    '#destination-profile': {value: 'auto'},
    '#platform-source': {value: 'unknown'},
    '#platform-nic': {value: ''},
  });
  context.studioSession().destination = {
    selection: JSON.stringify(context.destinationSelection()),
    snapshot: context.studioInspectionKey(),
    platform_migration: {strategy: 'preserve'},
  };
  context.updatePlatformPreserveConflict();
  assert.equal(warning.hidden, false);

  elements['#platform-source'].value = 'vm';
  context.updatePlatformPreserveConflict();
  assert.equal(warning.hidden, true);

  // Replacing the editor can also leave a previous resolution in the session.
  delete elements['#platform-studio'];
  delete elements['#destination-profile'];
  delete elements['#platform-source'];
  delete elements['#platform-nic'];
  context.updatePlatformPreserveConflict();
  assert.equal(warning.hidden, true);
});

test('Inspect shows the latest completed run and gives refresh progress and errors priority', () => {
  const listenerTarget = {addEventListener() {}};
  const context = vm.createContext({
    document: {...listenerTarget, querySelector: () => listenerTarget, querySelectorAll: () => []},
    window: listenerTarget, location: {hash: '#images'},
    fetch: () => new Promise(() => {}), // Leave the startup network request pending.
  });
  for (const script of ['wizard.js', 'activity.js', 'app.js']) {
    const filename = join(__dirname, '../forge/static', script);
    vm.runInContext(readFileSync(filename, 'utf8'), context, {filename});
  }
  const image = {id: 'x86', inspection_status: 'ready', inspected_at: '2026-11-30T18:45:20Z'};
  context.image = image;
  vm.runInContext('state.images = [image]; state.selected = image.id;', context);
  const inspect = () => context.bootSummary({}, 'overview');
  assert.match(inspect(), /Last inspected <time datetime="2026-11-30T18:45:20\.000Z"/);
  image.inspected_at = '2026-11-30T18:45:32Z';
  assert.ok(inspect().includes(new Date(image.inspected_at).toLocaleString()));
  for (const status of ['queued', 'running']) {
    image.inspection_status = status;
    assert.match(inspect(), /role="status">Refresh in progress/);
    assert.doesNotMatch(inspect(), /Last inspected/);
  }
  image.inspection_status = 'failed';
  image.inspection_error = 'Disk read failed';
  assert.match(inspect(), /role="alert">Inspection refresh failed: Disk read failed/);
  assert.doesNotMatch(inspect(), /Last inspected/);
});

test('the generic legacy VirtIO profile follows the inspected guest and chosen destination', () => {
  const target = {value: 'generic'};
  const image = {inspection: {platform: {}}};
  const context = vm.createContext({
    document: {addEventListener() {}},
    studioImage: () => image,
    sourceArchitecture: () => 'x86_64',
    $: selector => selector === 'input[name="target"]:checked' ? target : null,
  });
  const filename = join(__dirname, '../forge/static/destinations.js');
  vm.runInContext(readFileSync(filename, 'utf8'), context, {filename});
  const profile = {architecture: 'x86_64', boot_attachment: 'virtio_blk_legacy', shapes: []};

  assert.equal(context.destinationProfileEligible(profile), false);
  assert.equal(context.automaticDestinationId(), 'generic:x86_64:vm');
  image.inspection.platform.legacy_virtio = {selected_kernel: '2.6.18-398.el5', errors: []};
  assert.equal(context.destinationProfileEligible(profile), true);
  assert.equal(context.automaticDestinationId(), 'generic:x86_64:legacy-virtio-blk');
  target.value = 'oci';
  assert.equal(context.automaticDestinationId(), 'oci:x86_64:vm');
  image.inspection.platform.legacy_virtio.errors.push('Missing alternate boot evidence');
  assert.equal(context.destinationProfileEligible(profile), false);
});

test('GRUB Legacy OCI presets use the installed SCSI drivers even without an EL5 block profile', () => {
  const kernel = {modules: ['virtio_net', 'virtio_pci'], builtin: ['sd_mod', 'virtio_scsi']};
  const image = {inspection: {boot: {grub_legacy: {}, supported_firmware: ['BIOS']},
    platform: {kernels: {}}, oci_evidence: {kernels: {el6: kernel}}}};
  const context = vm.createContext({document: {addEventListener() {}},
    studioImage: () => image, sourceArchitecture: () => 'x86_64'});
  const filename = join(__dirname, '../forge/static/destinations.js');
  vm.runInContext(readFileSync(filename, 'utf8'), context, {filename});
  const profile = {architecture: 'x86_64', boot_attachment: 'paravirtualized',
    network_attachment: 'paravirtualized', shapes: ['VM.Standard.E4.Flex', 'VM.Standard.E5.Flex']};

  assert.equal(context.destinationProfileEligible(profile), true);
  image.inspection.platform.legacy_virtio = {selected_kernel: 'missing'};
  assert.equal(context.destinationProfileEligible(profile), false);
  image.inspection.platform.legacy_virtio.selected_kernel = 'el6';
  kernel.builtin = ['sd_mod', 'virtio_blk'];
  assert.equal(context.destinationProfileEligible(profile), false);
});

test('Automatic chooses Intel emulation for a compatible IDE guest that lacks VirtIO SCSI', () => {
  const profile = {id: 'oci:intel-emulated', architecture: 'x86_64', boot_attachment: 'ide'};
  const kernel = {modules: ['e1000'], builtin: ['piix']};
  const image = {inspection: {platform: {kernels: {el5: kernel}, emulated_ide: {selected_kernel: 'el5'}}}};
  const context = vm.createContext({document: {addEventListener() {}}, profile,
    studioImage: () => image, sourceArchitecture: () => 'x86_64',
    $: () => ({value: 'oci'})});
  const file = join(__dirname, '../forge/static/destinations.js');
  vm.runInContext(readFileSync(file, 'utf8'), context, {filename:file});
  vm.runInContext('destinationState.catalog = {profiles: [profile]}', context);
  assert.equal(context.destinationProfileEligible(profile), false);
  image.inspection.platform.emulated_ide_eligible = true;
  assert.equal(context.automaticDestinationId(), 'oci:intel-emulated');
  kernel.builtin.push('virtio_scsi');
  assert.equal(context.automaticDestinationId(), 'oci:x86_64:vm');
});

test('kernel installation requires an explicit eligible preset and the active recipe drops it after switching', () => {
  const image = {inspection: {platform: {}}};
  const fields = {
    'destination-profile': {value: 'oci:el5-modern-pv'}, 'platform-source': {value:'unknown'},
    'platform-target': {value:'vm'}, 'platform-boot': {value:'paravirtualized'},
    'platform-network': {value:'paravirtualized'}, 'platform-install-packages': {checked:false},
    'platform-configure-network': {checked:true}, 'platform-serial-console': {checked:false},
  };
  const ctx = vm.createContext({document:{addEventListener() {}},window:{addEventListener() {}},
    studioImage: () => image, sourceArchitecture: () => 'x86_64',
    $: selector => fields[selector.slice(1)] || null});
  for (const file of ['studio.js', 'destinations.js']) {
    const filename = join(__dirname, '../forge/static', file);
    vm.runInContext(readFileSync(filename,'utf8'),ctx,{filename});
  }
  const profile = {id:'oci:el5-modern-pv', architecture:'x86_64', kernel_profile:'el5_uek6'};
  ctx.studioImage = () => image;
  assert.equal(ctx.destinationProfileEligible(profile), false);
  image.inspection.platform.modern_kernel_uek6_eligible = true;
  assert.equal(ctx.destinationProfileEligible(profile), true);
  assert.equal(ctx.automaticDestinationId(), 'oci:x86_64:vm');
  ctx.studioSession = () => ({destination: {platform_migration: {kernel_profile:'el5_uek6'}}});
  ctx.effectivePlatformStrategy = () => 'reconfigure';
  ctx.destinationConfigurationIssue = () => '';
  ctx.platformPreserveConflict = () => false;
  assert.equal(ctx.getPlatformMigrationConfig().kernel_profile,'el5_uek6');
  fields['platform-serial-console'].checked = true;
  assert.equal(ctx.getPlatformMigrationConfig().configure_serial_console, true);
  fields['destination-profile'].value = 'custom';
  assert.equal(ctx.getPlatformMigrationConfig().kernel_profile, undefined);
});

function destinationPicker() {
  const image = {inspection:{boot:{mode:'bios',grub_legacy:true,supported_firmware:['BIOS']},
    platform:{modern_kernel_uek6_eligible:true}}};
  const select = () => ({
    dataset:{}, options:[],
    add(option) {
      this.options.push(option);
      option.remove = () => { this.options = this.options.filter(item=>item!==option); };
    },
    replaceChildren() { this.options = []; },
    querySelector(selector) { return selector === 'option[hidden]' ? this.options.find(option=>option.hidden) : null; },
    get selectedOptions() { return this.options.filter(option => option.value === this.value); },
  });
  const picker = select(), routes = select(), bootOptions = {};
  const fields = {'#destination-shape':picker, '#destination-profile':routes, '#destination-boot-options':bootOptions,
    '#platform-source':{value:'unknown'}, '#platform-nic':{value:'auto'}};
  const ctx = vm.createContext({document:{addEventListener(){}}, sourceArchitecture:()=>'x86_64',
    studioImage:()=>image, esc:s=>s, helpHint:()=>'',
    Option:class {constructor(label,value) { this.label=label; this.value=value; }},
    $:selector=>fields[selector]});
  const filename = join(__dirname, '../forge/static/destinations.js');
  vm.runInContext(readFileSync(filename,'utf8'),ctx,{filename});
  vm.runInContext(`destinationState.catalog={nic_drivers:['auto','mlx5_core'],profiles:[
    {id:'oci:el5-uek6-bm',shapes:['BM.Standard.E4.128','BM.Standard.E5.192'],target:'bare_metal',kernel_profile:'el5_uek6_bm',required_nic_driver:'mlx5_core'},
    {id:'oci:el5-uek6-bm-cnic',shapes:['BM.Standard.E6.Ax.192','BM.Standard4.Ax.120'],target:'bare_metal',kernel_profile:'el5_uek6_bm',required_nic_driver:'virtio_net'},
    {id:'oci:el5-uek6-bm-e6',shapes:['BM.Standard.E6.256'],target:'bare_metal',kernel_profile:'el5_uek6_bm',confirm_nic_driver:true},
    {id:'oci:el5-uek6-bm-e5',shapes:['BM.Standard.E5.192'],target:'bare_metal',kernel_profile:'el5_uek6_bm',group_id:'oci:el5-uek6-bm',required_nic_driver:'mlx5_core'},
    {id:'oci:other-bm',target:'bare_metal',shapes:['BM.Standard.E4.128','BM.Standard.E5.192'],firmware:'UEFI_64'},
    {id:'oci:el5-modern-pv',shapes:['VM.Standard.E4.Flex','VM.Standard.E5.Flex','VM.Standard.E6.Flex'],target:'vm',kernel_profile:'el5_uek6'},
    {id:'oci:VM.Standard3.Flex',shapes:['VM.Standard3.Flex'],target:'vm',boot_attachment:'paravirtualized'},
    {id:'oci:intel-emulated',shapes:['VM.Standard3.Flex'],target:'vm',boot_attachment:'ide'},
    {id:'generic:x86_64:vm',shapes:[],target:'vm',provider:'generic',label:'Generic x86_64 VM'},
  ].map(p=>({architecture:'x86_64',provider:'oci',...p}))}`,ctx);
  function options(group) {
    const html = ctx.renderDestinationProfile();
    const groupHtml = html.split(`<optgroup label="${group}">`)[1]?.split('</optgroup>')[0] || '';
    return Array.from(groupHtml.matchAll(/<option value="([^"]+)">([^<]*)<\/option>/g),
      ([,value,label]) => ({value,label}));
  }
  return {ctx, image, picker, routes, bootOptions, options};
}

const vmFlexShapes = ['VM.Standard.E4.Flex','VM.Standard.E5.Flex','VM.Standard.E6.Flex'];
const e4e5 = physicalBmShapes.slice(0,2);

test('Destination groups eligible VM and bare-metal shapes by their available boot configurations', () => {
  const {ctx,image,options} = destinationPicker();
  assert.deepEqual(options('Bare metal'), []);
  assert.match(ctx.renderDestinationProfile(), /firmware iSCSI/);
  image.inspection.platform.modern_kernel_uek6_bm_eligible = true;
  const labels = group => options(group).map(option => option.label).sort();
  assert.deepEqual(labels('Bare metal'), [e4e5.join(', '),cnicBmShapes.join(', '),physicalBmShapes[2]].sort());
  assert.deepEqual(labels('Virtual machines'), [vmFlexShapes.join(', ')]);
  assert.deepEqual(labels('Other destinations'), ['Generic x86_64 VM']);

  image.inspection.platform.modern_kernel_uek6_bm = {nic_drivers:['virtio_net']};
  assert.deepEqual(labels('Bare metal'), [cnicBmShapes.join(', ')]);
  image.inspection.platform.modern_kernel_uek6_bm.nic_drivers = ['mlx5_core'];
  assert.deepEqual(labels('Bare metal'), [e4e5.join(', '),physicalBmShapes[2]].sort());
  image.inspection.platform.modern_kernel_uek6_bm.nic_drivers = [];
  assert.deepEqual(labels('Bare metal'), []);
});

test('choosing a group resolves its shared profile and restoring a shape-specific draft keeps its guard', () => {
  const {ctx,image,routes,bootOptions,options} = destinationPicker();
  image.inspection.platform.modern_kernel_uek6_bm_eligible = true;
  const groupValue = options('Bare metal').find(row=>row.label===e4e5.join(', ')).value;
  ctx.setDestinationShape(groupValue);
  assert.equal(ctx.selectedDestinationProfileId(),'oci:el5-uek6-bm');
  assert.equal(bootOptions.hidden,true);
  assert.deepEqual(Array.from(ctx.destinationSelection().target_shapes),e4e5);
  assert.equal(ctx.destinationSelection().target_shape,undefined);

  ctx.restoreDestinationProfile(undefined,'oci:el5-uek6-bm-e5');
  assert.equal(ctx.selectedDestinationProfileId(),'oci:el5-uek6-bm-e5');
  assert.equal(ctx.destinationSelection().target_shape, e4e5[1]);
  ctx.restoreDestinationProfile(e4e5[1],'oci:el5-uek6-bm');
  assert.equal(ctx.selectedDestinationProfileId(),'oci:el5-uek6-bm');
  assert.equal(ctx.destinationSelection().target_shape,e4e5[1]);
  ctx.restoreDestinationProfile(groupValue,'oci:el5-uek6-bm');
  assert.deepEqual(Array.from(ctx.destinationSelection().target_shapes),e4e5);
  ctx.restoreDestinationProfile(undefined,'oci:el5-uek6-bm');
  assert.equal(ctx.selectedDestinationProfileId(),'oci:el5-uek6-bm');
  assert.equal(ctx.destinationSelection().target_shape,undefined);

  const vmValue = options('Virtual machines').find(row=>row.label===vmFlexShapes.join(', ')).value;
  ctx.setDestinationShape(vmValue);
  assert.equal(ctx.selectedDestinationProfileId(),'oci:el5-modern-pv');
  assert.deepEqual(Array.from(ctx.destinationSelection().target_shapes),vmFlexShapes);

  image.inspection.boot.grub_legacy = false;
  image.inspection.platform.emulated_ide_eligible = true;
  const intel = options('Virtual machines').filter(row=>row.label==='VM.Standard3.Flex');
  assert.equal(intel.length,1);
  ctx.setDestinationShape(intel[0].value);
  assert.equal(bootOptions.hidden,false);
  assert.deepEqual(routes.options.map(option=>option.label),['Guest kernel · paravirtualized','Existing kernel · emulated IDE and E1000']);
  ctx.restoreDestinationProfile('VM.Standard3.Flex','oci:intel-emulated');
  assert.equal(ctx.selectedDestinationProfileId(),'oci:intel-emulated');
  ctx.setDestinationShape('generic:x86_64:vm');
  assert.equal(ctx.selectedDestinationProfileId(),'generic:x86_64:vm');
  assert.equal(ctx.destinationSelection().target_shapes,undefined);
  ctx.setDestinationShape('custom');
  assert.equal(ctx.selectedDestinationProfileId(),null);
  image.inspection.platform.emulated_ide_eligible=false;
  assert.equal(ctx.automaticDestinationId(),'oci:x86_64:vm');
});

test('an extra eligible boot configuration separates one shape from the other members of its profile', () => {
  const {ctx,image,routes,bootOptions,options} = destinationPicker();
  vm.runInContext(`destinationState.catalog.profiles.push({
    id:'oci:amd-stock',architecture:'x86_64',provider:'oci',target:'vm',boot_attachment:'paravirtualized',
    shapes:['VM.Standard.E5.Flex','VM.Standard.E6.Flex']})`,ctx);
  // The stock route is unavailable to this BIOS disk until its selected kernel has VirtIO SCSI.
  assert.deepEqual(options('Virtual machines').map(row=>row.label),[vmFlexShapes.join(', ')]);
  image.inspection.platform.kernels = {stock:{modules:['virtio_pci','virtio_scsi','sd_mod']}};
  const rows = options('Virtual machines');
  const rest = vmFlexShapes.slice(1).join(', ');
  assert.deepEqual(rows.filter(row=>row.label.includes('VM.Standard.E')).map(row=>row.label).sort(),
    [vmFlexShapes[0],rest].sort());
  ctx.setDestinationShape(rows.find(row=>row.label===vmFlexShapes[0]).value);
  assert.equal(bootOptions.hidden,true);
  ctx.setDestinationShape(rows.find(row=>row.label===rest).value);
  assert.equal(bootOptions.hidden,false);
  assert.deepEqual(routes.options.map(option=>option.value),['oci:el5-modern-pv','oci:amd-stock']);
  routes.value = 'oci:amd-stock';
  assert.equal(ctx.selectedDestinationProfileId(),'oci:amd-stock');
  assert.deepEqual(Array.from(ctx.destinationSelection().target_shapes),vmFlexShapes.slice(1));
});

test('editing an LVM root keeps the exact size of a sector-aligned legacy boot partition', () => {
  const source = {id:'source', inspection:{storage:{filesystems:[
    {device:'/dev/sda1', size:106896384}, {device:'/dev/VolGroup00/root', size:10770972672},
  ]}}};
  const fields = [{dataset:{rebuildDevice:'/dev/sda1'},value:'102'},
                  {dataset:{rebuildDevice:'/dev/VolGroup00/root'},value:'12288'}];
  const ctx = vm.createContext({document:{addEventListener() {}},window:{addEventListener() {}},
    state:{selected:source.id,images:[source]}, $:()=>({checked:true}),
    $$:selector => selector === '[data-rebuild-device]' ? fields : []});
  const file=join(__dirname,'../forge/static/studio.js');
  vm.runInContext(readFileSync(file,'utf8'),ctx,{filename:file});
  assert.deepEqual(JSON.parse(JSON.stringify(ctx.getStorageResizeConfig().sizes)), [
    {device:'/dev/VolGroup00/root',size_mib:12288}
  ]);
  fields[0].value='128';
  assert.equal(ctx.getStorageResizeConfig().sizes[0].size_mib,128);
});

test('Inspect and Startup render imported evidence and SysV startup order', () => {
  const target={addEventListener() {}};
  const ctx=vm.createContext({document:{...target,querySelector:()=>target,querySelectorAll:()=>[]},
    window:target,location:{hash:'#images'},fetch:()=>new Promise(()=>{})});
  for(const file of ['wizard.js','activity.js','app.js']){
    const filename=join(__dirname,'../forge/static',file);
    vm.runInContext(readFileSync(filename,'utf8'),ctx,{filename});
  }
  const inspection={os:{arch:'x86_64',name:'CentOS 5.11'},sysv:{default_runlevel:'3',services:[
    {name:'sshd',start_order:55},{name:'cups',start_order:null},{name:'network',start_order:10},
  ]}};
  assert.match(ctx.renderGuestDetails(inspection),/SysV init/);
  ctx.fileEditor=()=>'';ctx.helpHint=()=>'';
  const startup=ctx.renderStartup(inspection);
  assert.match(startup,/Default runlevel 3/);
  assert.match(startup,/network<\/code>.*?S10.*?sshd<\/code>.*?S55.*?cups<\/code>/s);
  assert.doesNotMatch(startup,/Add service action|Systemd metadata|\/etc\/systemd/);
  assert.equal(ctx.renderImportedOciMetadata(), '');
  const archive=ctx.renderImportedOciMetadata({operating_system:'CentOS',operating_system_version:'5.11',
    launch_options:{launch_mode:'PARAVIRTUALIZED'},capability_count:0,shapes:['<unsafe>'],shape_count:1});
  for(const expected of ['CentOS','5.11','PARAVIRTUALIZED','&lt;unsafe&gt;']) assert.ok(archive.includes(expected));
  assert.match(archive,/Image capabilities<\/dt><dd>0</);
  assert.doesNotMatch(archive,/<unsafe>/);
});

test('the destination sets checked shape rows before the complete picker catalog arrives', async () => {
  const listener = {addEventListener() {}};
  const session = {};
  const fields = new Map();
  let rows = [];
  let requestedShapes;
  let finishCatalog;
  let changeDestination, scheduled;
  const confirmations = {'oci:el5-uek6-bm-e6':'BM.Standard.E6.256', 'oci:el5-uek6-bm-standard3':'BM.Standard3.64'};
  const ctx = vm.createContext({
    document: {...listener, querySelector: () => listener, querySelectorAll: () => []},
    window: listener, location: {hash: '#images'}, fetch: () => new Promise(() => {}),
    Option: class { constructor(label, value) { this.label = label; this.value = value; } },
  });
  for (const file of ['wizard.js', 'activity.js', 'destinations.js', 'app.js']) {
    ctx.document.addEventListener = (event, handler) => {
      if (file === 'destinations.js' && event === 'change') changeDestination = handler;
    };
    const filename = join(__dirname, '../forge/static', file);
    vm.runInContext(readFileSync(filename, 'utf8'), ctx, {filename});
  }
  vm.runInContext("state.selected='source';state.ociCatalog={capabilities:[{}]};", ctx);
  ctx.conditionalProfiles = Object.keys(confirmations).map(id=>({id, confirm_nic_driver:true}));
  vm.runInContext('destinationState.catalog={profiles:conditionalProfiles}',ctx);
  const field = selector => {
    if (!fields.has(selector)) fields.set(selector, {value:'', dataset:{}, isConnected:true});
    return fields.get(selector);
  };
  const noop = () => {};
  const selections = () => rows.map(row => row.value);
  ctx.document.querySelector=field;
  field('#oci-shapes').querySelectorAll = () => rows;
  Object.assign(ctx, {
    studioImage:()=>({id:'source'}), studioInspectionKey:()=>'inspection', studioSession:()=>session,
    previewContextKey:()=>'context', destinationSelection:()=>({profile_id:field('#destination-profile').value,nic_driver:field('#platform-nic').value}),
    scheduleDestinationResolution:options=>{scheduled=ctx.resolveDestinationProfile(options);},
    getPlatformMigrationConfig:()=>{
      if (session.destinationPending) throw Error('Waiting for the profile');
      return {};
    },
    getBootMigrationConfig:()=>null, getOciConfig:()=>{
      if(rows.some(row=>!row.value)) throw Error('Empty shape');
      return {shapes:selections()};
    },
    updateOciShapeResolution:noop, wizardInspectionPending:()=>false, requiredDownloadsEnabled:()=>false,
    readOciCapabilities:()=>({}), notice:noop, setDestinationLoading:noop, destinationOciForRegion:defaults=>defaults,
    destinationOciIssue:()=>'', applyDestinationPackageRequirements:noop, invalidateStudioPlans:noop,
    updateExport:noop, renderDestinationResult:noop, updatePlatformStudio:noop, syncDestinationEditor:noop, wizardUpdate:noop,
    applyDestinationOci:defaults=>{
      rows = defaults.import_options.shape_compatibility.map(({shape})=>({
        value:'', dataset:{requestedShape:shape},
        querySelectorAll:()=>[],
        replaceChildren(...options) { this.options = options; this.value = options[0].value; },
      }));
      ctx.updateOciShapeChoices();
    },
    api:async (path, options)=>{
      if (path.endsWith('/oci/shapes')) return new Promise(resolve=>{finishCatalog=resolve;});
      // A browser commits a focused number input on blur, even when changing
      // destination hid the input before the resolver response arrived.
      if (field('#boot-migration-section').hidden) ctx.document.activeElement?.blur();
      const effective_shapes = requestedShapes.map(shape=>({shape}));
      const selection = JSON.parse(options.body);
      const kernel = selection.profile_id.startsWith('oci:el5-uek6-bm') ? {kernel_profile:'el5_uek6_bm'} : {};
      if (confirmations[selection.profile_id]) Object.assign(kernel, {nic_driver:selection.nic_driver, native_nic_shape:confirmations[selection.profile_id]});
      return {ready:true, blockers:[], profile:{provider:'oci'}, platform_migration:{strategy:'reconfigure',...kernel},
        oci_defaults:{import_options:{shape_compatibility:effective_shapes}},
        shape_compatibility_resolution:{effective_shapes}};
    },
  });
  for (const [profile,names,driver] of [
    ['oci:el5-modern-pv',['VM.Standard.E4.Flex','VM.Standard.E5.Flex','VM.Standard.E6.Flex']],
    ['oci:el5-uek6-bm',physicalBmShapes.slice(0,2)],
    ['oci:el5-uek6-bm-cnic',cnicBmShapes],
    ['oci:el5-uek6-bm-e6',['BM.Standard.E6.256',...physicalBmShapes.slice(0,2)],'mlx5_core'],
    ['oci:el5-uek6-bm-e6',['BM.Standard.E6.256'],'i40e'],
    ['oci:el5-uek6-bm-standard3',['BM.Standard3.64',...physicalBmShapes.slice(0,2)],'mlx5_core'],
    ['oci:el5-uek6-bm-standard3',['BM.Standard3.64'],'i40e'],
    ['oci:el5-uek6-bm-e5',['BM.Standard.E5.192']],
    ['oci:intel-emulated',['VM.Standard3.Flex']],
    ['oci:bare-metal:BM.Standard.E4.128',physicalBmShapes],
  ]) {
    if (profile === 'oci:el5-uek6-bm-e5') {
      field('#boot-migration-section').hidden = false;
      field('#boot-migration-enabled').checked = true;
      ctx.document.activeElement = {
        closest: selector => selector === '#boot-migration-section' ? field(selector) : null,
        blur() {
          ctx.document.activeElement = null;
          vm.runInContext('state.editorRevision++', ctx);
        },
      };
    }
    field('#destination-profile').value = profile;
    requestedShapes = names;
    if (driver) {
      const nic = field('#platform-nic');
      Object.assign(nic, {id:'platform-nic',value:driver});
      scheduled = null;
      changeDestination({target:nic});
      assert.ok(scheduled);
      await scheduled;
      assert.equal(session.destination.platform_migration.native_nic_shape, confirmations[profile]);
      assert.equal(session.destination.platform_migration.nic_driver, driver);
    } else {
      await ctx.resolveDestinationProfile();
    }
    if (profile.startsWith('oci:el5-uek6-bm')) assert.equal(field('#oci-output-format').value, 'oci');
    assert.deepEqual(selections(), names);
    assert.deepEqual(ctx.currentOciShapeResolution().effective_shapes.map(row=>row.shape), names);
    assert.equal(ctx.compactShapeNames(names), names.join(', '));
    assert.ok(rows.every(row=>row.disabled));
    // The full per-row catalog remains authoritative, including any later exclusions.
    const allowed = driver ? names : names.slice(1);
    finishCatalog({shapes:allowed,row_shapes:rows.map(()=>allowed)});
    await new Promise(resolve=>setImmediate(resolve));
    assert.deepEqual(selections(), driver ? names : ['',...allowed]);
    if (!driver) assert.equal(ctx.currentOciShapeResolution(), null);
  }
});

function firmwareEditor({hardware = false} = {}) {
  const listener = {addEventListener() {}};
  const ctx = vm.createContext({
    document: {...listener, querySelector: () => listener, querySelectorAll: () => []},
    window: listener, location: {hash: '#images'}, fetch: () => new Promise(() => {}),
  });
  for (const script of ['wizard.js', 'activity.js', 'studio.js', 'destinations.js', 'downloads.js', 'app.js']) {
    const filename = join(__dirname, '../forge/static', script);
    vm.runInContext(readFileSync(filename, 'utf8'), ctx, {filename});
  }

  const fields = new Map();
  const field = id => {
    if (!fields.has(id)) fields.set(id, {
      id, value: '', defaultValue: '', checked: false, disabled: false, dataset: {},
      querySelector: select, querySelectorAll: () => [], setAttribute() {}, options:[],
      get selectedOptions() { return this.options.filter(option => option.value === this.value); },
      append(child) { child.parentElement = this; },
    });
    return fields.get(id);
  };
  function select(selector) {
    if (selector === 'input[name="target"]:checked') return field('target');
    if (selector === '[data-file="/etc/default/grub"]') return field('grub');
    return /^#[\w-]+$/.test(selector) ? field(selector.slice(1)) : null;
  }
  ctx.document.querySelector = select;
  const image = {id: 'source', inspected_at: 'first', inspection: {
    os: {arch: 'x86_64', distro: 'debian'},
    boot: {mode: 'bios', recommended_firmware: 'BIOS', supported_firmware: ['BIOS']},
    uefi_migration: {version: 1, guest: {tools: {}, efi_modules: false}},
  }};
  ctx.image = image;
  vm.runInContext('state.selected=image.id;state.images=[image]', ctx);
  field('recipe-form').dataset.imageId = image.id;
  field('destination-profile').value = 'custom';
  field('target').value = 'generic';
  field('output-format').value = 'qcow2';
  field('migration-esp-size').value = '768';
  field('platform-source').value = 'unknown';
  // Exercise the actual recipe, download planning and step validation. The other
  // editor panels are outside this fixture and contribute no preparation.
  Object.assign(ctx, {
    getSshAccessConfig: () => null, getDiskSizeGiB: () => null, getStorageResizeConfig: () => null,
    getMountPolicy: () => 'auto', updateDisclosureSummaries() {},
  });
  if (!hardware) ctx.getPlatformMigrationConfig = () => null;
  function resolve(id, firmware, action, migration = null) {
    field('destination-profile').value = id;
    const result = {
      profile: {id, target: 'vm', architecture: 'x86_64'},
      ready: true, firmware_action: {firmware, action, packages: []}, boot_migration: migration,
      selection: JSON.stringify(ctx.destinationSelection()), snapshot: ctx.studioInspectionKey(),
    };
    ctx.studioSession().destination = result;
    return result;
  }
  return {ctx, field, resolve, image};
}

test('a bare-metal NIC confirmation stays bound to its physical target when the export includes compatible shapes', () => {
  const {ctx, field, image} = firmwareEditor({hardware:true});
  const group = {id:'oci:el5-uek6-bm', kernel_profile:'el5_uek6_bm', network_attachment:'vfio', nic_driver:'mlx5_core'};
  const cnic = {...group, id:'oci:el5-uek6-bm-cnic', network_attachment:'paravirtualized', nic_driver:null};
  const e6 = {...group, id:'oci:el5-uek6-bm-e6', confirm_nic_driver:true, nic_driver:null};
  const intel = {...e6, id:'oci:el5-uek6-bm-standard3'};
  ctx.catalog = {profiles:[group, cnic, e6, intel], nic_drivers:['auto','mlx5_core','i40e','ixgbe']};
  vm.runInContext('destinationState.catalog=catalog',ctx);
  image.inspection.platform = {modern_kernel_uek6_bm:{nic_drivers:['virtio_net','mlx5_core','i40e']}};
  const select = field('destination-profile'), nic = field('platform-nic'), label = field('platform-nic-field');
  nic.options = ['',...ctx.catalog.nic_drivers].map(value=>({value}));
  field('platform-target').value = 'bare_metal';
  field('platform-boot').value = 'iscsi';
  field('platform-network').value = 'vfio';
  const choose = profile => {select.value=profile.id; ctx.applyDestinationNicDefault({changedProfile:true});};
  choose(group);
  assert.equal(nic.value,'mlx5_core');
  assert.equal(nic.disabled,true);
  choose(e6);
  assert.equal(nic.value,'');
  assert.equal(nic.disabled,false);
  assert.equal(label.parentElement,field('destination-nic-choice'));
  assert.deepEqual(nic.options.filter(option=>!option.disabled).map(option=>option.value),['','mlx5_core','i40e']);
  nic.value='i40e';
  ctx.applyDestinationNicDefault();
  assert.equal(nic.value,'i40e');
  ctx.effectivePlatformStrategy=()=>'reconfigure';
  ctx.destinationConfigurationIssue=()=>'';
  ctx.studioSession().destination={platform_migration:{kernel_profile:'el5_uek6_bm',native_nic_shape:'BM.Standard.E6.256'}};
  const config=ctx.getPlatformMigrationConfig();
  assert.equal(config.native_nic_shape,'BM.Standard.E6.256');
  assert.equal(config.nic_driver,'i40e');
  const review = field('panel-review');
  Object.assign(ctx, {
    wizardImage:()=>image, libraryName:()=>'CentOS 5', currentFirmwareDestination:()=>null, sshAccessReview:()=>[],
    getRecipe:()=>({target:'oci',output_format:'oci',mount_policy:'preserve',services:[],files:[],packages_install:[],packages_remove:[],
      platform_migration:ctx.getPlatformMigrationConfig(),oci:{capabilities:{},guest:{prepare:false}}}),
  });
  for (const [driver,names] of [['mlx5_core',[physicalBmShapes[2],...physicalBmShapes.slice(0,2)]],['i40e',[physicalBmShapes[2]]]]) {
    nic.value=driver;
    ctx.currentOciShapeResolution=()=>({effective_shapes:names.map(shape=>({shape}))});
    ctx.wizardRenderReview();
    assert.ok(review.innerHTML.includes(`Confirmed ${driver} for BM.Standard.E6.256`));
    assert.ok(review.innerHTML.includes(`Matched shapes: ${names.join(', ')}<`));
    if (driver === 'i40e') assert.doesNotMatch(review.innerHTML, /BM\.Standard\.E[45]\./);
  }
  choose(intel);
  assert.equal(nic.value,'');
  ctx.studioSession().destination = {profile:intel, snapshot:ctx.studioInspectionKey(), nic_drivers:['ixgbe','mlx5_core']};
  ctx.updateDestinationNicControl(intel);
  assert.deepEqual(nic.options.filter(option=>!option.disabled).map(option=>option.value),['','mlx5_core','ixgbe']);
  nic.value='mlx5_core';
  choose(cnic);
  assert.equal(nic.value,'');
  assert.equal(label.parentElement,field('platform-nic-advanced'));
  select.value='custom';
  ctx.updateDestinationNicControl(ctx.selectedDestinationProfile());
  assert.ok(nic.options.every(option=>!option.disabled));
  nic.value='auto';
  assert.equal(ctx.getPlatformMigrationConfig().native_nic_shape,undefined);
});

test('hardware preparation installs missing packages by default and keeps the choice across destinations', async () => {
  const {ctx, field, image} = firmwareEditor({hardware:true});
  ctx.renderDestinationProfile = ctx.renderBootMigration = () => '';
  ctx.wizardInspectionPending = () => false;
  field('platform-plan-button').getAttribute = () => null;
  const packages = field('platform-install-packages'), label = {};
  packages.closest = () => label;
  packages.checked = /id="platform-install-packages" checked/.test(ctx.renderPlatformStudio());
  let strategy = 'reconfigure';
  ctx.effectivePlatformStrategy = () => strategy;
  ctx.destinationConfigurationIssue = () => '';
  image.inspection.platform = {version:1, tools:{'update-initramfs':true, lsinitramfs:true}};
  field('platform-boot').value = field('platform-network').value = 'paravirtualized';
  field('platform-target').value = 'vm';
  const recipe = () => { ctx.updatePlatformStudio(); return ctx.getRecipe(); };

  assert.equal(recipe().platform_migration.install_packages, true);
  assert.equal(recipe().allow_network, false);
  delete image.inspection.platform.tools.lsinitramfs;
  assert.equal(recipe().allow_network, true);
  ctx.applyDestinationPackageRequirements({required_packages:[]}, strategy);
  assert.equal(recipe().platform_migration.install_packages, true);
  packages.checked = false;
  ctx.applyDestinationPackageRequirements({required_packages:['initramfs-tools-core']}, strategy);
  assert.equal(recipe().platform_migration.install_packages, false);
  assert.equal(recipe().allow_network, false);

  packages.checked = true;
  vm.runInContext(`destinationState.catalog={profiles:[
    {id:'oci:el5-modern-pv',kernel_profile:'el5_uek6'},
    {id:'oci:el5-uek6-bm',kernel_profile:'el5_uek6_bm'},
    {id:'oci:el5-uek6-bm-cnic',kernel_profile:'el5_uek6_bm'},
    {id:'oci:el5-uek6-bm-e5',kernel_profile:'el5_uek6_bm'}]}`, ctx);
  for (const profile of ['oci:el5-modern-pv', 'oci:el5-uek6-bm', 'oci:el5-uek6-bm-cnic','oci:el5-uek6-bm-e5']) {
    field('destination-profile').value = profile;
    assert.equal(recipe().platform_migration.install_packages, false);
    assert.equal(label.hidden, true);
    assert.equal(recipe().allow_network, false);
  }
  field('destination-profile').value = 'custom';
  strategy = 'preserve';
  assert.equal(recipe().platform_migration.install_packages, false);
  assert.equal(recipe().allow_network, false);
  strategy = 'reconfigure';
  ctx.useCustomDestination = () => {};
  await ctx.resolveDestinationProfile();
  assert.equal(ctx.getRecipe().platform_migration.install_packages, true);
  assert.equal(label.hidden, false);
});

test('manual firmware migration is validated in Destination and follows the Custom recipe', async () => {
  const {ctx, field} = firmwareEditor();
  field('boot-migration-enabled').checked = true;
  field('migration-install-packages').checked = true;
  ctx.updateDestinationFirmwareControls();
  const requested = [];
  ctx.previewBootMigration = async (config, required, network) => {
    requested.push([config.esp_size_mib, required, network]);
  };

  await ctx.wizardValidateStep('boot', true);
  assert.deepEqual(requested, []);
  await ctx.wizardValidateStep('export', true);
  assert.deepEqual(requested, [[768, true, true]]);
  const recipe = ctx.getRecipe();
  assert.equal(recipe.boot_migration.esp_size_mib, 768);
  assert.equal(recipe.boot_migration.install_packages, true);
  assert.equal(recipe.allow_network, true);
  assert.equal(field('boot-migration-section').hidden, false);
});

test('named destinations discard manual migration settings and honor only current managed conversion', () => {
  const {ctx, field, resolve, image} = firmwareEditor();
  field('boot-migration-enabled').checked = true;
  field('migration-install-packages').checked = true;
  const prepared = {enabled: true, esp_size_mib: 512, install_packages: true};
  const managed = resolve('oci:BM.Standard3.64', 'UEFI_64', 'prepare', prepared);
  managed.firmware_action.packages = ['grub-efi-amd64-bin'];
  ctx.updateDestinationFirmwareControls();
  assert.equal(field('boot-migration-section').hidden, true);
  assert.equal(field('boot-migration-enabled').checked, false);
  assert.equal(ctx.getRecipe().boot_migration.esp_size_mib, 512);
  assert.equal(ctx.getRecipe().allow_network, true);
  assert.deepEqual(Array.from(ctx.requiredDownloadActions()[0].packages), ['grub-efi-amd64-bin']);

  // These special CentOS destinations each own their complete boot preparation.
  for (const [id, firmware, action] of [
    ['oci:el5-modern-pv', 'BIOS', 'keep'], ['oci:el5-uek6-bm-e5', 'UEFI_64', 'prepare'],
  ]) {
    resolve(id, firmware, action);
    ctx.updateDestinationFirmwareControls();
    assert.equal(ctx.getRecipe().boot_migration, undefined);
    assert.equal(ctx.getRecipe().allow_network, false);
  }
  // Neither a delayed resolver response nor a reinspection can authorize old work.
  ctx.studioSession().destination = managed;
  assert.equal(ctx.getBootMigrationConfig(), null);
  field('destination-profile').value = managed.profile.id;
  image.inspected_at = 'second';
  assert.equal(ctx.getBootMigrationConfig(), null);
  assert.equal(ctx.requiredDownloadsEnabled(), false);
});

test('destination summaries distinguish installed firmware, planned conversion and a firmware requirement', () => {
  const {ctx, field, resolve} = firmwareEditor();
  for (const [firmware, action, label] of [
    ['BIOS', 'keep', 'Keep BIOS'], ['UEFI_64', 'keep', 'Keep UEFI'],
    ['UEFI_64', 'prepare', 'Prepare UEFI'], ['UEFI_64', 'required', 'Requires UEFI'],
  ]) {
    ctx.renderDestinationResult(resolve('oci:test', firmware, action));
    assert.ok(field('destination-profile-summary').innerHTML.includes(label), label);
  }
});

test('restoring a manual conversion draft preserves its settings only for the Custom destination', () => {
  const {ctx, field, image} = firmwareEditor();
  const profile = field('destination-profile');
  profile.add = option => profile.options.push(option);
  profile.replaceChildren = () => { profile.options = []; };
  ctx.Option = class { constructor(label,value) { this.label=label; this.value=value; } };
  image.inspection.platform = {modern_kernel_uek6_bm_eligible:true};
  vm.runInContext(`destinationState.catalog={profiles:[
    {id:'oci:el5-uek6-bm-e5',provider:'oci',target:'bare_metal',architecture:'x86_64',
     kernel_profile:'el5_uek6_bm',shapes:['BM.Standard.E5.192']}]}`,ctx);
  const checkbox = field('boot-migration-enabled'), packages = field('migration-install-packages');
  checkbox.type = packages.type = 'checkbox';
  const size = field('migration-esp-size');
  field('recipe-form').querySelectorAll = selector => selector === 'input,select,textarea'
    ? [profile, checkbox, size, packages] : [];
  Object.assign(ctx, {restoreSshAccessDraft() {}, setTab() {}});

  for (const id of ['custom', 'oci:el5-uek6-bm-e5']) {
    ctx.restoreEditorDraft({fields: [
      {key: ['id', profile.id], value: id},
      {key: ['id', checkbox.id], checked: true},
      {key: ['id', size.id], value: '1024'},
      {key: ['id', packages.id], checked: false},
    ]});
    ctx.updateDestinationFirmwareControls();
    assert.equal(profile.value, id);
    if (id === 'custom') {
      assert.equal(ctx.getBootMigrationConfig().esp_size_mib, 1024);
      assert.equal(ctx.getBootMigrationConfig().install_packages, false);
    } else {
      assert.equal(checkbox.checked, false);
      assert.equal(ctx.getBootMigrationConfig(), null);
    }
  }
});
