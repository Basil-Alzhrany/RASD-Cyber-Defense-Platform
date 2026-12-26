'use strict';
const T = {};
`tag|Enterprise Cyber Defense Platform|منصة الدفاع السيبراني المؤسسي
overview|Security Overview|نظرة أمنية عامة
topology|Network Topology|مخطط الشبكة
live|Live Monitoring|المراقبة المباشرة
threats|Threat Detection|كشف التهديدات
incidents|Security Incidents|الحوادث الأمنية
firewall|Firewall Analytics|تحليلات الجدار الناري
investigation|Incident Investigation|التحقيق في الحوادث
reports|Evidence & Reports|الأدلة والتقارير
policies|Security Policies|السياسات الأمنية
settings|Settings|الإعدادات
reload|Reload data|إعادة تحميل البيانات
loading|Loading incident data…|جارٍ تحميل بيانات الحوادث…
error|Could not load /api/incidents. Check that Flask is running, then reload.|تعذّر تحميل ‎/api/incidents. تأكد من تشغيل Flask ثم أعد التحميل.
empty|No records to show.|لا توجد سجلات للعرض.
archive|Archive mode: recorded laboratory evidence, not real-time activity|وضع الأرشيف: أدلة مختبرية مسجلة وليست نشاطاً لحظياً
liveMode|API reports live mode|الواجهة تفيد بالوضع المباشر
noLive|Live monitoring is not active. This dataset is archived.|المراقبة المباشرة غير مفعّلة. هذه البيانات مؤرشفة.
total_incidents|Security incidents|الحوادث الأمنية
ids_alerts|IDS alerts|تنبيهات IDS
firewall_records|Firewall records|سجلات الجدار الناري
total_events|Total events|إجمالي الأحداث
matched_events|Correlated events|الأحداث المترابطة
unconfirmed_events|Unconfirmed detections|اكتشافات غير مؤكدة
firewall_only_events|Firewall-only events|أحداث الجدار الناري فقط
matched|Correlated|مترابطة
unconfirmed|Unconfirmed|غير مؤكدة
firewall_only|Firewall only|جدار ناري فقط
caveat|An unconfirmed detection is not a successful attack. A correlated incident may still contain unmatched events.|الاكتشاف غير المؤكد لا يعني نجاح الهجوم. وقد تتضمن الحادثة المترابطة أحداثاً غير مطابقة.
timeline|Security event timeline (first to last seen)|الخط الزمني (من أول إلى آخر ظهور)
activity|Network activity by zone (events)|نشاط الشبكة حسب المنطقة (أحداث)
dist|Incident status distribution|توزيع حالات الحوادث
recent|Recent security incidents|أحدث الحوادث
sources|Data source availability|توفر مصادر البيانات
present|Records present|توجد سجلات
absent|No records|لا توجد سجلات
incident_id|Incident ID|معرّف الحادثة
source|Source|المصدر
destination|Destination|الوجهة
source_zone|Source zone|منطقة المصدر
destination_zone|Destination zone|منطقة الوجهة
target_service|Targeted service|الخدمة المستهدفة
protocol|Protocol|البروتوكول
destination_port|Destination port|منفذ الوجهة
first_seen|First seen|أول ظهور
last_seen|Last seen|آخر ظهور
status|Status|الحالة
recommendation|Recommended action|الإجراء الموصى به
ids|IDS detection evidence|أدلة كشف IDS
fw|Firewall evidence|أدلة الجدار الناري
other|Events with unidentified source|أحداث مصدرها غير محدد
corr|Correlation results|نتائج ربط الأحداث
delta|Time difference between matched records|الفارق الزمني بين السجلات المتطابقة
nodelta|Not provided by the API|لم توفره الواجهة
select|Select an incident|اختر حادثة
search|Search IP, ID or service|ابحث بعنوان IP أو المعرّف أو الخدمة
blocked|Firewall block log present|يوجد سجل حظر من الجدار الناري
schematic|Logical lab topology. Highlighted links show the inferred route toward the firewall, not a packet capture. Red marks the firewall boundary when a block log is present.|مخطط منطقي للمختبر. المسار المميز استنتاج من اتجاه الحادثة وليس التقاطاً للحزم. يشير الأحمر إلى حدود الجدار الناري عند وجود سجل حظر.
json|Download JSON|تنزيل JSON
csv|Download CSV|تنزيل CSV
print|Print view|طباعة العرض
dataset|Dataset|مجموعة البيانات
parse_errors|Parse errors|أخطاء التحليل
p1|Unconfirmed detections are never reported as successful attacks.|لا تُعرض الاكتشافات غير المؤكدة على أنها هجمات ناجحة.
p2|Archived evidence is always labeled as archived.|تُوسم الأدلة المؤرشفة دائماً بأنها مؤرشفة.
p3|These are dashboard evidence-handling rules, not enforced firewall or IDS policies. The API provides no policy data.|هذه قواعد عرض الأدلة في اللوحة وليست سياسات مطبقة على الجدار الناري أو IDS. لا توفر الواجهة بيانات سياسات.
language|Language|اللغة
partial|Some records could not be parsed. Results may be incomplete.|تعذر تحليل بعض السجلات. قد تكون النتائج غير مكتملة.
noLog|No matching firewall log in this incident.|لا يوجد سجل حظر مطابق في هذه الحادثة.
unknownMode|Data mode unavailable|وضع البيانات غير متاح
event|Event|حدث
noEvidence|No record for this source|لا يوجد سجل لهذا المصدر
server|One server · three HTTPS services|خادم واحد · ثلاث خدمات HTTPS
flow|Expected direction - not captured path|الاتجاه المتوقع - ليس مساراً ملتقطاً
UNMATCHED_BOTH|Unmatched evidence from both|أدلة غير متطابقة من المصدرين
CORRELATED|Correlated|مترابطة
FIREWALL_ONLY|Firewall only|جدار ناري فقط
DETECTED_UNCONFIRMED|Detection unconfirmed|اكتشاف غير مؤكد
DETECTED_AND_BLOCKED|Detection with matching block log|اكتشاف مع سجل حظر مطابق`.split('\n').forEach(l => { const [k, en, ar] = l.split('|'); T[k] = [en, ar]; });

// RASD Live Interface
Object.assign(T, {
  liveMode: ['LIVE · Automatic refresh', 'مباشر · تحديث تلقائي'],
  liveUnavailable: ['Live monitoring unavailable', 'المراقبة المباشرة غير متاحة'],
  liveError: ['Collector unavailable or stale. Retrying automatically.', 'محرك المراقبة غير متاح أو بياناته قديمة. ستتم إعادة المحاولة تلقائياً.'],
  livePartial: ['Live sample may be incomplete.', 'عينة المراقبة المباشرة قد تكون غير مكتملة.'],
  openLive: ['Go Live', 'المراقبة المباشرة'],
  openArchive: ['View Archive', 'عرض الأرشيف'],
  collectedAt: ['Last collection', 'آخر تحديث'],
  windowStart: ['Window start', 'بداية النافذة'],
  liveFeed: ['Live incident feed', 'الحوادث اللحظية'],
  polling: ['Automatic polling · up to 15 minutes of recent evidence', 'تحديث تلقائي · حتى 15 دقيقة من الأدلة الحديثة']
});


// RASD History Interface
Object.assign(T, {
  openHistory: ['History', 'السجل التاريخي'],
  historyMode: ['History · Stored evidence', 'السجل التاريخي · أدلة محفوظة'],
  historyUnavailable: ['History unavailable', 'السجل التاريخي غير متاح'],
  historyError: ['Could not read stored evidence.', 'تعذرت قراءة الأدلة المحفوظة.']
});


Object.assign(T, {
  demoBanner: ['PUBLIC DEMO - Synthetic data only', 'نسخة تجريبية عامة - بيانات محاكاة فقط'],
  archive: ['Demo archive', 'أرشيف تجريبي'],
  live: ['Simulated monitoring', 'محاكاة الرصد'],
  liveMode: ['SIMULATION - Sample data', 'محاكاة - بيانات تجريبية'],
  openLive: ['Run simulation', 'عرض المحاكاة'],
  polling: ['Recorded demo sample, not real-time activity', 'عينة تجريبية وليست رصداً حقيقياً'],
  historyMode: ['Demo history', 'سجل تجريبي'],
  error: ['Demo data unavailable', 'البيانات التجريبية غير متاحة']
});


Object.assign(T, {
  collectedAt: ['Sample timestamp', 'توقيت العينة'],
  liveFeed: ['Simulated incident feed', 'الحوادث الافتراضية'],
  liveError: ['Demo sample unavailable', 'عينة المحاكاة غير متاحة']
});

let datasetMode = 'archive';
let requestId = 0;
let pending = false;

const PAGES = ['overview','topology','live','threats','incidents','firewall','investigation','reports','policies','settings'];
const ZONES = [['HQ','192.168.10.'],['Branch 1','192.168.20.'],['Branch 2','192.168.30.'],['DMZ','192.168.40.']];
const PORTALS = [['Corporate','192.168.40.100'],['HR','192.168.40.101'],['Finance','192.168.40.102']];
const KINDS = ['matched','unconfirmed','firewall_only'];
let lang = 0, page = 'overview', data = null, state = 'loading', sel = null, query = '', node = null;

const $ = id => document.getElementById(id);
const t = k => T[k] ? T[k][lang] : k;
const list = v => Array.isArray(v) ? v : [];
const num = v => Array.isArray(v) ? v.length : Number(v) || 0;
const str = v => v == null || v === '' ? '—' : typeof v === 'object' ? JSON.stringify(v) : String(v);
const incidents = () => list(data && data.incidents);
const isLive = () => !!data && /^live/i.test(String(data.mode));

// All text goes through text nodes; API content is never parsed as HTML.
function h(tag, attrs, ...kids) {
  const svg = ['svg','g','line','rect','text'].includes(tag);
  const el = svg ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v != null && v !== false) el.setAttribute(k, v);
  }
  el.append(...kids.flat(Infinity).filter(x => x != null && x !== false));
  return el;
}
const press = fn => ({ tabindex: 0, onclick: fn, onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } } });
const panel = (title, ...kids) => h('section', { class: 'panel' }, title && h('h2', null, t(title)), ...kids);
const empty = () => h('p', { class: 'mute' }, t('empty'));
const note = k => h('p', { class: 'mute' }, t(k));
const ltr = v => h('bdi', { dir: 'ltr' }, str(v));
const tags = i => KINDS.filter(k => num(i[k])).map(k => h('span', { class: 'tag ' + k }, `${t(k)}: ${num(i[k])}`));
const stats = keys => h('div', { class: 'stats' }, keys.map(k => {
  const v = data.summary && data.summary[k];
  return h('div', null, h('strong', { class: k.replace('_events', '') }, str(v)), h('span', null, t(k)));
}));

function table(rows) {
  if (!rows.length) return empty();
  const cols = ['incident_id','source','destination','target_service','last_seen','status'];
  return h('div', { class: 'scroll' }, h('table', null,
    h('thead', null, h('tr', null, cols.map(c => h('th', null, t(c))))),
    h('tbody', null, rows.map(i => h('tr', { ...press(() => { sel = i; go('investigation'); }), class: i === sel ? 'sel' : null },
      cols.map(c => h('td', null, ltr(c === 'status' ? t(i[c]) : i[c]), c === 'status' && h('div', null, tags(i)))))))));
}
const newest = rows => [...rows].sort((a, b) => (Date.parse(b.last_seen) || 0) - (Date.parse(a.last_seen) || 0));

function bars(title, pairs) {
  const max = Math.max(1, ...pairs.map(p => p[1]));
  return panel(title, pairs.length ? pairs.map(([k, v]) => h('div', { class: 'bar' }, ltr(k),
    h('div', { class: 'track' }, h('i', { style: `width:${v / max * 100}%` })), h('b', null, String(v)))) : empty());
}
const group = (key, weight) => Object.entries(incidents().reduce((m, i) => {
  const k = key(i); m[k] = (m[k] || 0) + weight(i); return m;
}, Object.create(null))).sort((a, b) => b[1] - a[1]);

function timeline() {
  const rows = incidents().map(i => [i, Date.parse(i.first_seen), Date.parse(i.last_seen)]).filter(r => r[1] && r[2]).sort((a, b) => a[1] - b[1]);
  if (!rows.length) return panel('timeline', empty());
  const min = rows[0][1], span = Math.max(1, Math.max(...rows.map(r => r[2])) - min);
  return panel('timeline', h('div', { class: 'scroll', style: 'max-height:300px' }, rows.map(([i, a, b]) =>
    h('div', { class: 'bar', title: `${i.first_seen} – ${i.last_seen}` }, ltr(i.incident_id),
      h('div', { class: 'track' }, h('i', { style: `inset-inline-start:${(a - min) / span * 98}%;width:${(b - a) / span * 98}%` })), ltr(i.total_events)))),
    h('p', { class: 'mute' }, ltr(rows[0][0].first_seen), ' – ', ltr(new Date(min + span).toISOString()), ' (UTC)'));
}

function zoneIndex(ip, name) {
  const n = ZONES.findIndex(z => String(ip).startsWith(z[1]));
  if (n >= 0) return n;
  return ZONES.findIndex(z => z[0].replace(' ', '').toLowerCase() === String(name).replace(/[\s_-]/g, '').toLowerCase());
}
const hasObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const fwEvents = i => list(i && i.events).filter(e => hasObject(e.firewall));
const isBlocked = i => fwEvents(i).some(e =>
  ['DETECTED_AND_BLOCKED','FIREWALL_ONLY'].includes(e.status) &&
  ['DMZ-IN','DMZ-OUT','FW-BLOCK'].includes(e.firewall.reason)
);

function topology() {
  const a = sel ? zoneIndex(sel.source, sel.source_zone) : -1;
  const b = sel ? zoneIndex(sel.destination, sel.destination_zone) : -1;
  const stop = isBlocked(sel);
  const involved = n => n === a || n === b;
  const fromBranch = a === 1 || a === 2;
  const toBranch = b === 1 || b === 2;
  const fromLocal = a === 0 || a === 3;
  const toLocal = b === 0 || b === 3;
  const crosses = (fromBranch && toLocal) || (fromLocal && toBranch) || (fromLocal && toLocal && a !== b);
  // Show the logical approach to the firewall only, never an observed packet route.
  const branchSide = crosses && (!stop || fromBranch);
  const switchSide = crosses && (!stop || fromLocal);
  const link = (x1,y1,x2,y2,on=false,red=false) => h('line',{x1,y1,x2,y2,class:on?(red?'on stop':'on'):null});
  const box = (x,y,name,sub,on,id,w=144) => h('g',{
    class:on?'on':null,'aria-label':name+' '+sub,...(id != null ? press(()=>{node=id;render();}):{})
  },h('rect',{x:x-w/2,y:y-24,width:w,height:48,rx:6}),h('text',{x,y:y-3},name),h('text',{x,y:y+14},sub));
  const map=h('svg',{viewBox:'0 0 960 420',class:'map',role:'group','aria-label':t('topology')},
    link(90,205,245,205,branchSide && involved(1)),link(90,325,245,205,branchSide && involved(2)),
    link(245,205,405,205,branchSide),link(405,205,565,205,branchSide,stop&&fromBranch),
    link(565,205,725,205,switchSide,stop&&fromLocal),
    link(725,205,860,95,switchSide&&(stop?a===0:involved(0))),link(725,205,860,315,switchSide&&(stop?a===3:involved(3))),
    box(90,205,'Branch 1','192.168.20.0/24',involved(1),'192.168.20.'),
    box(90,325,'Branch 2','192.168.30.0/24',involved(2),'192.168.30.'),
    box(245,205,'HQ Router','OSPF',branchSide),
    box(405,205,'Suricata','IDS',branchSide),
    box(565,205,'Linux Firewall',stop?'BLOCK LOG':'Stateful',crosses),
    box(725,205,'HQ Switch','VLAN 10 / 40',switchSide),
    box(860,95,'HQ','192.168.10.0/24',involved(0),'192.168.10.'),
    box(860,315,'DMZ','192.168.40.0/24',involved(3),'192.168.40.'),
    h('text',{x:860,y:365},'1 server | 3 HTTPS portals'),
    h('text',{x:90,y:168},'BR1 Router'),
    h('text',{x:90,y:288},'BR2 Router')
  );
  const hit=i=>[i.source,i.destination].some(ip=>String(ip).startsWith(node));
  return [panel(null,incidentPicker(),h('div',{class:'scroll'},map),
      sel && h('p', {class:stop?'blocked':'mute'},t(stop?'blocked':'noLog')),
      h('p',{class:'mute'},t('server')+': '+PORTALS.map(p=>p[0]+' '+p[1]).join(' · ')),note('schematic')),
    node && panel('incidents',h('p',null,ltr(node)),table(incidents().filter(hit)))];
}

function incidentPicker() {
  return h('select', { 'aria-label': t('select'), onchange: e => { sel = e.target.value === '' ? null : incidents()[Number(e.target.value)] || null; render(); } },
    h('option', { value: '' }, t('select')),
    incidents().map((i, n) => h('option', { value: n, selected: i === sel ? '' : null }, `${str(i.incident_id)} | ${str(i.source)} > ${str(i.destination)}`)));
}

const fields = (obj, keys) => h('dl', null, keys.map(k => [h('dt', null, t(k)), h('dd', null, ltr(k === 'status' ? t(obj[k]) : obj[k]))]));
const evidence = (title, events) => panel(title, events.length ? h('div', { class: 'scroll', style: 'max-height:360px' },
  events.map(e => h('pre', { class: 'panel' }, Object.entries(e && typeof e === 'object' ? e : { value: e }).map(([k, v]) => `${k}: ${str(v)}`).join('\n')))) : empty());

function investigation() {
  if (!sel) return [panel('select', table(newest(incidents())))];
  const ev = list(sel.events);
  const ids = ev.filter(e => hasObject(e.ids)), fw = ev.filter(e => hasObject(e.firewall));
  // Only deltas the backend supplies are shown: pairing records here would invent correlations.
  const deltas = ev.filter(e => e.difference_ms != null && Number.isFinite(Number(e.difference_ms))).map(e => `${str(e.time)} · ${str(e.difference_ms)} ms`);
  return [panel(null, incidentPicker()),
    h('div', { class: 'grid' },
      panel('investigation', fields(sel, ['incident_id','source','source_zone','destination','destination_zone','target_service','protocol','destination_port','first_seen','last_seen','status'])),
      panel('corr', h('p', null, tags(sel)), fields(sel, ['total_events']), note('caveat'),
        h('h2', null, t('delta')), deltas.length ? deltas.map(d => h('div', null, ltr(d))) : note('nodelta'),
        h('h2', null, t('recommendation')), h('p', { dir: 'auto' }, str(sel.recommendation)))),
    ...ev.map((e,n) => panel(null,h('p',null,t('event')+' '+(n+1)+' · '+t(e.status)+' · ',ltr(e.time),e.difference_ms != null?' · '+str(e.difference_ms)+' ms':''),h('div',{class:'grid'},evidence('ids',hasObject(e.ids)?[e.ids]:[]),evidence('fw',hasObject(e.firewall)?[e.firewall]:[]))))];
}

function download(name, text, type) {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type })), download: name });
  a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
function csv() {
  const keys = ['incident_id','source','destination','source_zone','destination_zone','target_service','protocol','destination_port','first_seen','last_seen','total_events',...KINDS,'status','recommendation'];
  // Prefix formula-like cells so spreadsheets do not execute log content.
  const cell = v => { let s = v == null ? '' : str(v); if (/^[\s]*[=+\-@]|^[\t\r\n]/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };
  download('rasd-' + datasetMode + '-incidents.csv', '\ufeff' + [keys, ...incidents().map(i => keys.map(k => i[k]))].map(r => r.map(cell).join(',')).join('\r\n'), 'text/csv');
}
const sources = () => panel('sources', ['ids_alerts','firewall_records'].map(k => {
  const has = num((data.summary || {})[k]) > 0;
  return h('p', null, t(k), ': ', h('span', { class: 'tag ' + (has ? 'matched' : 'unconfirmed') }, t(has ? 'present' : 'absent')));
}));
const meta = () => panel('dataset', h('p', null, ltr(data.dataset)), h('p', null, 'mode: ', ltr(data.mode), ' | status: ', ltr(data.status)),
  h('h2', null, t('parse_errors')), h('pre', null, str(data.parse_errors)));

const VIEWS = {
  overview: () => [stats(['total_incidents','total_events','ids_alerts','firewall_records','matched_events','unconfirmed_events','firewall_only_events']), note('caveat'),
    timeline(), h('div', { class: 'grid' }, bars('activity', group(i => `${str(i.source_zone)} > ${str(i.destination_zone)}`, i => num(i.total_events))),
      bars('dist', group(i => str(i.status), () => 1)), sources()),
    panel('recent', table(newest(incidents()).slice(0, 8)))],
  topology,
  live: () => [
    panel(null,
      h('p', {class: data.status === 'ready' ? 'live' : 'unconfirmed'},
        t(data.status === 'ready' ? 'liveMode' : 'livePartial')),
      note('polling'),
      h('p', null, t('collectedAt'), ': ',
        h('bdi', {id:'live-collected',dir:'ltr'}, str(data.collected_at))),
      h('p', null, t('windowStart'), ': ',
        h('bdi', {id:'live-window',dir:'ltr'}, str(data.window_start)))
    ),
    stats(['total_incidents','total_events','ids_alerts','firewall_records','matched_events','unconfirmed_events','firewall_only_events']),
    note('caveat'),
    timeline(),
    panel('liveFeed', table(newest(incidents())))
  ],
  threats: () => [stats(['ids_alerts','matched_events','unconfirmed_events']), note('caveat'), panel('threats', table(newest(incidents().filter(i => num(i.matched) || num(i.unconfirmed)))))],
  incidents: () => {
    const out = h('div');
    const draw = () => out.replaceChildren(table(newest(incidents().filter(i => [i.incident_id, i.source, i.destination, i.target_service].join(' ').toLowerCase().includes(query.toLowerCase())))));
    draw();
    return [panel(null, h('input', { type: 'search', value: query, placeholder: t('search'), 'aria-label': t('search'), oninput: e => { query = e.target.value; draw(); } }), out)];
  },
  firewall: () => [stats(['firewall_records','matched_events','firewall_only_events']),
    h('div', { class: 'grid' }, bars('destination_port', group(i => `${str(i.protocol)}/${str(i.destination_port)}`, i => fwEvents(i).length).filter(p=>p[1]>0)),
      bars('source', group(i => str(i.source), i => fwEvents(i).length).filter(p=>p[1]>0))),
    panel('firewall_records', table(newest(incidents().filter(i => fwEvents(i).length))))],
  investigation,
  reports: () => [panel('reports', h('button', { onclick: () => download('rasd-' + datasetMode + '-evidence.json', JSON.stringify(data, null, 2), 'application/json') }, t('json')), ' ',
    h('button', { onclick: csv }, t('csv')), ' ', h('button', { onclick: () => window.print() }, t('print'))), meta()],
  policies: () => [panel('policies', ['p1','p2'].map(k => h('p', null, t(k))), note('p3'))],
  settings: () => [panel('language', h('button', { onclick: toggle }, lang ? 'English' : 'العربية'))]
};

function render() {
  document.documentElement.lang = lang ? 'ar' : 'en';
  document.documentElement.dir = lang ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-t]').forEach(e => { e.textContent = t(e.dataset.t); });
  $('lang').textContent = lang ? 'English' : 'العربية';
  $('title').textContent = t(page);
  $('nav').replaceChildren(...PAGES.map(p => h('button', { onclick: () => go(p), 'aria-current': p === page ? 'page' : null }, t(p))));
  $('mode').textContent = datasetMode === 'live'
    ? t(!data ? 'liveUnavailable' : data.status === 'partial' ? 'livePartial' : 'liveMode')
    : datasetMode === 'history'
      ? t(state === 'error' ? 'historyUnavailable' : 'historyMode')
      : t('archive');
  modeSwitch.textContent = t(datasetMode === 'live' ? 'openArchive' : 'openLive');
  historySwitch.textContent = t(datasetMode === 'history' ? 'openArchive' : 'openHistory');
  $('mode').className = 'pill' + (isLive() && data.status === 'ready' ? ' live' : '');
  $('notice').className = state === 'error' ? 'panel error' : state === 'loading' || state === 'partial' ? 'panel' : '';
  $('notice').textContent = state === 'ready' ? '' : t(
    datasetMode === 'live' && state === 'error' ? 'liveError' :
    datasetMode === 'live' && state === 'partial' ? 'livePartial' :
    datasetMode === 'history' && state === 'error' ? 'historyError' : state
  );
  $('view').replaceChildren(...(data ? [VIEWS[page](), !incidents().length && panel(null, empty())].flat().filter(Boolean) : []));
}
function go(p) { if (location.hash === '#' + p) { page = p; render(); } else location.hash = p; }
function toggle() { lang = 1 - lang; render(); }

function route() {
  const p = location.hash.slice(1);
  page = PAGES.includes(p) ? p : 'overview';

  if (page === 'live' && datasetMode !== 'live') {
    datasetMode = 'live';
    sel = node = null;
    query = '';
    load();
  } else {
    render();
  }
}

const modeSwitch = h('button', {
  id: 'dataset-switch',
  onclick: () => {
    if (datasetMode !== 'live') {
      go('live');
    } else {
      datasetMode = 'archive';
      sel = node = null;
      query = '';
      page = 'overview';
      location.hash = 'overview';
      load();
    }
  }
});

const historySwitch = h('button', {
  id: 'history-switch',
  onclick: () => {
    datasetMode = datasetMode === 'history' ? 'archive' : 'history';
    sel = node = null;
    query = '';
    page = 'overview';
    location.hash = 'overview';
    load();
  }
});

$('mode').after(modeSwitch, historySwitch);

async function load(quiet = false) {
  if (quiet && pending) return;
  const id = ++requestId;
  const wanted = datasetMode;
  const selectedBefore = sel && sel.incident_id;

  pending = true;
  $('reload').disabled = true;

  if (!quiet) {
    state = 'loading';
    data = sel = null;
    render();
  }

  let redraw = true;

  try {
    const endpoint = './demo-' + wanted + '.json';

    const res = await fetch(endpoint, {
      cache: 'no-store',
      headers: {Accept:'application/json'},
      signal: AbortSignal.timeout(8000)
    });

    const body = await res.json();

    if (id !== requestId) return;

    if (!res.ok || body.mode !== wanted ||
        !Array.isArray(body.incidents) ||
        !['ready','partial'].includes(body.status)) {
      throw new Error('Data unavailable');
    }

    const fingerprint = d => d && JSON.stringify([
      d.status, d.summary, d.incidents, d.parse_errors
    ]);

    redraw = !quiet || fingerprint(data) !== fingerprint(body);

    const selectedId = quiet
      ? sel && sel.incident_id : selectedBefore;

    data = body;
    sel = incidents().find(i => i.incident_id === selectedId) || null;

    state = body.status === 'partial' ? 'partial' : 'ready';

  } catch (err) {
    if (id !== requestId) return;
    console.error(err);
    data = sel = null;
    state = 'error';
  }

  pending = false;
  $('reload').disabled = false;

  if (redraw) render();
  else if (page === 'live') {
    if ($('live-collected')) $('live-collected').textContent = str(data.collected_at);
    if ($('live-window')) $('live-window').textContent = str(data.window_start);
  }
}

$('lang').addEventListener('click', toggle);
$('reload').addEventListener('click', () => load());
window.addEventListener('hashchange', route);

route();
if (datasetMode === 'archive') load();


