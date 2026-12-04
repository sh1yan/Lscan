'use strict';

/* Lscan 控制台前端：零依赖、零构建。
   页面结构与信息密度对齐成熟的扫描器控制台，但每个模块都对应 Lscan 的真实能力：
   扫描任务（内部就是 CLI 参数）、命中报告（每条证据）、漏洞台账（去重身份 + 处置状态）、
   漏洞库（-poc 目录里的模板）、设置（实例/台账/并发）。
   数据全部来自 /api/*，页面不保存业务状态，刷新即可恢复。 */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const FINDING_STATUS = ['pending', 'confirmed', 'false_positive', 'fixed'];
const STATUS_LABEL = { pending: '待确认', confirmed: '已确认', false_positive: '误报', fixed: '已修复' };
const TASK_LABEL = { pending: '排队中', running: '运行中', done: '已完成', stopped: '已停止', failed: '失败' };

const S = {
    view: 'overview',
    meta: null,
    timer: 0,
    taskId: 0,          // 任务抽屉当前展开的任务
    drawer: null,       // 当前抽屉内容类型：task / occurrence / finding / poc
    projects: [],       // 项目缓存（表单下拉用）
    projectEdit: 0,     // 项目页正在编辑的项目（0 = 新建）
    scheduleProject: 0, // 从项目页跳过来时预选的项目
    filter: {
        tasks: { project: 0, q: '', page: 0, size: 50 },
        assets: { project: 0, q: '', service: '', sort: '', page: 0, size: 50, task: 0 },
        reports: { sev: [], q: '', page: 0, size: 50 },
        ledger: { sev: [], status: '', q: '', page: 0, size: 50, task: 0, sort: '' },
        pocs: { sev: [], q: '', page: 0, size: 20 },
    },
    assetRows: {},      // 资产页当前页的行（点开抽屉时直接取，省一次请求）
};

// 计划扫描的节奏预设（秒）——固定节奏按触发时刻顺延，不追赶错过的轮次
const INTERVALS = [
    [1800, '每 30 分钟'],
    [3600, '每小时'],
    [6 * 3600, '每 6 小时'],
    [12 * 3600, '每 12 小时'],
    [86400, '每天'],
    [7 * 86400, '每周'],
];

function intervalLabel(sec) {
    const n = Number(sec) || 0;
    const hit = INTERVALS.find(([v]) => v === n);
    if (hit) return hit[1];
    if (n % 86400 === 0) return `每 ${n / 86400} 天`;
    if (n % 3600 === 0) return `每 ${n / 3600} 小时`;
    if (n % 60 === 0) return `每 ${n / 60} 分钟`;
    return `每 ${n} 秒`;
}

// 项目下拉选项：allLabel 为空时不插入"全部"项
function projectOptions(picked, allLabel, includeUnfiled) {
    const opts = [];
    if (allLabel) opts.push(`<option value="0" ${!picked ? 'selected' : ''}>${esc(allLabel)}</option>`);
    for (const p of S.projects) {
        const sel = Number(picked) === Number(p.id) ? 'selected' : '';
        opts.push(`<option value="${p.id}" ${sel}>${esc(p.name)}</option>`);
    }
    if (includeUnfiled) {
        const sel = Number(picked) === -1 ? 'selected' : '';
        opts.push(`<option value="-1" ${sel}>未分组</option>`);
    }
    return opts.join('');
}

async function loadProjects() {
    try {
        const d = await api('/api/projects');
        S.projects = d.items || [];
        return d;
    } catch (e) {
        S.projects = [];
        return { items: [], unfiled: 0 };
    }
}

/* ---------------------------------------------------------------- 工具 */

function esc(v) {
    return String(v == null ? '' : v)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function pad(n) { return String(n).padStart(2, '0'); }

function fmtTime(v) {
    if (!v) return '—';
    const d = new Date(v);
    if (isNaN(d.getTime()) || d.getFullYear() < 1970) return '—';
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

// hasTime 后端零值时间会序列化成 0001-01-01，当成"没有"处理
function hasTime(v) {
    if (!v) return false;
    const d = new Date(v);
    return !isNaN(d.getTime()) && d.getFullYear() > 1970;
}

function fmtDur(sec) {
    sec = Math.max(0, Math.round(Number(sec) || 0));
    if (sec < 60) return sec + 's';
    const m = Math.floor(sec / 60), s = sec % 60;
    if (m < 60) return s ? `${m}m${s}s` : `${m}m`;
    const h = Math.floor(m / 60);
    return `${h}h${m % 60}m`;
}

// hostPort 目标里已经带端口/协议时不再补端口（poc 类结果的 Target 是完整 URL）。
// 注意不能只看 URL.port：http://x:80 的 URL.port 会被规范化成空串，
// 于是旧的实现会把它补成 http://x:80:80。
function hostPort(target, port) {
    const t = String(target || '').trim();
    if (!port) return t;
    const m = /^(?:([a-z][a-z0-9+.-]*):\/\/)?([^/?#]*)(.*)$/i.exec(t);
    if (!m || !m[2]) return t;
    const scheme = m[1] ? m[1] + '://' : '';
    const authority = m[2];
    const rest = m[3] || '';   // 端口要补在 authority 里，不能拼到整串末尾（会跑到 path 后面）
    if (/^\[[^\]]+\]:\d+$/.test(authority) || /:\d+$/.test(authority)) return t;
    return scheme + authority + ':' + port + rest;
}

function sevOf(s) {
    const v = String(s || 'info').toLowerCase();
    return SEVS.includes(v) ? v : 'info';
}

function sevBadge(s) {
    const v = sevOf(s);
    return `<span class="sev ${v}">${SEV_LABEL[v]}</span>`;
}

// 标题列：两行截断的样式挂在 td 内部的 span 上，td 本身必须保持 table-cell
function titleCell(v, extraClass) {
    return `<td class="tbl-title${extraClass ? ' ' + extraClass : ''}"><span title="${esc(v)}">${esc(v)}</span></td>`;
}

// 标签/作者列：只铺前几个，多出来的收成 +N（悬停看全部），避免每行高度参差
function tagList(tags, max) {
    const list = tags || [];
    if (!list.length) return '—';
    const head = list.slice(0, max).map(t => `<span class="tag">${esc(t)}</span>`).join('');
    const more = list.length - Math.min(list.length, max);
    return head + (more > 0 ? `<span class="tag">+${more}</span>` : '');
}

function authorList(authors) {
    const list = authors || [];
    if (!list.length) return '—';
    return esc(list[0]) + (list.length > 1 ? ` <span class="tag">+${list.length - 1}</span>` : '');
}

// 台账里的命令是真实 argv，控制台自己的内部开关对用户没意义，展示时去掉
function cleanCommand(cmd) {
    return String(cmd || '')
        .replace(/\s-no-color\b/g, '')
        .replace(/\s-o=(?=\s|$)/g, '')
        .replace(/\s-json=(?=\s|$)/g, '')
        .replace(/\s{2,}/g, ' ')
        .trim() || '—';
}

function statusPill(taskStatus) {
    return `<span class="pill ${esc(taskStatus)}">${esc(TASK_LABEL[taskStatus] || taskStatus)}</span>`;
}

function findingPill(status) {
    return `<span class="pill ${esc(status)}">${esc(STATUS_LABEL[status] || status)}</span>`;
}

function toast(msg, kind) {
    const el = document.createElement('div');
    el.className = 'toast ' + (kind || '');
    el.textContent = msg;
    $('#toasts').appendChild(el);
    setTimeout(() => el.remove(), kind === 'err' ? 6000 : 3200);
}

async function api(path, opt = {}) {
    const init = { credentials: 'same-origin', ...opt };
    if (init.body && typeof init.body !== 'string') {
        init.headers = { 'Content-Type': 'application/json', ...(init.headers || {}) };
        init.body = JSON.stringify(init.body);
    }
    const res = await fetch(path, init);
    const text = await res.text();
    let data = null;
    if (text) {
        try { data = JSON.parse(text); } catch (e) { data = { error: text }; }
    }
    if (res.status === 401 && path !== '/api/login') {
        // 登录接口自己的 401 是“密码错误”，要原样显示后端 message；
        // 其它接口的 401 才代表会话失效。
        showLogin(S.meta ? '会话已失效，请重新登录' : '');
        S.meta = null;
        throw new Error('未登录');
    }
    if (!res.ok) throw new Error((data && data.error) || `HTTP ${res.status}`);
    return data;
}

function evidenceOf(result) {
    const data = (result && result.data) || {};
    const pick = (...keys) => {
        for (const k of keys) {
            const v = data[k];
            if (typeof v === 'string' && v) return v;
        }
        return '';
    };
    return { request: pick('request', 'raw_request', 'req'), response: pick('response', 'raw_response', 'resp') };
}

function evidenceBlock(req, resp, other) {
    if (req || resp) {
        return `
        <div class="evidence-head">请求<span class="spacer"></span><button class="btn sm ghost" data-copy="req">复制请求</button></div>
        <pre class="evidence" data-ev="req">${esc(req || '(无请求报文)')}</pre>
        <div class="evidence-head">响应<span class="spacer"></span><button class="btn sm ghost" data-copy="resp">复制响应</button></div>
        <pre class="evidence" data-ev="resp">${esc(resp || '(无响应报文)')}</pre>`;
    }
    const raw = other && Object.keys(other).length ? JSON.stringify(other, null, 2) : '(该插件未附证据)';
    return `
        <div class="evidence-head">证据<span class="spacer"></span><button class="btn sm ghost" data-copy="req">复制</button></div>
        <pre class="evidence" data-ev="req">${esc(raw)}</pre>`;
}

function emptyState(title, hint) {
    return `<div class="empty-state"><b>${esc(title)}</b>${esc(hint || '')}</div>`;
}

/* ---------------------------------------------------------------- 会话 */

function showLogin(msg) {
    $('#login-screen').hidden = false;
    if (msg) {
        $('#login-err').hidden = false;
        $('#login-err').textContent = msg;
    }
    setTimeout(() => $('#login-pass').focus(), 30);
}

function hideLogin() {
    $('#login-screen').hidden = true;
    $('#login-err').hidden = true;
    $('#login-pass').value = '';
}

async function doLogin(e) {
    e.preventDefault();
    const btn = $('#login-btn');
    // 空密码直接给中文提示：input 不带 required 之后浏览器不会再弹气泡，
    // 而账号密码框是唯一入口，静默无响应最容易被当成"按钮坏了"。
    if (!$('#login-pass').value.trim()) {
        $('#login-err').hidden = false;
        $('#login-err').textContent = '请输入访问密码';
        $('#login-pass').focus();
        return;
    }
    btn.disabled = true;
    btn.textContent = '登录中…';
    try {
        await api('/api/login', { method: 'POST', body: { password: $('#login-pass').value } });
        hideLogin();
        await loadMeta();
        route();
    } catch (err) {
        $('#login-err').hidden = false;
        $('#login-err').textContent = err.message || '登录失败';
    } finally {
        btn.disabled = false;
        btn.textContent = '登录';
    }
}

async function doLogout() {
    try { await api('/api/logout', { method: 'POST' }); } catch (e) { /* 已失效也照样回登录页 */ }
    // 先停掉任务轮询：doLogout 用 replaceState 换 hash（不触发 hashchange），
    // 而清 timer 只在 route() 里做——不停的话退出后每 2 秒继续打一条 401。
    if (S.timer) { clearInterval(S.timer); S.timer = 0; }
    S.view = 'overview';
    // 退出后把路由/标题/抽屉复位：否则地址栏还停在 #/reports、标题还是"命中报告"，
    // 重新登录会直接落回上一次的页面，看起来像"退出没退干净"。
    S.meta = null;
    closeDrawer();
    $('#page').innerHTML = '';
    document.title = 'Lscan 控制台';
    if (location.hash && location.hash !== '#/overview') {
        // replaceState 不触发 hashchange，避免退出瞬间又跑一遍 route() 去撞 401
        history.replaceState(null, '', location.pathname + location.search + '#/overview');
    }
    showLogin('已退出登录');
}

async function loadMeta() {
    S.meta = await api('/api/me');
    $('#chip-instance').textContent = (S.meta.base_url || '').replace(/^https?:\/\//, '');
    $('#chip-version').textContent = 'v' + S.meta.version;
    const dot = $('#conn-dot');
    dot.className = 'dot ok';
    $('#conn-text').textContent = `台账就绪 · ${S.meta.poc_total} 条 PoC`;
}

/* ---------------------------------------------------------------- 路由 */

function parseRoute() {
    const raw = (location.hash || '#/overview').replace(/^#\/?/, '');
    const name = (raw.split('?')[0] || 'overview').trim();
    return ['overview', 'scan', 'tasks', 'projects', 'schedules', 'assets', 'reports', 'ledger', 'pocs', 'settings'].includes(name) ? name : 'overview';
}

// 路由上的查询串：#/tasks?project=3 —— 从项目页/计划页跳过来时带过滤条件
function routeQuery() {
    const raw = (location.hash || '').replace(/^#\/?/, '');
    const i = raw.indexOf('?');
    return new URLSearchParams(i >= 0 ? raw.slice(i + 1) : '');
}

const VIEW_TITLE = {
    overview: '概览',
    scan: '新建扫描',
    tasks: '任务列表',
    projects: '项目',
    schedules: '计划扫描',
    assets: '资产发现',
    reports: '命中报告',
    ledger: '漏洞台账',
    pocs: '漏洞库',
    settings: '设置',
};

const CRUMBS = {
    overview: '工作台 / 概览',
    scan: '工作台 / 新建扫描',
    tasks: '工作台 / 任务列表',
    projects: '工作台 / 项目',
    schedules: '自动化 / 计划扫描',
    assets: '结果 / 资产发现',
    reports: '结果 / 命中报告',
    ledger: '结果 / 漏洞台账',
    pocs: '数据 / 漏洞库',
    settings: '其他 / 设置',
};

function route() {
    if ($('#login-screen').hidden === false) return; // 未登录不渲染业务页
    if (S.timer) { clearInterval(S.timer); S.timer = 0; }
    S.view = parseRoute();
    applyRouteQuery();
    closeDrawer(); // 换页时收起抽屉，避免遮住新页面
    $$('.nav-item').forEach(a => a.classList.toggle('on', a.dataset.view === S.view));
    $('#crumb').textContent = CRUMBS[S.view] || S.view;
    document.title = `${VIEW_TITLE[S.view] || '控制台'} · Lscan 控制台`;
    document.body.classList.remove('sidebar-open');
    render();
}

// applyRouteQuery 把路由参数落到页面状态（任务列表按项目过滤、计划页预选项目）
function applyRouteQuery() {
    const q = routeQuery();
    // 路由参数是过滤条件的唯一来源：没带 project 就是"全部"，避免上次的过滤粘住下一页
    if (S.view === 'tasks') {
        S.filter.tasks.project = q.has('project') ? (Number(q.get('project')) || 0) : 0;
        S.filter.tasks.page = 0; // 换项目/换入口时回第一页，避免停在不存在的页码
    }
    if (S.view === 'schedules') {
        S.scheduleProject = q.has('project') ? (Number(q.get('project')) || 0) : 0;
    }
    if (S.view === 'assets') {
        const f = S.filter.assets;
        f.project = q.has('project') ? (Number(q.get('project')) || 0) : 0;
        f.task = q.has('task') ? (Number(q.get('task')) || 0) : 0;
    }
    if (q.get('new') === 'project') S.projectEdit = 0;
}

function render() {
    const fn = {
        overview: renderOverview,
        scan: renderScan,
        tasks: renderTasks,
        projects: renderProjects,
        schedules: renderSchedules,
        assets: renderAssets,
        reports: renderReports,
        ledger: renderLedger,
        pocs: renderPocs,
        settings: renderSettings,
    }[S.view];
    if (fn) fn();
}

/* ---------------------------------------------------------------- 概览 */

async function renderOverview() {
    let data;
    try {
        data = await api('/api/overview');
    } catch (err) {
        $('#page').innerHTML = emptyState('概览加载失败', err.message);
        return;
    }
    const st = data.stats || {};
    const sev = st.by_severity || {};
    const byStatus = st.by_status || {};
    const sevTotal = SEVS.reduce((n, k) => n + (sev[k] || 0), 0);
    const maxSev = Math.max(1, ...SEVS.map(k => sev[k] || 0));

    const page = `
    <div class="page-head">
        <div>
            <h1>概览</h1>
            <p>当前实例的扫描、命中与台账状态。数据来自本地 SQLite 台账，刷新即可看到最新结果。</p>
        </div>
        <div class="spacer"></div>
        <a class="btn ghost" href="#/tasks">任务列表</a>
        <a class="btn primary" href="#/scan">新建扫描</a>
    </div>

    <div class="grid metrics">
        <div class="metric">
            <div class="k">任务总数</div>
            <div class="v">${st.tasks || 0}</div>
            <div class="h">其中进行中 ${st.running || 0} 个</div>
        </div>
        <div class="metric accent">
            <div class="k">资产发现</div>
            <div class="v">${(data.assets && data.assets.total) || 0}</div>
            <div class="h"><a href="#/assets" style="color:var(--accent)">主机 ${(data.assets && data.assets.hosts) || 0} · 端口 ${(data.assets && data.assets.ports) || 0}</a></div>
        </div>
        <div class="metric">
            <div class="k">台账命中</div>
            <div class="v">${st.findings || 0}</div>
            <div class="h">出现记录 ${st.occurrences || 0} 条</div>
        </div>
        <div class="metric warn">
            <div class="k">待研判</div>
            <div class="v">${byStatus.pending || 0}</div>
            <div class="h">已确认 ${byStatus.confirmed || 0} · 误报 ${byStatus.false_positive || 0} · 已修复 ${byStatus.fixed || 0}</div>
        </div>
        <div class="metric">
            <div class="k">漏洞库</div>
            <div class="v">${data.poc_total || 0}</div>
            <div class="h">本地 PoC 模板，扫描时加载</div>
        </div>
        <div class="metric">
            <div class="k">项目</div>
            <div class="v">${data.projects || 0}</div>
            <div class="h"><a href="#/projects" style="color:var(--accent)">管理项目归档</a></div>
        </div>
        <div class="metric">
            <div class="k">计划扫描</div>
            <div class="v">${data.schedules || 0}</div>
            <div class="h"><a href="#/schedules" style="color:var(--accent)">按节奏自动重扫</a></div>
        </div>
    </div>

    <div class="grid two" style="margin-top:16px">
        <div class="card">
            <div class="card-head">
                <h2>最近任务</h2><span class="sub">按开始时间倒序</span>
                <div class="spacer"></div>
                <a class="btn sm ghost" href="#/tasks">全部任务</a>
            </div>
            <div class="table-wrap">
                <table class="tbl">
                    <thead><tr><th style="width:62px">#</th><th>名称</th><th style="width:100px">项目</th><th style="width:88px">状态</th><th style="width:88px">命中</th><th style="width:158px">开始时间</th></tr></thead>
                    <tbody>${recentTasks(st.recent_tasks || [])}</tbody>
                </table>
            </div>
        </div>
        <div class="card">
            <div class="card-head"><h2>级别分布</h2><span class="sub">台账去重后</span></div>
            <div class="card-body">
                ${sevTotal ? `<div class="dist">${SEVS.map(k => `
                    <div class="dist-row">
                        <span>${SEV_LABEL[k]}</span>
                        <span class="bar ${k}"><i style="width:${Math.round((sev[k] || 0) / maxSev * 100)}%"></i></span>
                        <span class="n">${sev[k] || 0}</span>
                    </div>`).join('')}</div>`
            : `<div class="empty-state"><b>还没有命中</b>跑一次扫描后这里会出现级别分布</div>`}
                <div class="section-label">处置状态</div>
                <div class="dist">
                    ${FINDING_STATUS.map(k => `
                    <div class="dist-row">
                        <span>${STATUS_LABEL[k]}</span>
                        <span class="bar"><i style="width:${Math.round((byStatus[k] || 0) / Math.max(1, st.findings || 1) * 100)}%;background:var(--accent)"></i></span>
                        <span class="n">${byStatus[k] || 0}</span>
                    </div>`).join('')}
                </div>
            </div>
        </div>
    </div>

    <div class="card" style="margin-top:16px">
        <div class="card-head">
            <h2>最近命中</h2><span class="sub">每条 = 台账里的一个身份</span>
            <div class="spacer"></div>
            <a class="btn sm ghost" href="#/ledger">查看台账</a>
        </div>
        <div class="table-wrap">
            <table class="tbl">
                <thead><tr><th style="width:104px">级别</th><th style="width:24%">目标</th><th>标题</th><th style="width:120px">插件</th><th style="width:96px">状态</th><th style="width:158px">最近出现</th></tr></thead>
                <tbody>${recentFindings(st.recent_findings || [])}</tbody>
            </table>
        </div>
    </div>`;
    $('#page').innerHTML = page;
    updateBadges(st);
}

function recentTasks(list) {
    if (!list.length) return `<tr class="empty"><td colspan="6">还没有任务，去「新建扫描」起一个</td></tr>`;
    return list.map(t => `
        <tr class="clickable" data-task="${t.id}">
            <td class="mono">#${t.id}</td>
            <td class="strong">${esc(t.name)}</td>
            <td>${projectCell(t)}</td>
            <td>${statusPill(t.status)}</td>
            <td class="mono">${t.findings || 0}</td>
            <td class="mono nowrap">${fmtTime(t.started_at)}</td>
        </tr>`).join('');
}

function recentFindings(list) {
    if (!list.length) return `<tr class="empty"><td colspan="6">台账还是空的</td></tr>`;
    return list.map(f => `
        <tr class="clickable" data-finding="${f.id}">
            <td>${sevBadge(f.severity)}</td>
            <td class="tbl-target">${esc(hostPort(f.target, f.port))}</td>
            ${titleCell(f.title)}
            <td class="mono">${esc(f.plugin)}</td>
            <td>${findingPill(f.status)}</td>
            <td class="mono nowrap">${fmtTime(f.last_seen)}</td>
        </tr>`).join('');
}

function updateBadges(st) {
    const run = Number(st.running || 0);
    const badge = $('#badge-running');
    badge.hidden = run <= 0;
    badge.textContent = run;

    // by_status 只有概览接口会给；扫描页没有这份数据，别把"待研判"角标当成 0 抹掉
    if (st.by_status) {
        const pending = Number(st.by_status.pending || 0);
        const pb = $('#badge-pending');
        pb.hidden = pending <= 0;
        pb.textContent = pending;
    }

    const chip = $('#chip-progress');
    chip.hidden = run <= 0;
    if (run > 0) $('#chip-progress-text').textContent = `${run} 个任务运行中`;
}

/* ---------------------------------------------------------------- 新建扫描 */

async function renderScan() {
    await loadProjects();
    let running = Number((S.meta && S.meta.running_tasks) || 0);
    try {
        const t = await api('/api/tasks?limit=1');
        running = Number(t.running_tasks || 0);
    } catch (e) { /* 取不到就用缓存的实例信息 */ }
    $('#page').innerHTML = `
    <div class="page-head">
        <div>
            <h1>新建扫描</h1>
            <p>表单字段与命令行参数一一对应（提交后等价于 <code>lscan</code> 加对应 flag），任务在服务进程内执行，结果实时进台账。任务可挂到项目下，历史任务统一在「任务列表」里管理。</p>
        </div>
        <div class="spacer"></div>
        <span class="chip">运行中 ${running} 个 · 不限并发</span>
        <a class="btn ghost" href="#/tasks">任务列表</a>
    </div>

    <div class="card">
        <div class="card-head"><h2>扫描参数</h2><span class="sub">目标必填 · 字段与 CLI flag 一一对应</span></div>
        <div class="card-body">
            <form id="scan-form" autocomplete="off">
                <div class="form-grid">
                    <div>
                        <label class="field"><span>归属项目</span>
                            <select name="project_id">${projectOptions(0, '未分组（不归档）')}</select>
                            <span class="hint">项目在「项目」页创建；选定后任务会归档到该项目，方便后期索引</span>
                        </label>
                        <label class="field"><span>任务名（可空）</span>
                            <input type="text" name="name" maxlength="60" placeholder="默认取目标摘要">
                        </label>
                        <label class="field"><span>目标</span>
                            <textarea name="targets" placeholder="10.0.0.0/24&#10;192.168.1.10&#10;10.0.0.5:8080,10.0.0.6"></textarea>
                            <span class="hint">IP / CIDR / 范围 / host:port，换行、逗号或空格分隔</span>
                        </label>
                        <label class="field"><span>URL 列表（-u）</span>
                            <textarea name="urls" style="min-height:52px" placeholder="http://10.0.0.5:8080（只跑 web 插件时可只填这里）"></textarea>
                        </label>
                    </div>
                    <div>
                        <div class="row">
                            <label class="field"><span>端口（-p）</span>
                                <input type="text" name="ports" placeholder="22,80,443 或 1-65535">
                            </label>
                            <label class="field"><span>模式</span>
                                <select name="mode">
                                    <option value="info">信息收集（默认）</option>
                                    <option value="attack">攻击验证（-satt）</option>
                                    <option value="single">单插件（-m）</option>
                                </select>
                            </label>
                        </div>
                        <div class="row">
                            <label class="field"><span>指定插件（-m）</span>
                                <input type="text" name="module" placeholder="webtitle,poc">
                            </label>
                            <label class="field"><span>排除插件（-nm）</span>
                                <input type="text" name="exclude" placeholder="smb,rdp">
                            </label>
                        </div>
                        <div class="row">
                            <label class="field"><span>PoC 路径（-poc）</span>
                                <input type="text" name="poc" placeholder="./pocs">
                            </label>
                            <label class="field"><span>PoC 级别（-pocsev）</span>
                                <input type="text" name="pocsev" placeholder="critical,high">
                            </label>
                        </div>
                        <div class="row">
                            <label class="field"><span>PoC 标签（-poctag）</span>
                                <input type="text" name="poctag" placeholder="weblogic,shiro">
                            </label>
                            <label class="field"><span>PoC 关键字（-pockw）</span>
                                <input type="text" name="pockw" placeholder="fastjson">
                            </label>
                        </div>
                        <div class="row">
                            <label class="field"><span>线程（-t）</span>
                                <input type="number" name="threads" min="1" placeholder="默认">
                            </label>
                            <label class="field"><span>速率（-rate）</span>
                                <input type="number" name="rate" min="0" placeholder="每秒请求上限">
                            </label>
                        </div>
                        <div class="checks">
                            <label class="check"><input type="checkbox" name="np"> 跳过存活探测（-np）</label>
                            <label class="check"><input type="checkbox" name="apon"> 全端口（-apon）</label>
                        </div>
                    </div>
                </div>
                <div class="form-actions">
                    <button class="btn primary" type="submit" id="scan-submit">开始扫描</button>
                    <button class="btn ghost" type="reset">清空</button>
                    <span class="hint" style="color:var(--text-muted);font-size:12px">留空的参数走 CLI 默认值；提交后等价于执行上面那行 lscan 命令</span>
                </div>
                <div class="form-error" id="scan-error" hidden></div>
            </form>
        </div>
    </div>

    <div class="grid two" style="margin-top:16px">
        <div class="card">
            <div class="card-head"><h2>按项目归档</h2><span class="sub">同一批资产的历史扫描放一起</span></div>
            <div class="card-body">
                <p style="color:var(--text-dim);font-size:13px;margin:0 0 12px">
                    项目是任务的归档单位：一个项目可以挂任意多个任务，项目页能直接看到任务数、命中数、最近扫描时间。
                    计划扫描也按项目配置，所以先建项目再挂任务最省事。
                </p>
                <div class="form-actions" style="margin-top:0">
                    <a class="btn sm" href="#/projects">管理项目（${S.projects.length}）</a>
                    <a class="btn sm ghost" href="#/schedules">计划扫描</a>
                </div>
            </div>
        </div>
        <div class="card">
            <div class="card-head"><h2>提交后去哪看</h2><span class="sub">任务不再挤在这一页</span></div>
            <div class="card-body">
                <p style="color:var(--text-dim);font-size:13px;margin:0 0 12px">
                    任务提交后自动跳到「任务列表」：进度、日志、停止与删除都在那里；命中细节进台账，报告可从任务抽屉直接下载。
                </p>
                <div class="form-actions" style="margin-top:0">
                    <a class="btn sm" href="#/tasks">任务列表</a>
                    <a class="btn sm ghost" href="#/ledger">漏洞台账</a>
                </div>
            </div>
        </div>
    </div>`;
    bindScanForm();
}

function bindScanForm() {
    const form = $('#scan-form');
    if (!form) return;
    form.addEventListener('submit', async e => {
        e.preventDefault();
        const err = $('#scan-error');
        err.hidden = true;
        const fd = new FormData(form);
        const num = k => {
            const v = String(fd.get(k) || '').trim();
            return v ? Number(v) : 0;
        };
        const body = {
            project_id: Number(fd.get('project_id') || 0),
            name: String(fd.get('name') || '').trim(),
            targets: String(fd.get('targets') || '').trim(),
            ports: String(fd.get('ports') || '').trim(),
            urls: String(fd.get('urls') || '').trim(),
            mode: String(fd.get('mode') || 'info'),
            module: String(fd.get('module') || '').trim(),
            exclude: String(fd.get('exclude') || '').trim(),
            poc: String(fd.get('poc') || '').trim(),
            pocsev: String(fd.get('pocsev') || '').trim(),
            poctag: String(fd.get('poctag') || '').trim(),
            pockw: String(fd.get('pockw') || '').trim(),
            threads: num('threads'),
            rate: num('rate'),
            np: fd.get('np') === 'on',
            apon: fd.get('apon') === 'on',
        };
        if (!body.targets && !body.urls) {
            err.hidden = false;
            err.textContent = '至少要填一个目标或 URL';
            return;
        }
        const btn = $('#scan-submit');
        btn.disabled = true;
        btn.textContent = '提交中…';
        try {
            const task = await api('/api/tasks', { method: 'POST', body });
            toast(`任务 #${task.id} 已创建`, 'ok');
            form.reset();
            S.filter.tasks.project = body.project_id;
            S.filter.tasks.q = '';
            S.filter.tasks.page = 0;
            S.taskId = task.id;
            location.hash = body.project_id ? `#/tasks?project=${body.project_id}` : '#/tasks';
        } catch (e2) {
            err.hidden = false;
            err.textContent = e2.message;
        } finally {
            btn.disabled = false;
            btn.textContent = '开始扫描';
        }
    });
}

/* ---------------------------------------------------------------- 任务列表 */

// taskFilterQuery 任务列表的查询串：服务端分页 + 服务端关键字。
// 早先写死 limit=200 并在本地过滤，超过 200 条的库会被静默截断，而「共 N 条」
// 只数得到当前页——后端明明已经返回了 total。
function taskFilterQuery() {
    const f = S.filter.tasks;
    const q = new URLSearchParams();
    if (f.project) q.set('project', f.project);
    if (f.q) q.set('q', f.q);
    q.set('page', String(f.page || 0));
    q.set('size', String(f.size || 50));
    return q;
}

// renderTaskStats 统一更新「运行中 N 个 / 共 N 条 / 第 x 页」。
//
// pollTasks 只重绘表体，早先这三处计数就再也不动了：任务跑完后 chip 一直写着
// "运行中 1 个"，点「刷新」也不变。把它们抽出来，两个渲染路径一起调。
function renderTaskStats(data, unfiled) {
    const f = S.filter.tasks;
    const total = Number(data.total || 0);
    const pages = Math.max(1, Math.ceil(total / (f.size || 50)));
    if (unfiled !== undefined) S.taskUnfiled = Number(unfiled || 0);
    S.taskTotal = total;

    const chip = $('#task-running-chip');
    if (chip) chip.textContent = `运行中 ${Number(data.running_tasks || 0)} 个 · 不限并发`;
    const count = $('#task-count');
    if (count) {
        const uf = Number(S.taskUnfiled || 0);
        count.textContent = `共 ${total} 条${uf ? ` · 未分组 ${uf} 条` : ''}`;
    }
    const info = $('#task-page-info');
    if (info) info.textContent = `第 ${(f.page || 0) + 1} / ${pages} 页 · ${total} 条`;
    const set = (id, off) => { const b = $(id); if (b) b.disabled = off; };
    set('#task-first', (f.page || 0) <= 0);
    set('#task-prev', (f.page || 0) <= 0);
    set('#task-next', (f.page || 0) + 1 >= pages);
    set('#task-last', (f.page || 0) + 1 >= pages);
}

async function renderTasks() {
    const f = S.filter.tasks;
    let data, projectData;
    try {
        data = await api('/api/tasks?' + taskFilterQuery().toString());
        projectData = await loadProjects();
    } catch (err) {
        $('#page').innerHTML = emptyState('任务列表加载失败', err.message);
        return;
    }
    const items = data.items || [];
    const unfiled = Number(projectData.unfiled || 0);
    const total = Number(data.total || 0);

    $('#page').innerHTML = `
    <div class="page-head">
        <div>
            <h1>任务列表</h1>
            <p>所有扫描任务（含计划扫描自动触发的）。可随时停止、删除单条任务；删除只清掉这一次扫描与其证据，其它任务与台账身份不受影响。</p>
        </div>
        <div class="spacer"></div>
        <span class="chip" id="task-running-chip">运行中 ${data.running_tasks || 0} 个 · 不限并发</span>
        <a class="btn primary" href="#/scan">新建扫描</a>
    </div>

    <div class="card">
        <div class="toolbar">
            <select id="task-project" title="按项目过滤">
                ${projectOptions(f.project, '全部项目', true)}
            </select>
            <input type="text" id="task-q" class="grow" placeholder="搜索任务名 / 目标 / 命令" value="${esc(f.q)}">
            <button class="btn sm" id="task-search">搜索</button>
            <button class="btn sm ghost" id="task-reset">重置</button>
            <span class="sub" id="task-count">共 ${total} 条${unfiled ? ` · 未分组 ${unfiled} 条` : ''}</span>
            <span class="sub" id="tasks-updated"></span>
            <div class="spacer"></div>
            <button class="btn sm ghost" id="tasks-refresh">刷新</button>
        </div>
        <div class="table-wrap">
            <table class="tbl">
                <thead><tr>
                    <th style="width:58px">#</th><th style="width:20%">名称</th><th style="width:110px">项目</th>
                    <th style="width:88px">状态</th><th style="width:150px">目标</th>
                    <th style="width:70px">存活</th><th style="width:58px">端口</th><th style="width:58px">命中</th>
                    <th style="width:120px">进度</th><th style="width:70px">耗时</th>
                    <th style="width:130px">开始时间</th><th style="width:190px">操作</th>
                </tr></thead>
                <tbody>${taskRows(items)}</tbody>
            </table>
        </div>
        <div class="pager">
            <span id="task-page-info">第 ${f.page + 1} / ${Math.max(1, Math.ceil(total / f.size))} 页 · ${total} 条</span>
            <div class="spacer"></div>
            <button class="btn sm ghost" id="task-first" ${f.page <= 0 ? 'disabled' : ''}>首页</button>
            <button class="btn sm ghost" id="task-prev" ${f.page <= 0 ? 'disabled' : ''}>上一页</button>
            <button class="btn sm ghost" id="task-next" ${f.page + 1 >= Math.max(1, Math.ceil(total / f.size)) ? 'disabled' : ''}>下一页</button>
            <button class="btn sm ghost" id="task-last" ${f.page + 1 >= Math.max(1, Math.ceil(total / f.size)) ? 'disabled' : ''}>末页</button>
        </div>
    </div>`;

    markTasksUpdated();
    bindTasksToolbar();
    renderTaskStats(data, unfiled);
    syncTaskPoll(Number(data.running_tasks || 0));
    updateBadges({ running: data.running_tasks || 0 });
}

function bindTasksToolbar() {
    const f = S.filter.tasks;
    const sel = $('#task-project');
    if (sel) sel.onchange = () => { f.project = Number(sel.value) || 0; f.page = 0; renderTasks(); };
    const search = () => { f.q = $('#task-q').value.trim(); f.page = 0; renderTasks(); };
    if ($('#task-search')) $('#task-search').onclick = search;
    if ($('#task-q')) $('#task-q').addEventListener('keydown', e => { if (e.key === 'Enter') search(); });
    if ($('#task-reset')) $('#task-reset').onclick = () => {
        S.filter.tasks = { project: 0, q: '', page: 0, size: 50 };
        location.hash = '#/tasks';
        renderTasks();
    };
    const jump = (pick) => () => {
        const pages = Math.max(1, Math.ceil(Number(S.taskTotal || 0) / (f.size || 50)));
        let p = pick(pages);
        if (p < 0) p = 0;
        if (p > pages - 1) p = pages - 1;
        if (p === (f.page || 0)) return;
        f.page = p;
        renderTasks();
    };
    if ($('#task-first')) $('#task-first').onclick = jump(() => 0);
    if ($('#task-prev')) $('#task-prev').onclick = jump(() => (f.page || 0) - 1);
    if ($('#task-next')) $('#task-next').onclick = jump(() => (f.page || 0) + 1);
    if ($('#task-last')) $('#task-last').onclick = jump((pages) => pages - 1);
    const btn = $('#tasks-refresh');
    if (btn) {
        btn.onclick = async () => {
            const old = btn.textContent;
            btn.disabled = true;
            btn.textContent = '刷新中…';
            try {
                await pollTasks();
            } finally {
                btn.disabled = false;
                btn.textContent = old;
            }
        };
    }
}

function markTasksUpdated() {
    const el = $('#tasks-updated');
    if (!el) return;
    const d = new Date();
    el.textContent = `更新于 ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

// 有活跃任务才轮询；手动刷新拿到活跃任务时也能把轮询补开。
// 参数用"运行中任务数"而不是当前页的行：分页之后，正在跑的任务完全可能在别的页。
function syncTaskPoll(running) {
    const active = Number(running || 0) > 0;
    if (active && !S.timer) S.timer = setInterval(() => pollTasks(), 2000);
    if (!active && S.timer) { clearInterval(S.timer); S.timer = 0; }
}

function projectCell(t) {
    if (!t.project_name) return '<span style="color:var(--text-muted)">未分组</span>';
    return `<span class="tag">${esc(t.project_name)}</span>`;
}

function taskRows(items) {
    if (!items.length) return `<tr class="empty"><td colspan="12">还没有任务，去「新建扫描」起一个</td></tr>`;
    return items.map(t => `
        <tr class="clickable" data-task="${t.id}">
            <td class="mono">#${t.id}</td>
            <td class="strong">${esc(t.name)}${t.error ? `<div class="mono" style="color:var(--err);font-size:11px">${esc(t.error)}</div>` : ''}</td>
            <td>${projectCell(t)}</td>
            <td>${statusPill(t.status)}</td>
            <td class="tbl-target" title="${esc(t.targets || '—')}">${esc((t.targets || '—').split(',').slice(0, 2).join(', '))}</td>
            <td class="mono">${t.alive || 0}/${t.hosts || 0}</td>
            <td class="mono">${t.ports ? `<button class="btn link mono" data-task-assets="${t.id}" title="看本次开放端口">${t.ports}</button>` : 0}</td>
            <td class="mono">${t.findings || 0}</td>
            <td>${progressCell(t.percent)}</td>
            <td class="mono nowrap">${fmtDur(t.duration_sec)}</td>
            <td class="mono nowrap">${fmtTime(t.started_at)}</td>
            <td class="nowrap">
                <button class="btn sm ghost" data-task="${t.id}">详情</button>
                ${t.status === 'running' || t.status === 'pending' ? `<button class="btn sm danger" data-stop="${t.id}">停止</button>` : ''}
                <button class="btn sm danger" data-task-del="${t.id}" title="删除这次扫描">删除</button>
            </td>
        </tr>`).join('');
}

async function pollTasks() {
    if (S.view !== 'tasks') return;
    let data;
    try {
        data = await api('/api/tasks?' + taskFilterQuery().toString());
    } catch (e) {
        return;
    }
    const items = data.items || [];
    const tbody = $('#page table.tbl tbody');
    if (tbody) tbody.innerHTML = taskRows(items);
    // 计数与 chip 必须一起更新：只换表体的话，任务跑完了还写着"运行中 1 个"。
    renderTaskStats(data);
    markTasksUpdated();
    updateBadges({ running: data.running_tasks || 0 });
    if (S.taskId) refreshTaskDrawer(S.taskId);
    syncTaskPoll(Number(data.running_tasks || 0));
}

// deleteTask 删除一次扫描任务（后端会先停掉正在跑的，再清出现记录）
async function deleteTask(id) {
    const ok = window.confirm(`确定删除任务 #${id}？\n该任务的命中证据会一并删除；仍被其它任务引用的台账行会保留。`);
    if (!ok) return;
    try {
        await api('/api/tasks/' + id, { method: 'DELETE' });
        toast(`任务 #${id} 已删除`, 'ok');
        if (S.taskId === id) closeDrawer();
        if (S.view === 'tasks') renderTasks();
        else if (S.view === 'overview') renderOverview();
        else if (S.view === 'projects') renderProjects();
        else if (S.view === 'assets') renderAssets();
    } catch (e) {
        toast('删除失败: ' + e.message, 'err');
    }
}

/* 任务详情抽屉 */

async function openTaskDrawer(id) {
    S.taskId = id;
    let d;
    try {
        d = await api('/api/tasks/' + id);
    } catch (e) {
        toast('任务详情加载失败: ' + e.message, 'err');
        return;
    }
    if (!S.projects.length) await loadProjects();
    S.taskSig = taskSig(d);
    renderTaskDrawer(d, { reset: true });
}

// 任务抽屉的"摘要签名"：状态/进度/命中数变了就整块重绘，只变日志就只刷日志
function taskSig(d) {
    const t = d.task;
    const sts = (d.findings || []).map(f => f.id + ':' + f.status).join(',');
    return [t.status, t.percent, t.findings, (d.findings || []).length, (d.assets || []).length, d.live ? 1 : 0, sts].join('|');
}

// 进度列：停止/失败的任务没有可靠分母，percent 由后端给 -1，这里显示"—"而不是假的 100%
function progressCell(percent) {
    const p = Number(percent);
    if (!(p >= 0)) return '<span class="mono" style="font-size:11px;color:var(--text-muted)">—</span>';
    return `<div class="progress"><i style="width:${Math.max(2, p)}%"></i></div>
        <span class="mono" style="font-size:11px;color:var(--text-muted)">${p}%</span>`;
}

function renderTaskDrawer(d, opts) {
    const t = d.task;
    const logs = (d.logs || []).join('\n');
    const findings = d.findings || [];
    const assets = d.assets || [];
    const pct = Number(t.percent);
    const pctKnown = pct >= 0;
    const progressHtml = pctKnown
        ? `<div class="progress" style="max-width:320px"><i style="width:${Math.max(2, pct)}%"></i></div>
           <span class="mono" style="font-size:11px;color:var(--text-muted)">${pct}%${d.live ? ' · 估算' : ''}</span>`
        : '<span style="color:var(--text-muted)">—（未跑完，没有可靠进度）</span>';

    const body = `
        <dl class="kv">
            <dt>状态</dt><dd>${statusPill(t.status)} ${d.live ? '<span class="sev info">实时</span>' : ''}</dd>
            <dt>进度</dt><dd>${progressHtml}</dd>
            <dt>项目</dt><dd>
                <span style="display:inline-flex;gap:8px;align-items:center">
                    <select id="task-project-set" style="min-width:160px">${projectOptions(t.project_id || 0, '未分组（不归档）')}</select>
                    <button class="btn sm ghost" data-task-project="${t.id}">保存</button>
                </span>
            </dd>
            <dt>模式</dt><dd class="mono">${esc(t.mode || '—')}</dd>
            <dt>目标</dt><dd class="mono">${esc(t.targets || '—')}</dd>
            <dt>主机（存活/总数）</dt><dd class="mono">${t.alive} / ${t.hosts}</dd>
            <dt>开放端口</dt><dd class="mono">${t.ports}</dd>
            <dt>命中</dt><dd class="mono">${findings.length || t.findings}</dd>
            <dt>开始 / 耗时</dt><dd class="mono">${fmtTime(t.started_at)} · ${fmtDur(t.duration_sec)}</dd>
            <dt>命令</dt><dd>
                <div class="evidence-head" style="margin-top:0">等价命令行<span class="spacer"></span><button class="btn sm ghost" data-copy="cmd">复制</button></div>
                <pre class="evidence" data-ev="cmd" style="max-height:120px">${esc(cleanCommand(t.command))}</pre>
            </dd>
            ${t.error ? `<dt>错误</dt><dd style="color:var(--err)">${esc(t.error)}</dd>` : ''}
        </dl>

        <div class="section-label">操作</div>
        <div class="form-actions">
            <a class="btn sm" href="/api/tasks/${t.id}/report.html">下载 HTML 报告</a>
            <a class="btn sm" href="/api/tasks/${t.id}/results.jsonl">下载 JSONL</a>
            ${d.live ? `<button class="btn sm danger" data-stop="${t.id}">停止任务</button>` : ''}
            <button class="btn sm ghost" data-ledger-task="${t.id}">看本任务台账</button>
            <button class="btn sm ghost" data-task-assets="${t.id}">看本次资产</button>
            <button class="btn sm danger" data-task-del="${t.id}">删除任务</button>
        </div>

        <div class="section-label">执行日志${d.live ? '（实时）' : '（最后一次）'}</div>
        <div class="term" id="task-log">${logHtml(logs)}</div>

        <div class="section-label">本次资产（${assets.length}）</div>
        ${assets.length ? `<div class="table-wrap"><table class="tbl">
            <thead><tr><th style="width:24%">主机</th><th style="width:64px">端口</th><th style="width:104px">服务</th><th>标题 / 指纹</th><th style="width:150px">发现时间</th></tr></thead>
            <tbody>${assets.map(a => `
                <tr class="clickable" data-task-asset="${esc(a.host)}:${a.port}">
                    <td class="tbl-target">${esc(a.host)}</td>
                    <td class="mono strong">${a.port}</td>
                    <td class="mono">${esc(svcName(a.service) || '—')}</td>
                    ${titleCell(a.title || '—')}
                    <td class="mono nowrap">${fmtTime(a.last_seen)}</td>
                </tr>`).join('')}</tbody>
        </table></div>` : emptyState('本次扫描没有开放端口记录', '纯 URL 扫描或跳过端口阶段时会为空；端口结果来自引擎的端口阶段')}

        <div class="section-label">本次命中（${findings.length}）</div>
        ${findings.length ? `<div class="table-wrap"><table class="tbl">
            <thead><tr><th style="width:96px">级别</th><th>目标</th><th>标题</th><th style="width:110px">插件</th><th style="width:88px">状态</th></tr></thead>
            <tbody>${findings.map(f => `
                <tr class="clickable" data-finding="${f.id}" data-from-task="${t.id}">
                    <td>${sevBadge(f.severity)}</td>
                    <td class="tbl-target">${esc(hostPort(f.target, f.port))}</td>
                    ${titleCell(f.title)}
                    <td class="mono">${esc(f.plugin)}</td>
                    <td>${findingPill(f.status)}</td>
                </tr>`).join('')}</tbody>
        </table></div>` : emptyState('本次扫描暂无命中', '存活端口与指纹仍会写进任务统计')}
    `;
    openDrawer(`任务 #${t.id} · ${esc(t.name)}`, body, { keepScroll: !(opts && opts.reset) });
    S.drawer = 'task';
}

function logHtml(logs) {
    if (!logs) return '<span style="color:var(--text-muted)">暂无日志</span>';
    return logs.split('\n').map(l => `<div class="${logClass(l)}">${esc(l)}</div>`).join('');
}

function logClass(line) {
    if (/\[ERROR\]|失败|异常/.test(line)) return 'l-err';
    if (/\[WARN\]|警告/.test(line)) return 'l-warn';
    if (/\[SUCCESS\]|命中|发现/.test(line)) return 'l-ok';
    return '';
}

async function refreshTaskDrawer(id) {
    if (S.drawer !== 'task') return;
    let d;
    try {
        d = await api('/api/tasks/' + id);
    } catch (e) {
        return;
    }
    const sig = taskSig(d);
    if (sig !== S.taskSig) {
        S.taskSig = sig;
        renderTaskDrawer(d);
        return;
    }
    const el = $('#task-log');
    if (!el) return;
    const atBottom = el.scrollTop + el.clientHeight >= el.scrollHeight - 30;
    const prevTop = el.scrollTop;
    el.innerHTML = logHtml((d.logs || []).join('\n'));
    el.scrollTop = atBottom ? el.scrollHeight : prevTop;
}

/* ---------------------------------------------------------------- 资产发现 */

// 资产页查询串：列表与 CSV 导出共用，保证"导出的就是屏幕上筛出来的"
function assetQuery() {
    const f = S.filter.assets;
    const q = new URLSearchParams();
    if (f.q) q.set('q', f.q);
    if (f.project) q.set('project', f.project);
    if (f.service) q.set('service', f.service);
    if (f.sort) q.set('sort', f.sort);
    if (f.task) q.set('task', f.task);
    q.set('page', f.page);
    q.set('size', f.size);
    return q;
}

async function renderAssets() {
    const f = S.filter.assets;
    let data;
    try {
        data = await api('/api/assets?' + assetQuery().toString());
        await loadProjects();
    } catch (err) {
        $('#page').innerHTML = emptyState('资产发现加载失败', err.message);
        return;
    }
    const items = data.items || [];
    const total = Number(data.total || 0);
    const sum = data.summary || {};
    const pages = Math.max(1, Math.ceil(total / f.size));
    // 当前页的行缓存在内存里：点开抽屉直接取，不再为每行打一次接口
    S.assetRows = {};
    items.forEach(a => { S.assetRows[a.id] = a; });

    const exportQ = assetQuery();
    exportQ.delete('page');
    exportQ.delete('size');
    const topServices = (sum.by_service || []).slice(0, 3);

    $('#page').innerHTML = `
    <div class="page-head">
        <div>
            <h1>资产发现</h1>
            <p>扫描确认开放的端口清单：一台主机的一个端口一行，跨任务保留首次/最近发现时间与发现次数；web 端口带上页面标题或指纹，方便认服务。</p>
        </div>
        <div class="spacer"></div>
        <a class="btn" href="/api/assets/export.csv?${exportQ.toString()}">导出 CSV</a>
        <a class="btn primary" href="#/scan">新建扫描</a>
    </div>

    <div class="grid metrics">
        <div class="metric accent">
            <div class="k">资产条数</div>
            <div class="v">${sum.total != null ? sum.total : total}</div>
            <div class="h">当前过滤条件下的开放端口</div>
        </div>
        <div class="metric">
            <div class="k">主机</div>
            <div class="v">${sum.hosts || 0}</div>
            <div class="h">去重后的 IP / 域名</div>
        </div>
        <div class="metric">
            <div class="k">端口种类</div>
            <div class="v">${sum.ports || 0}</div>
            <div class="h">去重后的端口号</div>
        </div>
        <div class="metric">
            <div class="k">高频服务</div>
            <div class="v" style="font-size:15px;line-height:1.6">${topServices.length
            ? topServices.map(s => `${esc(s.name)} <span style="color:var(--text-muted)">×${s.count}</span>`).join('<br>')
            : '—'}</div>
            <div class="h">按端口对应服务统计</div>
        </div>
    </div>

    <div class="card" style="margin-top:16px">
        <div class="toolbar">
            <select id="asset-project" title="按项目过滤">${projectOptions(f.project, '全部项目', true)}</select>
            <input type="text" id="asset-q" class="grow" placeholder="搜索主机 / 端口 / 服务 / 标题" value="${esc(f.q)}">
            <select id="asset-sort" title="排序">
                <option value="" ${f.sort === '' ? 'selected' : ''}>最近发现优先</option>
                <option value="host" ${f.sort === 'host' ? 'selected' : ''}>按主机</option>
                <option value="port" ${f.sort === 'port' ? 'selected' : ''}>按端口</option>
            </select>
            <button class="btn sm" id="asset-search">搜索</button>
            <button class="btn sm ghost" id="asset-reset">重置</button>
            ${f.service ? `<span class="pill filter">服务 ${esc(f.service)}<button class="btn link" id="asset-clear-service" aria-label="取消服务过滤">×</button></span>` : ''}
            ${f.task ? `<span class="pill filter">任务 #${f.task}<button class="btn link" id="asset-clear-task" aria-label="取消任务过滤">×</button></span>` : ''}
            <span class="sub">共 ${total} 条</span>
            <div class="spacer"></div>
            <button class="btn sm ghost" id="assets-refresh">刷新</button>
        </div>
        <div class="table-wrap">
            <table class="tbl">
                <thead><tr>
                    <th style="width:22%">主机</th><th style="width:70px">端口</th><th style="width:110px">服务</th>
                    <th>标题 / 指纹</th><th style="width:66px">次数</th>
                    <th style="width:150px">首次发现</th><th style="width:150px">最近发现</th>
                    <th style="width:110px">项目</th><th style="width:64px">任务</th>
                </tr></thead>
                <tbody>${assetRows(items)}</tbody>
            </table>
        </div>
        <div class="pager">
            <span>第 ${f.page + 1} / ${pages} 页 · ${total} 条</span>
            <div class="spacer"></div>
            <button class="btn sm ghost" id="asset-first" ${f.page <= 0 ? 'disabled' : ''}>首页</button>
            <button class="btn sm ghost" id="asset-prev" ${f.page <= 0 ? 'disabled' : ''}>上一页</button>
            <button class="btn sm ghost" id="asset-next" ${f.page + 1 >= pages ? 'disabled' : ''}>下一页</button>
            <button class="btn sm ghost" id="asset-last" ${f.page + 1 >= pages ? 'disabled' : ''}>末页</button>
        </div>
    </div>`;

    bindAssetToolbar(pages);
}

// svcName 端口表的兜底值是 unknown，页面上按"未识别"处理，不占一列噪音
function svcName(service) {
    const v = String(service || '').trim();
    return v.toLowerCase() === 'unknown' ? '' : v;
}

function assetRows(items) {
    if (!items.length) {
        return `<tr class="empty"><td colspan="9">还没有资产记录：跑一次带端口扫描的扫描后，开放端口会出现在这里</td></tr>`;
    }
    return items.map(a => `
        <tr class="clickable" data-asset="${a.id}">
            <td class="tbl-target">${esc(a.host)}</td>
            <td class="mono strong">${a.port}</td>
            <td>${svcName(a.service) ? `<button class="btn link mono" data-asset-service="${esc(svcName(a.service))}" title="只看 ${esc(svcName(a.service))}">${esc(svcName(a.service))}</button>` : '<span style="color:var(--text-muted)">—</span>'}</td>
            ${titleCell(a.title || '—')}
            <td class="mono">×${a.hits || 1}</td>
            <td class="mono nowrap">${fmtTime(a.first_seen)}</td>
            <td class="mono nowrap">${fmtTime(a.last_seen)}</td>
            <td>${a.project_name ? `<span class="tag">${esc(a.project_name)}</span>` : '<span style="color:var(--text-muted)">未分组</span>'}</td>
            <td class="mono nowrap">#${a.last_task_id || 0}</td>
        </tr>`).join('');
}

function bindAssetToolbar(pages) {
    const f = S.filter.assets;
    const sel = $('#asset-project');
    if (sel) sel.onchange = () => { f.project = Number(sel.value) || 0; f.page = 0; renderAssets(); };
    const sort = $('#asset-sort');
    if (sort) sort.onchange = () => { f.sort = sort.value; f.page = 0; renderAssets(); };
    const search = () => { f.q = $('#asset-q').value.trim(); f.page = 0; renderAssets(); };
    if ($('#asset-search')) $('#asset-search').onclick = search;
    if ($('#asset-q')) $('#asset-q').addEventListener('keydown', e => { if (e.key === 'Enter') search(); });
    if ($('#asset-reset')) $('#asset-reset').onclick = () => {
        S.filter.assets = { project: 0, q: '', service: '', sort: '', page: 0, size: f.size, task: 0 };
        location.hash = '#/assets';
        renderAssets();
    };
    const clearSvc = $('#asset-clear-service');
    if (clearSvc) clearSvc.onclick = (e) => { e.stopPropagation(); f.service = ''; f.page = 0; renderAssets(); };
    const clearTask = $('#asset-clear-task');
    if (clearTask) clearTask.onclick = (e) => { e.stopPropagation(); f.task = 0; f.page = 0; renderAssets(); };
    if ($('#assets-refresh')) $('#assets-refresh').onclick = () => renderAssets();
    if ($('#asset-prev')) $('#asset-prev').onclick = () => { if (f.page > 0) { f.page--; renderAssets(); } };
    if ($('#asset-next')) $('#asset-next').onclick = () => { if (f.page + 1 < pages) { f.page++; renderAssets(); } };
    if ($('#asset-first')) $('#asset-first').onclick = () => { if (f.page > 0) { f.page = 0; renderAssets(); } };
    if ($('#asset-last')) $('#asset-last').onclick = () => { if (f.page + 1 < pages) { f.page = pages - 1; renderAssets(); } };
}

// openAssetDrawer 资产详情：数据来自当前页缓存，不额外请求；可跳到任务/台账
function openAssetDrawer(id) {
    const a = S.assetRows[id];
    if (!a) return;
    openDrawer(`${esc(a.host)}:${a.port}`, `
        <dl class="kv">
            <dt>资产</dt><dd class="mono">${esc(a.host)}:${a.port}</dd>
            <dt>服务</dt><dd class="mono">${esc(svcName(a.service) || '未识别')}</dd>
            <dt>标题 / 指纹</dt><dd>${esc(a.title || '—')}</dd>
            <dt>发现次数</dt><dd class="mono">${a.hits || 1} 次扫描</dd>
            <dt>首次 / 最近</dt><dd class="mono">${fmtTime(a.first_seen)} → ${fmtTime(a.last_seen)}</dd>
            <dt>任务</dt><dd class="mono">#${a.first_task_id} → #${a.last_task_id}</dd>
            <dt>项目</dt><dd>${a.project_name ? esc(a.project_name) : '<span style="color:var(--text-muted)">未分组</span>'}</dd>
        </dl>
        <div class="section-label">操作</div>
        <div class="form-actions">
            ${a.last_task_id ? `<button class="btn sm" data-task="${a.last_task_id}">看最近一次任务</button>` : ''}
            <button class="btn sm ghost" data-asset-findings="${esc(a.host)}">搜该主机漏洞</button>
        </div>
        <div class="section-label">说明</div>
        <div style="color:var(--text-dim);font-size:12.5px;line-height:1.7">
            资产清单只记"这个端口开着"这一事实，不代表存在漏洞；漏洞请到「漏洞台账」按主机筛选查看。
        </div>`);
    S.drawer = 'asset';
}

/* ---------------------------------------------------------------- 命中报告 */

async function renderReports() {
    const f = S.filter.reports;
    const q = new URLSearchParams();
    if (f.sev.length) q.set('severity', f.sev.join(','));
    if (f.q) q.set('q', f.q);
    q.set('page', f.page);
    q.set('size', f.size);
    let data;
    try {
        data = await api('/api/occurrences?' + q.toString());
    } catch (err) {
        $('#page').innerHTML = emptyState('命中报告加载失败', err.message);
        return;
    }
    const items = data.items || [];
    const total = data.total || 0;
    const pages = Math.max(1, Math.ceil(total / f.size));

    $('#page').innerHTML = `
    <div class="page-head">
        <div>
            <h1>命中报告</h1>
            <p>每条命中一行，保留当时的目标、插件、级别与请求响应证据；同一漏洞重复命中会出现在多行里，去重视图见「漏洞台账」。</p>
        </div>
    </div>
    <div class="card">
        <div class="toolbar">
            ${sevToggles('reports', f.sev)}
            <input type="text" id="rep-q" class="grow" placeholder="搜索目标 / 标题 / 插件" value="${esc(f.q)}">
            <button class="btn sm" id="rep-search">搜索</button>
            <button class="btn sm ghost" id="rep-reset">重置</button>
            <span class="sub">共 ${total} 条</span>
        </div>
        <div class="table-wrap">
            <table class="tbl">
                <thead><tr>
                    <th style="width:100px">级别</th><th style="width:22%">目标</th><th style="width:170px">标题</th>
                    <th style="width:120px">插件</th><th style="width:64px">端口</th><th style="width:72px">任务</th>
                    <th style="width:158px">时间</th>
                </tr></thead>
                <tbody>${items.length ? items.map(o => `
                    <tr class="clickable" data-occ="${o.id}">
                        <td>${sevBadge(o.severity)}</td>
                        <td class="tbl-target">${esc(o.target)}</td>
                        ${titleCell(o.title)}
                        <td class="mono">${esc(o.plugin)}</td>
                        <td class="mono">${o.port || '—'}</td>
                        <td class="mono nowrap">#${o.task_id}</td>
                        <td class="mono nowrap">${fmtTime(o.created_at)}</td>
                    </tr>`).join('')
            : `<tr class="empty"><td colspan="7">没有符合条件的命中</td></tr>`}</tbody>
            </table>
        </div>
        <div class="pager">
            <span>第 ${f.page + 1} / ${pages} 页 · ${total} 条</span>
            <div class="spacer"></div>
            <button class="btn sm ghost" id="rep-first" ${f.page <= 0 ? 'disabled' : ''}>首页</button>
            <button class="btn sm ghost" id="rep-prev" ${f.page <= 0 ? 'disabled' : ''}>上一页</button>
            <button class="btn sm ghost" id="rep-next" ${f.page + 1 >= pages ? 'disabled' : ''}>下一页</button>
            <button class="btn sm ghost" id="rep-last" ${f.page + 1 >= pages ? 'disabled' : ''}>末页</button>
        </div>
    </div>`;

    bindSevToggles('reports');
    $('#rep-search').onclick = () => { f.q = $('#rep-q').value.trim(); f.page = 0; renderReports(); };
    $('#rep-q').addEventListener('keydown', e => { if (e.key === 'Enter') $('#rep-search').click(); });
    $('#rep-reset').onclick = () => { S.filter.reports = { sev: [], q: '', page: 0, size: f.size }; renderReports(); };
    $('#rep-prev').onclick = () => { if (f.page > 0) { f.page--; renderReports(); } };
    $('#rep-next').onclick = () => { if (f.page + 1 < pages) { f.page++; renderReports(); } };
    $('#rep-first').onclick = () => { if (f.page > 0) { f.page = 0; renderReports(); } };
    $('#rep-last').onclick = () => { if (f.page + 1 < pages) { f.page = pages - 1; renderReports(); } };
}

async function openOccurrenceDrawer(id, fromFindingId) {
    let d;
    try {
        d = await api('/api/occurrences/' + id);
    } catch (e) {
        toast('证据加载失败: ' + e.message, 'err');
        return;
    }
    const back = fromFindingId ? { kind: 'finding', id: fromFindingId, label: '返回漏洞详情' } : null;
    openDrawer(`命中 #${d.id} · ${esc(d.title)}`, `
        <dl class="kv">
            <dt>级别</dt><dd>${sevBadge(d.severity)}</dd>
            <dt>目标</dt><dd class="mono">${esc(hostPort(d.target, d.port))}</dd>
            <dt>插件 / 类型</dt><dd class="mono">${esc(d.plugin)} · ${esc(d.kind || '—')}</dd>
            <dt>任务</dt><dd class="mono">#${d.task_id}</dd>
            <dt>时间</dt><dd class="mono">${fmtTime(d.created_at)}</dd>
            <dt>详情</dt><dd style="white-space:pre-wrap">${esc(d.detail || '—')}</dd>
        </dl>
        ${(() => {
            const skip = ['request', 'raw_request', 'req', 'response', 'raw_response', 'resp'];
            const rows = Object.entries(d.extract || {}).filter(([k]) => !skip.includes(k));
            return rows.length ? `<div class="section-label">提取字段</div><div>${rows.map(([k, v]) => `<span class="tag">${esc(k)}=${esc(v)}</span>`).join('')}</div>` : '';
        })()}
        ${evidenceBlock(d.request, d.response, d.data)}
        <div class="form-actions" style="margin-top:14px">
            <button class="btn sm" data-finding="${d.finding_id}">查看台账行</button>
        </div>`, { back });
    S.drawer = 'occurrence';
}

/* ---------------------------------------------------------------- 漏洞台账 */

async function renderLedger() {
    const f = S.filter.ledger;
    const q = new URLSearchParams();
    if (f.sev.length) q.set('severity', f.sev.join(','));
    if (f.status) q.set('status', f.status);
    if (f.q) q.set('q', f.q);
    if (f.task) q.set('task', f.task);
    if (f.sort) q.set('sort', f.sort);
    q.set('page', f.page);
    q.set('size', f.size);
    let data;
    try {
        data = await api('/api/findings?' + q.toString());
    } catch (err) {
        $('#page').innerHTML = emptyState('台账加载失败', err.message);
        return;
    }
    const items = data.items || [];
    const total = data.total || 0;
    const pages = Math.max(1, Math.ceil(total / f.size));
    const exportQ = new URLSearchParams();
    if (f.sev.length) exportQ.set('severity', f.sev.join(','));
    if (f.status) exportQ.set('status', f.status);
    if (f.q) exportQ.set('q', f.q);
    if (f.task) exportQ.set('task', f.task);
    if (f.sort) exportQ.set('sort', f.sort);

    $('#page').innerHTML = `
    <div class="page-head">
        <div>
            <h1>漏洞台账</h1>
            <p>按「目标 + 端口 + 插件 + 标题」去重后的漏洞身份，跨任务累计命中次数，处置状态与备注落本地台账。</p>
        </div>
        <div class="spacer"></div>
        <a class="btn" href="/api/findings/export.csv?${exportQ.toString()}">导出 CSV</a>
    </div>
    <div class="card">
        <div class="toolbar">
            ${sevToggles('ledger', f.sev)}
            <select id="led-status">
                <option value="">全部状态</option>
                ${FINDING_STATUS.map(s => `<option value="${s}" ${f.status === s ? 'selected' : ''}>${STATUS_LABEL[s]}</option>`).join('')}
            </select>
            <input type="text" id="led-q" class="grow" placeholder="搜索目标 / 标题 / 详情 / 备注" value="${esc(f.q)}">
            <select id="led-sort" title="排序">
                <option value="" ${f.sort === '' ? 'selected' : ''}>最近出现优先</option>
                <option value="severity" ${f.sort === 'severity' ? 'selected' : ''}>按级别排序</option>
            </select>
            <button class="btn sm" id="led-search">搜索</button>
            <button class="btn sm ghost" id="led-reset">重置</button>
            ${f.task ? `<span class="pill filter">任务 #${f.task}<button class="btn link" id="led-clear-task" aria-label="取消任务过滤">×</button></span>` : ''}
            <span class="sub">共 ${total} 条</span>
        </div>
        <div class="table-wrap">
            <table class="tbl">
                <thead><tr>
                    <th style="width:100px">级别</th><th style="width:22%">目标</th><th>标题</th>
                    <th style="width:118px">插件</th><th style="width:64px">命中</th><th style="width:96px">状态</th>
                    <th style="width:158px">最近出现</th>
                </tr></thead>
                <tbody>${items.length ? items.map(x => `
                    <tr class="clickable" data-finding="${x.id}">
                        <td>${sevBadge(x.severity)}</td>
                        <td class="tbl-target">${esc(hostPort(x.target, x.port))}</td>
                        ${titleCell(x.title)}
                        <td class="mono">${esc(x.plugin)}</td>
                        <td class="mono">×${x.hits || 1}</td>
                        <td>${findingPill(x.status)}</td>
                        <td class="mono nowrap">${fmtTime(x.last_seen)}</td>
                    </tr>`).join('')
            : `<tr class="empty"><td colspan="7">台账里没有符合条件的记录</td></tr>`}</tbody>
            </table>
        </div>
        <div class="pager">
            <span>第 ${f.page + 1} / ${pages} 页 · ${total} 条</span>
            <div class="spacer"></div>
            <button class="btn sm ghost" id="led-first" ${f.page <= 0 ? 'disabled' : ''}>首页</button>
            <button class="btn sm ghost" id="led-prev" ${f.page <= 0 ? 'disabled' : ''}>上一页</button>
            <button class="btn sm ghost" id="led-next" ${f.page + 1 >= pages ? 'disabled' : ''}>下一页</button>
            <button class="btn sm ghost" id="led-last" ${f.page + 1 >= pages ? 'disabled' : ''}>末页</button>
        </div>
    </div>`;

    bindSevToggles('ledger');
    $('#led-status').onchange = () => { f.status = $('#led-status').value; f.page = 0; renderLedger(); };
    $('#led-sort').onchange = () => { f.sort = $('#led-sort').value; f.page = 0; renderLedger(); };
    $('#led-search').onclick = () => { f.q = $('#led-q').value.trim(); f.page = 0; renderLedger(); };
    $('#led-q').addEventListener('keydown', e => { if (e.key === 'Enter') $('#led-search').click(); });
    $('#led-reset').onclick = () => { S.filter.ledger = { sev: [], status: '', q: '', page: 0, size: f.size, task: 0, sort: '' }; renderLedger(); };
    const clearTask = $('#led-clear-task');
    if (clearTask) clearTask.onclick = (e) => { e.stopPropagation(); f.task = 0; renderLedger(); };
    $('#led-prev').onclick = () => { if (f.page > 0) { f.page--; renderLedger(); } };
    $('#led-next').onclick = () => { if (f.page + 1 < pages) { f.page++; renderLedger(); } };
    $('#led-first').onclick = () => { if (f.page > 0) { f.page = 0; renderLedger(); } };
    $('#led-last').onclick = () => { if (f.page + 1 < pages) { f.page = pages - 1; renderLedger(); } };
}

async function openFindingDrawer(id, fromTaskId) {
    let d;
    try {
        d = await api('/api/findings/' + id);
    } catch (e) {
        toast('台账详情加载失败: ' + e.message, 'err');
        return;
    }
    const f = d.finding;
    const occ = d.occurrences || [];
    const back = fromTaskId ? { kind: 'task', id: fromTaskId, label: '返回任务详情' } : null;
    openDrawer(`${esc(f.title)}`, `
        <dl class="kv">
            <dt>级别</dt><dd>${sevBadge(f.severity)}</dd>
            <dt>目标</dt><dd class="mono">${esc(hostPort(f.target, f.port))}</dd>
            <dt>插件</dt><dd class="mono">${esc(f.plugin)} · ${esc(f.kind || '—')}</dd>
            <dt>命中次数</dt><dd class="mono">${f.hits || 1}</dd>
            <dt>首次 / 最近</dt><dd class="mono">${fmtTime(f.first_seen)} → ${fmtTime(f.last_seen)}</dd>
            <dt>任务</dt><dd class="mono">#${f.first_task_id} → #${f.last_task_id}</dd>
            <dt>详情</dt><dd style="white-space:pre-wrap">${esc(f.detail || '—')}</dd>
        </dl>

        <div class="section-label">处置</div>
        <div class="status-actions">
            ${FINDING_STATUS.map(s => `<button class="btn sm ${f.status === s ? 'primary' : 'ghost'}" data-set-status="${s}">${STATUS_LABEL[s]}</button>`).join('')}
        </div>
        <textarea class="note-area" id="finding-note" placeholder="备注：复现条件 / 处置说明">${esc(f.note || '')}</textarea>
        <div class="form-actions" style="margin-top:8px">
            <button class="btn sm primary" data-save-finding="${f.id}">保存</button>
            <span style="color:var(--text-muted);font-size:12px">当前状态：<b id="finding-status-label">${STATUS_LABEL[f.status] || f.status}</b></span>
        </div>

        <div class="section-label">出现记录（${occ.length}）</div>
        ${occ.length ? occ.slice(0, 30).map(o => {
        const ev = evidenceOf(o.result);
        return `<div class="card" style="margin-bottom:12px">
                <div class="card-head" style="padding:9px 12px">
                    <span class="mono" style="font-size:12px">任务 #${o.task_id}</span>
                    <span style="color:var(--text-muted);font-size:12px">${fmtTime(o.created_at)}</span>
                    <div class="spacer"></div>
                    <button class="btn sm ghost" data-occ="${o.id}" data-from-finding="${f.id}">完整证据</button>
                </div>
                <div class="card-body" style="padding:10px 12px">
                    <div style="color:var(--text-dim);white-space:pre-wrap;font-size:12.5px">${esc(o.detail || '（无描述）')}</div>
                    ${ev.request ? `<div class="evidence-head">请求</div><pre class="evidence">${esc(ev.request)}</pre>` : ''}
                    ${ev.response ? `<div class="evidence-head">响应</div><pre class="evidence">${esc(ev.response)}</pre>` : ''}
                </div>
            </div>`;
    }).join('') : emptyState('没有出现记录', '')}
    `, { back });
    S.drawer = 'finding';
    S.drawerFinding = { id: f.id, status: f.status };
    bindFindingDrawer();
}

function bindFindingDrawer() {
    const body = $('#drawer-body');
    if (!body) return;
    body.querySelectorAll('[data-set-status]').forEach(btn => {
        btn.onclick = () => {
            body.querySelectorAll('[data-set-status]').forEach(b => {
                b.classList.remove('primary');
                b.classList.add('ghost');
            });
            btn.classList.remove('ghost');
            btn.classList.add('primary');
            S.drawerFinding.status = btn.dataset.setStatus;
            const label = $('#finding-status-label');
            if (label) label.textContent = STATUS_LABEL[btn.dataset.setStatus] || btn.dataset.setStatus;
        };
    });
    const save = body.querySelector('[data-save-finding]');
    if (save) {
        save.onclick = async () => {
            const note = $('#finding-note').value;
            try {
                await api(`/api/findings/${S.drawerFinding.id}/status`, {
                    method: 'POST',
                    body: { status: S.drawerFinding.status, note },
                });
                toast('已保存处置状态', 'ok');
                if (S.view === 'ledger') renderLedger();
            } catch (e) {
                toast('保存失败: ' + e.message, 'err');
            }
        };
    }
}

/* ---------------------------------------------------------------- 漏洞库 */

async function renderPocs() {
    const f = S.filter.pocs;
    const q = new URLSearchParams();
    if (f.sev.length) q.set('severity', f.sev.join(','));
    if (f.q) q.set('q', f.q);
    q.set('page', f.page);
    q.set('size', f.size);
    let data;
    try {
        data = await api('/api/pocs?' + q.toString());
    } catch (err) {
        $('#page').innerHTML = emptyState('漏洞库加载失败', err.message);
        return;
    }
    const items = data.items || [];
    const total = data.total || 0;
    const pages = Math.max(1, Math.ceil(total / f.size));

    $('#page').innerHTML = `
    <div class="page-head">
        <div>
            <h1>漏洞库</h1>
            <p>来自 <code>${esc(data.dir)}</code> 的本地 PoC 模板（共 ${data.all_total} 条），与扫描用的是同一个加载器。</p>
        </div>
    </div>
    <div class="card">
        <div class="toolbar">
            ${sevToggles('pocs', f.sev)}
            <input type="text" id="poc-q" class="grow" placeholder="搜索 ID / 名称 / 标签" value="${esc(f.q)}">
            <button class="btn sm" id="poc-search">搜索</button>
            <button class="btn sm ghost" id="poc-reset">重置</button>
            <span class="sub">共 ${total} 条</span>
        </div>
        <div class="table-wrap">
            <table class="tbl">
                <thead><tr>
                    <th style="width:34%">ID</th><th>名称</th><th style="width:100px">级别</th>
                    <th style="width:24%">标签</th><th style="width:120px">作者</th>
                </tr></thead>
                <tbody>${items.length ? items.map(p => `
                    <tr class="clickable" data-poc="${esc(p.id)}">
                        <td class="mono strong">${esc(p.id)}</td>
                        ${titleCell(p.name)}
                        <td>${sevBadge(p.severity)}</td>
                        <td class="tbl-tags" title="${esc((p.tags || []).join(', '))}">${tagList(p.tags, 3)}</td>
                        <td class="mono nowrap" title="${esc((p.author || []).join(', '))}">${authorList(p.author)}</td>
                    </tr>`).join('')
            : `<tr class="empty"><td colspan="5">没有匹配的 PoC</td></tr>`}</tbody>
            </table>
        </div>
        <div class="pager">
            <span>第 ${f.page + 1} / ${pages} 页 · ${total} 条</span>
            <div class="spacer"></div>
            <button class="btn sm ghost" id="poc-first" ${f.page <= 0 ? 'disabled' : ''}>首页</button>
            <button class="btn sm ghost" id="poc-prev" ${f.page <= 0 ? 'disabled' : ''}>上一页</button>
            <button class="btn sm ghost" id="poc-next" ${f.page + 1 >= pages ? 'disabled' : ''}>下一页</button>
            <button class="btn sm ghost" id="poc-last" ${f.page + 1 >= pages ? 'disabled' : ''}>末页</button>
        </div>
    </div>`;

    bindSevToggles('pocs');
    $('#poc-search').onclick = () => { f.q = $('#poc-q').value.trim(); f.page = 0; renderPocs(); };
    $('#poc-q').addEventListener('keydown', e => { if (e.key === 'Enter') $('#poc-search').click(); });
    $('#poc-reset').onclick = () => { S.filter.pocs = { sev: [], q: '', page: 0, size: f.size }; renderPocs(); };
    $('#poc-prev').onclick = () => { if (f.page > 0) { f.page--; renderPocs(); } };
    $('#poc-next').onclick = () => { if (f.page + 1 < pages) { f.page++; renderPocs(); } };
    $('#poc-first').onclick = () => { if (f.page > 0) { f.page = 0; renderPocs(); } };
    $('#poc-last').onclick = () => { if (f.page + 1 < pages) { f.page = pages - 1; renderPocs(); } };
}

async function openPocDrawer(id) {
    let d;
    try {
        d = await api('/api/pocs/' + encodeURIComponent(id));
    } catch (e) {
        toast('PoC 加载失败: ' + e.message, 'err');
        return;
    }
    const p = d.item;
    openDrawer(`${esc(p.id)}`, `
        <dl class="kv">
            <dt>名称</dt><dd>${esc(p.name)}</dd>
            <dt>级别</dt><dd>${sevBadge(p.severity)}</dd>
            <dt>作者</dt><dd class="mono">${esc((p.author || []).join(', ') || '—')}</dd>
            <dt>标签</dt><dd>${(p.tags || []).map(t => `<span class="tag">${esc(t)}</span>`).join('') || '—'}</dd>
            <dt>创建时间</dt><dd class="mono">${esc(p.created || '—')}</dd>
            <dt>校验</dt><dd>${p.verified ? '已校验' : '未校验'}</dd>
            <dt>依赖</dt><dd class="mono">${esc((p.requires || []).join(', ') || '—')}</dd>
            <dt>文件</dt><dd class="mono" style="word-break:break-all">${esc(p.path || '—')}</dd>
        </dl>
        ${p.description ? `<div class="section-label">描述</div><div style="white-space:pre-wrap;color:var(--text-dim)">${esc(p.description)}</div>` : ''}
        ${(p.reference || []).length ? `<div class="section-label">参考</div><div>${p.reference.map(r => `<div class="mono" style="font-size:12px;word-break:break-all"><a href="${esc(r)}" target="_blank" rel="noreferrer" style="color:var(--accent)">${esc(r)}</a></div>`).join('')}</div>` : ''}
        <div class="section-label">YAML</div>
        <pre class="evidence" style="max-height:420px">${esc(d.yaml || '（读不到文件内容）')}</pre>`);
    S.drawer = 'poc';
}

/* ---------------------------------------------------------------- 设置 */

async function renderSettings() {
    let m;
    try {
        m = await api('/api/me');
    } catch (e) {
        m = S.meta || {};
    }
    $('#page').innerHTML = `
    <div class="page-head">
        <div>
            <h1>设置</h1>
            <p>本实例的运行参数。控制台只监听本机，改配置请改启动命令后重启。</p>
        </div>
    </div>
    <div class="grid two">
        <div class="card">
            <div class="card-head"><h2>实例</h2></div>
            <div class="card-body">
                <dl class="kv">
                    <dt>版本</dt><dd class="mono">Lscan v${esc(m.version)}</dd>
                    <dt>监听地址</dt><dd class="mono">${esc(m.base_url)}</dd>
                    <dt>实例 ID</dt><dd class="mono">${esc(m.instance_id)}</dd>
                    <dt>启动时间</dt><dd class="mono">${fmtTime(m.started_at)}</dd>
                    <dt>已运行</dt><dd class="mono">${fmtDur(m.uptime_sec)}</dd>
                    <dt>并发</dt><dd class="mono">不限制（当前运行 ${m.running_tasks || 0} 个任务）</dd>
                    <dt>项目</dt><dd class="mono">${m.projects || 0} 个</dd>
                    <dt>计划扫描</dt><dd class="mono">${m.schedules || 0} 条</dd>
                </dl>
            </div>
        </div>
        <div class="card">
            <div class="card-head"><h2>数据</h2></div>
            <div class="card-body">
                <dl class="kv">
                    <dt>台账文件</dt><dd class="mono" style="word-break:break-all">${esc(m.db_path)}</dd>
                    <dt>PoC 目录</dt><dd class="mono" style="word-break:break-all">${esc(m.poc_dir)}</dd>
                    <dt>PoC 条数</dt><dd class="mono">${m.poc_total}</dd>
                </dl>
                <div class="section-label">导出</div>
                <div class="form-actions">
                    <a class="btn sm" href="/api/findings/export.csv">台账 CSV</a>
                </div>
            </div>
        </div>
    </div>

    <div class="card" style="margin-top:16px">
        <div class="card-head"><h2>常用命令</h2></div>
        <div class="card-body">
            <div class="notice">
                <div>
                    <b>改端口：</b> <code>lscan -web -web-addr 127.0.0.1:9000</code><br>
                    <b>固定密码：</b> <code>lscan -web -web-pass 你的密码</code>（不传则每次启动随机生成并打印）<br>
                    <b>换台账：</b> <code>lscan -web -db /path/to/lscan.db</code><br>
                    <b>换 PoC 目录：</b> <code>lscan -web -pocdir ./pocs</code><br>
                    <b>并发：</b> 控制台不限制同时运行的任务数（计划扫描触发的任务同样不限）<br>
                    <b>脚本调用：</b> <code>POST /api/login {"password":"..."}</code> 拿 Bearer token 后带
                    <code>Authorization: Bearer &lt;token&gt;</code>
                </div>
            </div>
        </div>
    </div>`;
    S.drawer = null;
}

/* ---------------------------------------------------------------- 项目 */

async function renderProjects() {
    let data;
    try {
        data = await api('/api/projects');
    } catch (err) {
        $('#page').innerHTML = emptyState('项目加载失败', err.message);
        return;
    }
    S.projects = data.items || [];
    const items = S.projects;
    const unfiled = Number(data.unfiled || 0);
    const editing = items.find(p => Number(p.id) === Number(S.projectEdit)) || null;
    const formTitle = editing ? `编辑项目 #${editing.id}` : '新建项目';

    $('#page').innerHTML = `
    <div class="page-head">
        <div>
            <h1>项目</h1>
            <p>把扫描任务挂到具体项目（资产/业务线）下，之后按项目索引历史扫描、命中和计划任务。删除项目不会删任务，任务会退回「未分组」。</p>
        </div>
        <div class="spacer"></div>
        <span class="chip">${items.length} 个项目${unfiled ? ` · 未分组任务 ${unfiled}` : ''}</span>
    </div>

    <div class="grid two">
        <div class="card">
            <div class="card-head"><h2>${formTitle}</h2><span class="sub">项目名必填</span></div>
            <div class="card-body">
                <form id="project-form" autocomplete="off">
                    <div class="row">
                        <label class="field"><span>项目名</span>
                            <input type="text" name="name" maxlength="60" placeholder="例如：办公网 / 电商生产 / 客户 A" value="${esc(editing ? editing.name : '')}">
                        </label>
                    </div>
                    <label class="field"><span>默认目标</span>
                        <textarea name="targets" style="min-height:64px" placeholder="10.0.0.0/24&#10;192.168.10.0/24">${esc(editing ? editing.targets : '')}</textarea>
                        <span class="hint">计划扫描没单独填目标时，用这里的范围重扫</span>
                    </label>
                    <label class="field"><span>备注</span>
                        <input type="text" name="note" placeholder="负责人 / 授权范围 / 说明" value="${esc(editing ? editing.note : '')}">
                    </label>
                    <div class="form-actions">
                        <button class="btn primary" type="submit" id="project-submit">${editing ? '保存修改' : '创建项目'}</button>
                        ${editing ? `<button class="btn ghost" type="button" id="project-cancel">取消编辑</button>` : ''}
                    </div>
                    <div class="form-error" id="project-error" hidden></div>
                </form>
            </div>
        </div>
        <div class="card">
            <div class="card-head"><h2>怎么用</h2><span class="sub">归档 + 索引</span></div>
            <div class="card-body">
                <p style="color:var(--text-dim);font-size:13px;margin:0 0 10px">
                    1. 先建项目，填上默认目标范围；<br>
                    2. 「新建扫描」里选归属项目，任务就挂进项目；<br>
                    3. 「任务列表」按项目过滤，台账也能按任务追溯到项目；<br>
                    4. 「计划扫描」按项目配置固定节奏自动重扫。
                </p>
                <div class="form-actions" style="margin-top:0">
                    <a class="btn sm" href="#/scan">新建扫描</a>
                    <a class="btn sm ghost" href="#/tasks?project=-1">查看未分组任务</a>
                </div>
            </div>
        </div>
    </div>

    <div class="card" style="margin-top:16px">
        <div class="card-head"><h2>项目列表</h2><span class="sub">按创建时间倒序</span></div>
        <div class="table-wrap">
            <table class="tbl">
                <thead><tr>
                    <th style="width:58px">#</th><th style="width:18%">项目</th><th>备注</th>
                    <th style="width:70px">任务</th><th style="width:70px">运行中</th><th style="width:70px">台账</th>
                    <th style="width:70px">计划</th><th style="width:150px">最近扫描</th><th style="width:240px">操作</th>
                </tr></thead>
                <tbody>${items.length ? items.map(p => `
                    <tr>
                        <td class="mono">#${p.id}</td>
                        <td class="strong">${esc(p.name)}</td>
                        <td class="tbl-title"><span title="${esc(p.note || '')}">${esc(p.note || '—')}</span></td>
                        <td class="mono">${p.tasks || 0}</td>
                        <td class="mono">${p.running || 0}</td>
                        <td class="mono">${p.findings || 0}</td>
                        <td class="mono">${p.schedules || 0}</td>
                        <td class="mono nowrap">${hasTime(p.last_task_at) ? `${fmtTime(p.last_task_at)} ${statusPill(p.last_status)}` : '<span style="color:var(--text-muted)">还没扫过</span>'}</td>
                        <td class="nowrap">
                            <button class="btn sm ghost" data-project-tasks="${p.id}">任务</button>
                            <button class="btn sm ghost" data-project-schedule="${p.id}">计划</button>
                            <button class="btn sm ghost" data-project-edit="${p.id}">编辑</button>
                            <button class="btn sm danger" data-project-del="${p.id}">删除</button>
                        </td>
                    </tr>`).join('')
            : `<tr class="empty"><td colspan="9">还没有项目，先在左边创建一个</td></tr>`}</tbody>
            </table>
        </div>
    </div>`;

    bindProjectForm();
}

function bindProjectForm() {
    const form = $('#project-form');
    if (!form) return;
    form.addEventListener('submit', async e => {
        e.preventDefault();
        const err = $('#project-error');
        err.hidden = true;
        const fd = new FormData(form);
        const body = {
            name: String(fd.get('name') || '').trim(),
            note: String(fd.get('note') || '').trim(),
            targets: String(fd.get('targets') || '').trim(),
        };
        if (!body.name) {
            err.hidden = false;
            err.textContent = '项目名不能为空';
            return;
        }
        const btn = $('#project-submit');
        btn.disabled = true;
        try {
            if (S.projectEdit) {
                await api('/api/projects/' + S.projectEdit, { method: 'POST', body });
                toast('项目已更新', 'ok');
            } else {
                await api('/api/projects', { method: 'POST', body });
                toast('项目已创建', 'ok');
            }
            S.projectEdit = 0;
            renderProjects();
        } catch (e2) {
            err.hidden = false;
            err.textContent = e2.message;
        } finally {
            btn.disabled = false;
        }
    });
    const cancel = $('#project-cancel');
    if (cancel) cancel.onclick = () => { S.projectEdit = 0; renderProjects(); };
}

async function deleteProject(id) {
    const p = S.projects.find(x => Number(x.id) === Number(id));
    const ok = window.confirm(`确定删除项目「${p ? p.name : '#' + id}」？\n项目下的任务会退回「未分组」，该项目下的计划扫描会一并删除。`);
    if (!ok) return;
    try {
        await api('/api/projects/' + id, { method: 'DELETE' });
        toast('项目已删除', 'ok');
        if (Number(S.projectEdit) === Number(id)) S.projectEdit = 0;
        renderProjects();
    } catch (e) {
        toast('删除失败: ' + e.message, 'err');
    }
}

function gotoProjectTasks(id) {
    S.filter.tasks.project = Number(id) || 0;
    S.filter.tasks.q = '';
    S.filter.tasks.page = 0;
    location.hash = `#/tasks?project=${Number(id) || 0}`;
    if (parseRoute() === 'tasks') renderTasks();
}

function gotoProjectSchedules(id) {
    S.scheduleProject = Number(id) || 0;
    location.hash = `#/schedules?project=${Number(id) || 0}`;
    if (parseRoute() === 'schedules') renderSchedules();
}

/* ---------------------------------------------------------------- 计划扫描 */

async function renderSchedules() {
    let data;
    try {
        data = await api('/api/schedules');
        await loadProjects();
    } catch (err) {
        $('#page').innerHTML = emptyState('计划加载失败', err.message);
        return;
    }
    const items = data.items || [];
    const projectID = Number(S.scheduleProject) || 0;
    const picked = S.projects.find(p => Number(p.id) === projectID);
    const enabledCount = items.filter(s => s.enabled).length;

    $('#page').innerHTML = `
    <div class="page-head">
        <div>
            <h1>计划扫描</h1>
            <p>选定项目 + 固定节奏，到点自动重扫一次（每次都是新任务，历史结果累积在任务列表里）。调度器跑在控制台进程内，间隔 20 秒检查一次；进程关着时错过的轮次，启动后会补跑一次。</p>
        </div>
        <div class="spacer"></div>
        <span class="chip">${items.length} 条计划 · 启用 ${enabledCount} 条</span>
    </div>

    <div class="card">
        <div class="card-head"><h2>新建计划</h2><span class="sub">项目可选 · 目标留空则用项目默认目标</span></div>
        <div class="card-body">
            <form id="sched-form" autocomplete="off">
                <div class="form-grid">
                    <div>
                        <div class="row">
                            <label class="field"><span>计划名</span>
                                <input type="text" name="name" maxlength="60" placeholder="例如：生产网每日巡检">
                            </label>
                            <label class="field"><span>项目</span>
                                <select name="project_id">${projectOptions(projectID, '未分组（不归档）', false)}</select>
                                <span class="hint">挂到项目便于归档；未分组计划不引用项目默认目标，必须自己填目标</span>
                            </label>
                        </div>
                        <label class="field"><span>目标（留空 = 项目默认）</span>
                            <textarea name="targets" style="min-height:56px" placeholder="${esc(picked && picked.targets ? picked.targets : '10.0.0.0/24')}"></textarea>
                            <span class="hint">计划里写死目标也行；留空则每次用项目当前设置的默认目标</span>
                        </label>
                        <label class="field"><span>URL 列表（-u，可空）</span>
                            <textarea name="urls" style="min-height:48px" placeholder="http://10.0.0.5:8080"></textarea>
                        </label>
                    </div>
                    <div>
                        <div class="row">
                            <label class="field"><span>节奏</span>
                                <select name="interval">
                                    ${INTERVALS.map(([v, l]) => `<option value="${v}">${l}</option>`).join('')}
                                    <option value="custom">自定义（分钟）</option>
                                </select>
                            </label>
                            <label class="field"><span>自定义间隔（分钟）</span>
                                <input type="number" name="minutes" placeholder="仅“自定义”时生效">
                            </label>
                        </div>
                        <div class="row">
                            <label class="field"><span>端口（-p）</span>
                                <input type="text" name="ports" placeholder="22,80,443">
                            </label>
                            <label class="field"><span>模式</span>
                                <select name="mode">
                                    <option value="info">信息收集（默认）</option>
                                    <option value="attack">攻击验证（-satt）</option>
                                </select>
                            </label>
                        </div>
                        <div class="row">
                            <label class="field"><span>指定插件（-m）</span>
                                <input type="text" name="module" placeholder="webtitle,poc">
                            </label>
                            <label class="field"><span>排除插件（-nm）</span>
                                <input type="text" name="exclude" placeholder="smb,rdp">
                            </label>
                        </div>
                        <div class="row">
                            <label class="field"><span>线程（-t）</span>
                                <input type="number" name="threads" min="1" placeholder="默认">
                            </label>
                            <label class="field"><span>速率（-rate）</span>
                                <input type="number" name="rate" min="0" placeholder="0 = 不限">
                            </label>
                        </div>
                        <div class="checks">
                            <label class="check"><input type="checkbox" name="run_now"> 创建后立即执行一次</label>
                            <label class="check"><input type="checkbox" name="np"> 跳过存活探测（-np）</label>
                        </div>
                    </div>
                </div>
                <div class="form-actions">
                    <button class="btn primary" type="submit" id="sched-submit">创建计划</button>
                    <button class="btn ghost" type="reset">清空</button>
                    <span class="hint" style="color:var(--text-muted);font-size:12px">节奏从触发时刻顺延，不追赶错过的轮次</span>
                </div>
                <div class="form-error" id="sched-error" hidden></div>
            </form>
        </div>
    </div>

    <div class="card" style="margin-top:16px">
        <div class="card-head"><h2>计划列表</h2><span class="sub">按下一次执行时间排序</span></div>
        <div class="table-wrap">
            <table class="tbl">
                <thead><tr>
                    <th style="width:58px">#</th><th style="width:18%">计划</th><th style="width:120px">项目</th>
                    <th style="width:110px">节奏</th><th style="width:88px">状态</th>
                    <th style="width:150px">下次执行</th><th style="width:190px">上次执行</th>
                    <th style="width:60px">次数</th><th>目标</th><th style="width:220px">操作</th>
                </tr></thead>
                <tbody>${items.length ? items.map(sc => {
                    const target = (sc.scan && (sc.scan.targets || sc.scan.urls)) || '（项目默认目标）';
                    return `
                    <tr>
                        <td class="mono">#${sc.id}</td>
                        <td class="strong">${esc(sc.name)}</td>
                        <td>${sc.project_name ? `<span class="tag">${esc(sc.project_name)}</span>` : '<span style="color:var(--text-muted)">未分组</span>'}</td>
                        <td class="mono">${intervalLabel(sc.interval_sec)}</td>
                        <td>${sc.enabled ? '<span class="pill done">启用</span>' : '<span class="pill stopped">停用</span>'}</td>
                        <td class="mono nowrap">${sc.enabled ? fmtTime(sc.next_run_at) : '—'}</td>
                        <td class="mono nowrap">${hasTime(sc.last_run_at) ? `${fmtTime(sc.last_run_at)}${sc.last_task_id ? ` · <a href="#/tasks?project=${sc.project_id || 0}" style="color:var(--accent)" data-task="${sc.last_task_id}">#${sc.last_task_id}</a>` : ''}<div style="font-size:11px;color:var(--text-muted)">${esc(sc.last_status || '')}</div>` : '<span style="color:var(--text-muted)">还没跑过</span>'}</td>
                        <td class="mono">${sc.runs || 0}</td>
                        <td class="tbl-target" title="${esc(target)}">${esc(String(target).split(',').slice(0, 2).join(', '))}</td>
                        <td class="nowrap">
                            <button class="btn sm" data-schedule-run="${sc.id}">立即执行</button>
                            <button class="btn sm ghost" data-schedule-toggle="${sc.id}">${sc.enabled ? '停用' : '启用'}</button>
                            <button class="btn sm danger" data-schedule-del="${sc.id}">删除</button>
                        </td>
                    </tr>`;
                }).join('')
            : `<tr class="empty"><td colspan="10">还没有计划扫描，先在上面建一条</td></tr>`}</tbody>
            </table>
        </div>
    </div>`;

    bindScheduleForm();
}

function bindScheduleForm() {
    const form = $('#sched-form');
    if (!form) return;
    form.addEventListener('submit', async e => {
        e.preventDefault();
        const err = $('#sched-error');
        err.hidden = true;
        const fd = new FormData(form);
        const num = k => {
            const v = String(fd.get(k) || '').trim();
            return v ? Number(v) : 0;
        };
        const picked = String(fd.get('interval') || '');
        let interval = 0;
        if (picked === 'custom') {
            const mins = num('minutes');
            // 负数也能被 num() 读出来：!(mins > 0) 同时挡住 0 和负数，
            // 否则 interval 会是负值，落库后调度器每次检查都"到点"。
            if (!(mins > 0)) {
                err.hidden = false;
                err.textContent = '自定义间隔必须是大于 0 的分钟数';
                return;
            }
            interval = mins * 60;
        } else {
            interval = Number(picked) || 0;
        }
        const projectID = Number(fd.get('project_id') || 0);
        const body = {
            name: String(fd.get('name') || '').trim(),
            project_id: projectID,
            interval_sec: interval,
            enabled: true,
            run_now: fd.get('run_now') === 'on',
            scan: {
                targets: String(fd.get('targets') || '').trim(),
                urls: String(fd.get('urls') || '').trim(),
                ports: String(fd.get('ports') || '').trim(),
                mode: String(fd.get('mode') || 'info'),
                module: String(fd.get('module') || '').trim(),
                exclude: String(fd.get('exclude') || '').trim(),
                threads: num('threads'),
                rate: num('rate'),
                np: fd.get('np') === 'on',
            },
        };
        if (!projectID && !body.scan.targets && !body.scan.urls) {
            err.hidden = false;
            err.textContent = '未分组计划没有项目默认目标，请填写目标或 URL（也可以选一个项目）';
            return;
        }
        const btn = $('#sched-submit');
        btn.disabled = true;
        try {
            await api('/api/schedules', { method: 'POST', body });
            toast(body.run_now ? '计划已创建并触发一次' : '计划已创建', 'ok');
            S.scheduleProject = projectID;
            renderSchedules();
        } catch (e2) {
            err.hidden = false;
            err.textContent = e2.message;
        } finally {
            btn.disabled = false;
        }
    });
}

async function toggleSchedule(id) {
    try {
        const sc = await api(`/api/schedules/${id}/toggle`, { method: 'POST', body: { enabled: null } });
        toast(`计划 #${id} ${sc.enabled ? '已启用' : '已停用'}`, 'ok');
        renderSchedules();
    } catch (e) {
        toast('操作失败: ' + e.message, 'err');
    }
}

async function runScheduleNow(id) {
    try {
        const d = await api(`/api/schedules/${id}/run`, { method: 'POST' });
        toast(`计划 #${id} 已触发任务 #${d.task_id}`, 'ok');
        renderSchedules();
    } catch (e) {
        toast('触发失败: ' + e.message, 'err');
        // 失败时后端已经把 last_status / runs 落库，页面要跟着刷新，
        // 否则"最近触发"一栏还停在旧值，用户只能手动刷新页面才看到失败原因。
        renderSchedules();
    }
}

async function deleteSchedule(id) {
    const ok = window.confirm(`确定删除计划 #${id}？已触发的历史任务不会删除。`);
    if (!ok) return;
    try {
        await api('/api/schedules/' + id, { method: 'DELETE' });
        toast('计划已删除', 'ok');
        renderSchedules();
    } catch (e) {
        toast('删除失败: ' + e.message, 'err');
    }
}

/* ---------------------------------------------------------------- 抽屉 */

// openDrawer 重绘抽屉内容。
// keepScroll：同一个抽屉里自动刷新时保位置（否则每次进度变化都跳回顶部，读日志会被打断）。
// back：上一级抽屉，渲染一个返回按钮，避免「详情 → 证据」之后无路可回。
function openDrawer(titleHtml, bodyHtml, opts) {
    const o = opts || {};
    const body = $('#drawer-body');
    const wasOpen = $('#drawer').hidden === false;
    const prevTop = wasOpen ? body.scrollTop : 0;
    const prevLog = $('#task-log');
    const prevLogTop = prevLog ? prevLog.scrollTop : 0;
    const logAtBottom = !prevLog || prevLog.scrollTop + prevLog.clientHeight >= prevLog.scrollHeight - 24;

    let head = '';
    if (o.back) {
        head = `<button class="btn sm ghost drawer-back" data-drawer-back="${esc(o.back.kind)}:${esc(o.back.id)}">← ${esc(o.back.label)}</button>`;
    }
    // 标题由调用方转义后再传进来（这里是 innerHTML，不能塞裸数据）
    $('#drawer-title').innerHTML = titleHtml;
    body.innerHTML = head + bodyHtml;
    $('#drawer').hidden = false;
    $('#drawer-mask').hidden = false;

    body.scrollTop = o.keepScroll && wasOpen ? prevTop : 0;
    const log = $('#task-log');
    if (log) log.scrollTop = o.keepScroll && wasOpen && !logAtBottom ? prevLogTop : log.scrollHeight;
}

function closeDrawer() {
    $('#drawer').hidden = true;
    $('#drawer-mask').hidden = true;
    S.drawer = null;
    // 不清 taskId 的话，回到「扫描任务」页会无端把上次的抽屉再弹出来
    S.taskId = 0;
}

/* ---------------------------------------------------------------- 过滤控件 */

function sevToggles(scope, picked) {
    // 多选时没有"全部"就只能逐个点掉；选中任意级别时补一个一键清空。
    const clear = picked.length ? `<button type="button" class="sev-toggle" data-sev-clear="1">全部</button>` : '';
    return `<span class="sev-filter" data-sev-scope="${scope}">${clear}${SEVS.map(s => `
        <button type="button" class="sev-toggle ${picked.includes(s) ? 'on' : ''}" data-sev="${s}">${SEV_LABEL[s]}</button>`).join('')}</span>`;
}

function bindSevToggles(scope) {
    const box = $(`[data-sev-scope="${scope}"]`);
    if (!box) return;
    const clear = box.querySelector('[data-sev-clear]');
    if (clear) {
        clear.onclick = () => {
            S.filter[scope].sev = [];
            S.filter[scope].page = 0;
            if (scope === 'reports') renderReports();
            if (scope === 'ledger') renderLedger();
            if (scope === 'pocs') renderPocs();
        };
    }
    box.querySelectorAll('[data-sev]').forEach(btn => {
        btn.onclick = () => {
            const f = S.filter[scope];
            const s = btn.dataset.sev;
            const i = f.sev.indexOf(s);
            if (i >= 0) f.sev.splice(i, 1); else f.sev.push(s);
            btn.classList.toggle('on');
            f.page = 0;
            if (scope === 'reports') renderReports();
            if (scope === 'ledger') renderLedger();
            if (scope === 'pocs') renderPocs();
        };
    });
}

/* ---------------------------------------------------------------- 事件 */

function handlePageClick(e) {
    const stop = e.target.closest('[data-stop]');
    if (stop) {
        e.stopPropagation();
        stopTask(Number(stop.dataset.stop));
        return;
    }
    const delTask = e.target.closest('[data-task-del]');
    if (delTask) {
        e.stopPropagation();
        deleteTask(Number(delTask.dataset.taskDel));
        return;
    }
    const projectTasks = e.target.closest('[data-project-tasks]');
    if (projectTasks) {
        e.stopPropagation();
        gotoProjectTasks(Number(projectTasks.dataset.projectTasks));
        return;
    }
    const projectSchedule = e.target.closest('[data-project-schedule]');
    if (projectSchedule) {
        e.stopPropagation();
        gotoProjectSchedules(Number(projectSchedule.dataset.projectSchedule));
        return;
    }
    const projectEdit = e.target.closest('[data-project-edit]');
    if (projectEdit) {
        e.stopPropagation();
        S.projectEdit = Number(projectEdit.dataset.projectEdit);
        renderProjects();
        return;
    }
    const projectDel = e.target.closest('[data-project-del]');
    if (projectDel) {
        e.stopPropagation();
        deleteProject(Number(projectDel.dataset.projectDel));
        return;
    }
    const schedRun = e.target.closest('[data-schedule-run]');
    if (schedRun) {
        e.stopPropagation();
        runScheduleNow(Number(schedRun.dataset.scheduleRun));
        return;
    }
    const schedToggle = e.target.closest('[data-schedule-toggle]');
    if (schedToggle) {
        e.stopPropagation();
        toggleSchedule(Number(schedToggle.dataset.scheduleToggle));
        return;
    }
    const schedDel = e.target.closest('[data-schedule-del]');
    if (schedDel) {
        e.stopPropagation();
        deleteSchedule(Number(schedDel.dataset.scheduleDel));
        return;
    }
    const assetSvc = e.target.closest('[data-asset-service]');
    if (assetSvc) {
        e.stopPropagation();
        e.preventDefault();
        S.filter.assets.service = assetSvc.dataset.assetService;
        S.filter.assets.page = 0;
        renderAssets();
        return;
    }
    const taskAssets = e.target.closest('[data-task-assets]');
    if (taskAssets) {
        e.stopPropagation();
        e.preventDefault();
        gotoAssetTask(Number(taskAssets.dataset.taskAssets));
        return;
    }
    const asset = e.target.closest('[data-asset]');
    if (asset) {
        e.preventDefault();
        openAssetDrawer(Number(asset.dataset.asset));
        return;
    }
    const task = e.target.closest('[data-task]');
    if (task && !task.closest('[data-stop]')) {
        e.preventDefault();
        openTaskDrawer(Number(task.dataset.task));
        return;
    }
    const finding = e.target.closest('[data-finding]');
    if (finding) {
        e.preventDefault();
        openFindingDrawer(Number(finding.dataset.finding));
        return;
    }
    const occ = e.target.closest('[data-occ]');
    if (occ) {
        e.preventDefault();
        openOccurrenceDrawer(Number(occ.dataset.occ));
        return;
    }
    const poc = e.target.closest('[data-poc]');
    if (poc) {
        e.preventDefault();
        openPocDrawer(poc.dataset.poc);
        return;
    }
    const ledgerTask = e.target.closest('[data-ledger-task]');
    if (ledgerTask) {
        e.preventDefault();
        gotoLedgerTask(Number(ledgerTask.dataset.ledgerTask));
        return;
    }
}

function gotoLedgerTask(taskId) {
    S.filter.ledger = { sev: [], status: '', q: '', page: 0, size: 50, task: taskId, sort: '' };
    if (parseRoute() === 'ledger') {
        closeDrawer();
        renderLedger();
        return;
    }
    location.hash = '#/ledger';
}

// gotoLedgerQuery 按关键字跳到漏洞台账（资产抽屉里的"搜该主机漏洞"）
function gotoLedgerQuery(keyword) {
    S.filter.ledger = { sev: [], status: '', q: keyword, page: 0, size: 50, task: 0, sort: '' };
    closeDrawer();
    if (parseRoute() === 'ledger') {
        renderLedger();
        return;
    }
    location.hash = '#/ledger';
}

// gotoAssetTask 跳到资产页只看某次扫描发现的端口（任务列表的端口数、任务抽屉都用它）
function gotoAssetTask(taskId) {
    S.filter.assets = { project: 0, q: '', service: '', sort: '', page: 0, size: S.filter.assets.size, task: taskId };
    closeDrawer();
    if (parseRoute() === 'assets') {
        renderAssets();
        return;
    }
    location.hash = `#/assets?task=${taskId}`;
}

// gotoAssetHost 跳到资产页并按主机过滤（任务抽屉里点"本次资产"某一行）
function gotoAssetHost(host) {
    S.filter.assets = { project: 0, q: host, service: '', sort: '', page: 0, size: S.filter.assets.size, task: 0 };
    closeDrawer();
    if (parseRoute() === 'assets') {
        renderAssets();
        return;
    }
    location.hash = '#/assets';
}

// setTaskProject 在任务抽屉里把任务改挂到别的项目
async function setTaskProject(id) {
    const sel = $('#task-project-set');
    if (!sel) return;
    try {
        const t = await api(`/api/tasks/${id}/project`, {
            method: 'POST',
            body: { project_id: Number(sel.value) || 0 },
        });
        toast(`任务 #${id} 已归档到「${t.project_name || '未分组'}」`, 'ok');
        if (S.view === 'tasks') renderTasks();
        else if (S.view === 'projects') renderProjects();
        else if (S.view === 'overview') renderOverview();
    } catch (e) {
        toast('保存失败: ' + e.message, 'err');
    }
}

async function stopTask(id) {
    try {
        await api(`/api/tasks/${id}/stop`, { method: 'POST' });
        toast(`任务 #${id} 已发送停止信号`, 'ok');
        if (S.view === 'tasks') renderTasks();
        if (S.drawer === 'task') refreshTaskDrawer(id);
    } catch (e) {
        toast('停止失败: ' + e.message, 'err');
    }
}

function handleDrawerClick(e) {
    const copy = e.target.closest('[data-copy]');
    if (copy) {
        const pre = $('[data-ev="' + copy.dataset.copy + '"]');
        if (!pre) return;
        const text = pre.textContent;
        // 记住按钮原本的文案：之前复制完固定写回"复制"，把"复制请求/复制响应"永久改掉了
        if (!copy.dataset.label) copy.dataset.label = copy.textContent;
        const label = copy.dataset.label;
        const done = () => {
            copy.textContent = '已复制';
            setTimeout(() => { copy.textContent = label; }, 1500);
        };
        if (navigator.clipboard && window.isSecureContext) {
            navigator.clipboard.writeText(text).then(done, done);
        } else {
            const range = document.createRange();
            range.selectNodeContents(pre);
            const sel = window.getSelection();
            sel.removeAllRanges();
            sel.addRange(range);
            document.execCommand('copy');
            sel.removeAllRanges();
            done();
        }
        return;
    }
    const back = e.target.closest('[data-drawer-back]');
    if (back) {
        const [kind, id] = String(back.dataset.drawerBack).split(':');
        if (kind === 'finding') openFindingDrawer(Number(id));
        else if (kind === 'task') openTaskDrawer(Number(id));
        return;
    }
    const delTask = e.target.closest('[data-task-del]');
    if (delTask) { deleteTask(Number(delTask.dataset.taskDel)); return; }
    const taskProject = e.target.closest('[data-task-project]');
    if (taskProject) { setTaskProject(Number(taskProject.dataset.taskProject)); return; }
    const stop = e.target.closest('[data-stop]');
    if (stop) { stopTask(Number(stop.dataset.stop)); return; }
    const assetFindings = e.target.closest('[data-asset-findings]');
    if (assetFindings) { gotoLedgerQuery(assetFindings.dataset.assetFindings); return; }
    const taskAssets = e.target.closest('[data-task-assets]');
    if (taskAssets) { gotoAssetTask(Number(taskAssets.dataset.taskAssets)); return; }
    const taskAsset = e.target.closest('[data-task-asset]');
    if (taskAsset) { gotoAssetHost(String(taskAsset.dataset.taskAsset).split(':')[0]); return; }
    const task = e.target.closest('[data-task]');
    if (task) { openTaskDrawer(Number(task.dataset.task)); return; }
    const finding = e.target.closest('[data-finding]');
    if (finding) {
        openFindingDrawer(Number(finding.dataset.finding), Number(finding.dataset.fromTask) || 0);
        return;
    }
    const occ = e.target.closest('[data-occ]');
    if (occ) {
        openOccurrenceDrawer(Number(occ.dataset.occ), Number(occ.dataset.fromFinding) || 0);
        return;
    }
    const ledgerTask = e.target.closest('[data-ledger-task]');
    if (ledgerTask) {
        gotoLedgerTask(Number(ledgerTask.dataset.ledgerTask));
        return;
    }
}

function bindChrome() {
    $('#login-form').addEventListener('submit', doLogin);
    $('#logout-btn').onclick = doLogout;
    $('#drawer-close').onclick = closeDrawer;
    $('#drawer-mask').onclick = closeDrawer;
    $('#toggle-sidebar').onclick = () => {
        if (window.innerWidth <= 860) {
            document.body.classList.toggle('sidebar-open');
        } else {
            document.body.classList.toggle('sidebar-collapsed');
            try { localStorage.setItem('lscan-sidebar', document.body.classList.contains('sidebar-collapsed') ? '1' : '0'); } catch (e) { }
        }
    };
    $('#toggle-theme').onclick = () => {
        const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
        const next = cur === 'light' ? 'dark' : 'light';
        document.documentElement.setAttribute('data-theme', next);
        try { localStorage.setItem('lscan-theme', next); } catch (e) { }
    };
    $('#page').addEventListener('click', handlePageClick);
    $('#drawer-body').addEventListener('click', handleDrawerClick);
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape' && !$('#drawer').hidden) closeDrawer();
    });
    // 窄屏侧栏是覆盖层：点空白处收起来
    document.addEventListener('click', e => {
        if (!document.body.classList.contains('sidebar-open')) return;
        if (e.target.closest('.sidebar') || e.target.closest('#toggle-sidebar')) return;
        document.body.classList.remove('sidebar-open');
    });
    window.addEventListener('hashchange', route);
    // 侧栏折叠状态沿用上次
    try {
        if (localStorage.getItem('lscan-sidebar') === '1') document.body.classList.add('sidebar-collapsed');
        const t = localStorage.getItem('lscan-theme');
        if (t) document.documentElement.setAttribute('data-theme', t);
    } catch (e) { }
}

async function boot() {
    bindChrome();
    try {
        // 先走免登录的会话探活：未登录时不再请求 /api/me，避免首屏控制台出现 401 报错。
        const s = await api('/api/session');
        if (!s.authenticated) {
            showLogin('');
            return;
        }
        await loadMeta();
        route();
    } catch (e) {
        showLogin('');
    }
}

boot();