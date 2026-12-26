/*
 * PDFWitness Interactive Workbench Controller:
 *   - Multi-file drag-and-drop (1–20 PDFs) + 2-PDF Calibration Bundle loader
 *   - Full open stream text locally by default
 *   - High-DPI All-Pages Forensic Spectrum Ribbon (1..1,500+ pages) + quick filter stepper
 *   - Dual-Canvas True Stream X-Ray Peel (Spacebar hold / toggle) revealing actual underlying PDF glyphs
 *   - Live Stream & Hidden-Artifact Reader, Full-Text Search, TXT/JSON/HTML Export & Dual PDF Remediation
 */
(function (global) {
  'use strict';

  const state = {
    reports: [],
    activeIndex: 0,
    bundleCorrelation: { fileCount: 0, alerts: [], timeline: [] },
    gdprMask: false, // Full unmasked stream text by default in local browser memory
    activeFilter: 'all',
    currentPage: 1,
    zoomMode: 'fit',
    xrayPeel: false,
    spaceHeld: false,
    uncropPreview: false,
    activeTab: 'tab-redactions',
    highlightedMaskId: null,
    renderToken: 0,
    renderJob: null,
    xrayRenderJob: null,
    scanning: false,
    dragDepth: 0,
    lastSanitizeCert: null
  };

  const els = {};

  function $(id) {
    return document.getElementById(id);
  }

  function escapeHtml(s) {
    return String(s === null || s === undefined ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function t(key, vars) {
    return global.PDFWitnessI18n.t(key, vars);
  }

  function maskStr(raw) {
    return global.PDFWitnessEngine.maskGdprPreview(raw, state.gdprMask);
  }

  function activeReport() {
    return state.reports[state.activeIndex] || null;
  }

  function isXrayEffective() {
    return state.xrayPeel || state.spaceHeld;
  }

  function formatSpectrumState(code) {
    return t(`state_${code}`) || String(code || '').replace(/_/g, ' ');
  }

  function downloadBlob(bytesOrStr, filename, mime = 'application/pdf') {
    const blob = new Blob([bytesOrStr], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    }, 500);
  }

  // ---------------------------------------------------------------------------
  // Localization & Theme
  // ---------------------------------------------------------------------------
  function applyI18nStatic() {
    document.querySelectorAll('[data-i18n]').forEach(el => {
      const k = el.getAttribute('data-i18n');
      if (k) el.textContent = t(k);
    });
    const pt = t('pageTitle');
    if (pt && pt !== 'pageTitle') {
      document.title = pt;
    }
    if (els.textSearch) {
      els.textSearch.placeholder = t('searchPlaceholder');
    }
    if (els.verdictHash) {
      els.verdictHash.title = t('copyHashHint');
    }
    updateGdprButtonUi();
    updateThemeButtonUi();
  }

  function updateGdprButtonUi() {
    const btn = els.gdprToggleBtn;
    if (!btn) return;
    btn.setAttribute('aria-pressed', state.gdprMask ? 'true' : 'false');
    btn.title = t('gdprTooltip');
    els.gdprToggleLabel.textContent = state.gdprMask ? t('gdprMaskOn') : t('gdprMaskOff');
  }

  function updateThemeButtonUi() {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    els.themeToggleLabel.textContent = isDark ? t('themePaper') : t('themeNight');
  }

  function toggleTheme() {
    const curr = document.documentElement.getAttribute('data-theme');
    const next = curr === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('pdfwitness_theme', next); } catch (_) {}
    updateThemeButtonUi();
    if (state.reports.length) renderProvenanceGraph(activeReport());
    drawSpectrumRibbon();
  }

  // ---------------------------------------------------------------------------
  // File Loading & 7-Layer Audit Orchestration
  // ---------------------------------------------------------------------------
  function releaseReport(rep) {
    if (!rep) return;
    for (const proxy of [rep.pdfProxy, rep.uncroppedPdfProxy, rep.xrayCroppedPdfProxy, rep.unmaskedPdfProxy]) {
      if (proxy) {
        try { proxy.destroy(); } catch (_) {}
      }
    }
  }

  async function ingestPdfList(fileEntries) {
    const list = Array.from(fileEntries);
    const errors = [];
    els.loadNotice.hidden = true;
    if (state.scanning) return;
    if (list.length > 20) {
      els.loadNotice.textContent = t('fileLimit');
      els.loadNotice.hidden = false;
      return;
    }
    if (!list.length) return;

    state.scanning = true;
    els.clearSessionBtn.disabled = true;
    els.progressText.textContent = list[0].name || list[0].fileName || 'PDF';
    els.progressPct.textContent = '0%';
    els.progressCard.hidden = false;
    els.progressBar.style.width = '4%';

    for (let i = 0; i < list.length; i++) {
      const item = list[i];
      const fileName = item.fileName || item.name || `document_${i + 1}.pdf`;
      try {
        const bytes = item instanceof Blob
          ? new Uint8Array(await item.arrayBuffer())
          : (item.bytes instanceof Uint8Array ? item.bytes : new Uint8Array(item.bytes));

        const rep = await global.PDFWitnessEngine.auditPdfBytes(bytes, fileName, {
          onProgress: ({ current, total, fileName: fn }) => {
            const pct = Math.round(((i + current / Math.max(total, 1)) / list.length) * 100);
            els.progressText.textContent = t('scanningProgress', { current, total, file: fn });
            els.progressPct.textContent = `${pct}%`;
            els.progressBar.style.width = `${Math.max(5, pct)}%`;
          }
        });

        const existingIdx = state.reports.findIndex(r => r.fileName === rep.fileName && r.summary.sha256 === rep.summary.sha256);
        if (existingIdx >= 0) {
          releaseReport(state.reports[existingIdx]);
          state.reports[existingIdx] = rep;
          state.activeIndex = existingIdx;
        } else {
          if (state.reports.length >= 20) {
            releaseReport(state.reports.shift());
          }
          state.reports.push(rep);
          state.activeIndex = state.reports.length - 1;
        }
      } catch (err) {
        errors.push(`${fileName} — ${t(err && err.name === 'PasswordException' ? 'lockedFile' : 'invalidFile')}`);
      }
    }

    state.scanning = false;
    els.clearSessionBtn.disabled = false;
    els.progressCard.hidden = true;
    els.loadNotice.textContent = errors.join('\n');
    els.loadNotice.hidden = !errors.length;
    if (errors.length === list.length) return;

    state.activeFilter = 'all';
    els.textSearch.value = '';

    const critIdx = state.reports.findIndex(r => r.verdict === 'CRITICAL_REDACTION_FAILURE');
    if (list.length > 1 && critIdx >= 0) {
      state.activeIndex = critIdx;
    }

    // Smart initial tab: if active PDF has 0 visual leaks/masks, open Tab 2 (Signatures, Software & CVE) immediately!
    const initRep = activeReport();
    if (initRep && initRep.summary.fakeLeakingMasks === 0 && initRep.summary.trueDestructiveMasks === 0 && initRep.summary.croppedMarginLeaks === 0) {
      switchDossierTab('tab-intel');
    } else {
      switchDossierTab('tab-redactions');
    }

    state.bundleCorrelation = global.PDFWitnessRules.correlateBundle(state.reports);
    state.currentPage = 1;
    state.highlightedMaskId = null;
    state.lastSanitizeCert = null;

    els.clearSessionBtn.hidden = false;
    els.workspaceRoot.hidden = false;

    renderAll();
    const wb = $('workbench');
    if (wb) wb.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  async function loadCalibrationBundle() {
    const bundle = await global.PDFWitnessSpecimens.buildCalibrationBundle();
    await ingestPdfList(bundle);
  }

  function resetSession() {
    ++state.renderToken;
    if (state.renderJob) { try { state.renderJob.cancel(); } catch (_) {} }
    if (state.xrayRenderJob) { try { state.xrayRenderJob.cancel(); } catch (_) {} }
    state.reports.forEach(releaseReport);

    els.loadNotice.hidden = true;
    els.textSearch.value = '';
    els.hoverCard.hidden = true;
    els.pdfCanvas.width = 0;
    els.pdfXrayCanvas.width = 0;

    state.reports = [];
    state.activeIndex = 0;
    state.bundleCorrelation = { fileCount: 0, alerts: [], timeline: [] };
    state.currentPage = 1;
    state.xrayPeel = false;
    state.spaceHeld = false;
    state.uncropPreview = false;
    state.lastSanitizeCert = null;

    els.uncropViewBtn.setAttribute('aria-pressed', 'false');
    els.xrayPeelBtn.setAttribute('aria-pressed', 'false');
    els.clearSessionBtn.hidden = true;
    els.workspaceRoot.hidden = true;
  }

  // ---------------------------------------------------------------------------
  // Bundle Strip, Document Timestamps & Cross-Correlation Renderer
  // ---------------------------------------------------------------------------
  function formatCorrAlertDetail(a) {
    if (a.code === 'UUID_SESSION_PREFIX_CORRELATION' && a.files && a.files.length >= 2) {
      const r1 = state.reports.find(r => r.fileName === a.files[0]);
      const r2 = state.reports.find(r => r.fileName === a.files[1]);
      return t('corrUuidDetail', {
        f1: a.files[0],
        id1: (r1 && r1.layerB.xmp.documentId) || a.sharedPrefix,
        f2: a.files[1],
        id2: (r2 && r2.layerB.xmp.documentId) || a.sharedPrefix,
        prefix: a.sharedPrefix
      });
    }
    if (a.code === 'SHARED_XMP_BINARY_FOOTPRINT') {
      const prods = a.producers || [];
      return prods.length > 1
        ? t('corrXmptkDiffDetail', { count: (a.files || []).length, xmptk: a.xmptk, producers: prods.join(' vs. ') })
        : t('corrXmptkSameDetail', { count: (a.files || []).length, xmptk: a.xmptk });
    }
    if (a.code === 'TIGHT_CROSS_FILE_ASSEMBLY_SEQUENCE' && a.files && a.files.length >= 2) {
      const evM = String(a.detail || '').match(/\((CreateDate|ModifyDate)\)[\s\S]*?\((CreateDate|ModifyDate)\)/);
      return t('corrSeqDetail', {
        f1: a.files[0],
        f2: a.files[1],
        ev1: evM ? evM[2] : 'ModifyDate',
        ev2: evM ? evM[1] : 'CreateDate',
        gap: a.gapSeconds
      });
    }
    return a.detail;
  }

  function renderBundleStrip() {
    const count = state.reports.length;
    els.bundleCountTag.textContent = t('bundleFilesLoaded', { count });

    els.fileTabsRow.innerHTML = state.reports.map((rep, idx) => {
      const dotCls = rep.verdict === 'CRITICAL_REDACTION_FAILURE'
        ? 'crimson'
        : (rep.verdict === 'CLEAN' ? 'emerald' : 'amber');
      return `<button type="button" class="file-tab ${idx === state.activeIndex ? 'active' : ''}" data-file-idx="${idx}">
        <span class="status-dot ${dotCls}"></span>
        <span class="file-tab-meta">
          <div class="file-tab-name">${escapeHtml(rep.fileName)}</div>
          <div class="file-tab-sub">${escapeHtml(
            rep.summary.fakeLeakingMasks > 0
              ? t('fileTabSub', { pages: rep.summary.pageCount, leaks: rep.summary.fakeLeakingMasks, hash: rep.summary.sha256.slice(0, 8) })
              : `${t('pageLabel')} ${rep.summary.pageCount} · ${rep.summary.primarySigner ? '✍ ' + truncText(rep.summary.primarySigner, 32) : (rep.summary.cveAndEolCount ? t('provBadgeCve', { count: rep.summary.cveAndEolCount }) : t('fileTabSub', { pages: rep.summary.pageCount, leaks: 0, hash: rep.summary.sha256.slice(0, 8) }))} · ${rep.summary.sha256.slice(0, 8)}…`
          )}</div>
        </span>
      </button>`;
    }).join('');

    els.fileTabsRow.querySelectorAll('[data-file-idx]').forEach(btn => {
      btn.addEventListener('click', () => {
        const idx = parseInt(btn.getAttribute('data-file-idx'), 10);
        if (idx !== state.activeIndex) {
          state.activeIndex = idx;
          state.activeFilter = 'all';
          els.textSearch.value = '';
          state.currentPage = 1;
          state.highlightedMaskId = null;
          state.lastSanitizeCert = null;
          state.selectedProvNodeId = null;
          renderAll();
        }
      });
    });

    const corr = state.bundleCorrelation;
    if (count < 2 || (!corr.alerts.length && !corr.timeline.length)) {
      els.correlationGrid.hidden = true;
      return;
    }
    els.correlationGrid.hidden = false;

    // Group [arrow + card] inside .tl-step so wrapping NEVER leaves a dangling arrow at the end of a line!
    const tlSteps = corr.timeline.map((ev, i) => {
      const gap = i > 0 ? (ev.epochSec - corr.timeline[i - 1].epochSec) : null;
      const arrowHtml = gap !== null ? `<span class="tl-arrow">+${gap}s &rarr;</span>` : '';
      return `<div class="tl-step">
        ${arrowHtml}
        <div class="tl-node">
          <strong>${escapeHtml(ev.fileName)} · ${escapeHtml(ev.event)}</strong>
          <span class="mono">${escapeHtml(ev.isoUtc)} · ${escapeHtml(ev.producer)}</span>
        </div>
      </div>`;
    });
    els.timelineTrack.innerHTML = tlSteps.join('');

    els.corrAlertsList.innerHTML = corr.alerts.map(a => {
      const badgeLabel = a.code === 'UUID_SESSION_PREFIX_CORRELATION'
        ? t('corrUuidBadge')
        : (a.code === 'SHARED_XMP_BINARY_FOOTPRINT' ? t('corrXmptkBadge') : t('corrSeqBadge'));
      return `<div class="corr-alert ${a.severity === 'HIGH' ? 'high' : ''}">
        <div class="corr-alert-title">${escapeHtml(badgeLabel)}</div>
        <div>${escapeHtml(formatCorrAlertDetail(a))}</div>
      </div>`;
    }).join('');
  }

  // ---------------------------------------------------------------------------
  // Interactive SVG Artifact & Provenance Lifecycle Graph
  // ---------------------------------------------------------------------------
  function truncText(s, maxLen = 24) {
    const str = String(s || '').trim();
    return str.length > maxLen ? `${str.slice(0, maxLen - 1)}…` : str;
  }

  function formatStageLabel(stage) {
    const k = `stage_${stage}`;
    const v = t(k);
    return v !== k ? v : stage;
  }

  function formatSwRole(role) {
    const clean = String(role || '').replace(/[^A-Za-z0-9]/g, '');
    const k = `swRole_${clean}`;
    const v = t(k);
    return v !== k ? v : role;
  }

  const EDGE_KEY_MAP = {
    'compiled via': 'edge_compiledVia',
    'embeds / edits': 'edge_embedsEdits',
    'active objects': 'edge_activeObjects',
    'pass 1 burn': 'edge_pass1Burn',
    'overlay pass': 'edge_overlayPass',
    'appended save': 'edge_appendedSave',
    'signed by': 'edge_signedBy',
    'timestamped': 'edge_timestamped'
  };

  function formatEdgeLabel(lbl) {
    const raw = String(lbl || '').trim();
    const mapped = EDGE_KEY_MAP[raw];
    if (mapped) {
      const v = t(mapped);
      return v !== mapped ? v : raw;
    }
    const batchM = raw.match(/^(\d+)s batch$/);
    if (batchM) {
      const v = t('edge_overlayPass');
      const shortWord = (v && v !== 'edge_overlayPass') ? v.split(/\s+/)[0] : 'batch';
      return `${batchM[1]}s · ${shortWord}`;
    }
    return raw;
  }

  function formatProvKey(k) {
    const clean = String(k || '').replace(/[^A-Za-z0-9_]/g, '');
    const key = `pv_${clean}`;
    const v = t(key);
    return v !== key ? v : k;
  }

  function renderProvenanceDetail(node) {
    if (!els.provenanceDetail) return;
    if (!node) {
      els.provenanceDetail.hidden = true;
      return;
    }
    const statusCls = node.status === 'critical' ? 'crimson' : (node.status === 'warn' ? 'amber' : (node.status === 'ok' ? 'emerald' : 'blue'));
    els.provenanceDetail.hidden = false;
    els.provenanceDetail.innerHTML =
      `<div class="prov-detail-head">` +
      `<strong>${escapeHtml(formatStageLabel(node.stage))} · ${escapeHtml(node.title)}</strong>` +
      `<span class="badge ${statusCls}">${escapeHtml((node.status || 'info').toUpperCase())}</span>` +
      `</div>` +
      (node.details || []).map(([k, v]) => `
        <div class="prov-kv">
          <span>${escapeHtml(formatProvKey(k))}</span>
          <strong>${escapeHtml(v || '—')}</strong>
        </div>
      `).join('');
  }

  function renderProvenanceGraph(rep) {
    if (!els.provenanceSvgWrap || !rep) return;
    const pg = rep.provenanceGraph || { nodes: [], edges: [] };
    const nodes = pg.nodes || [];
    const edges = pg.edges || [];

    // Summary Telemetry Badges next to Graph Title
    const badges = [];
    if (rep.signatures && rep.signatures.length) {
      const s0 = rep.signatures[0];
      const bad = rep.signatures.some(s => s.digestStatus === 'DIGEST_MISMATCH_TAMPERED' || s.trailingClassification === 'SUSPICIOUS_POST_SIGNATURE_MODIFICATION');
      badges.push(`<span class="badge ${bad ? 'crimson' : 'emerald'}">✍ ${escapeHtml(truncText(s0.signerName, 28))}${rep.signatures.length > 1 ? ` (+${rep.signatures.length - 1})` : ''}</span>`);
    }
    badges.push(`<span class="badge blue">${escapeHtml(t('provBadgeSw', { count: (rep.layerB.softwareInventory || []).length }))}</span>`);
    if (rep.layerE.length) {
      const hasCrit = rep.layerE.some(c => c.severity === 'CRITICAL');
      badges.push(`<span class="badge ${hasCrit ? 'crimson' : 'amber'}">${escapeHtml(t('provBadgeCve', { count: rep.layerE.length }))}</span>`);
    }
    if (rep.summary.fakeLeakingMasks > 0) {
      badges.push(`<span class="badge crimson">${escapeHtml(t('provBadgeFake', { count: rep.summary.fakeLeakingMasks, chars: rep.summary.leakedChars.toLocaleString() }))}</span>`);
    }
    els.provBadges.innerHTML = badges.join('');

    if (!nodes.length) {
      els.provenanceSvgWrap.innerHTML = '';
      els.provenanceDetail.hidden = true;
      return;
    }

    const cs = getComputedStyle(document.documentElement);
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    const bgCard = cs.getPropertyValue('--surface').trim() || (isDark ? '#111827' : '#ffffff');
    const ink = cs.getPropertyValue('--ink').trim() || (isDark ? '#f1f5f9' : '#0f172a');
    const muted = cs.getPropertyValue('--muted').trim() || (isDark ? '#94a3b8' : '#475569');
    const lineCol = cs.getPropertyValue('--line-strong').trim() || (isDark ? '#334155' : '#cbd5e1');
    const palette = {
      critical: { stroke: cs.getPropertyValue('--crimson').trim() || '#be123c', fill: isDark ? '#3b0d18' : '#fff1f2' },
      warn: { stroke: cs.getPropertyValue('--amber').trim() || '#b45309', fill: isDark ? '#382208' : '#fffbeb' },
      ok: { stroke: cs.getPropertyValue('--emerald').trim() || '#0f766e', fill: isDark ? '#063329' : '#ecfdf5' },
      info: { stroke: cs.getPropertyValue('--blue').trim() || '#1d4ed8', fill: isDark ? '#0f2042' : '#eff6ff' }
    };

    const nodeW = 216;
    const nodeH = 92;
    const gapX = 88;
    const padX = 16;
    const padY = 20;
    const svgW = padX * 2 + nodes.length * nodeW + Math.max(0, nodes.length - 1) * gapX;
    const svgH = nodeH + padY * 2;

    if (!state.selectedProvNodeId || !nodes.some(n => n.id === state.selectedProvNodeId)) {
      const priority = nodes.find(n => n.stage === 'DIGITAL_SIGNATURE') || nodes.find(n => n.status === 'critical') || nodes[1] || nodes[0];
      state.selectedProvNodeId = priority ? priority.id : null;
    }

    const pos = {};
    nodes.forEach((n, i) => {
      pos[n.id] = { x: padX + i * (nodeW + gapX), y: padY };
    });

    const edgeSvg = edges.map(e => {
      const a = pos[e.from], b = pos[e.to];
      if (!a || !b) return '';
      const x1 = a.x + nodeW;
      const y1 = a.y + nodeH * 0.5;
      const x2 = b.x - 5;
      const y2 = b.y + nodeH * 0.5;
      const midX = (x1 + x2) * 0.5;
      return `
        <line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${lineCol}" stroke-width="2" marker-end="url(#provArrow)" />
        <text x="${midX}" y="${y1 - 8}" text-anchor="middle" fill="${muted}" font-family="ui-monospace,Consolas,monospace" font-size="10">${escapeHtml(truncText(formatEdgeLabel(e.label), 14))}</text>
      `;
    }).join('');

    const nodeSvg = nodes.map(n => {
      const p = pos[n.id];
      const pal = palette[n.status] || palette.info;
      const sel = n.id === state.selectedProvNodeId ? 'selected' : '';
      return `
        <g class="prov-node-g ${sel}" data-prov-id="${escapeHtml(n.id)}" tabindex="0" role="button" aria-label="${escapeHtml(n.stage + ': ' + n.title)}">
          <rect class="prov-node-box" x="${p.x}" y="${p.y}" width="${nodeW}" height="${nodeH}" rx="11" fill="${bgCard}" stroke="${pal.stroke}" stroke-width="1.8" />
          <rect x="${p.x + 1}" y="${p.y + 1}" width="${nodeW - 2}" height="24" rx="10" fill="${pal.fill}" />
          <circle cx="${p.x + 14}" cy="${p.y + 13}" r="4.2" fill="${pal.stroke}" />
          <text x="${p.x + 25}" y="${p.y + 17}" fill="${pal.stroke}" font-family="ui-monospace,Consolas,monospace" font-size="10.2" font-weight="700">${escapeHtml(truncText(formatStageLabel(n.stage), 24))}</text>
          <text x="${p.x + 12}" y="${p.y + 44}" fill="${ink}" font-family="system-ui,Segoe UI,sans-serif" font-size="12.3" font-weight="700">${escapeHtml(truncText(n.title, 28))}</text>
          <text x="${p.x + 12}" y="${p.y + 62}" fill="${muted}" font-family="ui-monospace,Consolas,monospace" font-size="10.5">${escapeHtml(truncText(n.subtitle, 32))}</text>
          <text x="${p.x + 12}" y="${p.y + 79}" fill="${muted}" font-family="ui-monospace,Consolas,monospace" font-size="9.8">${escapeHtml(truncText(n.timestamp || '—', 32))}</text>
        </g>
      `;
    }).join('');

    els.provenanceSvgWrap.innerHTML = `
      <svg id="provenanceSvgEl" xmlns="http://www.w3.org/2000/svg" width="${svgW}" height="${svgH}" viewBox="0 0 ${svgW} ${svgH}">
        <defs>
          <marker id="provArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="${lineCol}" />
          </marker>
        </defs>
        ${edgeSvg}
        ${nodeSvg}
      </svg>
    `;

    els.provenanceSvgWrap.querySelectorAll('[data-prov-id]').forEach(g => {
      const selectIt = () => {
        const id = g.getAttribute('data-prov-id');
        state.selectedProvNodeId = id;
        els.provenanceSvgWrap.querySelectorAll('.prov-node-g').forEach(el => el.classList.toggle('selected', el.getAttribute('data-prov-id') === id));
        renderProvenanceDetail(nodes.find(n => n.id === id) || null);
      };
      g.addEventListener('click', selectIt);
      g.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); selectIt(); }
      });
    });

    renderProvenanceDetail(nodes.find(n => n.id === state.selectedProvNodeId) || nodes[0]);
  }

  // ---------------------------------------------------------------------------
  // All-Pages Forensic Spectrum Ribbon (High-DPI Canvas + Filter Stepper)
  // ---------------------------------------------------------------------------
  function pageMatchesFilter(pg, rep, filterKey) {
    if (filterKey === 'all') return true;
    if (filterKey === 'leaking') return pg.fakeMaskCount > 0;
    if (filterKey === 'twohand') return pg.spectrumState === 'TWO_HAND_MIXED' || pg.hasUidRebuildTag;
    if (filterKey === 'slips') return pg.cursorSlipCount > 0;
    if (filterKey === 'hidden') return pg.offCropWordCount > 0 || pg.hiddenVectorCount > 0;
    if (filterKey === 'metacve') return pg.page === 1 && (rep.layerE.length > 0 || rep.layerF.length > 0 || rep.layerB.discrepancies.length > 0);
    return true;
  }

  function renderFilterPills() {
    const rep = activeReport();
    if (!rep) return;
    const pages = rep.layerD.pages;

    const defs = [
      ['all', t('filterAll'), pages.length],
      ['leaking', t('filterLeaking'), pages.filter(p => p.fakeMaskCount > 0).length],
      ['twohand', t('filterTwoHand'), pages.filter(p => p.spectrumState === 'TWO_HAND_MIXED' || p.hasUidRebuildTag).length],
      ['slips', t('filterSlips'), pages.filter(p => p.cursorSlipCount > 0).length],
      ['hidden', t('filterHidden'), pages.filter(p => p.offCropWordCount > 0 || p.hiddenVectorCount > 0).length],
      ['metacve', t('filterMetaCve'), rep.layerE.length + rep.layerF.length]
    ];

    els.filterPills.innerHTML = defs.map(([key, label, cnt]) => `
      <button type="button" class="filter-pill ${state.activeFilter === key ? 'active' : ''}" data-filter="${key}">
        <span>${escapeHtml(label)}</span>
        <span class="filter-count">${cnt}</span>
      </button>
    `).join('');

    els.filterPills.querySelectorAll('[data-filter]').forEach(btn => {
      btn.addEventListener('click', () => {
        const fk = btn.getAttribute('data-filter');
        state.activeFilter = fk;
        if (fk === 'metacve') {
          switchDossierTab('tab-intel');
        } else if (fk !== 'all') {
          const firstMatch = pages.find(p => pageMatchesFilter(p, rep, fk));
          if (firstMatch) goToPage(firstMatch.page);
        }
        renderFilterPills();
        drawSpectrumRibbon();
      });
    });
  }

  function stepMatchingPage(dir) {
    const rep = activeReport();
    if (!rep) return;
    const matches = rep.layerD.pages.filter(p => pageMatchesFilter(p, rep, state.activeFilter)).map(p => p.page);
    if (!matches.length) return;
    if (dir > 0) {
      const next = matches.find(p => p > state.currentPage) || matches[0];
      goToPage(next);
    } else {
      const prev = [...matches].reverse().find(p => p < state.currentPage) || matches[matches.length - 1];
      goToPage(prev);
    }
  }

  function drawSpectrumRibbon() {
    const rep = activeReport();
    const canvas = els.spectrumCanvas;
    if (!rep || !canvas) return;

    const dpr = global.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const cssW = Math.max(200, Math.floor(rect.width));
    const cssH = Math.max(24, Math.floor(rect.height));
    canvas.width = Math.round(cssW * dpr);
    canvas.height = Math.round(cssH * dpr);

    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, cssW, cssH);

    const cs = getComputedStyle(document.documentElement);
    const colCrimson = cs.getPropertyValue('--crimson').trim() || '#c81e3a';
    const colAmber = cs.getPropertyValue('--amber').trim() || '#b45309';
    const colEmerald = cs.getPropertyValue('--emerald').trim() || '#08734a';
    const colSlate = cs.getPropertyValue('--slate-bar').trim() || '#cbd5e1';
    const colSlateInk = cs.getPropertyValue('--slate-bar-ink').trim() || '#1e293b';
    const colBlue = cs.getPropertyValue('--blue').trim() || '#2563eb';

    const pages = rep.layerD.pages;
    const n = pages.length;
    const maxCellW = 54;
    const totalUsedW = Math.min(cssW, n * maxCellW);
    const slotW = totalUsedW / Math.max(n, 1);
    const gap = slotW >= 18 ? 4 : (slotW >= 5 ? 1.4 : (slotW >= 2.5 ? 0.5 : 0));
    const barW = Math.max(1, slotW - gap);

    for (let i = 0; i < n; i++) {
      const pg = pages[i];
      const x = i * slotW;
      const matches = pageMatchesFilter(pg, rep, state.activeFilter);
      ctx.globalAlpha = matches ? 1.0 : 0.22;

      const isDestructive = pg.spectrumState === 'VERIFIED_DESTRUCTIVE' || pg.spectrumState === 'NO_EXTRACTABLE_TEXT';

      if (pg.spectrumState === 'TWO_HAND_MIXED') {
        ctx.fillStyle = colAmber;
        ctx.fillRect(x, 2, barW, (cssH - 4) * 0.5);
        ctx.fillStyle = colCrimson;
        ctx.fillRect(x, 2 + (cssH - 4) * 0.5, barW, (cssH - 4) * 0.5);
      } else if (pg.spectrumState === 'LEAKING_FAKE_REDACTION') {
        ctx.fillStyle = colCrimson;
        ctx.fillRect(x, 2, barW, cssH - 4);
      } else if (pg.spectrumState === 'HIDDEN_OR_SLIP_ANOMALY') {
        ctx.fillStyle = colAmber;
        ctx.fillRect(x, 3, barW, cssH - 6);
      } else if (isDestructive) {
        ctx.fillStyle = colEmerald;
        ctx.fillRect(x, 3, barW, cssH - 6);
      } else {
        ctx.fillStyle = colSlate;
        ctx.fillRect(x, 6, barW, cssH - 12);
      }

      if (slotW >= 26) {
        ctx.fillStyle = pg.spectrumState === 'UNMASKED' ? colSlateInk : '#ffffff';
        ctx.font = '700 10.5px "Cascadia Code", Consolas, monospace';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(`P${pg.page}`, x + barW * 0.5, cssH * 0.5);
      }

      if (pg.page === state.currentPage) {
        ctx.globalAlpha = 1.0;
        ctx.strokeStyle = colBlue;
        ctx.lineWidth = 2.2;
        ctx.strokeRect(Math.max(1, x - 0.5), 1, Math.max(3, barW + 1), cssH - 2);
      }
    }
    ctx.globalAlpha = 1.0;
    canvas._usedWidth = totalUsedW;
  }

  // ---------------------------------------------------------------------------
  // Left Panel: True Stream Dual-Canvas X-Ray PDF Viewer
  //   - #pdfCanvas renders the filed PDF (with optional Full MediaBox uncrop)
  //   - #pdfXrayCanvas renders the stream-unmasked PDF (dark vector fills neutralized,
  //     white-on-white & 3 Tr streams exposed in crimson ink) for instant 0ms Spacebar X-Ray!
  // ---------------------------------------------------------------------------
  async function ensureNormalProxy(rep, uncrop) {
    if (!uncrop) return rep.pdfProxy;
    if (rep.uncroppedPdfProxy) return rep.uncroppedPdfProxy;
    const uncroppedBytes = await global.PDFWitnessRemediate.buildUncroppedOnlyBytes(rep.rawBytes);
    rep.uncroppedPdfProxy = await global.PDFWitnessEngine.openPdfJsDocument(uncroppedBytes);
    return rep.uncroppedPdfProxy;
  }

  async function ensureXrayProxy(rep, uncrop) {
    if (uncrop) {
      if (rep.unmaskedPdfProxy) return rep.unmaskedPdfProxy;
      const unmasked = await global.PDFWitnessRemediate.buildUnmaskedInspectionBytes(rep.rawBytes, { expandCrop: true });
      rep.unmaskedPdfProxy = await global.PDFWitnessEngine.openPdfJsDocument(unmasked.bytes);
      return rep.unmaskedPdfProxy;
    }
    if (rep.xrayCroppedPdfProxy) return rep.xrayCroppedPdfProxy;
    const unmasked = await global.PDFWitnessRemediate.buildUnmaskedInspectionBytes(rep.rawBytes, { expandCrop: false });
    rep.xrayCroppedPdfProxy = await global.PDFWitnessEngine.openPdfJsDocument(unmasked.bytes);
    return rep.xrayCroppedPdfProxy;
  }

  async function renderPdfPage() {
    const rep = activeReport();
    if (!rep) return;

    const myToken = ++state.renderToken;
    if (state.renderJob) { try { state.renderJob.cancel(); } catch (_) {} }
    if (state.xrayRenderJob) { try { state.xrayRenderJob.cancel(); } catch (_) {} }

    const pNum = Math.min(Math.max(1, state.currentPage), rep.summary.pageCount);
    state.currentPage = pNum;
    renderPageText(rep);

    els.pageInput.value = String(pNum);
    els.pageInput.max = String(rep.summary.pageCount);
    els.pageTotalLabel.textContent = `${t('ofLabel')} ${rep.summary.pageCount}`;
    els.prevPageBtn.disabled = pNum <= 1;
    els.nextPageBtn.disabled = pNum >= rep.summary.pageCount;

    const uncrop = state.uncropPreview && !state.gdprMask;
    const [normalProxy, xrayProxy] = await Promise.all([
      ensureNormalProxy(rep, uncrop),
      state.gdprMask ? ensureNormalProxy(rep, uncrop) : ensureXrayProxy(rep, uncrop)
    ]);
    if (myToken !== state.renderToken) return;

    const [normalPage, xrayPage] = await Promise.all([
      normalProxy.getPage(pNum),
      xrayProxy.getPage(pNum)
    ]);
    if (myToken !== state.renderToken) return;

    const baseVp = normalPage.getViewport({ scale: 1.0 });
    const wrapW = Math.max(140, els.canvasViewport.clientWidth - 44);
    let scale = 1.15;
    if (state.zoomMode === 'fit') {
      scale = Math.min(1.65, Math.max(0.45, wrapW / baseVp.width));
    } else {
      scale = parseFloat(state.zoomMode) || 1.0;
    }

    const vp = normalPage.getViewport({ scale });
    const xrayVp = xrayPage.getViewport({ scale });
    const dpr = global.devicePixelRatio || 1;
    const pxW = Math.round(vp.width * dpr);
    const pxH = Math.round(vp.height * dpr);
    const cssW = `${Math.round(vp.width)}px`;
    const cssH = `${Math.round(vp.height)}px`;

    for (const c of [els.pdfCanvas, els.pdfXrayCanvas]) {
      c.width = pxW;
      c.height = pxH;
      c.style.width = cssW;
      c.style.height = cssH;
    }
    els.pdfStage.style.width = cssW;
    els.pdfStage.style.height = cssH;

    const ctx1 = els.pdfCanvas.getContext('2d', { alpha: false });
    ctx1.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx1.fillStyle = '#ffffff';
    ctx1.fillRect(0, 0, vp.width, vp.height);

    const ctx2 = els.pdfXrayCanvas.getContext('2d', { alpha: false });
    ctx2.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx2.fillStyle = '#ffffff';
    ctx2.fillRect(0, 0, xrayVp.width, xrayVp.height);

    const job1 = normalPage.render({ canvasContext: ctx1, viewport: vp });
    const job2 = xrayPage.render({ canvasContext: ctx2, viewport: xrayVp });
    state.renderJob = job1;
    state.xrayRenderJob = job2;

    try {
      await Promise.all([job1.promise, job2.promise]);
    } catch (err) {
      if (err && err.name !== 'RenderingCancelledException') throw err;
      return;
    } finally {
      if (state.renderJob === job1) state.renderJob = null;
      if (state.xrayRenderJob === job2) state.xrayRenderJob = null;
    }
    if (myToken !== state.renderToken) return;

    renderPageOverlays(rep, pNum, vp);
    updateXrayStageClass();
    drawSpectrumRibbon();

    const pSum = rep.layerD.pages[pNum - 1];
    els.pageStatusMeta.textContent = t('pageStatusLine', {
      page: pNum,
      state: formatSpectrumState(pSum.spectrumState),
      fake: pSum.fakeMaskCount,
      chars: pSum.leakedCharCount,
      dest: pSum.destructiveMaskCount,
      uid: pSum.uidValue ? ` · /UID: ${pSum.uidValue}` : ''
    });
  }

  function renderPageOverlays(rep, pNum, vp) {
    const layer = els.pdfOverlayLayer;
    layer.innerHTML = '';

    const pageMasks = rep.layerD.masks.filter(m => m.page === pNum);
    const pageSlips = rep.layerD.manualCursorSlips.filter(s => s.page === pNum);

    for (const m of pageMasks) {
      const vr = vp.convertToViewportRectangle(m.rect);
      const left = Math.min(vr[0], vr[2]);
      const top = Math.min(vr[1], vr[3]);
      const width = Math.max(6, Math.abs(vr[2] - vr[0]));
      const height = Math.max(6, Math.abs(vr[3] - vr[1]));

      const div = document.createElement('div');
      const isLeak = m.classification === 'FAKE_LEAKING_OVERLAY';
      // True stream X-Ray reveals real vector glyphs directly on #pdfXrayCanvas; fallback text chip is only needed for raster patches or if Report Redact mode is ON
      const needsFallbackChip = isLeak && (state.gdprMask || /Raster/i.test(m.source));

      const cls = [
        'mask-box',
        isLeak ? 'leaking' : 'destructive',
        m.isBoxOverBoxOuter ? 'box-outer' : '',
        m.isBoxOverBoxInner ? 'box-inner' : '',
        needsFallbackChip ? 'needs-fallback-text' : '',
        state.highlightedMaskId === m.maskId ? 'pulse-focus' : ''
      ].filter(Boolean).join(' ');

      div.className = cls;
      div.style.left = `${left.toFixed(1)}px`;
      div.style.top = `${top.toFixed(1)}px`;
      div.style.width = `${width.toFixed(1)}px`;
      div.style.height = `${height.toFixed(1)}px`;
      div.setAttribute('tabindex', '0');

      if (isLeak) {
        const span = document.createElement('span');
        span.className = 'xray-peel-text';
        span.textContent = maskStr(m.rawText);
        div.appendChild(span);
      } else {
        const shield = document.createElement('span');
        shield.className = 'xray-destructive-shield';
        shield.textContent = t('shieldDestructive');
        div.appendChild(shield);
      }

      const showTip = (ev) => {
        const preview = isLeak ? maskStr(m.rawText) : t('hoverDestructivePreview');
        els.hoverCard.innerHTML =
          `<div><strong>${escapeHtml(m.maskId)} · ${escapeHtml(isLeak ? t('badgeFakeOverlay') : t('badgeDestructive'))}</strong></div>` +
          `<div class="mono">${escapeHtml(m.source)} · [${m.rect.join(', ')}] pt</div>` +
          (isLeak ? `<div><strong>${escapeHtml(t('hoverVolume', { chars: m.charCount, words: m.wordCount }))}</strong></div>` : '') +
          `<div class="mono" style="margin-top:4px;color:#fde68a;">${escapeHtml(preview)}</div>`;
        els.hoverCard.hidden = false;
        positionHoverCard(ev);
      };

      div.addEventListener('mouseenter', showTip);
      div.addEventListener('mousemove', positionHoverCard);
      div.addEventListener('mouseleave', () => { els.hoverCard.hidden = true; });
      div.addEventListener('focus', showTip);
      div.addEventListener('blur', () => { els.hoverCard.hidden = true; });
      div.addEventListener('click', () => {
        state.xrayPeel = !state.xrayPeel;
        updateXrayStageClass();
      });

      layer.appendChild(div);
    }

    for (const sl of pageSlips) {
      const vr = vp.convertToViewportRectangle(sl.wordRect);
      const left = Math.min(vr[0], vr[2]) - 2;
      const top = Math.min(vr[1], vr[3]) - 2;
      const width = Math.abs(vr[2] - vr[0]) + 4;
      const height = Math.abs(vr[3] - vr[1]) + 4;

      const div = document.createElement('div');
      div.className = 'mask-box slip-marker';
      div.style.left = `${left.toFixed(1)}px`;
      div.style.top = `${top.toFixed(1)}px`;
      div.style.width = `${width.toFixed(1)}px`;
      div.style.height = `${height.toFixed(1)}px`;
      div.addEventListener('mouseenter', (ev) => {
        els.hoverCard.innerHTML =
          `<div><strong>${escapeHtml(t('hoverSlipTitle'))}</strong></div>` +
          `<div class="mono">${escapeHtml(t('hoverSlipGap', { id: sl.maskId, gap: sl.gapPt }))}</div>` +
          `<div class="mono" style="margin-top:3px;color:#fde68a;">${escapeHtml(t('hoverSlipFrag', { frag: maskStr(sl.rawFragment) }))}</div>`;
        els.hoverCard.hidden = false;
        positionHoverCard(ev);
      });
      div.addEventListener('mousemove', positionHoverCard);
      div.addEventListener('mouseleave', () => { els.hoverCard.hidden = true; });
      layer.appendChild(div);
    }
  }

  function positionHoverCard(ev) {
    if (!ev || els.hoverCard.hidden) return;
    const cardW = els.hoverCard.offsetWidth || 340;
    const cardH = els.hoverCard.offsetHeight || 110;
    const x = Math.max(8, Math.min(window.innerWidth - cardW - 12, (ev.clientX || 200) + 14));
    const y = Math.max(8, Math.min(window.innerHeight - cardH - 12, (ev.clientY || 200) + 14));
    els.hoverCard.style.left = `${x}px`;
    els.hoverCard.style.top = `${y}px`;
  }

  function updateXrayStageClass() {
    const on = isXrayEffective();
    els.pdfStage.classList.toggle('xray-active', on);
    els.xrayPeelBtn.setAttribute('aria-pressed', on ? 'true' : 'false');
  }

  function goToPage(pNum, highlightMaskId = null) {
    const rep = activeReport();
    if (!rep) return;
    state.currentPage = Math.min(Math.max(1, pNum), rep.summary.pageCount);
    state.highlightedMaskId = highlightMaskId;
    renderPdfPage();
  }

  // ---------------------------------------------------------------------------
  // Right Panel: Live Stream Reader, Search & 3 Structured Dossier Tabs
  // ---------------------------------------------------------------------------
  function switchDossierTab(tabId) {
    state.activeTab = tabId;
    document.querySelectorAll('.dossier-tab').forEach(btn => {
      const active = btn.getAttribute('data-tab') === tabId;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    document.querySelectorAll('.tab-pane').forEach(pane => {
      pane.classList.toggle('active', pane.id === tabId);
    });
  }

  function timeLabel(raw) {
    if (!raw) return '—';
    const ts = global.PDFWitnessEngine.parseTimestamp(raw);
    return ts ? ts.display : raw;
  }

  function buildDocTimestamps(rep) {
    const { info, xmp, creationToModSeconds } = rep.layerB;
    const rows = [];
    for (const [key, pdf, xml] of [
      ['created', info.creationDateRaw, xmp.createDate],
      ['modified', info.modDateRaw, xmp.modifyDate]
    ]) {
      rows.push([t(key) + (pdf ? ' · Info' : xml ? ' · XMP' : ''), timeLabel(pdf || xml)]);
      const p1 = pdf && global.PDFWitnessEngine.parseTimestamp(pdf);
      const p2 = xml && global.PDFWitnessEngine.parseTimestamp(xml);
      if (pdf && xml && (p1 ? p1.isoUtc : pdf) !== (p2 ? p2.isoUtc : xml)) {
        rows.push([t(key) + ' · XMP', timeLabel(xml)]);
      }
    }
    if (creationToModSeconds !== null && creationToModSeconds !== undefined) {
      rows.push([t('interval'), `${creationToModSeconds}s`]);
    }
    if (rep.auditedAt) {
      rows.push([t('audited'), rep.auditedAt.replace('T', ' ').replace(/\.\d+Z$/, ' UTC')]);
    }
    return rows;
  }

  function extractedArtifacts(rep) {
    return global.PDFWitnessEngine.collectArtifacts(rep, state.gdprMask);
  }

  function describeArtifact(a) {
    return [
      `${t('pageLabel')} ${a.page}`,
      t(a.kind) || a.kind,
      a.mask_id,
      a.author ? `@${a.author}` : null
    ].filter(Boolean).join(' · ');
  }

  function exportAsPlainText(rep, includePages) {
    const lines = [
      `PDFWitness Forensic Stream Transcript — ${rep.fileName}`,
      `SHA-256: ${rep.summary.sha256}`,
      ...buildDocTimestamps(rep).map(row => `${row[0]}: ${row[1]}`),
      ''
    ];
    for (const a of extractedArtifacts(rep)) {
      lines.push(
        describeArtifact(a),
        [a.source, a.rect && `[${a.rect.join(', ')}] pt`].filter(Boolean).join(' · '),
        a.text,
        ''
      );
    }
    if (includePages && !state.gdprMask && Array.isArray(rep.pageTexts)) {
      rep.pageTexts.forEach((txt, i) => {
        lines.push(`—— ${t('pageLabel')} ${i + 1} ——`, txt || t('emptyPage'), '');
      });
    }
    return lines.join('\n');
  }

  function renderPageText(rep) {
    const n = state.currentPage;
    els.pageTextHeading.textContent = `${t('textLayer')} · ${t('pageLabel')} ${n}`;
    const rawPageTxt = (rep.pageTexts && rep.pageTexts[n - 1]) || '';
    els.pageText.textContent = state.gdprMask ? t('maskedText') : (rawPageTxt || t('emptyPage'));
    els.copyPage.disabled = state.gdprMask || !rawPageTxt;
    els.pageText.scrollTop = 0;

    for (const node of els.artifacts.children) {
      if (node.dataset && node.dataset.page) {
        node.classList.toggle('on-page', Number(node.dataset.page) === n);
      }
    }
  }

  function renderSearch(rep) {
    const q = els.textSearch.value.trim().toLowerCase();
    const matches = els.textMatches;
    matches.replaceChildren();
    matches.hidden = !q || state.gdprMask;
    if (matches.hidden) return;

    const pages = new Set();
    if (Array.isArray(rep.pageTexts)) {
      rep.pageTexts.forEach((txt, i) => {
        if (txt && txt.toLowerCase().includes(q)) pages.add(i + 1);
      });
    }
    for (const a of extractedArtifacts(rep)) {
      if ((a.text || '').toLowerCase().includes(q)) pages.add(a.page);
    }

    if (!pages.size) {
      matches.textContent = t('noMatches');
      return;
    }

    const lbl = document.createElement('span');
    lbl.textContent = `${t('pageLabel')}: `;
    matches.appendChild(lbl);

    for (const pNum of [...pages].sort((a, b) => a - b)) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'mini-btn';
      btn.textContent = String(pNum);
      btn.addEventListener('click', () => goToPage(pNum));
      matches.appendChild(btn);
    }
  }

  function renderArtifactsLedger(rep) {
    els.docTimes.innerHTML = buildDocTimestamps(rep)
      .map(([k, v]) => `<div><span>${escapeHtml(k)}</span><strong>${escapeHtml(v)}</strong></div>`)
      .join('');

    const rows = extractedArtifacts(rep);
    els.resultsHeading.textContent = `${t('findings')} (${rows.length})`;

    if (!rows.length) {
      els.artifacts.innerHTML = `<div class="empty-note">${escapeHtml(t('emptyResults'))}</div>`;
    } else {
      els.artifacts.innerHTML = rows.map(a => `
        <article data-page="${a.page}">
          <button type="button" class="artifact-jump">${escapeHtml(describeArtifact(a))} &nearr;</button>
          <div class="artifact-value">${escapeHtml(a.text)}</div>
          <small>${escapeHtml(a.source || '')}${a.rect ? ` · [${a.rect.map(v => Math.round(v)).join(', ')}] pt` : ''}</small>
        </article>
      `).join('');

      Array.from(els.artifacts.children).forEach((node, i) => {
        const btn = node.querySelector('button');
        if (!btn) return;
        btn.addEventListener('click', () => {
          const a = rows[i];
          if (a.kind === 'margin' && !state.uncropPreview && !state.gdprMask) {
            state.uncropPreview = true;
            els.uncropViewBtn.setAttribute('aria-pressed', 'true');
          }
          if ((a.kind === 'overlay' || a.kind === 'WHITE_ON_WHITE_TEXT' || a.kind === 'INVISIBLE_RENDER_MODE_TR3') && !state.xrayPeel) {
            state.xrayPeel = true;
          }
          goToPage(a.page, a.mask_id || null);
          if (window.innerWidth <= 1080) {
            els.pdfStage.scrollIntoView({ behavior: 'smooth', block: 'center' });
          }
        });
      });
    }

    els.textSearch.disabled = state.gdprMask;
    els.showPDF.disabled = state.gdprMask;
    els.copyFindings.disabled = !rows.length;
    if (state.gdprMask) els.textSearch.value = '';
    renderSearch(rep);
    renderPageText(rep);
  }

  async function copyToClipboardWithFeedback(button, text, doneKey = 'copied') {
    const origKey = button.getAttribute('data-i18n');
    const origLabel = origKey ? t(origKey) : button.textContent;
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = t(doneKey);
    } catch (_) {
      button.textContent = t('copyFailed');
    }
    setTimeout(() => {
      button.textContent = origKey ? t(origKey) : origLabel;
    }, 1600);
  }

  function renderDossierTabs() {
    const rep = activeReport();
    if (!rep) return;
    const s = rep.summary;

    renderArtifactsLedger(rep);

    // Verdict Header + Clickable SHA-256
    let vClass = 'emerald', vText = t('verdictClean');
    if (rep.verdict === 'CRITICAL_REDACTION_FAILURE') { vClass = 'crimson'; vText = t('verdictCritical'); }
    else if (rep.verdict === 'HIGH_RISK_METADATA_OR_OPSEC_EXPOSURE') { vClass = 'amber'; vText = t('verdictHigh'); }
    else if (rep.verdict === 'ADVISORY_FINDINGS') { vClass = 'amber'; vText = t('verdictAdvisory'); }

    els.verdictStrip.className = `verdict-strip ${vClass}`;
    els.verdictLabel.textContent = vText;
    els.verdictHash.textContent = `SHA-256: ${s.sha256.slice(0, 14)}…${s.sha256.slice(-8)}`;
    els.verdictHash.title = `${t('copyHashHint')} (${s.sha256})`;

    // --- TAB 1: KPI Cards, Two-Hand Callout & Coordinate Geometry ---
    const yesNo = s.isTwoHandMixed ? t('yesWord') : t('noWord');
    els.kpiGrid.innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">${escapeHtml(t('kpiFakeLeaks'))}</div>
        <div class="kpi-val ${s.fakeLeakingMasks > 0 ? 'crimson' : 'emerald'}">${s.fakeLeakingMasks}</div>
        <div class="kpi-sub">${escapeHtml(t('kpiLeakedChars', { chars: s.leakedChars, words: s.leakedWords }))}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">${escapeHtml(t('kpiDestructive'))}</div>
        <div class="kpi-val emerald">${s.trueDestructiveMasks}</div>
        <div class="kpi-sub">${escapeHtml(t('kpiZeroGlyphs'))}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">${escapeHtml(t('kpiTwoHand'))}</div>
        <div class="kpi-val ${s.isTwoHandMixed ? 'amber' : ''}">${escapeHtml(yesNo)}</div>
        <div class="kpi-sub">${escapeHtml(t('kpiTwoHandSub', { pages: s.twoHandPageCount, boxes: s.boxOverBoxCollisions }))}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">${escapeHtml(t('kpiSlipsHidden'))}</div>
        <div class="kpi-val ${(s.manualCursorSlips + s.croppedMarginLeaks + s.hiddenTextVectors) > 0 ? 'amber' : ''}">${s.manualCursorSlips + s.croppedMarginLeaks + s.hiddenTextVectors}</div>
        <div class="kpi-sub">${escapeHtml(t('kpiSlipsHiddenSub', { slips: s.manualCursorSlips, hidden: s.croppedMarginLeaks + s.hiddenTextVectors }))}</div>
      </div>
    `;

    if (s.isTwoHandMixed) {
      els.twoHandBanner.hidden = false;
      const uidPart = rep.layerC.uidPages.length
        ? t('twoHandUidPart', { pages: rep.layerC.uidPages.map(u => u.page).join(', ') })
        : '';
      const boxPart = s.boxOverBoxCollisions > 0
        ? t('twoHandBoxPart', { boxes: s.boxOverBoxCollisions })
        : '';
      els.twoHandBanner.innerHTML =
        `<div class="callout-title">${escapeHtml(t('twoHandBannerTitle'))}</div>` +
        `<div>${escapeHtml(t('twoHandBannerBody', {
          dest: s.trueDestructiveMasks,
          uidPart,
          fake: s.fakeLeakingMasks,
          chars: s.leakedChars,
          boxPart
        }))}</div>`;
    } else {
      els.twoHandBanner.hidden = true;
    }

    // Visual Mask & Coordinate Table (Crisp single-line BBox & Volume cells!)
    const maskRows = rep.layerD.masks.slice(0, 400).map(m => {
      const isLeak = m.classification === 'FAKE_LEAKING_OVERLAY';
      const preview = isLeak ? maskStr(m.rawText) : t('noText');
      return `<tr class="clickable-row" data-jump-page="${m.page}" data-jump-mask="${escapeHtml(m.maskId)}" data-jump-leak="${isLeak ? '1' : '0'}">
        <td class="mono nowrap-cell">${m.page}</td>
        <td>
          <span class="badge ${isLeak ? 'crimson' : 'emerald'}">${escapeHtml(isLeak ? t('badgeFakeOverlay') : t('badgeDestructive'))}</span>
          <div style="font-size:11px;color:var(--muted);margin-top:2px;">${escapeHtml(m.source)}</div>
        </td>
        <td class="mono nowrap-cell">[${m.rect.map(v => Math.round(v)).join(', ')}]</td>
        <td class="mono nowrap-cell">${isLeak ? `${m.charCount}c / ${m.wordCount}w` : '0'}</td>
        <td class="mono">${escapeHtml(preview)}</td>
      </tr>`;
    }).join('');
    els.masksTableBody.innerHTML = maskRows || `<tr><td colspan="5" class="empty-note">${escapeHtml(t('noFindingsClean'))}</td></tr>`;

    // Cursor Slips & Box-over-Box Cards
    const slipCards = [];
    for (const sl of rep.layerD.manualCursorSlips) {
      slipCards.push(`<div class="finding-card clickable" data-jump-page="${sl.page}" data-jump-mask="${escapeHtml(sl.maskId)}">
        <div class="finding-top">
          <strong>${escapeHtml(t('slipCardTitle', { page: sl.page, gap: sl.gapPt }))}</strong>
          <span class="badge amber">${escapeHtml(t('badgeCursorSlip'))}</span>
        </div>
        <div>${escapeHtml(t('slipCardBody', { id: sl.maskId, gap: sl.gapPt, frag: maskStr(sl.rawFragment) }))}</div>
      </div>`);
    }
    for (const bx of rep.layerD.boxOverBoxCollisions) {
      slipCards.push(`<div class="finding-card clickable" data-jump-page="${bx.page}" data-jump-mask="${escapeHtml(bx.outerMaskId)}" data-jump-leak="1">
        <div class="finding-top">
          <strong>${escapeHtml(t('boxCardTitle', { page: bx.page, pct: Math.round(bx.overlapRatio * 100) }))}</strong>
          <span class="badge crimson">${escapeHtml(t('badgeTwoPass'))}</span>
        </div>
        <div>${escapeHtml(t('boxCardBody', {
          outer: bx.outerMaskId,
          outerCls: bx.outerClassification === 'FAKE_LEAKING_OVERLAY' ? t('badgeFakeOverlay') : t('badgeDestructive'),
          inner: bx.innerMaskId,
          innerCls: bx.innerClassification === 'FAKE_LEAKING_OVERLAY' ? t('badgeFakeOverlay') : t('badgeDestructive')
        }))}</div>
      </div>`);
    }
    els.slipsAndBoxesList.innerHTML = slipCards.join('') || `<div class="empty-note">${escapeHtml(t('noFindingsClean'))}</div>`;

    // Hidden Layers (Cropped Margins, Invisible Ink, Annotations/URIs)
    const hiddenCards = [];
    for (const cr of rep.layerD.croppedMarginLeaks) {
      hiddenCards.push(`<div class="finding-card clickable" data-jump-page="${cr.page}" data-jump-uncrop="1">
        <div class="finding-top">
          <strong>${escapeHtml(t('cropCardTitle', { page: cr.page, words: cr.wordCount }))}</strong>
          <span class="badge crimson">${escapeHtml(t('badgeCropBox'))}</span>
        </div>
        <div class="mono">CropBox [${cr.cropRect.join(', ')}] vs MediaBox [${cr.mediaRect.join(', ')}]</div>
        <div class="mono">${escapeHtml(maskStr(cr.rawText))}</div>
      </div>`);
    }
    for (const hd of rep.layerD.hiddenTextFindings) {
      hiddenCards.push(`<div class="finding-card clickable" data-jump-page="${hd.page}" data-jump-leak="1">
        <div class="finding-top">
          <strong>${escapeHtml(t('pageLabel'))} ${hd.page} · ${escapeHtml(t(hd.kind) || hd.kind)}</strong>
          <span class="badge amber">${escapeHtml(t('badgeHiddenStream'))}</span>
        </div>
        <div class="mono">${escapeHtml(maskStr(hd.rawText))}</div>
      </div>`);
    }
    for (const an of rep.layerD.annotationAndUriFindings) {
      hiddenCards.push(`<div class="finding-card clickable" data-jump-page="${an.page}">
        <div class="finding-top">
          <strong>${escapeHtml(t('pageLabel'))} ${an.page} · ${escapeHtml(an.kind)}${an.author ? ' (@' + escapeHtml(maskStr(an.author)) + ')' : ''}</strong>
          <span class="badge neutral">${escapeHtml(t('badgeAnnotUri'))}</span>
        </div>
        <div class="mono">${escapeHtml(maskStr(an.rawText))}</div>
      </div>`);
    }
    els.hiddenLayersList.innerHTML = hiddenCards.join('') || `<div class="empty-note">${escapeHtml(t('noFindingsClean'))}</div>`;

    els.techDetails.querySelectorAll('[data-jump-page]').forEach(node => {
      node.addEventListener('click', () => {
        const pg = parseInt(node.getAttribute('data-jump-page'), 10);
        const mid = node.getAttribute('data-jump-mask') || null;
        if (node.getAttribute('data-jump-uncrop') === '1' && !state.uncropPreview && !state.gdprMask) {
          state.uncropPreview = true;
          els.uncropViewBtn.setAttribute('aria-pressed', 'true');
        }
        if (node.getAttribute('data-jump-leak') === '1' && !state.xrayPeel) {
          state.xrayPeel = true;
        }
        goToPage(pg, mid);
      });
    });

    // --- TAB 2: Digital Signatures, Software Toolchain, CVE & Structural Threat Intelligence ---
    const sigs = rep.signatures || [];
    const visSigs = rep.visualSignatories || [];
    if (els.signaturesList) {
      const cryptoHtml = sigs.length ? sigs.map(sg => {
        const isBad = sg.digestStatus === 'DIGEST_MISMATCH_TAMPERED' || sg.trailingClassification === 'SUSPICIOUS_POST_SIGNATURE_MODIFICATION' || sg.digestStatus === 'INVALID_BYTERANGE_BOUNDS';
        const isOk = !isBad && (sg.digestStatus === 'DIGEST_MATCH_FULL_FILE' || sg.coversEntireFile);
        const cls = isBad ? 'sig-critical' : (isOk ? 'sig-ok' : 'sig-warn');
        const badgeCls = isBad ? 'crimson' : (isOk ? 'emerald' : 'amber');
        const statusLabel = sg.digestStatus === 'DIGEST_MATCH_FULL_FILE'
          ? t('sigStatusVerified')
          : (sg.digestStatus === 'DIGEST_MISMATCH_TAMPERED'
            ? t('sigStatusTampered')
            : (sg.trailingClassification === 'SUSPICIOUS_POST_SIGNATURE_MODIFICATION'
              ? t('sigStatusShadow', { bytes: sg.unsignedTrailingBytes.toLocaleString() })
              : (sg.coversEntireFile ? t('sigStatusCovered') : `+${sg.unsignedTrailingBytes.toLocaleString()} B (${sg.trailingClassification || 'LTV'})`)));

        const qesBadges = [
          sg.isEidasQualified ? `<span class="badge emerald">${escapeHtml(t('sigBadgeEidas'))}</span>` : '',
          sg.isEidasQscd ? `<span class="badge blue">${escapeHtml(t('sigBadgeQscd'))}</span>` : '',
          sg.hasDssLtvStore ? '<span class="badge blue">PAdES-LTV /DSS</span>' : '',
          sg.isSelfSigned ? `<span class="badge amber">${escapeHtml(t('sigBadgeSelfSigned'))}</span>` : '',
          sg.isDocTimeStamp ? '<span class="badge blue">RFC 3161 DocTimeStamp</span>' : ''
        ].filter(Boolean).join(' ');

        return `<div class="sig-card ${cls}">
          <div class="finding-top">
            <strong>#${sg.index} · ${escapeHtml(sg.signerName)}</strong>
            <span class="badge ${badgeCls}">${escapeHtml(statusLabel)}</span>
          </div>
          ${qesBadges ? `<div style="display:flex;gap:6px;flex-wrap:wrap;">${qesBadges}</div>` : ''}
          <div class="sig-grid">
            <div class="sig-kv"><span>${escapeHtml(t('sigLblOrg'))}</span><strong>${escapeHtml([sg.organization, ...sg.professionalRoles].filter(Boolean).join(' · ') || '—')}</strong></div>
            <div class="sig-kv"><span>${escapeHtml(t('sigLblCa'))}</span><strong>${escapeHtml(sg.issuerCN || sg.issuerOrg || sg.issuerDn || '—')}</strong></div>
            <div class="sig-kv"><span>${escapeHtml(t('sigLblApp'))}</span><strong>${escapeHtml(sg.signingSoftware || [sg.filter, sg.subFilter].filter(Boolean).join(' · ') || '—')}</strong></div>
            <div class="sig-kv"><span>${escapeHtml(t('sigLblTime'))}</span><strong>${escapeHtml((sg.tsaTimestamp && sg.tsaTimestamp.genTime) || sg.signingTimeCms || sg.signingTimeDict || '—')}</strong></div>
            <div class="sig-kv"><span>${escapeHtml(t('sigLblValidity'))}</span><strong>${escapeHtml(sg.certNotBefore && sg.certNotAfter ? `${sg.certNotBefore.slice(0, 10)} → ${sg.certNotAfter.slice(0, 10)}` : '—')}</strong></div>
            <div class="sig-kv"><span>${escapeHtml(t('sigLblAlgs'))}</span><strong>${escapeHtml([sg.digestAlgorithm, sg.signatureAlgorithm, sg.certificateChainCount ? `${sg.certificateChainCount} cert(s)` : ''].filter(Boolean).join(' · ') || '—')}</strong></div>
          </div>
          ${sg.subjectDn ? `<div class="mono" style="font-size:11px;color:var(--muted);">Subject DN: ${escapeHtml(sg.subjectDn)}</div>` : ''}
          ${sg.certFingerprintSha256 ? `<div class="mono" style="font-size:10.8px;color:var(--muted);">Cert SHA-256: ${escapeHtml(sg.certFingerprintSha256)}</div>` : ''}
          ${sg.byteRange ? `<div class="mono" style="font-size:10.8px;color:var(--muted);">/ByteRange [${sg.byteRange.join(' ')}]${sg.reason ? ` · Reason: ${escapeHtml(sg.reason)}` : ''}${sg.location ? ` · Location: ${escapeHtml(sg.location)}` : ''}</div>` : ''}
        </div>`;
      }).join('') : '';

      const visualFallbackHtml = (!sigs.length && visSigs.length)
        ? `<div class="sig-card sig-warn">
            <div class="finding-top">
              <strong>${escapeHtml(t('visualSigNoPkcs7Title'))}</strong>
              <span class="badge amber">${escapeHtml(t('sigNoPkcs7Badge'))}</span>
            </div>
            <div style="font-size:12px;">${escapeHtml(t('visualSigNoPkcs7Body'))}</div>
            <div style="display:flex;flex-direction:column;gap:4px;margin-top:4px;">
              ${visSigs.map(v => `<div class="mono" style="font-size:11.2px;"><span class="badge neutral">P${v.page} · ${escapeHtml(v.kind)}</span> ${escapeHtml(v.value)}</div>`).join('')}
            </div>
          </div>`
        : '';

      els.signaturesList.innerHTML = cryptoHtml || visualFallbackHtml || `<div class="empty-note">${escapeHtml(t('noSignatures'))}</div>`;
    }

    const swInv = rep.layerB.softwareInventory || [];
    if (els.softwareList) {
      els.softwareList.innerHTML = swInv.length ? `
        <div class="table-scroll">
          <table class="forensic-table">
            <thead><tr><th>${escapeHtml(t('swColRole'))}</th><th>${escapeHtml(t('swColName'))}</th><th>${escapeHtml(t('swColSource'))}</th></tr></thead>
            <tbody>
              ${swInv.map(sw => `<tr>
                <td class="nowrap-cell"><strong>${escapeHtml(formatSwRole(sw.role))}</strong></td>
                <td class="mono">${escapeHtml(sw.name)}${sw.detail ? `<div style="font-size:10.8px;color:var(--muted);">${escapeHtml(sw.detail)}</div>` : ''}</td>
                <td class="mono" style="font-size:11px;color:var(--muted);">${escapeHtml(sw.source)}</td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>
      ` : `<div class="empty-note">${escapeHtml(t('noSoftware'))}</div>`;
    }

    els.cveCardsList.innerHTML = rep.layerE.map(c => {
      const isDirect = c.classification === 'DIRECT_NATIVE_CVE';
      const isStruct = c.classification === 'STRUCTURAL_PDF_THREAT';
      const isCrypto = c.classification === 'CRYPTO_SIGNATURE_RISK';
      const badgeCls = (c.severity === 'CRITICAL' || isDirect || isCrypto) ? 'crimson' : (c.severity === 'LOW' ? 'neutral' : 'amber');
      const clsLbl = isDirect ? t('badgeDirectCve') : (isStruct ? t('badgeStructuralThreat') : (isCrypto ? t('badgeCryptoRisk') : t('badgeTransitiveSca')));
      const localizedAge = formatLocalizedCveAge(c, rep);
      const sourceLinks = [];
      if (c.advisoryUrl) {
        sourceLinks.push(`<a class="advisory-source-pill" href="${escapeHtml(c.advisoryUrl)}" target="_blank" rel="noopener noreferrer">&#128279; ${escapeHtml(c.advisoryLabel || c.advisory)} &#8599;</a>`);
      }
      if (c.cves && c.cves.length) {
        for (const id of c.cves) {
          sourceLinks.push(`<a class="cve-tag cve-link" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}" target="_blank" rel="noopener noreferrer" title="NIST NVD: ${escapeHtml(id)}">${escapeHtml(id)} &#8599;</a>`);
        }
        sourceLinks.push(`<a class="advisory-source-pill" href="https://www.cve.org/CVERecord?id=${encodeURIComponent(c.cves[0])}" target="_blank" rel="noopener noreferrer">MITRE CVE.org &#8599;</a>`);
      }
      return `<div class="finding-card">
        <div class="finding-top">
          <strong>${escapeHtml(c.component)}</strong>
          <span class="badge ${badgeCls}">${escapeHtml(clsLbl)} · ${escapeHtml(c.severity)}${c.cvss ? ' (' + escapeHtml(c.cvss) + ')' : ''}</span>
        </div>
        <div class="mono" style="font-size:11.3px;color:var(--muted);">${escapeHtml(t('detectedVia', { src: c.evidenceSource, ver: c.detectedVersion }))}</div>
        ${localizedAge ? `<div class="mono universal-formula-pill" style="font-weight:650;color:${c.severity === 'CRITICAL' ? 'var(--crimson)' : 'var(--amber)'};">&#9201; ${escapeHtml(localizedAge)}</div>` : ''}
        <div><strong>${escapeHtml(c.advisory)}</strong> — ${escapeHtml(c.summary)}</div>
        ${sourceLinks.length ? `<div class="cve-source-links">${sourceLinks.join('')}</div>` : ''}
        <div style="font-size:11.6px;color:var(--muted);">${escapeHtml(c.operationalNote)}</div>
      </div>`;
    }).join('') || `<div class="empty-note">${escapeHtml(t('noFindingsClean'))}</div>`;

    if (els.threatsContainer) {
      const th = rep.threats || { activePrimitives: {}, externalUrls: [], uncPaths: [], embeddedFiles: [], jsSnippets: [] };
      const ap = th.activePrimitives || {};
      const pills = [];
      const addP = (label, count, hot = false, warn = false) => {
        if (count > 0) pills.push(`<span class="threat-pill ${hot ? 'hot' : (warn ? 'warn' : '')}">${escapeHtml(label)}: ${count}</span>`);
      };
      addP('/JavaScript', ap.javascript, true);
      addP('/OpenAction', ap.openAction, ap.javascript > 0, true);
      addP('/Launch', ap.launchAction, true);
      addP('/AA', ap.additionalActions, false, true);
      addP('/JBIG2Decode', ap.jbig2Streams, true);
      addP('/XFA', ap.xfaForms, false, true);
      addP('/RichMedia / 3D', ap.richMedia3d, true);
      addP('/SubmitForm', ap.submitForm, false, true);
      addP('/GoToR', ap.gotoRemote, false, true);
      addP('/AcroForm', ap.acroForm, false, false);
      addP('/EmbeddedFiles', th.embeddedFiles.length || ap.embeddedFilesCount, false, true);
      addP('/Encrypt', ap.encrypted, false, true);
      addP('/ObjStm', ap.objectStreams, false, false);
      addP('/DCTDecode (JPEG)', ap.dctJpegStreams, false, false);
      addP('/JPXDecode', ap.jpxStreams, false, false);
      addP('/CCITTFax', ap.ccittFaxStreams, false, false);

      const blocks = [];
      if (pills.length) blocks.push(`<div class="threat-pill-row">${pills.join('')}</div>`);
      if (th.jsSnippets && th.jsSnippets.length) {
        blocks.push(`<div class="finding-card"><strong>${escapeHtml(t('thJsPreview'))}</strong><pre class="mono" style="margin:4px 0 0;white-space:pre-wrap;font-size:11px;">${escapeHtml(th.jsSnippets.join('\n---\n'))}</pre></div>`);
      }
      if (th.embeddedFiles && th.embeddedFiles.length) {
        blocks.push(`<div class="finding-card"><strong>${escapeHtml(t('thEmbeddedFiles', { count: th.embeddedFiles.length }))}</strong><div class="mono" style="font-size:11.3px;">${th.embeddedFiles.map(f => `${escapeHtml(f.name)}${f.sizeBytes != null ? ` (${f.sizeBytes.toLocaleString()} B)` : ''}`).join(' · ')}</div></div>`);
      }
      if (th.uncPaths && th.uncPaths.length) {
        blocks.push(`<div class="finding-card"><strong>${escapeHtml(t('thUncPaths', { count: th.uncPaths.length }))}</strong><div class="mono" style="font-size:11.3px;color:var(--crimson);">${th.uncPaths.map(u => escapeHtml(u)).join('<br>')}</div></div>`);
      }
      if (th.externalUrls && th.externalUrls.length) {
        blocks.push(`<div class="finding-card"><strong>${escapeHtml(t('thExtUrls', { count: th.externalUrls.length }))}</strong><div class="mono" style="font-size:11px;color:var(--muted);">${th.externalUrls.slice(0, 12).map(u => escapeHtml(u)).join('<br>')}</div></div>`);
      }
      els.threatsContainer.innerHTML = blocks.join('') || `<div class="empty-note">${escapeHtml(t('noThreats'))}</div>`;
    }

    const opsecAndTiming = [];
    for (const op of rep.layerF) {
      opsecAndTiming.push(`<div class="finding-card">
        <div class="finding-top">
          <strong>${escapeHtml(op.kind)} (${escapeHtml(op.source)})</strong>
          <span class="badge ${op.severity === 'HIGH' ? 'amber' : 'neutral'}">${escapeHtml(op.severity)}</span>
        </div>
        <div class="mono">${escapeHtml(op.value)}</div>
        <div style="color:var(--muted);">${escapeHtml(op.detail)}</div>
      </div>`);
    }
    for (const tm of rep.layerD.timingAnomalies) {
      opsecAndTiming.push(`<div class="finding-card">
        <div class="finding-top">
          <strong>${escapeHtml(tm.code)} (&Delta; = ${tm.deltaSeconds}s)</strong>
          <span class="badge crimson">${escapeHtml(tm.severity)}</span>
        </div>
        <div>${escapeHtml(tm.detail)}</div>
      </div>`);
    }
    els.opsecLeaksList.innerHTML = opsecAndTiming.join('') || `<div class="empty-note">${escapeHtml(t('noFindingsClean'))}</div>`;

    // Dual Metadata Reconciliation Table (/Info vs Raw XMP)
    const inf = rep.layerB.info;
    const xmp = rep.layerB.xmp;
    const discHtml = rep.layerB.discrepancies.map(d => `
      <div class="callout-box ${d.severity === 'HIGH' ? 'crimson' : ''}">
        <div class="callout-title">${escapeHtml(d.code)}</div>
        <div>${escapeHtml(d.summary)}</div>
      </div>
    `).join('');

    const metaPairs = [
      [t('metaFieldXmptk'), '—', xmp.xmptk || '—'],
      [t('metaFieldProducer'), inf.producer || '—', xmp.producer || '—'],
      [t('metaFieldCreator'), inf.creator || '—', xmp.creatorTool || '—'],
      [t('metaFieldAuthor'), inf.author || '—', (xmp.dcCreators || []).join(', ') || '—'],
      [t('metaFieldTitle'), inf.title || '—', xmp.dcTitle || '—'],
      [t('metaFieldCreate'), inf.creationDate ? inf.creationDate.display : (inf.creationDateRaw || '—'), xmp.createDate || '—'],
      [t('metaFieldModify'), inf.modDate ? inf.modDate.display : (inf.modDateRaw || '—'), xmp.modifyDate || '—'],
      [t('metaFieldIds'), '—', [xmp.documentId, xmp.instanceId].filter(Boolean).join(' / ') || '—']
    ];
    els.dualMetaContainer.innerHTML = discHtml + `
      <div class="table-scroll">
        <table class="forensic-table">
          <thead><tr><th>${escapeHtml(t('metaColField'))}</th><th>${escapeHtml(t('metaColInfo'))}</th><th>${escapeHtml(t('metaColXmp'))}</th></tr></thead>
          <tbody>
            ${metaPairs.map(([k, v1, v2]) => `<tr><td><strong>${escapeHtml(k)}</strong></td><td class="mono">${escapeHtml(v1)}</td><td class="mono">${escapeHtml(v2)}</td></tr>`).join('')}
          </tbody>
        </table>
      </div>
    `;
    els.rawXmpPre.textContent = xmp.rawXml
      ? xmp.rawXml.replace(/\uFEFF/g, '').replace(/ï»¿/g, '')
      : t('noRawXmp');

    if (els.allXmpPacketsList) {
      const pkts = xmp.allPackets || [];
      els.allXmpPacketsList.innerHTML = pkts.length > 1
        ? `<div class="finding-card"><strong>${escapeHtml(t('xmpCatalogTitle', { count: pkts.length }))}</strong>` +
          pkts.map(p => `<div class="mono" style="font-size:11px;margin-top:4px;border-top:1px solid var(--line);padding-top:4px;">` +
            `<span class="badge ${p.role === 'DOCUMENT_ROOT' ? 'emerald' : (p.role === 'HISTORICAL_REVISION' ? 'amber' : 'neutral')}">${escapeHtml(p.role)}</span> ` +
            `#${p.index} (${escapeHtml(p.source)}) · xmptk: ${escapeHtml(p.xmptk || '—')} · Producer: ${escapeHtml(p.producer || '—')} · CreatorTool: ${escapeHtml(p.creatorTool || '—')}</div>`
          ).join('') + `</div>`
        : '';
    }

    // Layer C: Fonts & Rebuild Fingerprints
    const pipeHtml = rep.layerC.inferredPipelines.map(p => `
      <div class="finding-card">
        <div class="finding-top"><strong>${escapeHtml(p.code)}</strong><span class="badge amber">${escapeHtml(t('badgeFingerprint'))}</span></div>
        <div>${escapeHtml(p.detail)}</div>
        ${p.samples && p.samples.length ? `<div class="mono" style="font-size:11px;color:var(--muted);">${escapeHtml(p.samples.join(' · '))}</div>` : ''}
      </div>
    `).join('');
    const fontRows = rep.layerC.fonts.slice(0, 60).map(f => {
      const tt = Object.values(f.truetypeNames || {}).join(' · ');
      return `<tr>
        <td class="mono nowrap-cell">/${escapeHtml(f.resourceName)}</td>
        <td class="mono">${escapeHtml(f.baseFont || '—')}</td>
        <td class="nowrap-cell">${escapeHtml(f.subtype || '—')}</td>
        <td class="mono" style="font-size:11px;">${escapeHtml(tt || (f.subsetPrefix ? 'Subset ' + f.subsetPrefix : 'Standard'))}</td>
      </tr>`;
    }).join('');
    els.fontsContainer.innerHTML = pipeHtml + (fontRows
      ? `<div class="table-scroll"><table class="forensic-table"><thead><tr><th>${escapeHtml(t('fontColRes'))}</th><th>${escapeHtml(t('fontColBase'))}</th><th>${escapeHtml(t('fontColType'))}</th><th>${escapeHtml(t('fontColName'))}</th></tr></thead><tbody>${fontRows}</tbody></table></div>`
      : '');

    // Layer A: Binary Container & %%EOF Revision Time-Travel
    const la = rep.layerA;
    const tid = la.latestTrailerId;
    const idHtml = tid
      ? `<div class="finding-card">
          <div><strong>${escapeHtml(t('trailerIdTitle'))}</strong> · ${escapeHtml(t('trailerMutated'))}: <strong>${escapeHtml(tid.mutated ? t('yesWord') : t('noWord'))}</strong></div>
          <div class="mono">ID[0]: ${escapeHtml(tid.birthId)}${tid.birthAscii ? '  (ASCII: ' + escapeHtml(tid.birthAscii) + ')' : ''}</div>
          <div class="mono">ID[1]: ${escapeHtml(tid.updateId)}${tid.updateAscii ? '  (ASCII: ' + escapeHtml(tid.updateAscii) + ')' : ''}</div>
        </div>`
      : '';
    const revHtml = la.revisions.map(rv => `
      <div class="finding-card">
        <div class="finding-top">
          <strong>${escapeHtml(t('revCardTitle', { rev: rv.revisionIndex, role: rv.role }))}</strong>
          <span class="mono">${rv.startOffset}..${rv.endOffset} B (+${(rv.deltaBytes / 1024).toFixed(1)} KB)</span>
        </div>
        <div class="mono" style="font-size:11.2px;color:var(--muted);">${escapeHtml(t('revObjectsLine', {
          count: rv.objectCount,
          samples: rv.sampleObjects.length ? ` (${rv.sampleObjects.slice(0, 8).join(', ')})` : ''
        }))}</div>
        ${rv.canCarve ? `<div><button type="button" class="mini-btn" data-carve-end="${rv.endOffset}" data-carve-rev="${rv.revisionIndex}">${escapeHtml(t('carveRevBtn', { rev: rv.revisionIndex }))}</button></div>` : ''}
      </div>
    `).join('');
    els.binaryEofContainer.innerHTML =
      `<div class="mono" style="font-size:11.8px;">${escapeHtml(t('binarySummaryLine', {
        ver: la.pdfVersion,
        kb: (la.fileSizeBytes / 1024).toFixed(1),
        lin: la.isLinearized ? t('yesWord') : t('noWord'),
        eofs: la.eofCount
      }))}</div>` +
      idHtml + revHtml;

    els.binaryEofContainer.querySelectorAll('[data-carve-end]').forEach(btn => {
      btn.addEventListener('click', () => {
        const endOff = parseInt(btn.getAttribute('data-carve-end'), 10);
        const revNum = btn.getAttribute('data-carve-rev');
        const slice = rep.rawBytes.subarray(0, endOff);
        const stem = rep.fileName.replace(/\.pdf$/i, '');
        downloadBlob(slice, `${stem}.rev${revNum}_${endOff}b.pdf`);
      });
    });

    // --- TAB 3: Export & Remediation ---
    renderSanitizeCert();
  }

  function renderSanitizeCert() {
    if (!state.lastSanitizeCert) {
      els.sanitizeCertBox.hidden = true;
      return;
    }
    const cert = state.lastSanitizeCert;
    els.sanitizeCertBox.hidden = false;
    els.sanitizeCertBox.innerHTML =
      `<div class="callout-title">${escapeHtml(t('verifiedCleanTitle'))}</div>` +
      `<div class="mono">SHA-256: ${escapeHtml(cert.outputSha256)}</div>` +
      `<div class="mono">${escapeHtml(t('verifiedCleanMetrics', { pages: cert.rasterizedPageCount }))}</div>`;
  }

  function formatLocalizedCveAge(c, rep) {
    if (!c) return null;
    const parts = [];
    const fallbackTs = rep && rep.layerB ? (rep.layerB.info.creationDate || rep.layerB.xmp.createDateParsed || rep.layerB.info.modDate || rep.layerB.xmp.modifyDateParsed) : null;
    const compIso = c.docCompileDate || (fallbackTs && fallbackTs.isoUtc ? fallbackTs.isoUtc.slice(0, 10) : 'compile');
    if (c.sdkAgeAtCompileDays && c.sdkBuildDate) {
      const yrs = (c.sdkAgeAtCompileDays / 365.25).toFixed(1);
      parts.push(t('cveDynSdkAge', {
        compile: compIso,
        build: c.sdkBuildDate,
        days: c.sdkAgeAtCompileDays.toLocaleString(),
        years: yrs
      }));
    }
    if (c.unpatchedExposureDays && c.advisoryDate) {
      const yrs = (c.unpatchedExposureDays / 365.25).toFixed(1);
      const isEol = c.ruleId === 'DOCSCORP_EOL_POLICY';
      parts.push(t(isEol ? 'cveDynRetired' : 'cveDynUnpatched', {
        patch: c.advisoryDate,
        days: c.unpatchedExposureDays.toLocaleString(),
        years: yrs
      }));
    }
    if (parts.length) return parts.join(' · ');
    return c.exposureMetric || null;
  }

  function animateChronoContainer(containerEl) {
    if (!containerEl) return;
    const reduced = global.matchMedia && global.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const fills = Array.from(containerEl.querySelectorAll('.chrono-fill[data-target-width], .chrono-subfill[data-target-width]'));
    const counters = Array.from(containerEl.querySelectorAll('[data-count-days]'));
    if (reduced) {
      fills.forEach(el => { el.style.width = el.getAttribute('data-target-width'); });
      return;
    }

    containerEl.classList.add('tl-anim-reset');
    void containerEl.offsetWidth; // force reflow
    containerEl.classList.remove('tl-anim-reset');
    fills.forEach((el, idx) => {
      el.style.transitionDelay = `${Math.min(idx * 75, 480)}ms`;
      el.style.width = el.getAttribute('data-target-width');
    });

    counters.forEach((el) => {
      const targetDays = parseInt(el.getAttribute('data-count-days'), 10);
      if (!targetDays || isNaN(targetDays)) return;
      const finalTxt = el.getAttribute('data-final-text') || el.textContent;
      el.setAttribute('data-final-text', finalTxt);
      const startTs = performance.now();
      const dur = 860;
      const step = (now) => {
        const p = Math.min(1, (now - startTs) / dur);
        const eased = 1 - Math.pow(1 - p, 3);
        const curr = Math.round(targetDays * eased);
        if (p < 1) {
          el.textContent = finalTxt.replace(/[\d.,\s]+(?=\s*(?:d|д|T|j|g|天|日))/i, curr.toLocaleString() + ' ');
          requestAnimationFrame(step);
        } else {
          el.textContent = finalTxt;
        }
      };
      requestAnimationFrame(step);
    });
  }

  function renderLiveExposureTimeline(rep) {
    if (!els.liveTimelinePanel || !els.liveTimelineRows || !rep) return;
    const inf = rep.layerB.info || {};
    const xmp = rep.layerB.xmp || {};
    const cTs = inf.creationDate || xmp.createDateParsed;
    const mTs = inf.modDate || xmp.modifyDateParsed;
    const compileIso = cTs ? cTs.isoUtc.slice(0, 10) : (mTs ? mTs.isoUtc.slice(0, 10) : '—');
    const author = inf.author || (xmp.dcCreators && xmp.dcCreators[0]) || null;
    const title = inf.title || xmp.dcTitle || null;
    const deltaSec = rep.layerB.creationToModSeconds;

    const milestones = [];
    let maxDays = 1;
    let oldestIso = compileIso;

    for (const c of (rep.layerE || [])) {
      if (c.sdkAgeAtCompileDays && c.sdkBuildDate) {
        maxDays = Math.max(maxDays, c.sdkAgeAtCompileDays);
        if (oldestIso === '—' || c.sdkBuildDate < oldestIso) oldestIso = c.sdkBuildDate;
        milestones.push({
          title: `${c.component} (${c.sdkBuildDate})`,
          days: c.sdkAgeAtCompileDays,
          badge: `${c.sdkAgeAtCompileDays.toLocaleString()} d · ${(c.sdkAgeAtCompileDays / 365.25).toFixed(1)} yrs`,
          color: c.severity === 'CRITICAL' ? 'crimson' : 'amber',
          pulse: c.severity === 'CRITICAL',
          note: `${c.evidenceSource}: ${c.detectedVersion}`,
          url: c.advisoryUrl,
          urlLabel: c.advisoryLabel
        });
      }
      if (c.unpatchedExposureDays && c.advisoryDate) {
        maxDays = Math.max(maxDays, c.unpatchedExposureDays);
        if (oldestIso === '—' || c.advisoryDate < oldestIso) oldestIso = c.advisoryDate;
        const isEol = c.ruleId === 'DOCSCORP_EOL_POLICY';
        const advTitle = c.advisory && c.advisory.includes(c.advisoryDate) ? c.advisory : `${c.advisory} (${c.advisoryDate})`;
        milestones.push({
          title: isEol ? `${c.detectedVersion} — ${t('liveTlRetiredSince', { date: c.advisoryDate })}` : advTitle,
          days: c.unpatchedExposureDays,
          badge: `${c.unpatchedExposureDays.toLocaleString()} d · ${(c.unpatchedExposureDays / 365.25).toFixed(1)} yrs`,
          color: c.severity === 'CRITICAL' ? 'crimson' : 'amber',
          pulse: !isEol && c.severity === 'CRITICAL',
          note: c.summary,
          url: c.advisoryUrl,
          urlLabel: c.advisoryLabel
        });
      }
    }

    milestones.sort((a, b) => b.days - a.days);

    // Add Document Assembly & Operator Row
    const opParts = [];
    if (author) opParts.push(`Author / <dc:creator>: ${author}`);
    if (title) opParts.push(`Title / DMS: ${title}`);
    const prod = inf.producer || xmp.producer || inf.creator || xmp.creatorTool || 'PDF Producer';
    opParts.push(`Engine: ${prod}`);
    if (rep.summary.fakeMasks > 0) {
      opParts.push(`${rep.summary.fakeMasks} fake mask(s) = ${rep.summary.leakedChars.toLocaleString()} live chars`);
    }
    milestones.push({
      title: t('liveTlAssemblyRow', {
        file: rep.fileName,
        date: cTs ? cTs.display : (mTs ? mTs.display : '—')
      }),
      days: null,
      pct: 16,
      badge: deltaSec !== null && deltaSec !== undefined ? `Δ = ${deltaSec}s · ${rep.summary.pageCount}p` : `${rep.summary.pageCount}p`,
      color: rep.summary.fakeMasks > 0 ? 'crimson' : 'blue',
      pulse: false,
      note: opParts.join(' · ')
    });

    // Add Digital Signature / Visual Signatory Row if present
    const sig0 = (rep.signatures || [])[0];
    const vis0 = (rep.visualSignatories || [])[0];
    if (sig0) {
      milestones.push({
        title: `${t('pv_stage_DIGITAL_SIGNATURE')}: ${sig0.signerName}`,
        days: null,
        pct: 12,
        badge: sig0.isEidasQualified ? 'eIDAS QES · SHA-256' : (sig0.digestAlgorithm || 'PKCS#7'),
        color: sig0.digestStatus === 'DIGEST_MATCH_FULL_FILE' ? 'emerald' : 'amber',
        pulse: false,
        note: [sig0.organization, ...sig0.professionalRoles, sig0.issuerCN, sig0.signingSoftware].filter(Boolean).join(' · ')
      });
    } else if (vis0) {
      milestones.push({
        title: `${t('visualSigNoPkcs7Title')}: ${vis0.value}`,
        days: null,
        pct: 10,
        badge: t('sigNoPkcs7Badge'),
        color: 'amber',
        pulse: false,
        note: t('visualSigNoPkcs7Body')
      });
    }

    if (els.liveTlSpanBadge) {
      els.liveTlSpanBadge.textContent = oldestIso !== compileIso && oldestIso !== '—'
        ? `${oldestIso} → ${compileIso} · ${t('liveTlDynamicBadge')}`
        : t('liveTlDynamicBadge');
    }

    // Shared Workstation / Assistant Hub Blast-Radius Alert
    const staffLeak = (rep.layerF || []).find(f => f.kind === 'STAFF_AUTHOR_ACCOUNT');
    const desktopVuln = (rep.layerE || []).find(c =>
      ['ADOBE_XMP_APSB21_65', 'DOCSCORP_EOL_POLICY', 'MS_WORD_LEGACY_EOL', 'ADOBE_ACROBAT_PDFL_OUTDATED', 'FOXIT_VULN', 'NITRO_PDF_VULN', 'PDFXCHANGE_VULN'].includes(c.ruleId)
    );
    if (els.liveTimelineBlastBox) {
      if (staffLeak && desktopVuln) {
        els.liveTimelineBlastBox.hidden = false;
        els.liveTimelineBlastBox.innerHTML =
          `<div class="callout-title">${escapeHtml(t('liveTlBlastTitle', { handle: staffLeak.value }))}</div>` +
          `<div>${escapeHtml(t('liveTlBlastBody', {
            handle: staffLeak.value,
            tool: desktopVuln.component,
            days: (desktopVuln.unpatchedExposureDays || desktopVuln.sdkAgeAtCompileDays || '—').toLocaleString()
          }))}</div>`;
      } else {
        els.liveTimelineBlastBox.hidden = true;
      }
    }

    els.liveTimelineRows.innerHTML = milestones.map(m => {
      const widthPct = m.days ? Math.max(10, Math.min(100, Math.round((m.days / maxDays) * 1000) / 10)) : (m.pct || 14);
      const linkHtml = m.url
        ? ` <a class="advisory-source-pill" href="${escapeHtml(m.url)}" target="_blank" rel="noopener noreferrer" style="margin-left:6px;">&#128279; ${escapeHtml(m.urlLabel || 'Source')} &#8599;</a>`
        : '';
      return `<div class="chrono-row">
        <div class="chrono-meta">
          <strong>${escapeHtml(m.title)}${linkHtml}</strong>
          <span class="mono chrono-days ${m.color}" ${m.days ? `data-count-days="${m.days}"` : ''}>${escapeHtml(m.badge)}</span>
        </div>
        <div class="chrono-track"><div class="chrono-fill ${m.color}${m.pulse ? ' pulse-bar' : ''}" data-target-width="${widthPct}%" style="width:${widthPct}%"></div></div>
        <div class="chrono-note">${escapeHtml(m.note)}</div>
      </div>`;
    }).join('');

    animateChronoContainer(els.liveTimelineRows);
  }

  function renderAll() {
    if (!state.reports.length) return;
    renderBundleStrip();
    renderProvenanceGraph(activeReport());
    renderLiveExposureTimeline(activeReport());
    renderFilterPills();
    renderDossierTabs();
    renderPdfPage();
  }

  // ---------------------------------------------------------------------------
  // Event Wiring
  // ---------------------------------------------------------------------------
  function syncLangPickerUi() {
    const code = global.PDFWitnessI18n.getLang();
    if (els.langSelect) els.langSelect.value = code;
    if (els.langPickerCode) els.langPickerCode.textContent = code.toUpperCase();
    if (els.langPopover) {
      els.langPopover.querySelectorAll('[data-lang]').forEach(btn => {
        const active = btn.getAttribute('data-lang') === code;
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-checked', active ? 'true' : 'false');
      });
    }
  }

  function applyLanguageChange(nextCode) {
    const code = global.PDFWitnessI18n.setLang(nextCode);
    syncLangPickerUi();
    if (els.langPopover) els.langPopover.hidden = true;
    if (els.langPickerBtn) els.langPickerBtn.setAttribute('aria-expanded', 'false');
    try {
      if (window.location.protocol !== 'file:') {
        const u = new URL(window.location.href);
        if (code === 'en') u.searchParams.delete('lang');
        else u.searchParams.set('lang', code);
        window.history.replaceState(null, '', u.pathname + u.search + u.hash);
      }
    } catch (_) {}
    applyI18nStatic();
    if (state.reports.length) renderAll();
  }

  function initEvents() {
    els.gdprToggleBtn.addEventListener('click', () => {
      state.gdprMask = !state.gdprMask;
      if (state.gdprMask) {
        state.uncropPreview = false;
        els.uncropViewBtn.setAttribute('aria-pressed', 'false');
      }
      els.uncropViewBtn.disabled = state.gdprMask;
      updateGdprButtonUi();
      els.hoverCard.hidden = true;
      if (state.reports.length) {
        renderDossierTabs();
        renderPdfPage();
      }
    });

    els.themeToggleBtn.addEventListener('click', toggleTheme);

    syncLangPickerUi();
    if (els.langSelect) {
      els.langSelect.addEventListener('change', () => applyLanguageChange(els.langSelect.value));
    }
    if (els.langPickerBtn && els.langPopover) {
      els.langPickerBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        const willOpen = els.langPopover.hidden;
        els.langPopover.hidden = !willOpen;
        els.langPickerBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
      });
      els.langPopover.querySelectorAll('[data-lang]').forEach(btn => {
        btn.addEventListener('click', () => applyLanguageChange(btn.getAttribute('data-lang')));
      });
      document.addEventListener('click', (ev) => {
        if (!els.langPopover.hidden && els.langPickerWrap && !els.langPickerWrap.contains(ev.target)) {
          els.langPopover.hidden = true;
          els.langPickerBtn.setAttribute('aria-expanded', 'false');
        }
      });
      document.addEventListener('keydown', (ev) => {
        if (ev.key === 'Escape' && !els.langPopover.hidden) {
          els.langPopover.hidden = true;
          els.langPickerBtn.setAttribute('aria-expanded', 'false');
          els.langPickerBtn.focus();
        }
      });
    }

    const openPicker = () => els.fileInput.click();
    els.addFilesTopBtn.addEventListener('click', openPicker);
    els.browseFilesBtn.addEventListener('click', openPicker);
    els.fileInput.addEventListener('change', (ev) => {
      if (ev.target.files && ev.target.files.length) {
        ingestPdfList(ev.target.files);
        ev.target.value = '';
      }
    });

    els.loadSampleTopBtn.addEventListener('click', loadCalibrationBundle);
    els.tryCalibrationBtn.addEventListener('click', loadCalibrationBundle);
    els.clearSessionBtn.addEventListener('click', resetSession);

    // One-click Copy SHA-256
    els.verdictHash.addEventListener('click', async () => {
      const rep = activeReport();
      if (!rep) return;
      const full = rep.summary.sha256;
      const shortDisp = `SHA-256: ${full.slice(0, 14)}…${full.slice(-8)}`;
      try {
        await navigator.clipboard.writeText(full);
        els.verdictHash.textContent = t('copiedHash');
      } catch (_) {
        els.verdictHash.textContent = full;
      }
      setTimeout(() => {
        if (activeReport() === rep) els.verdictHash.textContent = shortDisp;
      }, 1700);
    });

    // One-click Copy CLI Commands
    els.copyCliBtn.addEventListener('click', () => {
      const cmds = [
        'python pdfwitness.py ./case_bundle/ --json report.json --extract-txt findings.txt',
        'python pdfwitness.py exhibit.pdf --true-redact exhibit.CLEAN.pdf',
        'python -W error test_pdfwitness.py'
      ].join('\n');
      copyToClipboardWithFeedback(els.copyCliBtn, cmds, 'copiedCliBtn');
    });

    // Reader & Quick Export actions in Tab 1
    els.textSearch.addEventListener('input', () => {
      const rep = activeReport();
      if (rep) renderSearch(rep);
    });
    els.copyFindings.addEventListener('click', (ev) => {
      const rep = activeReport();
      if (rep) copyToClipboardWithFeedback(ev.currentTarget, exportAsPlainText(rep, false));
    });
    els.copyPage.addEventListener('click', (ev) => {
      copyToClipboardWithFeedback(ev.currentTarget, els.pageText.textContent);
    });
    els.saveText.addEventListener('click', () => {
      const rep = activeReport();
      if (!rep) return;
      const stem = rep.fileName.replace(/\.pdf$/i, '');
      downloadBlob(exportAsPlainText(rep, true), `${stem}.extracted-stream.txt`, 'text/plain;charset=utf-8');
    });
    els.saveReport.addEventListener('click', () => els.exportJsonBtn.click());
    els.showPDF.addEventListener('click', () => els.actionAUnmaskBtn.click());

    // Drag & Drop without child-hover flicker
    window.addEventListener('dragenter', (ev) => {
      ev.preventDefault();
      state.dragDepth++;
      els.intakeZone.classList.add('drag-over');
    });
    window.addEventListener('dragover', (ev) => {
      ev.preventDefault();
    });
    window.addEventListener('dragleave', () => {
      state.dragDepth = Math.max(0, state.dragDepth - 1);
      if (state.dragDepth === 0) {
        els.intakeZone.classList.remove('drag-over');
      }
    });
    window.addEventListener('drop', (ev) => {
      ev.preventDefault();
      state.dragDepth = 0;
      els.intakeZone.classList.remove('drag-over');
      if (ev.dataTransfer && ev.dataTransfer.files) {
        const pdfs = Array.from(ev.dataTransfer.files).filter(f => /\.pdf$/i.test(f.name) || f.type === 'application/pdf');
        if (pdfs.length) ingestPdfList(pdfs);
      }
    });

    // Spectrum Ribbon hover & click with dynamic width edge-clamping (never clips P1 or PN!)
    els.spectrumCanvas.addEventListener('mousemove', (ev) => {
      const rep = activeReport();
      if (!rep) return;
      const rect = els.spectrumCanvas.getBoundingClientRect();
      const usedW = els.spectrumCanvas._usedWidth || rect.width;
      const relX = ev.clientX - rect.left;
      if (relX < 0 || relX > usedW) { els.spectrumTooltip.hidden = true; return; }
      const idx = Math.min(rep.summary.pageCount - 1, Math.max(0, Math.floor((relX / usedW) * rep.summary.pageCount)));
      const pg = rep.layerD.pages[idx];
      if (!pg) return;

      els.spectrumTooltip.textContent = t('spectrumTipLine', {
        page: pg.page,
        state: formatSpectrumState(pg.spectrumState),
        fake: pg.fakeMaskCount,
        chars: pg.leakedCharCount,
        dest: pg.destructiveMaskCount,
        slips: pg.cursorSlipCount ? t('spectrumTipSlips', { count: pg.cursorSlipCount }) : ''
      });
      els.spectrumTooltip.hidden = false;

      const tipW = els.spectrumTooltip.offsetWidth || 260;
      const halfW = Math.ceil(tipW * 0.5) + 4;
      const clampedX = rect.width <= tipW + 8
        ? rect.width * 0.5
        : Math.max(halfW, Math.min(rect.width - halfW, relX));
      els.spectrumTooltip.style.left = `${clampedX}px`;
    });
    els.spectrumCanvas.addEventListener('mouseleave', () => {
      els.spectrumTooltip.hidden = true;
    });
    els.spectrumCanvas.addEventListener('click', (ev) => {
      const rep = activeReport();
      if (!rep) return;
      const rect = els.spectrumCanvas.getBoundingClientRect();
      const usedW = els.spectrumCanvas._usedWidth || rect.width;
      const relX = ev.clientX - rect.left;
      if (relX < 0 || relX > usedW) return;
      const idx = Math.min(rep.summary.pageCount - 1, Math.max(0, Math.floor((relX / usedW) * rep.summary.pageCount)));
      goToPage(idx + 1);
    });

    els.prevMatchBtn.addEventListener('click', () => stepMatchingPage(-1));
    els.nextMatchBtn.addEventListener('click', () => stepMatchingPage(1));

    // Viewer Controls
    els.prevPageBtn.addEventListener('click', () => goToPage(state.currentPage - 1));
    els.nextPageBtn.addEventListener('click', () => goToPage(state.currentPage + 1));
    els.pageInput.addEventListener('change', () => {
      const val = parseInt(els.pageInput.value, 10);
      if (!isNaN(val)) goToPage(val);
    });
    els.zoomSelect.addEventListener('change', () => {
      state.zoomMode = els.zoomSelect.value;
      renderPdfPage();
    });

    els.xrayPeelBtn.addEventListener('click', () => {
      state.xrayPeel = !state.xrayPeel;
      updateXrayStageClass();
    });

    els.uncropViewBtn.addEventListener('click', () => {
      state.uncropPreview = !state.uncropPreview;
      els.uncropViewBtn.setAttribute('aria-pressed', state.uncropPreview ? 'true' : 'false');
      renderPdfPage();
    });

    // Keyboard Accelerators: Spacebar (instant X-Ray Peel), ArrowLeft/Right (Page), [ / ] (Prev/Next Match)
    window.addEventListener('keydown', (ev) => {
      if (!state.reports.length) return;
      const tag = (ev.target && ev.target.tagName) || '';
      if (['INPUT', 'TEXTAREA', 'SELECT'].includes(tag) || (ev.target && ev.target.isContentEditable)) return;

      if (ev.code === 'Space' && tag !== 'BUTTON') {
        ev.preventDefault();
        if (!state.spaceHeld) {
          state.spaceHeld = true;
          updateXrayStageClass();
        }
      } else if (ev.code === 'ArrowLeft' && !ev.altKey && !ev.ctrlKey && !ev.metaKey) {
        goToPage(state.currentPage - 1);
      } else if (ev.code === 'ArrowRight' && !ev.altKey && !ev.ctrlKey && !ev.metaKey) {
        goToPage(state.currentPage + 1);
      } else if (ev.key === '[') {
        stepMatchingPage(-1);
      } else if (ev.key === ']') {
        stepMatchingPage(1);
      }
    });
    window.addEventListener('keyup', (ev) => {
      if (ev.code === 'Space' && state.spaceHeld) {
        state.spaceHeld = false;
        updateXrayStageClass();
      }
    });

    window.addEventListener('resize', () => {
      if (state.reports.length) {
        drawSpectrumRibbon();
        if (state.zoomMode === 'fit') renderPdfPage();
      }
    });

    if (els.exportSvgGraphBtn) {
      els.exportSvgGraphBtn.addEventListener('click', () => {
        const rep = activeReport();
        const svgEl = $('provenanceSvgEl');
        if (!rep || !svgEl) return;
        const stem = rep.fileName.replace(/\.pdf$/i, '');
        const serialized = '<?xml version="1.0" encoding="UTF-8"?>\n' + svgEl.outerHTML;
        downloadBlob(new TextEncoder().encode(serialized), `${stem}.provenance-graph.svg`, 'image/svg+xml');
      });
    }

    // Dossier Tabs
    document.querySelectorAll('.dossier-tab').forEach(btn => {
      btn.addEventListener('click', () => switchDossierTab(btn.getAttribute('data-tab')));
    });

    // Export & Dual Remediation Actions (Tab 3)
    els.exportJsonBtn.addEventListener('click', () => {
      if (!state.reports.length) return;
      const payload = global.PDFWitnessEngine.serializeReportForExport(state.reports, state.bundleCorrelation, state.gdprMask);
      const jsonBytes = new TextEncoder().encode(JSON.stringify(payload, null, 2));
      const stem = activeReport().fileName.replace(/\.pdf$/i, '');
      downloadBlob(jsonBytes, `${stem}.pdfwitness-report.json`, 'application/json');
    });

    els.exportBriefBtn.addEventListener('click', () => {
      if (!state.reports.length) return;
      const html = global.PDFWitnessRemediate.buildPrintableDossierHtml(state.reports, state.bundleCorrelation, state.gdprMask);
      const win = window.open('', '_blank');
      if (win) {
        win.document.open();
        win.document.write(html);
        win.document.close();
      } else {
        downloadBlob(new TextEncoder().encode(html), 'pdfwitness-evidentiary-dossier.html', 'text/html');
      }
    });

    // Action A: Unmasked Inspection Copy
    els.actionAUnmaskBtn.addEventListener('click', async () => {
      const rep = activeReport();
      if (!rep) return;
      els.actionAUnmaskBtn.disabled = true;
      try {
        const res = await global.PDFWitnessRemediate.buildUnmaskedInspectionBytes(rep.rawBytes, { expandCrop: true });
        const stem = rep.fileName.replace(/\.pdf$/i, '');
        downloadBlob(res.bytes, `${stem}.FORENSIC_UNMASKED_INSPECTION_ONLY.pdf`);
      } finally {
        els.actionAUnmaskBtn.disabled = false;
      }
    });

    // Action B: True Destructive Redact & Full Metadata Scrub (200 DPI + Self-Verification)
    els.actionBSanitizeBtn.addEventListener('click', async () => {
      const rep = activeReport();
      if (!rep) return;
      els.actionBSanitizeBtn.disabled = true;
      els.actionBSanitizeBtn.textContent = t('verifyingClean');
      try {
        const res = await global.PDFWitnessRemediate.buildTrueDestructiveSanitizedPdf(rep, ({ stage, current, total }) => {
          els.actionBSanitizeBtn.textContent = t(stage === 'verifying' ? 'verifyProgress' : 'burnProgress', { current, total });
        });
        state.lastSanitizeCert = res;
        renderSanitizeCert();
        const stem = rep.fileName.replace(/\.pdf$/i, '');
        downloadBlob(res.bytes, `${stem}.VERIFIED_REDACTED_CLEAN.pdf`);
      } finally {
        els.actionBSanitizeBtn.disabled = false;
        els.actionBSanitizeBtn.textContent = t('actionBBtn');
      }
    });

    if (els.replayLiveTlBtn && els.liveTimelineRows) {
      els.replayLiveTlBtn.addEventListener('click', () => animateChronoContainer(els.liveTimelineRows));
    }
    if (els.replayCaseTlBtn && els.caseChronoBars) {
      els.replayCaseTlBtn.addEventListener('click', () => animateChronoContainer(els.caseChronoBars));
    }
    if (els.caseChronoPanel && els.caseChronoBars && typeof IntersectionObserver !== 'undefined') {
      let seenCaseChrono = false;
      const io = new IntersectionObserver((entries) => {
        for (const ent of entries) {
          if (ent.isIntersecting && !seenCaseChrono) {
            seenCaseChrono = true;
            animateChronoContainer(els.caseChronoBars);
          }
        }
      }, { threshold: 0.18 });
      io.observe(els.caseChronoPanel);
    }
  }

  function bootstrap() {
    if (global.pdfjsLib && global.pdfjsLib.GlobalWorkerOptions) {
      global.pdfjsLib.GlobalWorkerOptions.workerSrc = './lib/pdf.worker.min.js';
    }

    try {
      const savedTheme = localStorage.getItem('pdfwitness_theme');
      if (savedTheme === 'dark' || savedTheme === 'light') {
        document.documentElement.setAttribute('data-theme', savedTheme);
      }
    } catch (_) {}

    const ids = [
      'gdprToggleBtn', 'gdprToggleLabel', 'loadSampleTopBtn', 'addFilesTopBtn', 'clearSessionBtn',
      'langSelect', 'langPickerWrap', 'langPickerBtn', 'langPickerCode', 'langPopover', 'themeToggleBtn', 'themeToggleLabel', 'fileInput', 'intakeZone', 'loadNotice',
      'browseFilesBtn', 'tryCalibrationBtn', 'progressCard', 'progressText', 'progressPct', 'progressBar',
      'workspaceRoot', 'bundleCountTag', 'fileTabsRow', 'docTimes', 'correlationGrid', 'timelineTrack', 'corrAlertsList',
      'provenancePanel', 'provBadges', 'provenanceSvgWrap', 'provenanceDetail', 'exportSvgGraphBtn',
      'liveTimelinePanel', 'liveTlSpanBadge', 'replayLiveTlBtn', 'liveTimelineBlastBox', 'liveTimelineRows',
      'caseChronoPanel', 'caseChronoBars', 'replayCaseTlBtn',
      'filterPills', 'prevMatchBtn', 'nextMatchBtn', 'spectrumCanvas', 'spectrumTooltip',
      'prevPageBtn', 'nextPageBtn', 'pageInput', 'pageTotalLabel', 'zoomSelect', 'xrayPeelBtn', 'uncropViewBtn',
      'pageStatusMeta', 'canvasViewport', 'pdfStage', 'pdfCanvas', 'pdfXrayCanvas', 'pdfOverlayLayer', 'hoverCard',
      'verdictStrip', 'verdictLabel', 'verdictHash', 'tabRedactions', 'kpiGrid', 'twoHandBanner',
      'saveText', 'saveReport', 'showPDF', 'textSearch', 'textMatches',
      'resultsHeading', 'copyFindings', 'artifacts', 'pageTextHeading', 'copyPage', 'pageText', 'techDetails',
      'masksTableBody', 'slipsAndBoxesList', 'hiddenLayersList', 'signaturesList', 'softwareList', 'cveCardsList', 'threatsContainer', 'opsecLeaksList',
      'dualMetaContainer', 'allXmpPacketsList', 'rawXmpPre', 'fontsContainer', 'binaryEofContainer',
      'exportJsonBtn', 'exportBriefBtn', 'actionAUnmaskBtn', 'actionBSanitizeBtn', 'sanitizeCertBox',
      'copyCliBtn'
    ];
    ids.forEach(id => { els[id] = $(id); });

    applyI18nStatic();
    initEvents();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrap);
  } else {
    bootstrap();
  }
})(window);
