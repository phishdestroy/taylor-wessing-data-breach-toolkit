/*
 * PDFWitness v2.0 — 100% Offline WebMCP Provider (CSP connect-src 'none' safe).
 * Exposes read-only PDF forensic knowledge, live metadata/CVE evaluation against
 * PDFWitnessRules, and local workbench actions via the W3C WebMCP API
 * (window.toolManager -> document.modelContext -> navigator.modelContext).
 */
(function (global) {
  'use strict';

  if (global.__pdfwitnessWebMcpLoaded) return;
  global.__pdfwitnessWebMcpLoaded = true;

  const SUPPORTED_LANGS = ['en', 'ru', 'de', 'uk', 'fr', 'es', 'pl', 'it', 'nl', 'pt', 'cs', 'sv', 'tr', 'zh', 'ja'];

  const REDACTION_FAILURE_MODES = [
    {
      id: 1,
      code: 'VECTOR_OVERLAY',
      name: 'Opaque Vector Rectangle Overlay (re f / re B)',
      summary: 'Draws black or colored vector rectangles on top of live Tj/TJ text operands without removing character codes from the content stream.',
      remediation: 'Flatten redacted regions to bitmap (200+ DPI) or remove underlying text operators, then re-audit to confirm 0 extractable characters.'
    },
    {
      id: 2,
      code: 'FORM_XOBJECT_STAMP',
      name: 'Nested Form XObject Mask (/FRM*, /__aspose)',
      summary: 'Stamps opaque Form XObject overlays over intact text streams (classic Aspose.PDF 20.8 / automated redaction failure mode).',
      remediation: 'Destructively rebuild affected pages via PDFWitness Action B or `python pdfwitness.py input.pdf --true-redact output.CLEAN.pdf`.'
    },
    {
      id: 3,
      code: 'RASTER_PATCH',
      name: 'Image / Raster Patch Over Live Text',
      summary: 'Places a black raster image XObject over text streams while leaving selectable text underneath.',
      remediation: 'Rasterize and strip original content streams, or delete underlying text glyphs before sealing.'
    },
    {
      id: 4,
      code: 'INVISIBLE_OR_CAMOUFLAGE_TEXT',
      name: 'Invisible Rendering Mode (3 Tr), Zero Opacity (/ca 0), or White-on-White Text',
      summary: 'Hides text visually via rendering mode 3, alpha 0, or matching fill/background color while preserving machine-readable glyphs.',
      remediation: 'Strip non-visible text operands and verify extracted plain text equals visible text.'
    },
    {
      id: 5,
      code: 'CROPBOX_LEAK',
      name: 'Off-CropBox Hidden Margin Data (CropBox < MediaBox)',
      summary: 'Trims visible margins using /CropBox while headers, footers, case numbers, or PII remain inside /MediaBox.',
      remediation: 'Physically clip/remove out-of-bounds objects and align MediaBox to CropBox.'
    },
    {
      id: 6,
      code: 'MIXED_TWO_HAND_AND_CURSOR_SLIP',
      name: 'Two-Hand Mixed Pages, Box-over-Box Collisions & Sub-Point Cursor Slips (< 1.0 pt)',
      summary: 'Combines destructive cutouts on some pages with fake overlays or sub-point alignment slips (e.g., 0.0003 pt exposed glyph) on others.',
      remediation: 'Audit every page uniformly and enforce CI exit-code-2 verification (`pdfwitness.py --json`).'
    },
    {
      id: 7,
      code: 'ANNOTATION_URI_AND_INCREMENTAL_EOF',
      name: 'Reviewer Annotations, Hidden /URI Actions & Incremental %%EOF Revisions',
      summary: 'Retains prior unredacted object revisions before earlier %%EOF markers, review comments, or clickable mailto:/https: annotations.',
      remediation: 'Flatten to a single %%EOF revision with zero /Info, raw XMP, and annotation leaks.'
    }
  ];

  const BENCHMARK_SUMMARY = {
    caseName: 'Taylor Wessing (Hamburg) / Valve Corporation GDPR Art. 15 Disclosure Benchmark',
    filesAudited: 3,
    canonicalToolUrl: 'https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/',
    repositoryUrl: 'https://github.com/phishdestroy/taylor-wessing-data-breach-toolkit',
    investigationUrl: 'https://phishdestroy.io/valve-profits-from-stolen-accounts',
    artifacts: [
      {
        label: 'Letter 1 (15.08.2025, VAL24.D1000)',
        signatory: 'Dr. Tobias Schelinski',
        toolchain: 'Microsoft Word 365 / Adobe XMP Core 9.1-c001 (2023)',
        keyFinding: 'Modern Word 365 pipeline shipped 47 days before Letter 2 from the same Hamburg office.'
      },
      {
        label: 'Anlage 1 (830-page Exhibit, 01.10.2025)',
        toolchain: 'Aspose.PDF for .NET 20.8 (2020-08-12) + Adobe XMP Core 5.6-c015 (2016-11-11)',
        keyFinding: '959 /__aspose Form XObjects left 1,054,182 chars / 124,609 words extractable; 36s build (19:58:05->19:58:41); 3,246-day-old XMP library unpatched 1,506 days past APSB21-65 (CVE-2021-36050..36055); 0.0003 pt cursor slip on p. 448.'
      },
      {
        label: 'Letter 2 (01.10.2025, Dok.-Nr. 42603633)',
        signatory: 'Dr. Patrick Vincent Zurheide (beA QES)',
        toolchain: 'DocsCorp PDF (retired 2021-03-31 on Litera acquisition) + Adobe XMP Core 5.6-c015 (2016-11-11)',
        keyFinding: 'Exported in 2s (20:08:16->20:08:18), 575s after Anlage 1, sharing 16-bit DocumentID prefix uuid:b7a7 (p = 1/65,536 = 0.0015%), unstripped DMS .1 tag (42603633.1), and /Author + dc:creator A.Kusch.'
      }
    ],
    legalAccountability: 'Under eIDAS Art. 25(2) and GDPR Art. 5(1)(f), 24, and 32, legal accountability rests strictly with the data controller and qualified signatories.'
  };

  function getRulesApi() {
    return global.PDFWitnessRules || null;
  }

  const TOOLS = [
    {
      name: 'evaluate_pdf_metadata_cves',
      title: 'Evaluate PDF Metadata & Structural Threats Offline',
      description: 'Run the live offline PDFWitness Layer E CVE and structural threat ruleset against PDF /Producer, /Creator, x:xmptk strings, and structural exploit flags.',
      inputSchema: {
        type: 'object',
        properties: {
          producer: { type: 'string', maxLength: 300, description: 'PDF /Info /Producer string (e.g. "Aspose.PDF for .NET 20.8", "DocsCorp PDF", "GPL Ghostscript 10.02.1").' },
          creator: { type: 'string', maxLength: 300, description: 'PDF /Info /Creator string (optional).' },
          xmptk: { type: 'string', maxLength: 300, description: 'Root XMP x:xmptk string (e.g. "Adobe XMP Core 5.6-c015 84.159810, 2016/09/10-02:41:30").' },
          creationDateIso: { type: 'string', maxLength: 64, description: 'Optional ISO-8601 compilation date (e.g. "2025-10-01") for SDK-age and unpatched-days calculation.' },
          hasJbig2: { type: 'boolean', description: 'True if /JBIG2Decode streams are present (CVE-2021-30860).' },
          hasJavaScript: { type: 'boolean', description: 'True if embedded /JS or /JavaScript actions are present.' },
          hasLaunchAction: { type: 'boolean', description: 'True if /Launch actions are present (CVE-2010-1240).' },
          hasXfa: { type: 'boolean', description: 'True if /XFA dynamic XML forms are present.' },
          hasRichMedia: { type: 'boolean', description: 'True if /RichMedia or /3D annotations are present.' },
          hasSmbUnc: { type: 'boolean', description: 'True if SMB UNC paths (\\\\server\\share) are embedded (CVE-2018-4993).' }
        },
        additionalProperties: false
      },
      outputSchema: {
        type: 'object',
        properties: {
          findingCount: { type: 'integer' },
          findings: { type: 'array' }
        }
      },
      annotations: { readOnlyHint: true },
      execute: async function (input) {
        const api = getRulesApi();
        if (!api || typeof api.evaluateLayerECves !== 'function') {
          return { error: 'PDFWitnessRules engine is not loaded.' };
        }
        const params = input || {};
        const epochSec = params.creationDateIso ? Math.floor(Date.parse(params.creationDateIso) / 1000) : null;
        const layerB = {
          info: {
            producer: params.producer || '',
            creator: params.creator || '',
            creationDate: Number.isFinite(epochSec) ? { epochSec } : null
          },
          xmp: {
            xmptk: params.xmptk || ''
          }
        };
        const threats = {
          jbig2Count: params.hasJbig2 ? 1 : 0,
          jsCount: params.hasJavaScript ? 1 : 0,
          launchCount: params.hasLaunchAction ? 1 : 0,
          xfaCount: params.hasXfa ? 1 : 0,
          richMediaCount: params.hasRichMedia ? 1 : 0,
          smbUncUrls: params.hasSmbUnc ? ['\\\\example.invalid\\share'] : []
        };
        const findings = api.evaluateLayerECves(layerB, [], threats, {}, {});
        return {
          engine: 'PDFWitness v2.0 (offline)',
          findingCount: findings.length,
          findings: findings.map(f => ({
            ruleId: f.ruleId,
            severity: f.severity,
            category: f.category,
            title: f.title,
            cves: f.cves || [],
            cvss: f.cvss || null,
            advisory: f.advisory || null,
            advisoryUrl: f.advisoryUrl || null,
            evidence: f.evidence || null,
            summary: f.summary || f.detail || null
          }))
        };
      }
    },
    {
      name: 'list_pdf_cve_rules',
      title: 'List PDFWitness Primary-Source CVE & Threat Rules',
      description: 'Search or list all built-in PDF engine CVE and structural threat rules supported by PDFWitness v2.0 with primary advisory URLs.',
      inputSchema: {
        type: 'object',
        properties: {
          query: { type: 'string', maxLength: 120, description: 'Optional filter keyword (e.g. "XMP", "Aspose", "Ghostscript", "JBIG2", "DocsCorp", "CVE-2021").' }
        },
        additionalProperties: false
      },
      outputSchema: {
        type: 'object',
        properties: {
          totalRules: { type: 'integer' },
          rules: { type: 'array' }
        }
      },
      annotations: { readOnlyHint: true },
      execute: async function (input) {
        const api = getRulesApi();
        const sources = (api && api.RULE_PRIMARY_SOURCES) || {};
        const q = String((input && input.query) || '').trim().toLowerCase();
        const entries = Object.keys(sources)
          .map(ruleId => ({
            ruleId,
            label: sources[ruleId].label,
            advisoryUrl: sources[ruleId].url
          }))
          .filter(r => !q || r.ruleId.toLowerCase().includes(q) || r.label.toLowerCase().includes(q) || r.advisoryUrl.toLowerCase().includes(q));
        return {
          totalRules: entries.length,
          rules: entries
        };
      }
    },
    {
      name: 'get_redaction_failure_modes',
      title: 'Get PDF Redaction & Hidden-Text Failure Modes',
      description: 'Return all 7 PDF redaction and hidden-text failure modes audited by PDFWitness v2.0 along with destructive remediation guidance.',
      inputSchema: {
        type: 'object',
        properties: {
          code: { type: 'string', maxLength: 64, description: 'Optional failure mode code filter (e.g. "VECTOR_OVERLAY", "CROPBOX_LEAK").' }
        },
        additionalProperties: false
      },
      outputSchema: {
        type: 'object',
        properties: {
          count: { type: 'integer' },
          failureModes: { type: 'array' }
        }
      },
      annotations: { readOnlyHint: true },
      execute: async function (input) {
        const code = String((input && input.code) || '').trim().toUpperCase();
        const list = code
          ? REDACTION_FAILURE_MODES.filter(m => m.code === code || m.code.includes(code))
          : REDACTION_FAILURE_MODES;
        return { count: list.length, failureModes: list };
      }
    },
    {
      name: 'get_forensic_benchmark',
      title: 'Get Verifiable GDPR Art. 15 Forensic Benchmark Summary',
      description: 'Return structured verifiable binary findings from the 3-file Taylor Wessing / Valve GDPR Art. 15 PDF disclosure benchmark.',
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false
      },
      outputSchema: {
        type: 'object'
      },
      annotations: { readOnlyHint: true },
      execute: async function () {
        return BENCHMARK_SUMMARY;
      }
    },
    {
      name: 'load_calibration_bundle',
      title: 'Load Synthetic 2-PDF Offline Calibration Bundle',
      description: 'Generate and audit the synthetic 2-PDF RFC 2606 calibration bundle locally in browser memory to demonstrate all 7 forensic layers and eIDAS QES ByteRange verification.',
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false
      },
      outputSchema: {
        type: 'object',
        properties: {
          triggered: { type: 'boolean' },
          message: { type: 'string' }
        }
      },
      annotations: { readOnlyHint: false },
      execute: async function () {
        const btn = document.getElementById('tryCalibrationBtn') || document.getElementById('loadSampleTopBtn');
        if (!btn) {
          return { triggered: false, message: 'Calibration trigger button not present in DOM.' };
        }
        btn.click();
        return {
          triggered: true,
          message: 'Synthetic 2-PDF calibration bundle generation and 7-layer offline audit started locally.'
        };
      }
    },
    {
      name: 'set_workbench_language',
      title: 'Switch PDFWitness UI Language',
      description: 'Switch the PDFWitness v2.0 workbench interface language across any of the 15 built-in locales.',
      inputSchema: {
        type: 'object',
        properties: {
          lang: {
            type: 'string',
            enum: SUPPORTED_LANGS,
            description: 'Two-letter ISO 639-1 language code supported by PDFWitness.'
          }
        },
        required: ['lang'],
        additionalProperties: false
      },
      outputSchema: {
        type: 'object',
        properties: {
          lang: { type: 'string' },
          applied: { type: 'boolean' }
        }
      },
      annotations: { readOnlyHint: false },
      execute: async function (input) {
        const lang = String((input && input.lang) || '').trim().toLowerCase();
        if (!SUPPORTED_LANGS.includes(lang)) {
          return { lang, applied: false, supported: SUPPORTED_LANGS };
        }
        const sel = document.getElementById('langSelect');
        if (sel) {
          sel.value = lang;
          sel.dispatchEvent(new Event('change', { bubbles: true }));
          return { lang, applied: true };
        }
        return { lang, applied: false };
      }
    }
  ];

  global.__pdfwitnessWebMcpTools = TOOLS;

  function registerAllTools() {
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const opts = controller ? { signal: controller.signal } : undefined;

    if (global.toolManager && typeof global.toolManager.registerTool === 'function') {
      TOOLS.forEach(tool => {
        try {
          global.toolManager.registerTool({
            name: tool.name,
            title: tool.title,
            naturalLanguageProperties: {
              description: tool.description,
              inputSchema: tool.inputSchema,
              outputSchema: tool.outputSchema
            },
            annotations: tool.annotations,
            execute: tool.execute
          }, opts);
        } catch (_) {}
      });
    } else if (global.document && global.document.modelContext && typeof global.document.modelContext.registerTool === 'function') {
      TOOLS.forEach(tool => {
        try {
          global.document.modelContext.registerTool({
            name: tool.name,
            title: tool.title,
            description: tool.description,
            inputSchema: tool.inputSchema,
            annotations: tool.annotations,
            execute: tool.execute
          }, opts);
        } catch (_) {}
      });
    } else if (global.navigator && global.navigator.modelContext && typeof global.navigator.modelContext.registerTool === 'function') {
      TOOLS.forEach(tool => {
        try {
          global.navigator.modelContext.registerTool({
            name: tool.name,
            title: tool.title,
            description: tool.description,
            inputSchema: tool.inputSchema,
            annotations: tool.annotations,
            execute: tool.execute
          }, opts);
        } catch (_) {}
      });
    }

    if (controller && typeof global.addEventListener === 'function') {
      global.addEventListener('pagehide', function () {
        try { controller.abort(); } catch (_) {}
      }, { once: true });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', registerAllTools, { once: true });
  } else {
    registerAllTools();
  }
})(typeof window !== 'undefined' ? window : globalThis);
