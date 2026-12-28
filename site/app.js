(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const GENESIS_HASH = "0".repeat(64);

  const MITRE_TACTICS = [
    "Reconnaissance",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Lateral Movement",
    "Collection",
    "Exfiltration",
    "Impact",
  ];

  const TACTIC_COLORS = {
    "Reconnaissance": "#64748b",
    "Initial Access": "#1d4ed8",
    "Execution": "#0284c7",
    "Persistence": "#0d9488",
    "Privilege Escalation": "#16a34a",
    "Defense Evasion": "#ca8a04",
    "Credential Access": "#ea580c",
    "Lateral Movement": "#dc2626",
    "Collection": "#9333ea",
    "Exfiltration": "#db2777",
    "Impact": "#7f1d1d",
  };

  const COBIT_LEVELS = [
    { nivel: 0, nome: "Incompleto", desc: "Sem processo definido; resposta improvisada e alto atraso.", atrasoHoras: 40 },
    { nivel: 1, nome: "Inicial / Ad-hoc", desc: "Ações reativas dependentes de esforços individuais.", atrasoHoras: 28 },
    { nivel: 2, nome: "Gerenciado", desc: "Controles básicos planejados localmente, mas sem padronização.", atrasoHoras: 18 },
    { nivel: 3, nome: "Definido", desc: "Playbooks padronizados na organização com papéis claros.", atrasoHoras: 10 },
    { nivel: 4, nome: "Quantitativamente Gerenciado", desc: "Métricas de MTTR/RTO monitoradas e testes periódicos.", atrasoHoras: 5 },
    { nivel: 5, nome: "Otimizado", desc: "Automação de contenção e melhoria contínua integrada ao DPO.", atrasoHoras: 2 },
  ];

  const VECTOR_LABELS = {
    ransomware: "Ransomware & Extorsão",
    vuln: "Vulnerabilidade / Zero-Day",
    vazamento: "Vazamento em Nuvem",
    phishing: "Phishing / Credenciais",
    supply: "Cadeia de Suprimentos",
    ddos: "DDoS",
  };

  const CRITICIDADE_LABELS = {
    critica: "Crítica",
    alta: "Alta",
    media: "Média",
    baixa: "Baixa",
    nao_classificada: "Não classificada",
  };

  const CRITICIDADE_ORDER = ["critica", "alta", "media", "baixa", "nao_classificada"];

  const CRITICIDADE_MAP_FILL = {
    critica: "#fca5a5",
    alta: "#fdba74",
    media: "#fde68a",
    baixa: "#bbf7d0",
    nao_classificada: "#cbd5e1",
  };

  const DEFAULT_ORIGEM_CURADORIA = "curadoria_pr";

  const VECTOR_CONTROLS = {
    ransomware: ["T1486", "T1490", "PR.DS", "DSS04"],
    vuln: ["T1190", "T1068", "ID.RA", "BAI06"],
    vazamento: ["T1530", "T1567", "PR.DS", "APO14"],
    phishing: ["T1566", "T1078", "PR.AA", "APO13"],
    supply: ["T1195", "T1199", "GV.SC", "APO10"],
    ddos: ["T1498", "PR.IR", "DE.CM", "DSS04"],
  };

  let lastFocusedTrigger = null;

  const WARROOM_STEPS = [
    {
      id: "n1",
      titulo: "1. Detecção & Triagem",
      codigos: ["DE.CM", "DE.AE", "DSS02"],
      acoes: "Confirmar alertas no SIEM/EDR, classificar severidade (P1/P2), coletar IoCs iniciais e registrar o horário exato de ciência do incidente.",
      checklist: [
        "SOC: validar alerta e abrir ticket P1 com linha do tempo.",
        "CSIRT: coletar hashes, IPs e contas envolvidas.",
        "DPO: registrar marco temporal de ciência (Res. 15/2024).",
      ],
    },
    {
      id: "n2",
      titulo: "2. Contenção Técnica",
      codigos: ["RS.MI", "PR.AA", "DSS05"],
      acoes: "Isolar ativos comprometidos na rede, revogar sessões/tokens, aplicar patch emergencial e preservar memória volátil e logs forenses.",
      checklist: [
        "Infra/Redes: colocar hosts afetados em VLAN de quarentena.",
        "IAM: revogar tokens ativos e redefinir credenciais privilegiadas.",
        "Perícia: preservar imagens e logs sem formatar servidores.",
      ],
    },
    {
      id: "n3",
      titulo: "3. Continuidade Operacional",
      codigos: ["RC.RP", "DSS04", "RTO", "RPO"],
      acoes: "Acionar o Plano de Continuidade de Negócios (PCN), validar backups imutáveis e restaurar serviços críticos em ambiente limpo.",
      checklist: [
        "Operações: validar integridade do backup offline antes da restauração.",
        "TI: monitorar aderência ao RTO e RPO acordados.",
        "Segurança: confirmar ausência de persistência antes de liberar acesso.",
      ],
    },
    {
      id: "n4",
      titulo: "4. Comitê de Crise",
      codigos: ["GV.RM", "EDM03", "Encarregado (DPO)"],
      acoes: "Reunir Diretoria, TI, Jurídico, Comunicação e DPO para consolidar impacto operacional, financeiro e regulatório.",
      checklist: [
        "Diretoria: aprovar decisões executivas e comunicação institucional.",
        "Jurídico: avaliar obrigações contratuais (Controlador/Operador).",
        "DPO: consolidar inventário de titulares e categorias de dados.",
      ],
    },
    {
      id: "dlgpd",
      titulo: "Decisão LGPD / ANPD",
      codigos: ["Art. 48 LGPD", "Risco Relevante", "MEA03"],
      acoes: "Avaliar formalmente com o DPO se houve violação de dados pessoais com risco ou dano relevante (Art. 5º da Res. CD/ANPD nº 15/2024).",
      checklist: [
        "DPO: verificar se há dados sensíveis, financeiros, credenciais ou larga escala.",
        "Segurança: comprovar se criptografia/anonimização impediu acesso legível.",
        "Comitê: definir formalmente o ramo 5A (Registro 5 anos) ou 5B (Comunicar ANPD).",
      ],
    },
    {
      id: "n5a",
      titulo: "5A. Registro Interno (5 anos)",
      codigos: ["Registro 5 anos", "Art. 46 LGPD", "MEA02"],
      acoes: "Sem risco relevante aos titulares: arquivar relatório técnico, parecer do DPO e evidências de contenção por no mínimo 5 anos (Art. 10 Res. 15/2024).",
      checklist: [
        "DPO: formalizar justificativa técnica e jurídica de não comunicação.",
        "Auditoria: armazenar ata e hashes de evidência por 5 anos.",
        "TI: executar plano de lições aprendidas e correção de causa raiz.",
      ],
    },
    {
      id: "n5b",
      titulo: "5B. Comunicar ANPD e Titulares",
      codigos: ["RS.CO", "Prazo 3 / 6 dias úteis", "Prazo 20 dias úteis"],
      acoes: "Com risco relevante: protocolar comunicação à ANPD e notificar titulares em até 3 dias úteis (6 dias úteis para EPP), com complementação em até 20 dias úteis.",
      checklist: [
        "DPO: protocolar comunicação inicial na ANPD dentro do prazo legal.",
        "Comunicação: orientar titulares em linguagem clara sobre medidas de proteção.",
        "Forense: preparar relatório complementar para entrega em até 20 dias úteis.",
      ],
    },
  ];

  const state = {
    casos: [],
    saudeFeeds: { feeds: [] },
    auditLog: { blocos: [] },
    cenarios: [],
    glossario: { termos: [], matriz_situacoes: [] },
    mapaPaises: { viewBox: "0 0 1000 500", paises: {} },
    mapaAtaques: { nao_identificado: 0, paises: [] },
    mitreRede: { metodologia: "", nodes: [], edges: [] },
    termMap: new Map(),
    filters: {
      search: "",
      region: "todos",
      vector: "todos",
      country: null,
      nist: null,
      mitre: null,
      cobit: null,
    },
    glossarySearch: "",
    glossaryFw: "Todos",
    loadStatus: {
      casos: { loading: true, error: null },
      saudeFeeds: { loading: true, error: null },
      auditLog: { loading: true, error: null },
      cenarios: { loading: true, error: null },
      glossario: { loading: true, error: null },
      mapaPaises: { loading: true, error: null },
      mapaAtaques: { loading: true, error: null },
      mitreRede: { loading: true, error: null },
    },
    auditState: {
      verified: false,
      intact: false,
      blocksCount: 0,
      message: "Verificando…",
    },
    mapa: {
      showTop10: false,
      colorMode: "volume",
      windowDays: "30",
      selectedCountry: null,
      vb: null,
      wasDragged: false,
    },
    mitreNet: {
      search: "",
      tactic: "todas",
      selectedId: null,
      metric: "complexidade",
    },
    warroom: {
      caseId: "livre",
      vector: "ransomware",
      cobitLevel: 3,
      lgpdImpact: "sim",
      anpdDias: 3,
      stepIndex: 0,
    },
    tabletop: {
      scenarioId: "",
      anpdDias: 3,
      placements: {},
      deckOrder: [],
      selectedCardId: null,
      evaluated: false,
    },
  };

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (v === null || v === undefined) return;
      if (k === "className") node.className = v;
      else if (k === "textContent") node.textContent = v;
      else if (k.startsWith("data-")) node.setAttribute(k, String(v));
      else node.setAttribute(k, String(v));
    });
    const list = Array.isArray(children) ? children : [children];
    list.forEach((child) => {
      if (child === null || child === undefined) return;
      if (typeof child === "string") node.appendChild(document.createTextNode(child));
      else node.appendChild(child);
    });
    return node;
  }

  function svgEl(tag, attrs = {}, children = []) {
    const node = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (v !== null && v !== undefined) node.setAttribute(k, String(v));
    });
    const list = Array.isArray(children) ? children : [children];
    list.forEach((child) => {
      if (child === null || child === undefined) return;
      if (typeof child === "string") node.appendChild(document.createTextNode(child));
      else node.appendChild(child);
    });
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function renderSkeletons(host, count = 3, cls = "skeleton-line") {
    clearNode(host);
    for (let i = 0; i < count; i += 1) {
      host.appendChild(el("div", { className: cls }));
    }
  }

  function createInlineErrorBox(message, onRetry) {
    const retryBtn = el("button", {
      type: "button",
      className: "btn btn-secondary btn-sm",
      textContent: "Tentar novamente",
    });
    retryBtn.addEventListener("click", onRetry);
    return el("div", { className: "inline-error-box", role: "alert" }, [
      el("span", { textContent: message }),
      retryBtn,
    ]);
  }

  function normalizeCriticidade(raw) {
    if (!raw || typeof raw !== "string") return "nao_classificada";
    const s = raw.trim().toLowerCase()
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "");
    if (s === "critica" || s === "critical") return "critica";
    if (s === "alta" || s === "high") return "alta";
    if (s === "media" || s === "medium") return "media";
    if (s === "baixa" || s === "low") return "baixa";
    return "nao_classificada";
  }

  function formatDateBR(isoDateStr) {
    if (!isoDateStr || typeof isoDateStr !== "string") return "N/A";
    const m = isoDateStr.slice(0, 10).match(/^(\d{4})-(\d{2})-(\d{2})$/);
    if (!m) return isoDateStr;
    return `${m[3]}/${m[2]}/${m[1]}`;
  }

  function formatDateTimeShort(isoStr) {
    if (!isoStr || typeof isoStr !== "string") return null;
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return null;
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function renderFreshnessAndFooter() {
    const pill = document.getElementById("header-freshness");
    const footerUpdated = document.getElementById("footer-last-updated");
    const footerMapSrc = document.getElementById("footer-map-source");

    if (footerMapSrc) {
      if (state.loadStatus.mapaPaises.loading) {
        footerMapSrc.textContent = "Cartografia: carregando…";
      } else if (state.mapaPaises && state.mapaPaises.fonte) {
        footerMapSrc.textContent = `Cartografia: ${state.mapaPaises.fonte}`;
      } else {
        footerMapSrc.textContent = "Cartografia: Simplemaps.com (MIT)";
      }
    }

    const rawTs =
      (state.saudeFeeds && state.saudeFeeds.ultima_execucao) ||
      (state.mapaAtaques && state.mapaAtaques.atualizado_em) ||
      (state.auditLog && state.auditLog.atualizado_em) ||
      null;

    if (!rawTs) {
      if (state.loadStatus.saudeFeeds.loading && state.loadStatus.mapaAtaques.loading) {
        pill.className = "freshness-pill";
        pill.textContent = "Última coleta: verificando…";
        if (footerUpdated) footerUpdated.textContent = "Atualizado em: verificando…";
      } else {
        pill.className = "freshness-pill stale";
        pill.textContent = "Última coleta: indisponível";
        if (footerUpdated) footerUpdated.textContent = "Atualizado em: N/A";
      }
      return;
    }

    const dt = new Date(rawTs);
    const formatted = formatDateTimeShort(rawTs) || rawTs;
    if (footerUpdated) {
      footerUpdated.textContent = `Atualizado em: ${formatted}`;
    }

    if (Number.isNaN(dt.getTime())) {
      pill.className = "freshness-pill";
      pill.textContent = `Última coleta: ${rawTs}`;
      return;
    }

    const ageHours = (Date.now() - dt.getTime()) / 3600000;
    if (ageHours > 48) {
      pill.className = "freshness-pill stale";
      pill.textContent = `Última coleta: ${formatted} (> 48h)`;
      pill.setAttribute("title", "Alerta: a coleta automática está há mais de 48 horas sem registrar nova execução.");
    } else {
      pill.className = "freshness-pill fresh";
      pill.textContent = `Última coleta: ${formatted}`;
      pill.setAttribute("title", "Coleta automática atualizada nas últimas 48 horas.");
    }
  }

  function validateHttpsUrl(raw) {
    if (!raw || typeof raw !== "string") return null;
    try {
      const u = new URL(raw);
      return u.protocol === "https:" ? u.href : null;
    } catch {
      return null;
    }
  }

  function showToast(message) {
    const host = document.getElementById("toast-container");
    const item = el("div", { className: "toast", textContent: message });
    host.appendChild(item);
    window.setTimeout(() => {
      if (item.parentNode) item.parentNode.removeChild(item);
    }, 3200);
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const active = btn.getAttribute("data-tab") === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.setAttribute("tabindex", active ? "0" : "-1");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${tabName}`);
    });
  }

  function findTerm(key) {
    if (!key) return null;
    if (state.termMap.has(key)) return state.termMap.get(key);
    const low = key.toLowerCase();
    return state.glossario.termos.find(
      (t) => t.id.toLowerCase() === low || t.sigla.toLowerCase() === low
    ) || null;
  }

  function openCustomPopover(titulo, paragrafos) {
    lastFocusedTrigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const title = document.getElementById("popover-title");
    const body = document.getElementById("popover-body");
    title.textContent = titulo;
    clearNode(body);
    paragrafos.forEach((p) => {
      if (typeof p === "string") body.appendChild(el("p", { textContent: p }));
      else body.appendChild(p);
    });
    document.getElementById("popover-backdrop").classList.remove("hidden");
    document.getElementById("term-popover").classList.remove("hidden");
    document.getElementById("popover-close").focus();
  }

  function openPopover(termKey) {
    const term = findTerm(termKey);
    if (!term) return;
    openCustomPopover(`${term.sigla} — ${term.nome_pt}`, [
      el("p", { className: "muted-text", textContent: `${term.framework} • ${term.nome_en}` }),
      el("p", { textContent: term.explicacao_didatica }),
      el("p", { className: "glossary-meta" }, [el("strong", { textContent: "Onde aparece: " }), term.onde_aparece]),
      el("p", { className: "glossary-meta" }, [el("strong", { textContent: "Exemplo prático: " }), term.exemplo_pratico]),
    ]);
  }

  function openMapModal() {
    lastFocusedTrigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const host = document.getElementById("map-modal-host");
    clearNode(host);
    const windowStats = computeMapWindowStats();
    host.appendChild(buildWorldMapSvg(true, windowStats));
    updateModalSelectionSummary(windowStats);
    document.getElementById("popover-backdrop").classList.remove("hidden");
    document.getElementById("map-modal").classList.remove("hidden");
    document.getElementById("map-modal-close").focus();
  }

  function updateModalSelectionSummary(windowStats) {
    const box = document.getElementById("map-modal-selection");
    if (!box) return;
    const iso = state.mapa.selectedCountry;
    if (!iso) {
      box.textContent = `Janela: ${windowStats.periodLabel} • Clique em um país para ver os detalhes no Bloco A.`;
      return;
    }
    const paisesMap = getMapaPaisesMap();
    const meta = paisesMap.get(iso);
    const nome = meta ? meta.nome : iso;
    const st = windowStats.byCountry.get(iso);
    const total = st ? st.total : 0;
    box.textContent = `Selecionado: ${nome} (${iso}) — ${total} incidente(s) em ${windowStats.periodLabel}. Feche a visão ampliada para ver o card completo no Bloco A.`;
  }

  function isAnyOverlayOpen() {
    return (
      !document.getElementById("term-popover").classList.contains("hidden") ||
      !document.getElementById("map-modal").classList.contains("hidden")
    );
  }

  function closeOverlays() {
    const wasOpen = isAnyOverlayOpen();
    document.getElementById("popover-backdrop").classList.add("hidden");
    document.getElementById("term-popover").classList.add("hidden");
    document.getElementById("map-modal").classList.add("hidden");
    if (wasOpen && lastFocusedTrigger && typeof lastFocusedTrigger.focus === "function") {
      lastFocusedTrigger.focus();
      lastFocusedTrigger = null;
    }
  }

  function getFilteredCases() {
    const f = state.filters;
    const q = f.search.trim().toLowerCase();
    return state.casos.filter((c) => {
      if (f.region !== "todos" && c.regiao !== f.region) return false;
      if (f.vector !== "todos" && c.vetor !== f.vector) return false;
      if (f.country && c.pais_iso !== f.country) return false;
      if (f.nist && !(c.nist || []).some((n) => n.startsWith(f.nist))) return false;
      if (f.mitre && !(c.mitre_taticas || []).includes(f.mitre)) return false;
      if (f.cobit && !(c.cobit || []).some((cb) => cb.startsWith(f.cobit))) return false;
      if (q) {
        const hay = `${c.titulo} ${c.resumo} ${c.fonte} ${(c.cves || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderKpis(cases) {
    const host = document.getElementById("kpi-grid");
    clearNode(host);

    if (state.loadStatus.casos.loading) {
      renderSkeletons(host, 4, "skeleton-box");
      return;
    }

    const total = cases.length;
    const totalBase = state.casos.length;
    const brasil = cases.filter((c) => c.regiao === "Brasil" || c.pais_iso === "BR").length;
    const lgpd = cases.filter((c) => c.lgpd_relevante).length;
    const lgpdPct = total > 0 ? Math.round((lgpd / total) * 100) : 0;

    let shaValue = "Verificando…";
    let shaSub = "Web Crypto API local";
    let shaCls = "kpi-value";
    if (state.loadStatus.auditLog.error) {
      shaValue = "Indisponível";
      shaSub = "Falha ao ler audit_log.json";
      shaCls = "kpi-value kpi-err";
    } else if (state.auditState.verified) {
      if (state.auditState.intact) {
        shaValue = "Íntegra";
        shaSub = `${state.auditState.blocksCount} bloco(s) selados`;
        shaCls = "kpi-value kpi-ok";
      } else {
        shaValue = "Divergente";
        shaSub = "Verificar Aba 5 (Auditoria)";
        shaCls = "kpi-value kpi-err";
      }
    }

    const items = [
      {
        label: "Incidentes Curados",
        value: String(total),
        sub: total !== totalBase ? `Filtrados de ${totalBase} na base` : "Base híbrida curada",
        valCls: "kpi-value",
      },
      {
        label: "Casos no Brasil",
        value: String(brasil),
        sub: "Escopo nacional / ISO-2 BR",
        valCls: "kpi-value",
      },
      {
        label: "% com potencial impacto LGPD",
        value: `${lgpdPct}%`,
        sub: `${lgpd} de ${total} incidente(s)`,
        valCls: "kpi-value",
      },
      {
        label: "Status da Cadeia SHA-256",
        value: shaValue,
        sub: shaSub,
        valCls: shaCls,
      },
    ];
    items.forEach((it) => {
      host.appendChild(
        el("div", { className: "kpi-card" }, [
          el("div", { className: "kpi-label", textContent: it.label }),
          el("div", { className: it.valCls, textContent: it.value }),
          el("div", { className: "kpi-sub", textContent: it.sub }),
        ])
      );
    });
  }

  function renderActiveFilters() {
    const host = document.getElementById("active-filters");
    clearNode(host);
    const chips = [];
    if (state.filters.country) chips.push({ key: "country", label: `País: ${state.filters.country}` });
    if (state.filters.nist) chips.push({ key: "nist", label: `NIST: ${state.filters.nist}` });
    if (state.filters.mitre) chips.push({ key: "mitre", label: `MITRE: ${state.filters.mitre}` });
    if (state.filters.cobit) chips.push({ key: "cobit", label: `COBIT: ${state.filters.cobit}` });
    if (state.filters.region !== "todos") chips.push({ key: "region", label: `Região: ${state.filters.region}` });
    if (state.filters.vector !== "todos") chips.push({ key: "vector", label: `Vetor: ${VECTOR_LABELS[state.filters.vector] || state.filters.vector}` });

    host.classList.toggle("hidden", chips.length === 0);
    chips.forEach((ch) => {
      const btn = el("button", { type: "button", className: "filter-chip", textContent: `${ch.label} ×`, "aria-label": `Remover filtro ${ch.label}` });
      btn.addEventListener("click", () => {
        if (ch.key === "region") {
          state.filters.region = "todos";
          document.getElementById("case-region").value = "todos";
        } else if (ch.key === "vector") {
          state.filters.vector = "todos";
          document.getElementById("case-vector").value = "todos";
        } else {
          state.filters[ch.key] = null;
        }
        renderPainel();
      });
      host.appendChild(btn);
    });
  }

  function renderBarChart(hostId, items, activeKey, onSelect) {
    const host = document.getElementById(hostId);
    clearNode(host);
    const maxVal = Math.max(1, ...items.map((i) => i.count));
    const rowH = 28;
    const height = items.length * rowH + 10;
    const svg = svgEl("svg", { viewBox: `0 0 340 ${height}`, role: "img", "aria-label": hostId });

    items.forEach((item, idx) => {
      const y = idx * rowH + 4;
      const barW = Math.max(6, Math.round((item.count / maxVal) * 210));
      const isSelected = activeKey === item.key;
      const g = svgEl("g", { class: "svg-clickable", tabindex: "0", role: "button", "aria-label": `Filtrar por ${item.label}: ${item.count}` });
      g.appendChild(svgEl("title", {}, `${item.label}: ${item.count} incidente(s)`));
      g.appendChild(svgEl("text", { x: 4, y: y + 16, "font-size": "12", "font-weight": "700", fill: "#0f172a" }, item.label));
      g.appendChild(svgEl("rect", {
        x: 78,
        y: y + 2,
        width: barW,
        height: 18,
        rx: 4,
        fill: isSelected ? "#1e40af" : "#3b82f6",
      }));
      g.appendChild(svgEl("text", { x: 84 + barW, y: y + 16, "font-size": "12", "font-weight": "600", fill: "#334155" }, String(item.count)));
      const toggle = () => onSelect(isSelected ? null : item.key);
      g.addEventListener("click", toggle);
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggle();
        }
      });
      svg.appendChild(g);
    });
    host.appendChild(svg);
  }

  function renderMitreHeatmap(cases) {
    const host = document.getElementById("chart-mitre");
    clearNode(host);
    const counts = new Map(MITRE_TACTICS.map((t) => [t, 0]));
    cases.forEach((c) => {
      (c.mitre_taticas || []).forEach((t) => {
        if (counts.has(t)) counts.set(t, counts.get(t) + 1);
      });
    });
    const maxVal = Math.max(1, ...counts.values());
    const cols = 3;
    const cellW = 114;
    const cellH = 52;
    const rows = Math.ceil(MITRE_TACTICS.length / cols);
    const svg = svgEl("svg", { viewBox: `0 0 ${cols * cellW + 8} ${rows * cellH + 8}`, role: "img", "aria-label": "Heatmap MITRE ATT&CK" });

    MITRE_TACTICS.forEach((tactic, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      const x = col * cellW + 4;
      const y = row * cellH + 4;
      const count = counts.get(tactic) || 0;
      const isSelected = state.filters.mitre === tactic;
      const intensity = count / maxVal;
      const fill = isSelected ? "#1d4ed8" : count === 0 ? "#f1f5f9" : intensity > 0.6 ? "#93c5fd" : "#dbeafe";
      const textFill = isSelected ? "#ffffff" : "#0f172a";

      const g = svgEl("g", { class: "svg-clickable", tabindex: "0", role: "button", "aria-label": `Tática ${tactic}: ${count}` });
      g.appendChild(svgEl("title", {}, `${tactic}: ${count} ocorrência(s)`));
      g.appendChild(svgEl("rect", { x, y, width: cellW - 6, height: cellH - 6, rx: 6, fill, stroke: isSelected ? "#1e3a8a" : "#cbd5e1" }));

      const words = tactic.split(" ");
      const textNode = svgEl("text", { x: x + 7, y: y + 15, "font-size": "9.5", "font-weight": "700", fill: textFill });
      if (words.length >= 2) {
        textNode.appendChild(svgEl("tspan", { x: x + 7, dy: "0" }, words[0]));
        textNode.appendChild(svgEl("tspan", { x: x + 7, dy: "11" }, words.slice(1).join(" ")));
      } else {
        textNode.appendChild(svgEl("tspan", { x: x + 7, dy: "4" }, tactic));
      }
      g.appendChild(textNode);
      g.appendChild(svgEl("text", { x: x + 7, y: y + 40, "font-size": "9.5", fill: textFill }, `${count} caso(s)`));

      const toggle = () => {
        state.filters.mitre = isSelected ? null : tactic;
        renderPainel();
      };
      g.addEventListener("click", toggle);
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggle();
        }
      });
      svg.appendChild(g);
    });
    host.appendChild(svg);
  }

  function renderCasesTable(cases) {
    const tbody = document.getElementById("cases-tbody");
    clearNode(tbody);
    if (state.loadStatus.casos.loading) {
      const td = el("td", { colspan: "5" });
      renderSkeletons(td, 3, "skeleton-line");
      tbody.appendChild(el("tr", {}, [td]));
      return;
    }
    if (state.loadStatus.casos.error) {
      const td = el("td", { colspan: "5" }, [
        createInlineErrorBox(`Não foi possível carregar os incidentes curados (${state.loadStatus.casos.error}).`, () => retryDataset("casos")),
      ]);
      tbody.appendChild(el("tr", {}, [td]));
      return;
    }
    if (!cases.length) {
      tbody.appendChild(el("tr", {}, [el("td", { colspan: "5", className: "muted-text", textContent: "Nenhum incidente encontrado com os filtros atuais." })]));
      return;
    }

    cases.forEach((c) => {
      const badges = [];
      const isAuto = c.origem_curadoria === "auto_estruturado";
      badges.push(el("span", {
        className: `badge ${isAuto ? "badge-blue" : "badge-gray"}`,
        textContent: isAuto ? "Auto" : "PR",
      }));
      if (c.fonte === "CISA KEV") badges.push(el("span", { className: "badge badge-red", textContent: "CISA KEV" }));
      if (c.fonte === "Ransomware.live") badges.push(el("span", { className: "badge badge-amber", textContent: "Ransomware.live" }));
      if (c.regiao === "Brasil") badges.push(el("span", { className: "badge badge-green", textContent: "Brasil" }));
      if (c.pais_iso) badges.push(el("span", { className: "badge badge-gray", textContent: `ISO: ${c.pais_iso}` }));
      (c.cves || []).forEach((cve) => badges.push(el("span", { className: "badge badge-blue", textContent: cve })));

      const titleNode = el("div", { className: "case-title" });
      const safeUrl = validateHttpsUrl(c.url);
      if (safeUrl) {
        titleNode.appendChild(el("a", { href: safeUrl, target: "_blank", rel: "noopener noreferrer", textContent: c.titulo }));
      } else {
        titleNode.appendChild(el("strong", { textContent: c.titulo }));
      }

      const controlsNode = el("div");
      (c.mitre || []).forEach((m) => controlsNode.appendChild(el("span", { className: "badge badge-gray", textContent: m })));
      (c.nist || []).slice(0, 3).forEach((n) => controlsNode.appendChild(el("span", { className: "badge badge-blue", textContent: n })));
      (c.cobit || []).slice(0, 2).forEach((cb) => controlsNode.appendChild(el("span", { className: "badge badge-green", textContent: cb })));

      const simBtn = el("button", { type: "button", className: "btn btn-primary btn-sm", textContent: "Simular na Sala de Guerra" });
      simBtn.addEventListener("click", () => {
        state.warroom.caseId = c.id;
        state.warroom.vector = c.vetor;
        state.warroom.lgpdImpact = c.lgpd_relevante ? "sim" : "nao";
        state.warroom.stepIndex = 0;
        syncWarroomControls();
        renderWarroom();
        switchTab("warroom");
        showToast("Caso carregado na Sala de Guerra.");
      });

      const critLabel = CRITICIDADE_LABELS[c.criticidade] || c.severidade || "Não classificada";
      tbody.appendChild(
        el("tr", {}, [
          el("td", { textContent: c.data }),
          el("td", {}, [titleNode, el("div", { className: "muted-text", textContent: c.resumo }), el("div", {}, badges)]),
          el("td", {}, [
            el("div", { textContent: c.regiao }),
            el("span", { className: "badge badge-blue", textContent: VECTOR_LABELS[c.vetor] || c.vetor }),
            el("div", { className: "muted-text", textContent: critLabel }),
          ]),
          el("td", {}, [controlsNode]),
          el("td", {}, [simBtn]),
        ])
      );
    });
  }

  function renderPainel() {
    const filtered = getFilteredCases();
    renderKpis(filtered);
    renderActiveFilters();

    const nistFuncs = ["GV", "ID", "PR", "DE", "RS", "RC"].map((fn) => ({
      key: fn,
      label: fn,
      count: filtered.filter((c) => (c.nist || []).some((n) => n.startsWith(fn))).length,
    }));
    renderBarChart("chart-nist", nistFuncs, state.filters.nist, (val) => {
      state.filters.nist = val;
      renderPainel();
    });

    renderMitreHeatmap(filtered);

    const cobitDoms = ["EDM", "APO", "BAI", "DSS", "MEA"].map((dom) => ({
      key: dom,
      label: dom,
      count: filtered.filter((c) => (c.cobit || []).some((cb) => cb.startsWith(dom))).length,
    }));
    renderBarChart("chart-cobit", cobitDoms, state.filters.cobit, (val) => {
      state.filters.cobit = val;
      renderPainel();
    });

    renderCasesTable(filtered);
  }

  /* ABA 2: MAPA & REDE MITRE */
  function extractCountryPaths(meta) {
    if (!meta) return [];
    if (Array.isArray(meta.paths)) {
      return meta.paths.filter((p) => typeof p === "string" && p.trim().length > 0);
    }
    if (typeof meta.d === "string" && meta.d.trim().length > 0) {
      return [meta.d];
    }
    return [];
  }

  function getMapaPaisesList() {
    const raw = state.mapaPaises && state.mapaPaises.paises;
    if (Array.isArray(raw)) {
      return raw
        .map((p) => (p && p.iso2 ? { iso2: p.iso2, nome: p.nome || p.iso2, paths: extractCountryPaths(p) } : null))
        .filter((p) => p && p.paths.length > 0);
    }
    if (raw && typeof raw === "object") {
      return Object.entries(raw)
        .map(([iso2, meta]) => ({ iso2, nome: (meta && meta.nome) || iso2, paths: extractCountryPaths(meta) }))
        .filter((p) => p.paths.length > 0);
    }
    return [];
  }

  function getMapaPaisesMap() {
    return new Map(getMapaPaisesList().map((p) => [p.iso2, p]));
  }

  function getBaseMapViewBox() {
    const raw = (state.mapaPaises && state.mapaPaises.viewBox) || "0 0 2000 857";
    const parts = raw.trim().split(/\s+/).map(Number);
    return {
      x: Number.isFinite(parts[0]) ? parts[0] : 0,
      y: Number.isFinite(parts[1]) ? parts[1] : 0,
      w: Number.isFinite(parts[2]) && parts[2] > 0 ? parts[2] : 2000,
      h: Number.isFinite(parts[3]) && parts[3] > 0 ? parts[3] : 857,
    };
  }

  function ensureMapViewBox() {
    const base = getBaseMapViewBox();
    if (!state.mapa.vb) {
      state.mapa.vb = { x: base.x, y: base.y, w: base.w, h: base.h };
    }
    return state.mapa.vb;
  }

  function clampMapViewBox(vb) {
    const base = getBaseMapViewBox();
    const minW = base.w / 7;
    const minH = base.h / 7;
    const w = Math.min(base.w, Math.max(minW, vb.w));
    const h = Math.min(base.h, Math.max(minH, vb.h));
    const maxX = base.x + base.w - w;
    const maxY = base.y + base.h - h;
    const x = Math.min(maxX, Math.max(base.x, vb.x));
    const y = Math.min(maxY, Math.max(base.y, vb.y));
    return { x, y, w, h };
  }

  function formatViewBoxStr(vb) {
    return `${vb.x.toFixed(1)} ${vb.y.toFixed(1)} ${vb.w.toFixed(1)} ${vb.h.toFixed(1)}`;
  }

  function applyZoomMap(factor) {
    const cur = ensureMapViewBox();
    const cx = cur.x + cur.w / 2;
    const cy = cur.y + cur.h / 2;
    const nextW = cur.w * factor;
    const nextH = cur.h * factor;
    state.mapa.vb = clampMapViewBox({
      x: cx - nextW / 2,
      y: cy - nextH / 2,
      w: nextW,
      h: nextH,
    });
    syncRenderedMapViewBoxes();
  }

  function resetMapZoom() {
    const base = getBaseMapViewBox();
    state.mapa.vb = { x: base.x, y: base.y, w: base.w, h: base.h };
    syncRenderedMapViewBoxes();
  }

  function syncRenderedMapViewBoxes() {
    const vbStr = formatViewBoxStr(ensureMapViewBox());
    ["world-map-host", "map-modal-host"].forEach((id) => {
      const host = document.getElementById(id);
      const svg = host ? host.querySelector("svg") : null;
      if (svg) svg.setAttribute("viewBox", vbStr);
    });
  }

  function computeMapWindowStats() {
    const unifiedMap = new Map();
    (state.casos || []).forEach((c) => {
      if (!c || !c.id) return;
      unifiedMap.set(c.id, {
        id: c.id,
        iso2: c.pais_iso || null,
        data: String(c.data || "").slice(0, 10),
        criticidade: normalizeCriticidade(c.criticidade || c.severidade),
        vetor: c.vetor || "outro",
        titulo: c.titulo || c.id,
      });
    });
    ((state.mapaAtaques && state.mapaAtaques.ataques) || []).forEach((a) => {
      if (!a || !a.id) return;
      if (!unifiedMap.has(a.id)) {
        unifiedMap.set(a.id, {
          id: a.id,
          iso2: a.iso2 || a.pais_iso || null,
          data: String(a.data || "").slice(0, 10),
          criticidade: normalizeCriticidade(a.criticidade),
          vetor: a.vetor || "outro",
          titulo: a.titulo || a.id,
        });
      }
    });

    const allIncidents = Array.from(unifiedMap.values());
    const rawRef = (state.mapaAtaques && state.mapaAtaques.atualizado_em)
      ? String(state.mapaAtaques.atualizado_em).slice(0, 10)
      : "";
    const dates = allIncidents.map((x) => x.data).filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d)).sort();
    const refDateStr = /^\d{4}-\d{2}-\d{2}$/.test(rawRef)
      ? rawRef
      : (dates[dates.length - 1] || new Date().toISOString().slice(0, 10));

    const refMs = Date.parse(`${refDateStr}T00:00:00Z`);
    const winKey = state.mapa.windowDays;
    let startDateStr = dates[0] || refDateStr;
    let windowTitle = "Todo o histórico";

    if (winKey === "30" || winKey === "90") {
      const days = Number(winKey);
      const startMs = refMs - days * 86400000;
      startDateStr = new Date(startMs).toISOString().slice(0, 10);
      windowTitle = `Últimos ${days} dias`;
    }

    const inWindow = allIncidents.filter((item) => {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(item.data)) return winKey === "all";
      if (winKey === "all") return item.data <= refDateStr;
      return item.data >= startDateStr && item.data <= refDateStr;
    });

    const byCountry = new Map();
    const ensureCountryEntry = (iso) => {
      if (!byCountry.has(iso)) {
        byCountry.set(iso, {
          pais_iso: iso,
          total: 0,
          criticidades: {
            critica: 0,
            alta: 0,
            media: 0,
            baixa: 0,
            nao_classificada: 0,
          },
          maiorCriticidade: null,
          vetores: {},
          itens: [],
        });
      }
      return byCountry.get(iso);
    };

    let unidentified = 0;
    inWindow.forEach((inc) => {
      if (!inc.iso2) {
        unidentified += 1;
        return;
      }
      const entry = ensureCountryEntry(inc.iso2);
      entry.total += 1;
      entry.criticidades[inc.criticidade] = (entry.criticidades[inc.criticidade] || 0) + 1;
      entry.vetores[inc.vetor] = (entry.vetores[inc.vetor] || 0) + 1;
      entry.itens.push(inc);
    });

    // Se casos.json e ataques[] estiverem vazios mas paises[] existir para 30 dias, usa fallback de paises[]
    if (inWindow.length === 0 && winKey === "30" && Array.isArray(state.mapaAtaques.paises)) {
      state.mapaAtaques.paises.forEach((p) => {
        if (!p || !p.pais_iso) return;
        const entry = ensureCountryEntry(p.pais_iso);
        entry.total = Number(p.total || 0);
        entry.criticidades.nao_classificada = entry.total;
        entry.vetores = Object.assign({}, p.vetores || {});
      });
    }

    if ((state.casos || []).length === 0 && winKey === "30" && typeof state.mapaAtaques.nao_identificado === "number") {
      unidentified = state.mapaAtaques.nao_identificado;
    }

    byCountry.forEach((entry) => {
      entry.maiorCriticidade = CRITICIDADE_ORDER.find((k) => entry.criticidades[k] > 0) || null;
    });

    const georefTotal = Array.from(byCountry.values()).reduce((acc, e) => acc + e.total, 0);
    const sampleSize = (state.casos || []).length > 0 ? inWindow.length : georefTotal + unidentified;

    const ranked = Array.from(byCountry.values())
      .filter((e) => e.total > 0)
      .sort((a, b) => b.total - a.total || a.pais_iso.localeCompare(b.pais_iso));

    return {
      periodLabel: `${formatDateBR(startDateStr)} a ${formatDateBR(refDateStr)} (${windowTitle})`,
      startDateStr,
      refDateStr,
      windowTitle,
      sampleSize,
      georefTotal,
      unidentified,
      byCountry,
      ranked,
    };
  }

  function showMapHoverTooltip(text, clientX, clientY) {
    const tip = document.getElementById("map-hover-tooltip");
    const wrap = tip ? tip.parentElement : null;
    if (!tip || !wrap) return;
    const rect = wrap.getBoundingClientRect();
    const relX = Math.min(Math.max(12, clientX - rect.left + 12), Math.max(12, rect.width - 190));
    const relY = Math.max(8, clientY - rect.top - 30);
    tip.textContent = text;
    tip.style.left = `${Math.round(relX)}px`;
    tip.style.top = `${Math.round(relY)}px`;
    tip.classList.remove("hidden");
  }

  function hideMapHoverTooltip() {
    const tip = document.getElementById("map-hover-tooltip");
    if (tip) tip.classList.add("hidden");
  }

  function attachMapPanHandlers(svg, hostEl) {
    let dragging = false;
    let pointerId = null;
    let startX = 0;
    let startY = 0;
    let startVb = null;

    svg.addEventListener("pointerdown", (e) => {
      if (e.pointerType === "mouse" && e.button !== 0) return;
      dragging = true;
      pointerId = e.pointerId;
      startX = e.clientX;
      startY = e.clientY;
      const cur = ensureMapViewBox();
      startVb = { x: cur.x, y: cur.y, w: cur.w, h: cur.h };
      state.mapa.wasDragged = false;
    });

    svg.addEventListener("pointermove", (e) => {
      if (!dragging || e.pointerId !== pointerId || !startVb) return;
      const dx = e.clientX - startX;
      const dy = e.clientY - startY;
      if (!state.mapa.wasDragged && Math.hypot(dx, dy) > 5) {
        state.mapa.wasDragged = true;
        if (hostEl) hostEl.classList.add("dragging");
      }
      if (!state.mapa.wasDragged) return;
      const rect = svg.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const moveX = (dx / rect.width) * startVb.w;
      const moveY = (dy / rect.height) * startVb.h;
      state.mapa.vb = clampMapViewBox({
        x: startVb.x - moveX,
        y: startVb.y - moveY,
        w: startVb.w,
        h: startVb.h,
      });
      syncRenderedMapViewBoxes();
      hideMapHoverTooltip();
    });

    const finishDrag = (e) => {
      if (!dragging || (pointerId !== null && e.pointerId !== pointerId)) return;
      dragging = false;
      pointerId = null;
      if (hostEl) hostEl.classList.remove("dragging");
      if (state.mapa.wasDragged) {
        window.setTimeout(() => { state.mapa.wasDragged = false; }, 60);
      }
    };

    svg.addEventListener("pointerup", finishDrag);
    svg.addEventListener("pointercancel", finishDrag);
    svg.addEventListener("pointerleave", (e) => {
      hideMapHoverTooltip();
      if (dragging) finishDrag(e);
    });
  }

  function handleCountrySelection(iso) {
    state.mapa.selectedCountry = iso;
    renderMapaOnly();
    if (!document.getElementById("map-modal").classList.contains("hidden")) {
      const modalHost = document.getElementById("map-modal-host");
      const windowStats = computeMapWindowStats();
      clearNode(modalHost);
      modalHost.appendChild(buildWorldMapSvg(true, windowStats));
      updateModalSelectionSummary(windowStats);
    }
  }

  function buildWorldMapSvg(inModal, windowStats) {
    const base = getBaseMapViewBox();
    const curVb = ensureMapViewBox();

    const svg = svgEl("svg", {
      viewBox: formatViewBoxStr(curVb),
      width: "100%",
      role: "img",
      "aria-label": "Mapa Mundi de Ataques por País",
    });

    // Fundo oceânico estilo atlas claro (#f0f7ff)
    svg.appendChild(svgEl("rect", {
      x: base.x,
      y: base.y,
      width: base.w,
      height: base.h,
      fill: "#f0f7ff",
      rx: 8,
    }));

    // Graticule sutil (#dbe7f5) + linha do Equador discreta
    const graticule = svgEl("g", { "pointer-events": "none", "aria-hidden": "true" });
    for (let i = 1; i < 12; i += 1) {
      const gx = base.x + (base.w / 12) * i;
      graticule.appendChild(svgEl("line", {
        x1: gx.toFixed(1),
        y1: base.y,
        x2: gx.toFixed(1),
        y2: base.y + base.h,
        stroke: "#dbe7f5",
        "stroke-width": "0.55",
        "vector-effect": "non-scaling-stroke",
      }));
    }
    [1 / 6, 2 / 6, 4 / 6, 5 / 6].forEach((ratio) => {
      const gy = base.y + base.h * ratio;
      graticule.appendChild(svgEl("line", {
        x1: base.x,
        y1: gy.toFixed(1),
        x2: base.x + base.w,
        y2: gy.toFixed(1),
        stroke: "#dbe7f5",
        "stroke-width": "0.55",
        "vector-effect": "non-scaling-stroke",
      }));
    });
    const eqY = base.y + base.h * 0.5;
    graticule.appendChild(svgEl("line", {
      x1: base.x,
      y1: eqY.toFixed(1),
      x2: base.x + base.w,
      y2: eqY.toFixed(1),
      stroke: "#bfd3ea",
      "stroke-width": "0.9",
      "stroke-dasharray": "4 3",
      "vector-effect": "non-scaling-stroke",
    }));
    svg.appendChild(graticule);

    const countriesGroup = svgEl("g");
    const selectedOverlayGroup = svgEl("g", { "pointer-events": "none", "aria-hidden": "true" });
    const colorMode = state.mapa.colorMode;

    getMapaPaisesList().forEach((meta) => {
      const iso = meta.iso2;
      const stats = windowStats.byCountry.get(iso);
      const total = stats ? stats.total : 0;

      let fill = "#e5e7eb";
      if (total > 0) {
        if (colorMode === "criticidade") {
          fill = CRITICIDADE_MAP_FILL[stats.maiorCriticidade] || "#cbd5e1";
        } else {
          fill = total >= 3 ? "#1d4ed8" : total === 2 ? "#7dd3fc" : "#bbf7d0";
        }
      }

      const isSelected = state.mapa.selectedCountry === iso;
      const tooltipText = `${meta.nome} (${iso}) — ${total} incidente(s)`;

      meta.paths.forEach((dStr, pIdx) => {
        const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
        path.setAttribute("d", dStr);
        path.setAttribute("fill", fill);
        path.setAttribute("stroke", isSelected ? "#1d4ed8" : "#ffffff");
        path.setAttribute("stroke-width", isSelected ? "1.6" : "0.45");
        path.setAttribute("vector-effect", "non-scaling-stroke");
        path.setAttribute("class", "svg-clickable");
        if (pIdx === 0) {
          path.setAttribute("tabindex", "0");
          path.setAttribute("role", "button");
          path.setAttribute("aria-label", tooltipText);
        }
        path.appendChild(svgEl("title", {}, tooltipText));

        path.addEventListener("mousemove", (e) => {
          if (!inModal && !state.mapa.wasDragged) {
            showMapHoverTooltip(tooltipText, e.clientX, e.clientY);
          }
        });
        path.addEventListener("mouseleave", () => {
          if (!inModal) hideMapHoverTooltip();
        });
        path.addEventListener("click", () => {
          if (state.mapa.wasDragged) return;
          handleCountrySelection(iso);
        });
        path.addEventListener("keydown", (e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            handleCountrySelection(iso);
          }
        });

        countriesGroup.appendChild(path);

        if (isSelected) {
          const highlightPath = document.createElementNS("http://www.w3.org/2000/svg", "path");
          highlightPath.setAttribute("d", dStr);
          highlightPath.setAttribute("fill", "none");
          highlightPath.setAttribute("stroke", "#1d4ed8");
          highlightPath.setAttribute("stroke-width", "1.9");
          highlightPath.setAttribute("vector-effect", "non-scaling-stroke");
          selectedOverlayGroup.appendChild(highlightPath);
        }
      });
    });

    svg.appendChild(countriesGroup);
    svg.appendChild(selectedOverlayGroup);

    const hostEl = document.getElementById(inModal ? "map-modal-host" : "world-map-host");
    attachMapPanHandlers(svg, hostEl);

    return svg;
  }

  function renderMapLegend() {
    const host = document.getElementById("map-legend");
    if (!host) return;
    clearNode(host);
    if (state.mapa.colorMode === "criticidade") {
      host.appendChild(el("span", { textContent: "Maior criticidade:" }));
      [
        { cls: "swatch-0", label: "0" },
        { cls: "swatch-crit-baixa", label: "Baixa" },
        { cls: "swatch-crit-media", label: "Média" },
        { cls: "swatch-crit-alta", label: "Alta" },
        { cls: "swatch-crit-critica", label: "Crítica" },
        { cls: "swatch-crit-nc", label: "Não class." },
      ].forEach((sw) => {
        host.appendChild(el("span", { className: "legend-swatch" }, [
          el("i", { className: sw.cls }),
          ` ${sw.label}`,
        ]));
      });
    } else {
      host.appendChild(el("span", { textContent: "Intensidade:" }));
      [
        { cls: "swatch-0", label: "0" },
        { cls: "swatch-1", label: "1" },
        { cls: "swatch-2", label: "2" },
        { cls: "swatch-3", label: "3+" },
      ].forEach((sw) => {
        host.appendChild(el("span", { className: "legend-swatch" }, [
          el("i", { className: sw.cls }),
          ` ${sw.label}`,
        ]));
      });
    }
  }

  function renderCountryDetailCard(windowStats) {
    const card = document.getElementById("map-country-detail");
    if (!card) return;
    clearNode(card);

    const iso = state.mapa.selectedCountry;
    if (!iso) {
      card.className = "map-detail-card empty";
      card.appendChild(el("strong", { textContent: "Detalhes do País" }));
      card.appendChild(el("p", {
        className: "muted-text",
        textContent: "Clique em um país no mapa ou no Ranking por País para inspecionar o total de incidentes e a distribuição por criticidade sem sair desta aba.",
      }));
      return;
    }

    card.className = "map-detail-card";
    const paisesMap = getMapaPaisesMap();
    const meta = paisesMap.get(iso);
    const nome = meta ? meta.nome : iso;
    const stats = windowStats.byCountry.get(iso);
    const total = stats ? stats.total : 0;
    const crits = stats ? stats.criticidades : {
      critica: 0,
      alta: 0,
      media: 0,
      baixa: 0,
      nao_classificada: 0,
    };

    const clearBtn = el("button", {
      type: "button",
      className: "btn btn-secondary btn-sm",
      textContent: "Limpar seleção",
    });
    clearBtn.addEventListener("click", () => {
      state.mapa.selectedCountry = null;
      renderMapaOnly();
    });

    card.appendChild(el("div", { className: "card-header" }, [
      el("div", {}, [
        el("h3", { textContent: `${nome} (${iso})` }),
        el("div", { className: "muted-text", textContent: `Período: ${windowStats.periodLabel}` }),
      ]),
      clearBtn,
    ]));

    if (total === 0) {
      card.appendChild(el("p", {
        className: "muted-text",
        textContent: "0 incidentes curados registrados para este país na janela selecionada.",
      }));
    } else {
      card.appendChild(el("div", {
        className: "badge badge-blue",
        textContent: `Total no período: ${total} incidente(s)`,
      }));
    }

    const breakdown = el("div", { className: "crit-breakdown" });
    CRITICIDADE_ORDER.forEach((key) => {
      const count = crits[key] || 0;
      const pct = total > 0 ? Math.round((count / total) * 100) : 0;
      const fillBar = el("div", { className: `crit-bar-fill crit-fill-${key}` });
      fillBar.style.width = `${pct}%`;

      breakdown.appendChild(el("div", { className: "crit-row" }, [
        el("span", { className: `crit-chip crit-${key}`, textContent: CRITICIDADE_LABELS[key] }),
        el("div", { className: "crit-bar-track" }, [fillBar]),
        el("strong", { textContent: String(count) }),
      ]));
    });
    card.appendChild(breakdown);
    card.appendChild(el("div", { className: "muted-text", textContent: "Atalho: pressione Esc para limpar a seleção." }));
  }

  function renderMapaOnly() {
    const mapHost = document.getElementById("world-map-host");
    const rankHost = document.getElementById("map-ranking-list");

    if (state.loadStatus.mapaPaises.loading || state.loadStatus.mapaAtaques.loading) {
      renderSkeletons(mapHost, 1, "skeleton-box");
      renderSkeletons(rankHost, 3, "skeleton-line");
      return;
    }

    if (state.loadStatus.mapaPaises.error || state.loadStatus.mapaAtaques.error) {
      clearNode(mapHost);
      const errs = [state.loadStatus.mapaPaises.error, state.loadStatus.mapaAtaques.error].filter(Boolean).join("; ");
      mapHost.appendChild(createInlineErrorBox(`Falha ao carregar dados cartográficos (${errs}).`, () => {
        if (state.loadStatus.mapaPaises.error) retryDataset("mapaPaises");
        if (state.loadStatus.mapaAtaques.error) retryDataset("mapaAtaques");
      }));
      clearNode(rankHost);
      return;
    }

    const windowStats = computeMapWindowStats();

    document.getElementById("map-sample-badge").textContent = `N = ${windowStats.sampleSize}`;
    document.getElementById("map-unidentified-badge").textContent =
      `País não identificado: ${windowStats.unidentified}`;
    const fonteTxt = state.mapaPaises.fonte ? ` • Base: ${state.mapaPaises.fonte}` : "";
    document.getElementById("map-updated").textContent =
      `Período: ${windowStats.periodLabel} • Amostra georreferenciada: ${windowStats.georefTotal}${fonteTxt}`;

    clearNode(mapHost);
    mapHost.appendChild(buildWorldMapSvg(false, windowStats));
    renderMapLegend();
    renderCountryDetailCard(windowStats);

    const rankBtn = document.getElementById("btn-toggle-ranking");
    rankBtn.textContent = state.mapa.showTop10 ? "Mostrar Top 4" : "Ver Top 10";

    clearNode(rankHost);
    const limit = state.mapa.showTop10 ? 10 : 4;
    const ranked = windowStats.ranked.slice(0, limit);

    if (!ranked.length) {
      rankHost.appendChild(el("div", { className: "muted-text", textContent: "Sem registros georreferenciados na janela selecionada." }));
    } else {
      const paisesMap = getMapaPaisesMap();
      ranked.forEach((item, idx) => {
        const meta = paisesMap.get(item.pais_iso);
        const nome = meta ? meta.nome : item.pais_iso;
        const isSel = state.mapa.selectedCountry === item.pais_iso;
        const btn = el("button", {
          type: "button",
          className: `ranking-item${isSel ? " selected" : ""}`,
        }, [
          el("span", {}, [
            el("strong", { textContent: `#${idx + 1} ${nome} (${item.pais_iso})` }),
          ]),
          el("span", { className: "badge badge-blue", textContent: `${item.total} caso(s)` }),
        ]);
        btn.addEventListener("click", () => handleCountrySelection(item.pais_iso));
        rankHost.appendChild(btn);
      });
    }
  }

  function renderMapaEMitre() {
    renderMapaOnly();
    renderMitreNetwork();
  }

  function populateMitreTacticSelect() {
    const tacticSel = document.getElementById("mitre-tactic-select");
    if (!tacticSel) return;
    const current = state.mitreNet.tactic || "todas";
    clearNode(tacticSel);
    tacticSel.appendChild(el("option", { value: "todas", textContent: "Todas as táticas" }));
    const extraTactics = (state.mitreRede.nodes || [])
      .map((n) => n && n.tatica)
      .filter((t) => t && !MITRE_TACTICS.includes(t));
    const allTactics = Array.from(new Set([...MITRE_TACTICS, ...extraTactics]));
    allTactics.forEach((t) => tacticSel.appendChild(el("option", { value: t, textContent: t })));
    tacticSel.value = allTactics.includes(current) ? current : "todas";
  }

  function getFilteredMitreNodes() {
    const q = state.mitreNet.search.trim().toLowerCase();
    return (state.mitreRede.nodes || []).filter((n) => {
      if (state.mitreNet.tactic !== "todas" && n.tatica !== state.mitreNet.tactic) return false;
      if (!q) return true;
      return `${n.id} ${n.nome_pt} ${n.tatica}`.toLowerCase().includes(q);
    });
  }

  function renderMitreNetwork() {
    const graphHost = document.getElementById("mitre-graph-host");
    const barsHost = document.getElementById("mitre-bars-host");
    const detailsHost = document.getElementById("mitre-node-details");

    if (state.loadStatus.mitreRede.loading) {
      renderSkeletons(graphHost, 1, "skeleton-box");
      renderSkeletons(barsHost, 4, "skeleton-line");
      return;
    }

    if (state.loadStatus.mitreRede.error) {
      clearNode(graphHost);
      graphHost.appendChild(createInlineErrorBox(
        `Falha ao carregar a rede MITRE (${state.loadStatus.mitreRede.error}).`,
        () => retryDataset("mitreRede")
      ));
      clearNode(barsHost);
      clearNode(detailsHost);
      return;
    }

    const nodes = state.mitreRede.nodes || [];
    const edges = state.mitreRede.edges || [];
    const nodeMap = new Map(nodes.map((n) => [n.id, n]));
    const filteredNodes = getFilteredMitreNodes();
    const filteredIds = new Set(filteredNodes.map((n) => n.id));
    const selectedId = state.mitreNet.selectedId;

    const neighbors = new Set();
    if (selectedId) {
      neighbors.add(selectedId);
      edges.forEach((e) => {
        if (e.source === selectedId) neighbors.add(e.target);
        if (e.target === selectedId) neighbors.add(e.source);
      });
    }

    // Coluna Centro: Grafo SVG
    clearNode(graphHost);
    if (!nodes.length) {
      graphHost.appendChild(createInlineErrorBox(
        "Dados da rede MITRE indisponíveis (verifique ./data/mitre_rede.json).",
        () => retryDataset("mitreRede")
      ));
      return;
    }
    const svg = svgEl("svg", { viewBox: "0 0 920 460", width: "100%", role: "img", "aria-label": "Rede de Complexidade e Coocorrência MITRE ATT&CK" });

    edges.forEach((edge) => {
      const a = nodeMap.get(edge.source);
      const b = nodeMap.get(edge.target);
      if (!a || !b) return;
      const inSearch = filteredIds.has(a.id) && filteredIds.has(b.id);
      const isConnected = !selectedId || (edge.source === selectedId || edge.target === selectedId);
      const opacity = !inSearch ? 0.08 : selectedId ? (isConnected ? 0.88 : 0.1) : 0.35;

      svg.appendChild(svgEl("line", {
        x1: a.x,
        y1: a.y,
        x2: b.x,
        y2: b.y,
        stroke: isConnected && selectedId ? "#1d4ed8" : "#94a3b8",
        "stroke-width": String(Math.max(1, (edge.peso || 1) * 0.9)),
        "stroke-opacity": String(opacity),
      }));
    });

    nodes.forEach((n) => {
      const inSearch = filteredIds.has(n.id);
      const isFocus = !selectedId || neighbors.has(n.id);
      const isSelected = selectedId === n.id;
      const opacity = !inSearch ? 0.18 : isFocus ? 1 : 0.22;
      const radius = Math.max(11, Math.min(24, 8 + Math.round((n.ocorrencias || 10) * 0.55)));
      const color = TACTIC_COLORS[n.tatica] || "#3b82f6";

      const g = svgEl("g", {
        class: "svg-clickable",
        opacity: String(opacity),
        tabindex: "0",
        role: "button",
        "aria-label": `${n.id} ${n.nome_pt} — Complexidade ${n.complexidade_score}`,
      });
      g.appendChild(svgEl("title", {}, `${n.id}: ${n.nome_pt}\nTática: ${n.tatica}\nComplexidade: ${n.complexidade_score}/100 (${n.nivel})\nOcorrências: ${n.ocorrencias}`));
      g.appendChild(svgEl("circle", {
        cx: n.x,
        cy: n.y,
        r: radius,
        fill: color,
        stroke: isSelected ? "#0f172a" : "#ffffff",
        "stroke-width": isSelected ? "3.5" : "2",
      }));
      g.appendChild(svgEl("text", {
        x: n.x,
        y: n.y + radius + 12,
        "text-anchor": "middle",
        "font-size": "10",
        "font-weight": "700",
        fill: "#0f172a",
      }, n.id));

      const selectNode = () => {
        state.mitreNet.selectedId = isSelected ? null : n.id;
        renderMitreNetwork();
      };
      g.addEventListener("click", selectNode);
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          selectNode();
        }
      });
      svg.appendChild(g);
    });
    graphHost.appendChild(svg);

    // Legenda de táticas
    const legendHost = document.getElementById("mitre-tactic-legend");
    clearNode(legendHost);
    Object.entries(TACTIC_COLORS).forEach(([tatica, cor]) => {
      const dot = el("span", { className: "mitre-legend-dot" });
      dot.style.backgroundColor = cor;
      legendHost.appendChild(el("span", { className: "mitre-legend-item" }, [dot, tatica]));
    });

    // Coluna Esquerda: Detalhes da técnica
    clearNode(detailsHost);
    if (selectedId && nodeMap.has(selectedId)) {
      const sel = nodeMap.get(selectedId);
      const vizinhas = edges
        .filter((e) => e.source === sel.id || e.target === sel.id)
        .map((e) => {
          const otherId = e.source === sel.id ? e.target : e.source;
          const other = nodeMap.get(otherId);
          return other ? `${other.id} (${other.nome_pt}) [peso ${e.peso}]` : otherId;
        });

      detailsHost.appendChild(el("h4", { className: "mitre-detail-title", textContent: `${sel.id} — ${sel.nome_pt}` }));
      detailsHost.appendChild(el("div", { className: "badge badge-blue", textContent: sel.tatica }));
      detailsHost.appendChild(el("div", { className: "badge badge-amber", textContent: `Complexidade: ${sel.complexidade_score}/100 (${sel.nivel})` }));
      detailsHost.appendChild(el("p", { className: "mitre-detail-desc", textContent: sel.justificativa_complexidade }));
      detailsHost.appendChild(el("div", { className: "muted-text", textContent: `Sofisticação base: ${sel.sofisticacao_base} • Centralidade: ${sel.centralidade} • Ocorrências: ${sel.ocorrencias}` }));
      detailsHost.appendChild(el("strong", { className: "mitre-detail-label", textContent: "Técnicas vizinhas conectadas:" }));
      const ul = el("ul", { className: "mitre-detail-list" });
      vizinhas.forEach((v) => ul.appendChild(el("li", { textContent: v })));
      detailsHost.appendChild(ul);
    } else {
      detailsHost.appendChild(el("p", { className: "muted-text", textContent: "Selecione uma técnica no grafo ou nas barras à direita para ver sofisticação, centralidade e vizinhos diretos na cadeia MITRE ATT&CK." }));
    }

    // Coluna Direita: Barras Horizontais
    const metric = state.mitreNet.metric;
    document.getElementById("mitre-bars-title").textContent =
      metric === "complexidade" ? "Índice de Complexidade MITRE" : "Ocorrências / Concentração";
    document.getElementById("btn-mitre-metric").textContent =
      metric === "complexidade" ? "Alternar: Ocorrências" : "Alternar: Complexidade";

    const sorted = filteredNodes.slice().sort((a, b) => {
      return metric === "complexidade"
        ? b.complexidade_score - a.complexidade_score
        : b.ocorrencias - a.ocorrencias;
    });

    clearNode(barsHost);
    const maxVal = metric === "complexidade"
      ? 100
      : Math.max(1, ...sorted.map((s) => s.ocorrencias));
    const rowH = 26;
    const svgBars = svgEl("svg", {
      viewBox: `0 0 320 ${Math.max(60, sorted.length * rowH + 8)}`,
      width: "100%",
      role: "img",
      "aria-label": "Ranking de técnicas MITRE ATT&CK",
    });

    sorted.forEach((n, idx) => {
      const y = idx * rowH + 4;
      const val = metric === "complexidade" ? n.complexidade_score : n.ocorrencias;
      const w = Math.max(6, Math.round((val / maxVal) * 175));
      const isSel = selectedId === n.id;
      const g = svgEl("g", { class: "svg-clickable", tabindex: "0", role: "button", "aria-label": `${n.id}: ${val}` });
      g.appendChild(svgEl("title", {}, `${n.id} — ${n.nome_pt}: ${val}`));
      g.appendChild(svgEl("text", { x: 4, y: y + 15, "font-size": "10.5", "font-weight": "700", fill: "#0f172a" }, n.id));
      g.appendChild(svgEl("rect", {
        x: 62,
        y: y + 2,
        width: w,
        height: 16,
        rx: 4,
        fill: isSel ? "#1e40af" : (TACTIC_COLORS[n.tatica] || "#3b82f6"),
      }));
      g.appendChild(svgEl("text", { x: 68 + w, y: y + 14, "font-size": "10.5", "font-weight": "700", fill: "#334155" }, String(val)));

      const toggle = () => {
        state.mitreNet.selectedId = isSel ? null : n.id;
        renderMitreNetwork();
      };
      g.addEventListener("click", toggle);
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggle();
        }
      });
      svgBars.appendChild(g);
    });
    barsHost.appendChild(svgBars);
  }

  function renderGlossary() {
    const fwHost = document.getElementById("glossary-fw-filters");
    const grid = document.getElementById("glossary-grid");
    clearNode(fwHost);

    if (state.loadStatus.glossario.loading) {
      renderSkeletons(grid, 3, "skeleton-box");
      return;
    }
    if (state.loadStatus.glossario.error) {
      clearNode(grid);
      grid.appendChild(createInlineErrorBox(
        `Falha ao carregar o glossário didático (${state.loadStatus.glossario.error}).`,
        () => retryDataset("glossario")
      ));
      return;
    }

    ["Todos", "NIST", "MITRE", "COBIT", "LGPD", "CTI"].forEach((fw) => {
      const btn = el("button", {
        type: "button",
        className: `pill-btn${state.glossaryFw === fw ? " active" : ""}`,
        textContent: fw,
      });
      btn.addEventListener("click", () => {
        state.glossaryFw = fw;
        renderGlossary();
      });
      fwHost.appendChild(btn);
    });

    const q = state.glossarySearch.trim().toLowerCase();
    const list = (state.glossario.termos || []).filter((t) => {
      if (state.glossaryFw !== "Todos" && t.framework !== state.glossaryFw) return false;
      if (!q) return true;
      return `${t.sigla} ${t.nome_pt} ${t.nome_en} ${t.explicacao_didatica}`.toLowerCase().includes(q);
    });

    document.getElementById("glossary-count").textContent = `Exibindo ${list.length} de ${(state.glossario.termos || []).length} termos didáticos.`;
    clearNode(grid);

    list.forEach((t) => {
      grid.appendChild(
        el("article", { className: "glossary-item" }, [
          el("div", { className: "glossary-top" }, [
            el("span", { className: "glossary-sigla", textContent: t.sigla }),
            el("span", { className: "fw-tag", textContent: t.framework }),
          ]),
          el("div", { className: "glossary-names", textContent: `${t.nome_pt} (${t.nome_en})` }),
          el("p", { className: "glossary-desc", textContent: t.explicacao_didatica }),
          el("p", { className: "glossary-meta" }, [el("strong", { textContent: "Onde aparece: " }), t.onde_aparece]),
          el("p", { className: "glossary-meta" }, [el("strong", { textContent: "Exemplo: " }), t.exemplo_pratico]),
        ])
      );
    });
  }

  function renderSituationMatrix() {
    const tbody = document.getElementById("situation-tbody");
    clearNode(tbody);
    state.glossario.matriz_situacoes.forEach((sit) => {
      const badgeClass = sit.ramo_tipico === "5B" ? "badge-red" : sit.ramo_tipico === "5A" ? "badge-green" : "badge-amber";
      const btn = el("button", { type: "button", className: "btn btn-secondary btn-sm", textContent: "Simular →" });
      btn.addEventListener("click", () => {
        state.warroom.caseId = "livre";
        state.warroom.vector = sit.vetor_key;
        state.warroom.lgpdImpact = sit.ramo_tipico === "5A" ? "nao" : "sim";
        state.warroom.stepIndex = 0;
        syncWarroomControls();
        renderWarroom();
        switchTab("warroom");
        showToast(`Sala de Guerra configurada para: ${sit.cenario}`);
      });

      tbody.appendChild(
        el("tr", {}, [
          el("td", {}, [el("strong", { textContent: sit.cenario })]),
          el("td", { textContent: sit.mitre }),
          el("td", { textContent: sit.nist }),
          el("td", { textContent: sit.cobit }),
          el("td", { textContent: sit.lgpd }),
          el("td", {}, [el("span", { className: `badge ${badgeClass}`, textContent: sit.ramo_tipico })]),
          el("td", {}, [btn]),
        ])
      );
    });
  }

  /* ABA 3: SALA DE GUERRA */
  function syncWarroomControls() {
    document.getElementById("wr-case-select").value = state.warroom.caseId;
    document.getElementById("wr-vector-select").value = state.warroom.vector;
    document.getElementById("wr-cobit-slider").value = String(state.warroom.cobitLevel);
    document.getElementById("wr-lgpd-impact").value = state.warroom.lgpdImpact;
    document.getElementById("wr-anpd-porte").value = String(state.warroom.anpdDias);
  }

  function getActiveWarroomSequence() {
    const base = WARROOM_STEPS.slice(0, 5);
    base.push(state.warroom.lgpdImpact === "sim" ? WARROOM_STEPS[6] : WARROOM_STEPS[5]);
    return base;
  }

  function renderWarroom() {
    const cobitInfo = COBIT_LEVELS[state.warroom.cobitLevel];
    document.getElementById("wr-cobit-val").textContent = `${cobitInfo.nivel} — ${cobitInfo.nome}`;
    document.getElementById("wr-cobit-desc").textContent = cobitInfo.desc;

    const seq = getActiveWarroomSequence();
    if (state.warroom.stepIndex >= seq.length) state.warroom.stepIndex = seq.length - 1;
    const currentStep = seq[state.warroom.stepIndex];

    const totalHoras = state.warroom.anpdDias * 24;
    const consumidas = Math.min(totalHoras, cobitInfo.atrasoHoras + state.warroom.stepIndex * 6);
    const pct = Math.round((consumidas / totalHoras) * 100);
    const fillColor = pct >= 75 ? "#dc2626" : pct >= 45 ? "#d97706" : "#16a34a";

    const thermo = document.getElementById("wr-thermometer");
    clearNode(thermo);
    thermo.appendChild(
      el("div", { className: "card-header" }, [
        el("strong", { textContent: `Termômetro de Prazo ANPD (${state.warroom.anpdDias} dias úteis = ${totalHoras}h)` }),
        el("span", { className: "badge badge-blue", textContent: `${consumidas}h estimadas (${pct}%)` }),
      ])
    );
    const track = el("div", { className: "thermo-track" });
    const fill = el("div", { className: "thermo-fill" });
    fill.style.width = `${pct}%`;
    fill.style.backgroundColor = fillColor;
    track.appendChild(fill);
    thermo.appendChild(track);
    thermo.appendChild(
      el("div", {
        className: "muted-text",
        textContent: state.warroom.lgpdImpact === "sim"
          ? "Ramo ativo: 5B (Comunicação obrigatória à ANPD e aos Titulares — Art. 48 LGPD / Res. 15/2024)."
          : "Ramo ativo: 5A (Registro Interno documentado por 5 anos — Art. 10 Res. 15/2024).",
      })
    );

    document.getElementById("wr-step-indicator").textContent = `Etapa ${state.warroom.stepIndex + 1} de ${seq.length}: ${currentStep.titulo}`;
    document.getElementById("wr-prev-step").disabled = state.warroom.stepIndex === 0;
    document.getElementById("wr-next-step").disabled = state.warroom.stepIndex === seq.length - 1;

    renderWarroomFlowchart(currentStep.id);

    const detail = document.getElementById("wr-step-detail");
    clearNode(detail);
    const activeVec = state.warroom.vector;
    detail.appendChild(el("div", { className: "badge badge-blue", textContent: `Vetor: ${VECTOR_LABELS[activeVec] || activeVec}` }));
    detail.appendChild(el("h3", { textContent: currentStep.titulo }));
    detail.appendChild(el("p", { textContent: currentStep.acoes }));
    detail.appendChild(el("strong", { textContent: "Códigos e referências desta etapa e vetor (clique para ver explicação):" }));
    const codeRow = el("div", { className: "wr-code-row" });
    const mergedCodes = Array.from(new Set([...currentStep.codigos, ...(VECTOR_CONTROLS[activeVec] || [])]));
    mergedCodes.forEach((code) => {
      const btn = el("button", { type: "button", className: "pill-btn", textContent: code });
      btn.addEventListener("click", () => openPopover(code));
      codeRow.appendChild(btn);
    });
    detail.appendChild(codeRow);

    const chk = document.getElementById("wr-checklist");
    clearNode(chk);
    chk.appendChild(el("h3", { textContent: "Checklist Operacional por Setor" }));
    const ul = el("ul", { className: "checklist-list" });
    currentStep.checklist.forEach((item, idx) => {
      const cbId = `wr-chk-${currentStep.id}-${idx}`;
      ul.appendChild(
        el("li", {}, [
          el("input", { type: "checkbox", id: cbId }),
          el("label", { for: cbId, textContent: item }),
        ])
      );
    });
    chk.appendChild(ul);
  }

  function renderWarroomFlowchart(activeId) {
    const host = document.getElementById("wr-flowchart");
    clearNode(host);
    const svg = svgEl("svg", { viewBox: "0 0 980 185", role: "img", "aria-label": "Fluxograma dinâmico de resposta a incidentes" });

    const nodes = [
      { id: "n1", label: "1. Detecção", x: 10, y: 60 },
      { id: "n2", label: "2. Contenção", x: 165, y: 60 },
      { id: "n3", label: "3. Continuidade", x: 320, y: 60 },
      { id: "n4", label: "4. Comitê", x: 475, y: 60 },
      { id: "dlgpd", label: "Decisão LGPD", x: 630, y: 60 },
      { id: "n5a", label: "5A. Registro 5 anos", x: 800, y: 18 },
      { id: "n5b", label: "5B. ANPD & Titulares", x: 800, y: 104 },
    ];

    const edges = [
      [140, 88, 165, 88, true],
      [295, 88, 320, 88, true],
      [450, 88, 475, 88, true],
      [605, 88, 630, 88, true],
      [760, 78, 800, 46, state.warroom.lgpdImpact === "nao"],
      [760, 98, 800, 132, state.warroom.lgpdImpact === "sim"],
    ];

    edges.forEach(([x1, y1, x2, y2, active]) => {
      svg.appendChild(
        svgEl("line", {
          x1,
          y1,
          x2,
          y2,
          stroke: active ? "#1d4ed8" : "#cbd5e1",
          "stroke-width": active ? "3" : "2",
          class: active ? "flow-arrow-animated" : "",
        })
      );
    });

    nodes.forEach((n) => {
      const isCurrent = n.id === activeId;
      const isInactiveBranch = (n.id === "n5a" && state.warroom.lgpdImpact === "sim") || (n.id === "n5b" && state.warroom.lgpdImpact === "nao");
      const fill = isCurrent ? "#1d4ed8" : isInactiveBranch ? "#f1f5f9" : "#dbeafe";
      const stroke = isCurrent ? "#1e3a8a" : isInactiveBranch ? "#cbd5e1" : "#60a5fa";
      const textFill = isCurrent ? "#ffffff" : isInactiveBranch ? "#94a3b8" : "#0f172a";

      const g = svgEl("g", {
        class: "svg-clickable",
        tabindex: "0",
        role: "button",
        "aria-label": `Ir para etapa ${n.label}`,
      });
      g.appendChild(svgEl("rect", { x: n.x, y: n.y, width: 130, height: 56, rx: 10, fill, stroke, "stroke-width": "2" }));
      g.appendChild(svgEl("text", { x: n.x + 65, y: n.y + 33, "text-anchor": "middle", "font-size": "12", "font-weight": "700", fill: textFill }, n.label));
      const jumpToNode = () => {
        if (n.id === "n5a") {
          state.warroom.lgpdImpact = "nao";
          state.warroom.stepIndex = 5;
        } else if (n.id === "n5b") {
          state.warroom.lgpdImpact = "sim";
          state.warroom.stepIndex = 5;
        } else {
          const idx = getActiveWarroomSequence().findIndex((st) => st.id === n.id);
          if (idx >= 0) state.warroom.stepIndex = idx;
        }
        syncWarroomControls();
        renderWarroom();
      };
      g.addEventListener("click", jumpToNode);
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          jumpToNode();
        }
      });
      svg.appendChild(g);
    });

    host.appendChild(svg);
  }

  /* ABA 4: DESAFIO TABLETOP */
  function shuffleArray(arr) {
    const copy = arr.slice();
    for (let i = copy.length - 1; i > 0; i -= 1) {
      const j = Math.floor(Math.random() * (i + 1));
      [copy[i], copy[j]] = [copy[j], copy[i]];
    }
    return copy;
  }

  function getCurrentScenario() {
    return state.cenarios.find((s) => s.id === state.tabletop.scenarioId) || state.cenarios[0] || null;
  }

  function initTabletopScenario(scenarioId) {
    const scen = state.cenarios.find((s) => s.id === scenarioId) || state.cenarios[0];
    if (!scen) return;
    state.tabletop.scenarioId = scen.id;
    state.tabletop.placements = {};
    scen.slots.forEach((sl) => { state.tabletop.placements[sl.id] = null; });
    state.tabletop.deckOrder = shuffleArray(scen.cards.map((c) => c.id));
    state.tabletop.selectedCardId = null;
    state.tabletop.evaluated = false;
    document.getElementById("tt-results").classList.add("hidden");
    renderTabletop();
  }

  function placeCardInSlot(cardId, targetSlotId) {
    if (state.tabletop.evaluated) return;
    Object.keys(state.tabletop.placements).forEach((sid) => {
      if (state.tabletop.placements[sid] === cardId) state.tabletop.placements[sid] = null;
    });
    if (targetSlotId) {
      state.tabletop.placements[targetSlotId] = cardId;
    }
    state.tabletop.selectedCardId = null;
    renderTabletop();
  }

  function createCardElement(card, inSlotId) {
    const isSelected = state.tabletop.selectedCardId === card.id;
    const node = el("div", {
      className: `tt-card${isSelected ? " selected" : ""}`,
      draggable: state.tabletop.evaluated ? "false" : "true",
      tabindex: "0",
      role: "button",
      "aria-label": card.texto,
      textContent: card.texto,
    });

    node.addEventListener("dragstart", (e) => {
      if (state.tabletop.evaluated) return;
      e.dataTransfer.setData("text/plain", card.id);
      state.tabletop.selectedCardId = card.id;
    });

    const handleSelect = (e) => {
      e.stopPropagation();
      if (state.tabletop.evaluated) return;
      if (state.tabletop.selectedCardId === card.id) {
        if (inSlotId) placeCardInSlot(card.id, null);
        else {
          state.tabletop.selectedCardId = null;
          renderTabletop();
        }
      } else {
        state.tabletop.selectedCardId = card.id;
        renderTabletop();
      }
    };

    node.addEventListener("click", handleSelect);
    node.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        handleSelect(e);
      }
    });
    return node;
  }

  function renderTabletop() {
    const board = document.getElementById("tt-board");
    const deck = document.getElementById("tt-deck");
    if (state.loadStatus.cenarios.loading) {
      renderSkeletons(board, 3, "skeleton-box");
      renderSkeletons(deck, 3, "skeleton-line");
      return;
    }
    if (state.loadStatus.cenarios.error) {
      clearNode(board);
      board.appendChild(createInlineErrorBox(
        `Falha ao carregar cenários Tabletop (${state.loadStatus.cenarios.error}).`,
        () => retryDataset("cenarios")
      ));
      clearNode(deck);
      return;
    }
    const scen = getCurrentScenario();
    if (!scen) return;
    const cardMap = new Map(scen.cards.map((c) => [c.id, c]));
    clearNode(board);

    const buildSlot = (slot) => {
      const placedId = state.tabletop.placements[slot.id];
      let statusCls = "";
      let badgeText = "";
      if (state.tabletop.evaluated) {
        const expected = slot.card_correto_id;
        if (expected === null && placedId === null) {
          statusCls = " slot-neutral";
          badgeText = "Correto (vazio)";
        } else if (placedId === expected) {
          statusCls = " slot-ok";
          badgeText = "Correto";
        } else {
          statusCls = " slot-err";
          badgeText = "Revisar";
        }
      }

      const slotEl = el("div", {
        className: `tt-slot${statusCls}`,
        role: "group",
        tabindex: "0",
        "aria-label": `Slot ${slot.titulo}`,
      });

      const titleRow = el("div", { className: "tt-slot-title" }, [
        el("span", { textContent: slot.titulo }),
        badgeText ? el("span", { className: "badge badge-gray", textContent: badgeText }) : null,
      ]);
      slotEl.appendChild(titleRow);

      if (placedId && cardMap.has(placedId)) {
        slotEl.appendChild(createCardElement(cardMap.get(placedId), slot.id));
      } else {
        slotEl.appendChild(el("div", { className: "muted-text", textContent: "Solte um card aqui ou clique após selecionar um card." }));
      }

      slotEl.addEventListener("dragover", (e) => {
        if (state.tabletop.evaluated) return;
        e.preventDefault();
        slotEl.classList.add("drag-over");
      });
      slotEl.addEventListener("dragleave", () => slotEl.classList.remove("drag-over"));
      slotEl.addEventListener("drop", (e) => {
        e.preventDefault();
        slotEl.classList.remove("drag-over");
        const cid = e.dataTransfer.getData("text/plain");
        if (cid) placeCardInSlot(cid, slot.id);
      });
      const clickAssign = () => {
        if (state.tabletop.evaluated) return;
        if (state.tabletop.selectedCardId) placeCardInSlot(state.tabletop.selectedCardId, slot.id);
      };
      slotEl.addEventListener("click", clickAssign);
      slotEl.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          clickAssign();
        }
      });
      return slotEl;
    };

    scen.slots.slice(0, 5).forEach((s) => board.appendChild(buildSlot(s)));
    const branchSlots = scen.slots.slice(5).map((s) => buildSlot(s));
    if (branchSlots.length) {
      board.appendChild(el("div", { className: "tt-branches" }, branchSlots));
    }

    const placedSet = new Set(Object.values(state.tabletop.placements).filter(Boolean));
    clearNode(deck);
    state.tabletop.deckOrder.forEach((cid) => {
      if (!placedSet.has(cid) && cardMap.has(cid)) {
        deck.appendChild(createCardElement(cardMap.get(cid), null));
      }
    });

    const hint = document.getElementById("tt-selection-hint");
    hint.textContent = state.tabletop.selectedCardId
      ? "Card selecionado! Clique em um slot do tabuleiro para encaixá-lo (ou clique novamente no card para devolver)."
      : "Dica: arraste um card para o slot ou clique no card e depois clique no slot desejado.";
  }

  function evaluateTabletop() {
    const scen = getCurrentScenario();
    if (!scen) return;
    state.tabletop.evaluated = true;
    state.tabletop.selectedCardId = null;
    renderTabletop();

    const cardMap = new Map(scen.cards.map((c) => [c.id, c]));
    let acertos = 0;
    let errosCriticos = 0;
    const totalEsperado = scen.slots.filter((s) => s.card_correto_id !== null).length || 6;

    const results = document.getElementById("tt-results");
    clearNode(results);
    results.classList.remove("hidden");

    const itemsNodes = [];
    scen.slots.forEach((slot) => {
      const chosenId = state.tabletop.placements[slot.id];
      const expectedId = slot.card_correto_id;
      const chosenCard = chosenId ? cardMap.get(chosenId) : null;
      const expectedCard = expectedId ? cardMap.get(expectedId) : null;

      if (expectedId !== null && chosenId === expectedId) {
        acertos += 1;
        itemsNodes.push(
          el("div", { className: "eval-item ok" }, [
            el("strong", { textContent: `${slot.titulo} — Correto` }),
            el("p", { textContent: chosenCard.texto }),
            el("div", { className: "muted-text", textContent: `Referência: ${slot.referencia}` }),
          ])
        );
      } else if (expectedId === null && chosenId === null) {
        itemsNodes.push(
          el("div", { className: "eval-item ok" }, [
            el("strong", { textContent: `${slot.titulo} — Correto (mantido vazio)` }),
            el("div", { className: "muted-text", textContent: `Referência: ${slot.referencia}` }),
          ])
        );
      } else {
        errosCriticos += 1;
        const motivo = chosenCard && chosenCard.porque_nao_condiz
          ? chosenCard.porque_nao_condiz
          : "Este slot ficou vazio ou recebeu uma ação incompatível com esta etapa do cenário.";
        const conseq = chosenCard && chosenCard.consequencia
          ? chosenCard.consequencia
          : "Atraso na resposta técnica/jurídica e aumento do risco de descumprimento da LGPD e da Res. CD/ANPD nº 15/2024.";

        itemsNodes.push(
          el("div", { className: "eval-item err" }, [
            el("strong", { textContent: `${slot.titulo} — Divergência identificada` }),
            el("p", {}, [el("strong", { textContent: "Sua escolha: " }), chosenCard ? chosenCard.texto : "(Slot vazio)"]),
            el("p", {}, [el("strong", { textContent: "Gabarito correto: " }), expectedCard ? expectedCard.texto : "(Este ramo deveria ficar vazio)"]),
            el("p", {}, [el("strong", { textContent: "Por que não condiz com o cenário: " }), motivo]),
            el("p", {}, [el("strong", { textContent: "Consequências práticas (técnicas, operacionais e legais/LGPD): " }), conseq]),
            el("div", { className: "muted-text", textContent: `Referência: ${slot.referencia}` }),
          ])
        );
      }
    });

    const totalHoras = state.tabletop.anpdDias * 24;
    const atrasoSimulado = Math.min(totalHoras, 12 + errosCriticos * 14);
    const pct = Math.round((atrasoSimulado / totalHoras) * 100);
    const fillColor = pct >= 75 ? "#dc2626" : pct >= 45 ? "#d97706" : "#16a34a";

    results.appendChild(el("h3", { textContent: `Resultado da Avaliação: ${acertos}/${totalEsperado} corretas` }));

    const thermo = el("div", { className: "thermometer-box" });
    thermo.appendChild(el("strong", { textContent: `Impacto simulado no Termômetro ANPD (${state.tabletop.anpdDias} dias úteis): ${atrasoSimulado}h consumidas (${pct}%)` }));
    const track = el("div", { className: "thermo-track" });
    const fill = el("div", { className: "thermo-fill" });
    fill.style.width = `${pct}%`;
    fill.style.backgroundColor = fillColor;
    track.appendChild(fill);
    thermo.appendChild(track);
    results.appendChild(thermo);

    itemsNodes.forEach((n) => results.appendChild(n));
    showToast(`Avaliação concluída: ${acertos}/${totalEsperado} corretas.`);
  }

  /* ABA 5: AUDITORIA SHA-256 & FEEDS */
  async function sha256Hex(text) {
    const data = new TextEncoder().encode(text);
    const digest = await crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  function createCopyHashCell(fullHash) {
    const shortTxt = fullHash.length > 16 ? `${fullHash.slice(0, 14)}…` : (fullHash || "—");
    const codeSpan = el("span", {
      className: "mono",
      title: fullHash,
      textContent: shortTxt,
    });
    const copyBtn = el("button", {
      type: "button",
      className: "copy-hash-btn",
      "aria-label": `Copiar hash SHA-256 ${shortTxt}`,
      title: "Copiar hash SHA-256 completo",
      textContent: "Copiar",
    });
    copyBtn.addEventListener("click", async () => {
      if (!fullHash) return;
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          await navigator.clipboard.writeText(fullHash);
          copyBtn.textContent = "Copiado!";
          showToast("Hash SHA-256 copiado para a área de transferência.");
          window.setTimeout(() => { copyBtn.textContent = "Copiar"; }, 1800);
        } else {
          showToast("Área de transferência indisponível neste contexto.");
        }
      } catch {
        showToast("Não foi possível copiar automaticamente o hash.");
      }
    });
    return el("td", { className: "mono" }, [
      el("div", { className: "hash-cell" }, [codeSpan, copyBtn]),
    ]);
  }

  let auditRenderSeq = 0;

  async function renderAuditoria() {
    const seq = ++auditRenderSeq;
    const banner = document.getElementById("audit-integrity-banner");
    const tbody = document.getElementById("audit-tbody");
    clearNode(tbody);

    if (state.loadStatus.auditLog.loading) {
      banner.className = "audit-banner";
      banner.textContent = "Carregando e verificando cadeia SHA-256…";
      const td = el("td", { colspan: "7" });
      renderSkeletons(td, 3, "skeleton-line");
      tbody.appendChild(el("tr", {}, [td]));
    } else if (state.loadStatus.auditLog.error) {
      state.auditState = { verified: true, intact: false, blocksCount: 0, message: state.loadStatus.auditLog.error };
      banner.className = "audit-banner err";
      clearNode(banner);
      banner.appendChild(createInlineErrorBox(
        `Falha ao carregar data/audit_log.json (${state.loadStatus.auditLog.error}).`,
        () => retryDataset("auditLog")
      ));
      renderPainel();
    } else {
      const blocos = state.auditLog.blocos || [];
      const hasSubtle = Boolean(window.crypto && window.crypto.subtle);
      let intact = true;
      let erroDetalhe = "";
      let prev = GENESIS_HASH;

      if (!hasSubtle) {
        intact = false;
        erroDetalhe = "Web Crypto API indisponível neste contexto (use HTTPS ou localhost para verificação local SHA-256).";
      } else {
        for (let i = 0; i < blocos.length; i += 1) {
          const b = blocos[i];
          const origemHash = b.origem_curadoria || "";
          const payload = `${b.indice}|${b.timestamp}|${b.caso_id}|${b.titulo}|${b.fonte}|${origemHash}|${b.hash_anterior}`;
          const calc = await sha256Hex(payload);
          if (b.indice !== i || b.hash_anterior !== prev || b.hash_bloco !== calc) {
            intact = false;
            erroDetalhe = `Falha criptográfica no bloco #${i} (${b.caso_id}).`;
            break;
          }
          prev = calc;
        }
      }

      if (seq !== auditRenderSeq) {
        return;
      }
      clearNode(tbody);

      // Verificação cruzada contra data/casos.json (caso_id, titulo, fonte e origem_curadoria)
      if (intact && !state.loadStatus.casos.loading && !state.loadStatus.casos.error) {
        const casosMap = new Map((state.casos || []).map((c) => [c.id, c]));
        const seladosIds = new Set();
        for (let i = 0; i < blocos.length; i += 1) {
          const b = blocos[i];
          seladosIds.add(b.caso_id);
          const caso = casosMap.get(b.caso_id);
          if (!caso) {
            intact = false;
            erroDetalhe = `Divergência cruzada: bloco #${b.indice} (${b.caso_id}) não existe em data/casos.json.`;
            break;
          }
          const blocoOrigem = b.origem_curadoria || DEFAULT_ORIGEM_CURADORIA;
          const casoOrigem = caso.origem_curadoria || DEFAULT_ORIGEM_CURADORIA;
          if (
            b.caso_id !== caso.id ||
            b.titulo !== caso.titulo ||
            b.fonte !== caso.fonte ||
            blocoOrigem !== casoOrigem
          ) {
            intact = false;
            erroDetalhe = `Divergência cruzada entre audit_log.json e casos.json no caso ${b.caso_id}.`;
            break;
          }
        }
        if (intact) {
          const naoSelado = (state.casos || []).find((c) => !seladosIds.has(c.id));
          if (naoSelado) {
            intact = false;
            erroDetalhe = `Divergência cruzada: caso ${naoSelado.id} em data/casos.json ainda não possui bloco selado.`;
          }
        }
      }

      state.auditState = {
        verified: true,
        intact,
        blocksCount: blocos.length,
        message: intact ? "Íntegra" : erroDetalhe,
      };

      banner.className = `audit-banner ${intact ? "ok" : "err"}`;
      banner.textContent = intact
        ? `Cadeia íntegra verificada via Web Crypto API e conferida contra casos.json: ${blocos.length} bloco(s) SHA-256 válidos.`
        : `Alerta de integridade: ${erroDetalhe}`;

      blocos.slice().reverse().forEach((b) => {
        const origemVal = b.origem_curadoria || DEFAULT_ORIGEM_CURADORIA;
        const isAuto = origemVal === "auto_estruturado";
        const hPrev = String(b.hash_anterior || "");
        const hBlk = String(b.hash_bloco || "");
        tbody.appendChild(
          el("tr", {}, [
            el("td", { className: "mono", textContent: String(b.indice) }),
            el("td", { className: "mono", textContent: b.caso_id }),
            el("td", {}, [
              el("span", {
                className: `badge ${isAuto ? "badge-blue" : "badge-gray"}`,
                title: `origem_curadoria: ${origemVal}`,
                textContent: origemVal,
              }),
            ]),
            el("td", { textContent: b.fonte }),
            el("td", { textContent: b.titulo }),
            createCopyHashCell(hPrev),
            createCopyHashCell(hBlk),
          ])
        );
      });

      renderKpis(getFilteredCases());
    }

    renderFeedsTable();
  }

  function renderFeedsTable() {
    const feedsTbody = document.getElementById("feeds-tbody");
    clearNode(feedsTbody);
    if (state.loadStatus.saudeFeeds.loading) {
      document.getElementById("feeds-updated").textContent = "Carregando status dos feeds…";
      const td = el("td", { colspan: "6" });
      renderSkeletons(td, 3, "skeleton-line");
      feedsTbody.appendChild(el("tr", {}, [td]));
      return;
    }
    if (state.loadStatus.saudeFeeds.error) {
      document.getElementById("feeds-updated").textContent = "Status indisponível.";
      const td = el("td", { colspan: "6" }, [
        createInlineErrorBox(
          `Falha ao carregar data/saude_feeds.json (${state.loadStatus.saudeFeeds.error}).`,
          () => retryDataset("saudeFeeds")
        ),
      ]);
      feedsTbody.appendChild(el("tr", {}, [td]));
      return;
    }

    document.getElementById("feeds-updated").textContent =
      `Última execução registrada: ${formatDateTimeShort(state.saudeFeeds.ultima_execucao) || state.saudeFeeds.ultima_execucao || "N/A"}`;
    (state.saudeFeeds.feeds || []).forEach((f) => {
      const cls = f.status === "ok" ? "badge-green" : f.status === "ignorado" ? "badge-amber" : "badge-red";
      const tipoLabel = f.tipo === "auto_estruturado" ? "Automático (Estruturado)" : "Quarentena RSS (PR)";
      const tipoCls = f.tipo === "auto_estruturado" ? "badge-blue" : "badge-gray";
      feedsTbody.appendChild(
        el("tr", {}, [
          el("td", { textContent: f.fonte }),
          el("td", {}, [el("span", { className: `badge ${tipoCls}`, textContent: tipoLabel })]),
          el("td", {}, [el("span", { className: `badge ${cls}`, textContent: f.status })]),
          el("td", { textContent: String(f.itens ?? 0) }),
          el("td", { textContent: f.atualizado_em || "-" }),
          el("td", { textContent: f.detalhe || "Operacional" }),
        ])
      );
    });
  }

  function openHeatmapMitreHelp() {
    const term = findTerm("mitre-tatica-tecnica");
    const blocks = [];
    if (term) {
      blocks.push(el("p", { className: "muted-text", textContent: `${term.framework} • ${term.sigla} — ${term.nome_pt}` }));
      blocks.push(el("p", { textContent: term.explicacao_didatica }));
    }
    blocks.push(el("p", {}, [
      el("strong", { textContent: "Critério das 11 de 14 Táticas Enterprise: " }),
      "o MITRE ATT&CK Enterprise possui 14 táticas, porém este heatmap executivo exibe as 11 táticas com observabilidade direta consistente em comunicados públicos de incidentes e notificações GRC/LGPD, omitindo Resource Development (TA0042), Discovery (TA0007) e Command and Control (TA0011) para manter paridade estrita com os nós modelados em data/mitre_rede.json.",
    ]));
    openCustomPopover("MITRE ATT&CK — Escopo de 11 de 14 Táticas Enterprise", blocks);
  }

  function openMitreComplexityHelp() {
    const blocks = [
      el("p", {
        textContent: "Cada nó representa uma técnica MITRE ATT&CK colorida pela sua Tática e dimensionada pelas ocorrências na base; as arestas indicam coocorrência observada na mesma cadeia de ataque.",
      }),
      el("p", {}, [
        el("strong", { textContent: "Fórmula e pesos do Índice de Complexidade (0–100): " }),
        state.mitreRede.metodologia
          ? state.mitreRede.metodologia
          : "combinação ponderada e normalizada (0–100) entre Sofisticação Técnica Base da técnica (peso 0,50), Centralidade/Grau ponderado de coocorrência na rede (peso 0,30) e Concentração/Frequência relativa nos incidentes curados (peso 0,20).",
      ]),
      el("p", {
        className: "muted-text",
        textContent: "Os três componentes individuais (Sofisticação base, Centralidade e Ocorrências) podem ser inspecionados ao clicar em qualquer nó ou barra horizontal.",
      }),
    ];
    openCustomPopover("Metodologia — Índice de Complexidade MITRE (0–100)", blocks);
  }

  function openMetodologiaModal() {
    openCustomPopover("Metodologia — Observatório CTI & GRC", [
      el("p", {}, [
        el("strong", { textContent: "1. Esteira GitOps Híbrida: " }),
        "combina ingestão estruturada automática (CISA KEV e Ransomware.live) com curadoria humana via Pull Request para feeds RSS, reduzindo falsos positivos.",
      ]),
      el("p", {}, [
        el("strong", { textContent: "2. Recorte MITRE ATT&CK (11 de 14 Táticas): " }),
        "omite Resource Development, Discovery e Command and Control por baixa granularidade em notificações públicas GRC, preservando coerência com data/mitre_rede.json.",
      ]),
      el("p", {}, [
        el("strong", { textContent: "3. Índice de Complexidade MITRE (0–100): " }),
        state.mitreRede.metodologia || "métrica composta ponderando sofisticação técnica base, centralidade de coocorrência nas arestas e frequência observada, normalizada de 0 a 100.",
      ]),
      el("p", {}, [
        el("strong", { textContent: "4. Cadeia SHA-256 Local: " }),
        "verifica SHA-256(indice|timestamp|caso_id|titulo|fonte|origem_curadoria|hash_anterior) via Web Crypto API e faz batimento cruzado contra data/casos.json. Garante rastreabilidade editorial no Git, sem substituir âncora externa assinada (GPG/Sigstore).",
      ]),
    ]);
  }

  function bindEvents() {
    const tabBtns = Array.from(document.querySelectorAll(".tab-btn"));
    tabBtns.forEach((btn, idx) => {
      btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
      btn.addEventListener("keydown", (e) => {
        if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
        e.preventDefault();
        const nextIdx = e.key === "ArrowRight"
          ? (idx + 1) % tabBtns.length
          : (idx - 1 + tabBtns.length) % tabBtns.length;
        const nextBtn = tabBtns[nextIdx];
        switchTab(nextBtn.getAttribute("data-tab"));
        nextBtn.focus();
      });
    });

    document.querySelectorAll(".help-btn[data-term]").forEach((btn) => {
      btn.addEventListener("click", () => openPopover(btn.getAttribute("data-term")));
    });

    const heatmapHelpBtn = document.getElementById("btn-heatmap-mitre-help");
    if (heatmapHelpBtn) {
      heatmapHelpBtn.addEventListener("click", openHeatmapMitreHelp);
    }

    document.getElementById("btn-mitre-help").addEventListener("click", openMitreComplexityHelp);

    const footerMetBtn = document.getElementById("btn-footer-metodologia");
    if (footerMetBtn) {
      footerMetBtn.addEventListener("click", openMetodologiaModal);
    }

    document.getElementById("map-color-mode").addEventListener("change", (e) => {
      state.mapa.colorMode = e.target.value;
      renderMapaOnly();
    });
    document.getElementById("map-window-select").addEventListener("change", (e) => {
      state.mapa.windowDays = e.target.value;
      renderMapaOnly();
    });
    document.getElementById("btn-map-zoom-in").addEventListener("click", () => applyZoomMap(1 / 1.35));
    document.getElementById("btn-map-zoom-out").addEventListener("click", () => applyZoomMap(1.35));
    document.getElementById("btn-map-zoom-reset").addEventListener("click", resetMapZoom);

    document.getElementById("btn-expand-map").addEventListener("click", openMapModal);
    document.getElementById("map-modal-close").addEventListener("click", closeOverlays);
    document.getElementById("popover-close").addEventListener("click", closeOverlays);
    document.getElementById("popover-backdrop").addEventListener("click", closeOverlays);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (isAnyOverlayOpen()) {
          closeOverlays();
        } else if (state.mapa.selectedCountry) {
          state.mapa.selectedCountry = null;
          renderMapaOnly();
        }
      }
    });

    document.getElementById("btn-toggle-ranking").addEventListener("click", () => {
      state.mapa.showTop10 = !state.mapa.showTop10;
      renderMapaOnly();
    });

    document.getElementById("mitre-search").addEventListener("input", (e) => {
      state.mitreNet.search = e.target.value;
      renderMitreNetwork();
    });
    document.getElementById("mitre-tactic-select").addEventListener("change", (e) => {
      state.mitreNet.tactic = e.target.value;
      renderMitreNetwork();
    });
    document.getElementById("btn-mitre-clear").addEventListener("click", () => {
      state.mitreNet.selectedId = null;
      state.mitreNet.search = "";
      state.mitreNet.tactic = "todas";
      document.getElementById("mitre-search").value = "";
      document.getElementById("mitre-tactic-select").value = "todas";
      renderMitreNetwork();
    });
    document.getElementById("btn-mitre-metric").addEventListener("click", () => {
      state.mitreNet.metric = state.mitreNet.metric === "complexidade" ? "ocorrencias" : "complexidade";
      renderMitreNetwork();
    });

    document.getElementById("glossary-search").addEventListener("input", (e) => {
      state.glossarySearch = e.target.value;
      renderGlossary();
    });

    document.getElementById("case-search").addEventListener("input", (e) => {
      state.filters.search = e.target.value;
      renderPainel();
    });
    document.getElementById("case-region").addEventListener("change", (e) => {
      state.filters.region = e.target.value;
      renderPainel();
    });
    document.getElementById("case-vector").addEventListener("change", (e) => {
      state.filters.vector = e.target.value;
      renderPainel();
    });

    document.getElementById("wr-case-select").addEventListener("change", (e) => {
      const val = e.target.value;
      state.warroom.caseId = val;
      const found = state.casos.find((c) => c.id === val);
      if (found) {
        state.warroom.vector = found.vetor;
        state.warroom.lgpdImpact = found.lgpd_relevante ? "sim" : "nao";
      }
      state.warroom.stepIndex = 0;
      syncWarroomControls();
      renderWarroom();
    });
    document.getElementById("wr-vector-select").addEventListener("change", (e) => {
      state.warroom.vector = e.target.value;
      if (state.warroom.caseId !== "livre") {
        state.warroom.caseId = "livre";
        document.getElementById("wr-case-select").value = "livre";
      }
      renderWarroom();
    });
    document.getElementById("wr-cobit-slider").addEventListener("input", (e) => {
      state.warroom.cobitLevel = Number(e.target.value);
      renderWarroom();
    });
    document.getElementById("wr-lgpd-impact").addEventListener("change", (e) => {
      state.warroom.lgpdImpact = e.target.value;
      renderWarroom();
    });
    document.getElementById("wr-anpd-porte").addEventListener("change", (e) => {
      state.warroom.anpdDias = Number(e.target.value);
      renderWarroom();
    });
    document.getElementById("wr-prev-step").addEventListener("click", () => {
      if (state.warroom.stepIndex > 0) {
        state.warroom.stepIndex -= 1;
        renderWarroom();
      }
    });
    document.getElementById("wr-next-step").addEventListener("click", () => {
      const maxIdx = getActiveWarroomSequence().length - 1;
      if (state.warroom.stepIndex < maxIdx) {
        state.warroom.stepIndex += 1;
        renderWarroom();
      }
    });
    document.getElementById("btn-print-warroom").addEventListener("click", () => window.print());
    document.getElementById("btn-go-tabletop").addEventListener("click", () => switchTab("tabletop"));

    document.getElementById("tt-scenario-select").addEventListener("change", (e) => initTabletopScenario(e.target.value));
    document.getElementById("tt-anpd-porte").addEventListener("change", (e) => {
      state.tabletop.anpdDias = Number(e.target.value);
      if (state.tabletop.evaluated) evaluateTabletop();
    });
    document.getElementById("tt-eval-btn").addEventListener("click", evaluateTabletop);
    document.getElementById("tt-reset-btn").addEventListener("click", () => {
      initTabletopScenario(state.tabletop.scenarioId);
      showToast("Tabuleiro limpo e baralho reembaralhado.");
    });
    document.getElementById("btn-print-tabletop").addEventListener("click", () => window.print());
  }

  const DATASETS = {
    casos: {
      path: "./data/casos.json",
      fallback: () => [],
      apply(data) {
        state.casos = Array.isArray(data) ? data : [];
        const wrCaseSelect = document.getElementById("wr-case-select");
        clearNode(wrCaseSelect);
        wrCaseSelect.appendChild(el("option", { value: "livre", textContent: "Cenário livre (manual)" }));
        state.casos.forEach((c) => {
          wrCaseSelect.appendChild(el("option", { value: c.id, textContent: `[${c.regiao}] ${c.titulo.slice(0, 72)}` }));
        });
        syncWarroomControls();
      },
      render() {
        renderPainel();
        renderMapaOnly();
        if (!state.loadStatus.auditLog.loading) {
          renderAuditoria();
        }
      },
    },
    saudeFeeds: {
      path: "./data/saude_feeds.json",
      fallback: () => ({ feeds: [] }),
      apply(data) {
        state.saudeFeeds = data && typeof data === "object" ? data : { feeds: [] };
      },
      render() {
        renderFreshnessAndFooter();
        renderFeedsTable();
      },
    },
    auditLog: {
      path: "./data/audit_log.json",
      fallback: () => ({ blocos: [] }),
      apply(data) {
        state.auditLog = data && typeof data === "object" ? data : { blocos: [] };
      },
      render() {
        renderFreshnessAndFooter();
        renderAuditoria();
      },
    },
    cenarios: {
      path: "./data/warroom_cenarios.json",
      fallback: () => [],
      apply(data) {
        state.cenarios = Array.isArray(data) ? data : [];
        const ttSelect = document.getElementById("tt-scenario-select");
        clearNode(ttSelect);
        state.cenarios.forEach((s) => {
          ttSelect.appendChild(el("option", { value: s.id, textContent: s.titulo }));
        });
      },
      render() {
        if (state.cenarios.length) {
          initTabletopScenario(state.tabletop.scenarioId || state.cenarios[0].id);
        } else {
          renderTabletop();
        }
      },
    },
    glossario: {
      path: "./data/glossario.json",
      fallback: () => ({ termos: [], matriz_situacoes: [] }),
      apply(data) {
        state.glossario = data && typeof data === "object" ? data : { termos: [], matriz_situacoes: [] };
        state.termMap = new Map((state.glossario.termos || []).map((t) => [t.id, t]));
      },
      render() {
        renderGlossary();
        renderSituationMatrix();
      },
    },
    mapaPaises: {
      path: "./data/mapa_paises.json",
      fallback: () => ({ viewBox: "0 0 2000 857", paises: [] }),
      apply(data) {
        state.mapaPaises = data && typeof data === "object" ? data : { viewBox: "0 0 2000 857", paises: [] };
        state.mapa.vb = null;
        ensureMapViewBox();
      },
      render() {
        renderFreshnessAndFooter();
        renderMapaOnly();
      },
    },
    mapaAtaques: {
      path: "./data/mapa_ataques.json",
      fallback: () => ({ nao_identificado: 0, paises: [], ataques: [] }),
      apply(data) {
        state.mapaAtaques = data && typeof data === "object" ? data : { nao_identificado: 0, paises: [], ataques: [] };
      },
      render() {
        renderFreshnessAndFooter();
        renderMapaOnly();
      },
    },
    mitreRede: {
      path: "./data/mitre_rede.json",
      fallback: () => ({ metodologia: "", nodes: [], edges: [] }),
      apply(data) {
        state.mitreRede = data && typeof data === "object" ? data : { metodologia: "", nodes: [], edges: [] };
        populateMitreTacticSelect();
      },
      render() {
        renderMitreNetwork();
      },
    },
  };

  async function fetchDataset(key) {
    const cfg = DATASETS[key];
    if (!cfg) return;
    state.loadStatus[key] = { loading: true, error: null };
    cfg.render();
    try {
      const resp = await fetch(cfg.path, { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const json = await resp.json();
      state.loadStatus[key] = { loading: false, error: null };
      cfg.apply(json);
    } catch (err) {
      state.loadStatus[key] = { loading: false, error: `${cfg.path} (${err.message})` };
      cfg.apply(cfg.fallback());
    }
    cfg.render();
  }

  function retryDataset(key) {
    fetchDataset(key);
  }

  function bootstrap() {
    bindEvents();
    populateMitreTacticSelect();
    const wrCaseSelect = document.getElementById("wr-case-select");
    clearNode(wrCaseSelect);
    wrCaseSelect.appendChild(el("option", { value: "livre", textContent: "Cenário livre (manual)" }));
    syncWarroomControls();
    renderWarroom();
    renderFreshnessAndFooter();

    // Carregamento isolado por JSON: falha em um arquivo não trava as demais abas
    Object.keys(DATASETS).forEach((key) => {
      fetchDataset(key);
    });
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
