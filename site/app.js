(() => {
  "use strict";

  const THEME_STORAGE_KEY = "observatorio_theme";
  const ONBOARDING_DISMISSED_KEY = "observatorio_onboarding_dismissed";

  try {
    if (localStorage.getItem(THEME_STORAGE_KEY) === "dark") {
      document.documentElement.setAttribute("data-theme", "dark");
    }
  } catch {
    // localStorage indisponível
  }

  function isDarkTheme() {
    return document.documentElement.getAttribute("data-theme") === "dark";
  }

  function cssVar(name, fallback) {
    const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return val || fallback;
  }

  function syncThemeToggleUi() {
    const dark = isDarkTheme();
    const btn = document.getElementById("btn-theme-toggle");
    const label = document.getElementById("theme-toggle-label");
    if (!btn) return;
    btn.setAttribute("aria-pressed", dark ? "true" : "false");
    if (label) label.textContent = dark ? "Modo claro" : "Modo escuro";
    const moon = btn.querySelector(".theme-icon-moon");
    const sun = btn.querySelector(".theme-icon-sun");
    if (moon) moon.classList.toggle("hidden", dark);
    if (sun) sun.classList.toggle("hidden", !dark);
  }

  function toggleTheme() {
    const nextDark = !isDarkTheme();
    if (nextDark) {
      document.documentElement.setAttribute("data-theme", "dark");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    try {
      localStorage.setItem(THEME_STORAGE_KEY, nextDark ? "dark" : "light");
    } catch {
      // localStorage indisponível
    }
    syncThemeToggleUi();
    renderPainel();
    renderMapaOnly();
    renderMitreNetwork();
    if (activeNodesModalCase && !document.getElementById("case-nodes-modal").classList.contains("hidden")) {
      const graphHost = document.getElementById("case-nodes-graph-host");
      const detailHost = document.getElementById("case-nodes-detail");
      if (graphHost) {
        clearNode(graphHost);
        graphHost.appendChild(renderizarGrafoCaso(activeNodesModalCase, detailHost));
      }
    }
  }

  /* SEÇÃO 1: CONSTANTES, CATÁLOGOS & ESTADO GLOBAL */
  const SVG_NS = "http://www.w3.org/2000/svg";
  const GENESIS_HASH = "0".repeat(64);
  const NORMATIVE_REVIEW_BASE = "Março/2025 (LGPD Art. 48 e Res. CD/ANPD nº 15/2024)";
  const VALID_TABS = ["painel", "mapa-mitre", "warroom", "tabletop", "auditoria"];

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
    "Reconnaissance": "#475569",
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
  let activeNodesModalCase = null;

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
      acoes: "Avaliar formalmente com o DPO se houve violação de dados pessoais com risco ou dano relevante aos titulares (Art. 5º da Res. CD/ANPD nº 15/2024), verificando natureza/sensibilidade dos dados, volume/alcance, eficácia de criptografia/anonimização e potencial de dano.",
      checklist: [
        "DPO: verificar se há dados sensíveis, vulneráveis (crianças/adolescentes/idosos), financeiros, credenciais ou larga escala.",
        "Segurança: comprovar tecnicamente se criptografia/anonimização prévia manteve os dados ininteligíveis sem exposição de chaves.",
        "Comitê: deliberar formalmente entre Ramo 5A (Registro interno por 5 anos) ou Ramo 5B (Comunicar ANPD e titulares, com eventual comunicação preliminar).",
      ],
    },
    {
      id: "n5a",
      titulo: "5A. Registro Interno (5 anos)",
      codigos: ["Registro 5 anos", "Art. 46 LGPD", "MEA02"],
      acoes: "Sem risco ou dano relevante aos titulares: NÃO comunicar o incidente à ANPD NÃO dispensa o controlador da obrigação legal de manter registro interno formal do incidente pelo prazo regulatório mínimo de 5 (cinco) anos (Art. 10 da Res. CD/ANPD nº 15/2024).",
      checklist: [
        "DPO: formalizar no registro interno a descrição, dados avaliados, medidas de segurança e fundamentação técnico-jurídica da não comunicação (Art. 10, § 1º).",
        "Auditoria/GRC: arquivar ata, logs e hashes de evidência pelo prazo regulatório mínimo de 5 anos.",
        "TI/Forense: executar plano de correção de causa raiz e monitorar novos indícios (fatos supervenientes com risco relevante reabrem o prazo de comunicação).",
      ],
    },
    {
      id: "n5b",
      titulo: "5B. Comunicar ANPD e Titulares",
      codigos: ["RS.CO", "Prazo 3 / 6 dias úteis", "Prazo 20 dias úteis"],
      acoes: "Com risco ou dano relevante: protocolar comunicação à ANPD e comunicar os titulares afetados em até 3 dias úteis da ciência (6 dias úteis para EPP — Arts. 6º e 9º Res. 15/2024). Se a perícia ainda estiver em curso, realizar comunicação preliminar no prazo inicial e complementar as informações em até 20 dias úteis (40 dias úteis para EPP), mantendo também o registro interno por 5 anos.",
      checklist: [
        "DPO: protocolar comunicação completa ou preliminar à ANPD em até 3 dias úteis (6 dias úteis para EPP).",
        "Comunicação & DPO: comunicar diretamente os titulares em linguagem simples sobre dados afetados, riscos, medidas de mitigação, orientações de autoproteção e contato do DPO (Art. 9º).",
        "Forense & Jurídico: protocolar complementação das informações preliminares em até 20 dias úteis (dobro do prazo para EPP — Art. 6º, § 3º) e reter o registro interno por 5 anos.",
      ],
    },
  ];

  const state = {
    activeTab: "painel",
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
      vb: null,
    },
    warroom: {
      caseId: "livre",
      vector: "ransomware",
      cobitLevel: 3,
      lgpdImpact: "sim",
      anpdDias: 3,
      stepIndex: 0,
      checkedItems: {},
      urlExplicitVector: false,
      urlExplicitRamo: false,
      triage: {
        envolveDados: true,
        volumeRelevante: true,
        criptografiaEficaz: false,
        riscoDano: true,
        manualOverride: false,
      },
    },
    tabletop: {
      scenarioId: "",
      anpdDias: 3,
      placements: {},
      deckOrder: [],
      selectedCardId: null,
      evaluated: false,
      hintsUsed: 0,
      progress: {},
      confirmResetPending: false,
      confirmResetTimer: null,
      crisis: {
        remainingSec: 180,
        running: false,
        intervalId: null,
        expiredAnnounced: false,
      },
    },
  };

  /* SEÇÃO 2: UTILITÁRIOS DOM, FORMATAÇÃO & EXPORTAÇÃO CLIENT-SIDE */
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

  function downloadBlobFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const blobUrl = URL.createObjectURL(blob);
    const link = el("a", { href: blobUrl, download: filename, className: "hidden" });
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(blobUrl), 1500);
  }

  /* SEÇÃO 3: SINCRONIZAÇÃO DE URL (HASH/QUERY), NAVEGAÇÃO & MODAIS A11Y */
  let isApplyingUrlState = false;

  function parseUrlHashAndQuery() {
    const rawHash = (window.location.hash || "").replace(/^#/, "");
    const qIdx = rawHash.indexOf("?");
    const rawTab = (qIdx >= 0 ? rawHash.slice(0, qIdx) : rawHash).trim().toLowerCase();
    const hashQuery = qIdx >= 0 ? rawHash.slice(qIdx + 1) : "";
    const tab = VALID_TABS.includes(rawTab) ? rawTab : "painel";
    const fallbackSearch = rawHash ? "" : (window.location.search || "").replace(/^\?/, "");
    const params = new URLSearchParams(hashQuery || fallbackSearch);
    return { tab, params, hasExplicitUrlState: Boolean(rawHash || fallbackSearch) };
  }

  function syncUrlFromState() {
    if (isApplyingUrlState) return;
    const tab = VALID_TABS.includes(state.activeTab) ? state.activeTab : "painel";
    const params = new URLSearchParams();

    if (tab === "painel") {
      if (state.filters.country) params.set("pais", state.filters.country);
      if (state.filters.region !== "todos") params.set("regiao", state.filters.region);
      if (state.filters.vector !== "todos") params.set("vetor", state.filters.vector);
      if (state.filters.nist) params.set("nist", state.filters.nist);
      if (state.filters.mitre) params.set("mitre", state.filters.mitre);
      if (state.filters.cobit) params.set("cobit", state.filters.cobit);
      if (state.filters.search.trim()) params.set("q", state.filters.search.trim());
    } else if (tab === "mapa-mitre") {
      if (state.mapa.selectedCountry) params.set("pais", state.mapa.selectedCountry);
      if (state.mapa.windowDays !== "30") params.set("janela", state.mapa.windowDays);
      if (state.mapa.colorMode !== "volume") params.set("modo", state.mapa.colorMode);
      if (state.mitreNet.tactic && state.mitreNet.tactic !== "todas") params.set("tatica", state.mitreNet.tactic);
      if (state.mitreNet.selectedId) params.set("tec", state.mitreNet.selectedId);
    } else if (tab === "warroom") {
      if (state.warroom.caseId && state.warroom.caseId !== "livre") params.set("caso", state.warroom.caseId);
      params.set("vetor", state.warroom.vector);
      params.set("ramo", state.warroom.lgpdImpact === "sim" ? "5b" : "5a");
      if (state.warroom.anpdDias !== 3) params.set("porte", String(state.warroom.anpdDias));
      if (state.warroom.cobitLevel !== 3) params.set("cobit", String(state.warroom.cobitLevel));
    } else if (tab === "tabletop") {
      if (state.tabletop.scenarioId) params.set("cenario", state.tabletop.scenarioId);
      if (state.tabletop.anpdDias !== 3) params.set("porte", String(state.tabletop.anpdDias));
    }

    const qs = params.toString();
    const targetHash = qs ? `#${tab}?${qs}` : `#${tab}`;
    if (!window.location.hash && tab === "painel" && !qs) return;
    if (window.location.hash !== targetHash) {
      window.history.replaceState(null, "", `${window.location.pathname}${targetHash}`);
    }
  }

  function applyStateFromUrl(shouldReRender = false) {
    const { tab, params, hasExplicitUrlState } = parseUrlHashAndQuery();
    if (!hasExplicitUrlState && !shouldReRender) return;

    isApplyingUrlState = true;
    const validVectors = Object.keys(VECTOR_LABELS);
    const validRegions = ["todos", "Brasil", "LATAM", "Global"];
    const validNist = ["GV", "ID", "PR", "DE", "RS", "RC"];
    const validCobit = ["EDM", "APO", "BAI", "DSS", "MEA"];

    if (tab === "painel") {
      const pais = (params.get("pais") || "").trim().toUpperCase();
      state.filters.country = /^[A-Z]{2}$/.test(pais) ? pais : null;
      const reg = params.get("regiao") || "todos";
      state.filters.region = validRegions.includes(reg) ? reg : "todos";
      const vet = params.get("vetor") || "todos";
      state.filters.vector = validVectors.includes(vet) ? vet : "todos";
      const nist = params.get("nist") || "";
      state.filters.nist = validNist.includes(nist) ? nist : null;
      const mitre = params.get("mitre") || "";
      state.filters.mitre = MITRE_TACTICS.includes(mitre) ? mitre : null;
      const cobit = params.get("cobit") || "";
      state.filters.cobit = validCobit.includes(cobit) ? cobit : null;
      state.filters.search = (params.get("q") || "").slice(0, 80);

      document.getElementById("case-region").value = state.filters.region;
      document.getElementById("case-vector").value = state.filters.vector;
      document.getElementById("case-search").value = state.filters.search;
    } else if (tab === "mapa-mitre") {
      const pais = (params.get("pais") || "").trim().toUpperCase();
      state.mapa.selectedCountry = /^[A-Z]{2}$/.test(pais) ? pais : null;
      const jan = params.get("janela") || "30";
      state.mapa.windowDays = ["30", "90", "all"].includes(jan) ? jan : "30";
      const modo = params.get("modo") || "volume";
      state.mapa.colorMode = ["volume", "criticidade"].includes(modo) ? modo : "volume";
      const tat = params.get("tatica") || "todas";
      state.mitreNet.tactic = MITRE_TACTICS.includes(tat) ? tat : "todas";
      const tec = (params.get("tec") || "").trim().toUpperCase();
      state.mitreNet.selectedId = /^T\d{4}(\.\d{3})?$/.test(tec) ? tec : null;

      document.getElementById("map-window-select").value = state.mapa.windowDays;
      document.getElementById("map-color-mode").value = state.mapa.colorMode;
    } else if (tab === "warroom") {
      const caso = (params.get("caso") || "").trim();
      state.warroom.caseId = caso ? caso.slice(0, 80) : "livre";
      const vet = params.get("vetor") || "";
      state.warroom.urlExplicitVector = validVectors.includes(vet);
      if (state.warroom.urlExplicitVector) state.warroom.vector = vet;
      const porte = params.get("porte");
      state.warroom.anpdDias = porte === "6" ? 6 : 3;
      const cobitLvl = params.get("cobit");
      state.warroom.cobitLevel = cobitLvl && /^[0-5]$/.test(cobitLvl) ? Number(cobitLvl) : 3;
      const ramo = (params.get("ramo") || "").toLowerCase();
      state.warroom.urlExplicitRamo = ramo === "5a" || ramo === "5b";
      if (state.warroom.urlExplicitRamo) {
        const is5b = ramo === "5b";
        presetWarroomTriageForContext(state.warroom.vector, is5b);
        state.warroom.lgpdImpact = is5b ? "sim" : "nao";
      } else if (state.warroom.caseId !== "livre" && state.casos.length) {
        const found = state.casos.find((c) => c.id === state.warroom.caseId);
        if (found) {
          if (!state.warroom.urlExplicitVector) state.warroom.vector = found.vetor;
          presetWarroomTriageForContext(state.warroom.vector, Boolean(found.lgpd_relevante));
          state.warroom.lgpdImpact = found.lgpd_relevante ? "sim" : "nao";
        }
      }
      syncWarroomControls();
    } else if (tab === "tabletop") {
      const cen = (params.get("cenario") || "").trim();
      if (cen) state.tabletop.scenarioId = cen.slice(0, 80);
      const porte = params.get("porte");
      state.tabletop.anpdDias = porte === "6" ? 6 : 3;
      document.getElementById("tt-anpd-porte").value = String(state.tabletop.anpdDias);
    }

    switchTab(tab, true);
    isApplyingUrlState = false;

    if (shouldReRender) {
      if (tab === "painel") renderPainel();
      else if (tab === "mapa-mitre") {
        renderMapaOnly();
        renderMitreNetwork();
      } else if (tab === "warroom") renderWarroom();
      else if (tab === "tabletop" && state.cenarios.length) {
        initTabletopScenario(state.tabletop.scenarioId || state.cenarios[0].id);
      }
    }
  }

  function switchTab(tabName, skipUrlSync = false) {
    const validTab = VALID_TABS.includes(tabName) ? tabName : "painel";
    if (state.activeTab === "tabletop" && validTab !== "tabletop") {
      pauseCrisisTimer();
    }
    state.activeTab = validTab;
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const active = btn.getAttribute("data-tab") === validTab;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.setAttribute("tabindex", active ? "0" : "-1");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${validTab}`);
    });
    if (!skipUrlSync) {
      syncUrlFromState();
    }
  }

  function findTerm(key) {
    if (!key) return null;
    if (state.termMap.has(key)) return state.termMap.get(key);
    const low = key.toLowerCase();
    return state.glossario.termos.find(
      (t) => t.id.toLowerCase() === low || t.sigla.toLowerCase() === low
    ) || null;
  }

  function prepareOverlayOpen(targetId) {
    if (!isAnyOverlayOpen()) {
      lastFocusedTrigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    }
    ["term-popover", "map-modal", "mitre-modal", "case-nodes-modal"].forEach((id) => {
      if (id !== targetId) document.getElementById(id).classList.add("hidden");
    });
    if (targetId !== "case-nodes-modal") {
      activeNodesModalCase = null;
    }
    document.getElementById("popover-backdrop").classList.remove("hidden");
    document.getElementById(targetId).classList.remove("hidden");
  }

  function openCustomPopover(titulo, paragrafos) {
    const title = document.getElementById("popover-title");
    const body = document.getElementById("popover-body");
    title.textContent = titulo;
    clearNode(body);
    paragrafos.forEach((p) => {
      if (typeof p === "string") body.appendChild(el("p", { textContent: p }));
      else body.appendChild(p);
    });
    prepareOverlayOpen("term-popover");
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
    const host = document.getElementById("map-modal-host");
    clearNode(host);
    const windowStats = computeMapWindowStats();
    host.appendChild(buildWorldMapSvg(true, windowStats));
    updateModalSelectionSummary(windowStats);
    prepareOverlayOpen("map-modal");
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
      !document.getElementById("map-modal").classList.contains("hidden") ||
      !document.getElementById("mitre-modal").classList.contains("hidden") ||
      !document.getElementById("case-nodes-modal").classList.contains("hidden")
    );
  }

  function getActiveOverlayDialog() {
    const pop = document.getElementById("term-popover");
    if (pop && !pop.classList.contains("hidden")) return pop;
    const mapMod = document.getElementById("map-modal");
    if (mapMod && !mapMod.classList.contains("hidden")) return mapMod;
    const mitreMod = document.getElementById("mitre-modal");
    if (mitreMod && !mitreMod.classList.contains("hidden")) return mitreMod;
    const nodesMod = document.getElementById("case-nodes-modal");
    if (nodesMod && !nodesMod.classList.contains("hidden")) return nodesMod;
    return null;
  }

  function trapFocusInDialog(e) {
    const dialog = getActiveOverlayDialog();
    if (!dialog) return;
    const focusables = Array.from(
      dialog.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')
    );
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }

  function closeOverlays(restoreFocus = true) {
    const wasOpen = isAnyOverlayOpen();
    document.getElementById("popover-backdrop").classList.add("hidden");
    document.getElementById("term-popover").classList.add("hidden");
    document.getElementById("map-modal").classList.add("hidden");
    document.getElementById("mitre-modal").classList.add("hidden");
    document.getElementById("case-nodes-modal").classList.add("hidden");
    activeNodesModalCase = null;
    if (restoreFocus && wasOpen && lastFocusedTrigger && typeof lastFocusedTrigger.focus === "function") {
      lastFocusedTrigger.focus();
      lastFocusedTrigger = null;
    } else if (!restoreFocus) {
      lastFocusedTrigger = null;
    }
  }

  function simulateCaseInWarroom(c) {
    if (!c) return;
    state.warroom.caseId = c.id;
    state.warroom.vector = c.vetor;
    state.warroom.checkedItems = {};
    presetWarroomTriageForContext(c.vetor, Boolean(c.lgpd_relevante));
    state.warroom.lgpdImpact = c.lgpd_relevante ? "sim" : "nao";
    state.warroom.stepIndex = 0;
    syncWarroomControls();
    renderWarroom();
    switchTab("warroom");
    showToast("Caso carregado na Sala de Guerra.");
  }

  const NIST_FUNC_FALLBACK = {
    GV: "Governança e papéis",
    ID: "Identificação de riscos",
    PR: "Proteção e controles",
    DE: "Detecção contínua",
    RS: "Resposta a incidentes",
    RC: "Recuperação operacional",
  };

  const COBIT_DOM_FALLBACK = {
    EDM: "Avaliar, Dirigir e Monitorar",
    APO: "Alinhar, Planejar e Organizar",
    BAI: "Construir, Adquirir e Implementar",
    DSS: "Entregar, Servir e Suportar",
    MEA: "Monitorar e Avaliar",
  };

  function truncateLabel(text, maxLen) {
    const s = String(text || "").trim();
    if (s.length <= maxLen) return s;
    return `${s.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…`;
  }

  function normalizeTagList(arr) {
    if (!Array.isArray(arr)) return [];
    const seen = new Set();
    const out = [];
    arr.forEach((item) => {
      if (typeof item !== "string") return;
      const clean = item.trim();
      if (!clean) return;
      const key = clean.toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      out.push(clean);
    });
    return out;
  }

  function wrapSvgText(text, maxChars, maxLines) {
    const words = String(text || "").trim().split(/\s+/).filter(Boolean);
    if (!words.length || maxLines <= 0) return [];
    const lines = [];
    let current = "";
    for (let i = 0; i < words.length; i += 1) {
      const w = words[i];
      const candidate = current ? `${current} ${w}` : w;
      if (candidate.length <= maxChars) {
        current = candidate;
      } else {
        if (current) {
          lines.push(truncateLabel(current, maxChars));
          current = w;
        } else {
          lines.push(truncateLabel(w, maxChars));
          current = "";
        }
        if (lines.length === maxLines - 1 && current) {
          const rest = [current, ...words.slice(i + 1)].join(" ");
          lines.push(truncateLabel(rest, maxChars));
          return lines;
        }
        if (lines.length >= maxLines) {
          return lines.slice(0, maxLines);
        }
      }
    }
    if (current && lines.length < maxLines) {
      lines.push(truncateLabel(current, maxChars));
    }
    return lines.slice(0, maxLines);
  }

  function describeUnmappedNode(kind) {
    const fwMap = {
      mitre: "MITRE ATT&CK",
      nist: "NIST CSF 2.0",
      cobit: "COBIT 2019",
    };
    const fw = fwMap[kind] || "Framework";
    return {
      framework: fw,
      badgeClass: "badge-gray",
      code: "Não mapeado",
      title: `${fw} — Não mapeado`,
      shortLabel: "Sem tags registradas",
      subLabel: "",
      explicacao: `Nenhuma tag de ${fw} foi mapeada para este incidente na base atual.`,
      meta: "",
      isUnmapped: true,
    };
  }

  function getRecommendedNodeAction(kind, code, caso, tatica) {
    const vec = (caso && caso.vetor) || "geral";
    if (kind === "caso") {
      const byVec = {
        ransomware: "Isolar segmentos afetados, preservar evidências voláteis e validar integridade de backups offline antes de restaurar.",
        vuln: "Confirmar exposição do ativo, aplicar patch ou mitigação emergencial e varrer indicadores de comprometimento.",
        vazamento: "Revogar credenciais/chaves expostas, restringir o repositório em nuvem e inventariar dados pessoais afetados.",
        phishing: "Revogar sessões e tokens ativos, forçar redefinição de senha com MFA resistente a phishing e rastrear acessos anômalos.",
        supply: "Bloquear artefatos ou integrações comprometidas, rotacionar segredos e auditar dependências afetadas.",
        ddos: "Acionar mitigação de borda/anti-DDoS, filtrar tráfego anômalo e monitorar disponibilidade dos serviços críticos.",
      };
      return byVec[vec] || "Acionar triagem técnica, preservar logs e avaliar impacto regulatório conforme a LGPD.";
    }

    if (kind === "mitre") {
      const tac = (tatica || "").toLowerCase();
      if (tac.includes("initial access") || tac.includes("acesso inicial")) {
        return vec === "phishing"
          ? "Bloquear remetentes/domínios maliciosos, reforçar MFA e revisar logs de autenticação suspeita."
          : "Fechar a superfície de entrada exposta, aplicar correções de borda e auditar conexões iniciais.";
      }
      if (tac.includes("credential") || tac.includes("credenciais")) {
        return "Revogar tokens e sessões privilegiadas, rotacionar senhas e monitorar movimentação lateral.";
      }
      if (tac.includes("impact") || tac.includes("impacto")) {
        return vec === "ransomware"
          ? "Isolar hosts comprometidos para conter cifragem e iniciar recuperação a partir de backups imutáveis."
          : "Ativar plano de contingência operacional e proteger a integridade dos serviços críticos.";
      }
      if (tac.includes("exfiltration") || tac.includes("exfiltra")) {
        return "Bloquear canais de saída não autorizados, capturar evidências de tráfego e acionar o DPO para avaliação LGPD.";
      }
      if (tac.includes("execution") || tac.includes("execução") || tac.includes("persistence") || tac.includes("persistência")) {
        return "Encerrar processos maliciosos, remover mecanismos de persistência e coletar artefatos para perícia.";
      }
      return "Correlacionar telemetria desta técnica com logs de endpoint/rede e conter a cadeia de ataque.";
    }

    if (kind === "nist") {
      const prefix = String(code || "").slice(0, 2).toUpperCase();
      const byNist = {
        GV: "Alinhar o comitê de crise, papéis de decisão e obrigações de comunicação regulatória.",
        ID: "Mapear ativos críticos, dependências e dados pessoais potencialmente expostos neste vetor.",
        PR: "Aplicar controles preventivos imediatos (segmentação, MFA, patches ou bloqueio de acesso).",
        DE: "Ampliar detecção e correlação de alertas para identificar a extensão completa do incidente.",
        RS: "Executar contenção técnica coordenada, preservar evidências e preparar comunicações oficiais.",
        RC: "Restaurar serviços em ambiente validado e registrar lições aprendidas para evitar reincidência.",
      };
      return byNist[prefix] || "Aplicar o controle NIST CSF 2.0 correspondente para estruturar a resposta e a recuperação.";
    }

    const prefix = String(code || "").slice(0, 3).toUpperCase();
    const byCobit = {
      EDM: "Garantir supervisão da alta direção sobre apetite a risco, priorização e prestação de contas.",
      APO: "Ajustar políticas, gestão de riscos e alinhamento com terceiros para reduzir a exposição no vetor.",
      BAI: "Gerenciar mudanças emergenciais, correções e continuidade de capacidade sem perder rastreabilidade.",
      DSS: "Conduzir operações de segurança, resposta a incidentes e continuidade de serviços com papéis definidos.",
      MEA: "Monitorar conformidade, auditar evidências e formalizar registros regulatórios (ex.: ANPD/LGPD).",
    };
    return byCobit[prefix] || "Assegurar governança e rastreabilidade das decisões de resposta sob o domínio COBIT 2019.";
  }

  function describeCorrelationNode(kind, code, caso) {
    if (kind === "caso") {
      const vec = VECTOR_LABELS[caso.vetor] || caso.vetor || "Incidente";
      const crit = CRITICIDADE_LABELS[caso.criticidade] || caso.severidade || "Não classificada";
      const cves = (caso.cves || []).length ? caso.cves.slice(0, 2).join(", ") : (caso.fonte || caso.id || "Caso");
      return {
        framework: "Caso Central",
        badgeClass: "badge-blue",
        code: cves,
        title: caso.titulo || "Incidente sem título",
        shortLabel: vec,
        subLabel: `Criticidade: ${crit}`,
        explicacao: caso.resumo || "Incidente curado registrado no observatório.",
        meta: `Região: ${caso.regiao || "Global"} • Fonte: ${caso.fonte || "Curadoria"} • Data: ${caso.data || "—"}`,
        recommendedAction: getRecommendedNodeAction("caso", cves, caso, ""),
        isUnmapped: false,
      };
    }

    if (kind === "mitre") {
      const term = findTerm(code);
      const mitreNode = (state.mitreRede.nodes || []).find((n) => n.id === code);
      const tatica = (mitreNode && mitreNode.tatica) || "";
      const nome = (mitreNode && mitreNode.nome_pt) || (term && term.nome_pt) || tatica || "Técnica MITRE ATT&CK";
      const metaParts = [];
      if (term && term.onde_aparece) metaParts.push(`Onde aparece: ${term.onde_aparece}`);
      if (term && term.exemplo_pratico) metaParts.push(`Exemplo: ${term.exemplo_pratico}`);
      return {
        framework: "MITRE ATT&CK",
        badgeClass: "fw-chip fw-mitre",
        code,
        title: `${code} — ${nome}`,
        shortLabel: tatica || nome,
        subLabel: tatica && nome !== tatica ? nome : "",
        explicacao: (term && term.explicacao_didatica) || `${nome}${tatica ? ` (${tatica})` : ""}: técnica adversária associada à cadeia deste incidente.`,
        meta: metaParts.join(" • "),
        recommendedAction: getRecommendedNodeAction("mitre", code, caso, tatica),
      };
    }

    if (kind === "nist") {
      const prefix = code.slice(0, 2).toUpperCase();
      const term = findTerm(code) || findTerm(`nist-${prefix.toLowerCase()}`);
      const fallback = NIST_FUNC_FALLBACK[prefix] || "Controle NIST CSF 2.0";
      const nome = (term && term.nome_pt) || fallback;
      return {
        framework: "NIST CSF 2.0",
        badgeClass: "fw-chip fw-nist",
        code,
        title: `${code} — ${nome}`,
        shortLabel: nome,
        subLabel: "",
        explicacao: (term && term.explicacao_didatica) || `${nome}: categoria do NIST CSF 2.0 impactada pelo incidente para orientar prevenção, detecção ou resposta.`,
        meta: term && term.exemplo_pratico ? `Exemplo: ${term.exemplo_pratico}` : "",
        recommendedAction: getRecommendedNodeAction("nist", code, caso, ""),
      };
    }

    const prefix = code.slice(0, 3).toUpperCase();
    const term = findTerm(code) || findTerm(`cobit-${prefix.toLowerCase()}`);
    const fallback = COBIT_DOM_FALLBACK[prefix] || "Objetivo COBIT 2019";
    const nome = (term && term.nome_pt) || fallback;
    return {
      framework: "COBIT 2019",
      badgeClass: "fw-chip fw-cobit",
      code,
      title: `${code} — ${nome}`,
      shortLabel: nome,
      subLabel: "",
      explicacao: (term && term.explicacao_didatica) || `${nome}: objetivo de governança e gestão do COBIT 2019 responsável pela execução e prestação de contas.`,
      meta: term && term.exemplo_pratico ? `Exemplo: ${term.exemplo_pratico}` : "",
      recommendedAction: getRecommendedNodeAction("cobit", code, caso, ""),
    };
  }

  function renderCaseNodesDetail(detailHost, info) {
    clearNode(detailHost);
    if (!info) {
      detailHost.appendChild(
        el("p", {
          className: "muted-text",
          textContent: "Clique em qualquer nó do diagrama para destacar suas conexões e consultar a explicação do termo no glossário.",
        })
      );
      return;
    }
    detailHost.appendChild(
      el("div", { className: "case-nodes-detail-head" }, [
        el("span", {
          className: info.badgeClass.startsWith("fw-") ? info.badgeClass : `badge ${info.badgeClass}`,
          textContent: info.framework,
        }),
        el("strong", { textContent: info.title }),
      ])
    );
    detailHost.appendChild(el("p", { textContent: info.explicacao }));
    if (info.meta) {
      detailHost.appendChild(el("p", { className: "glossary-meta", textContent: info.meta }));
    }
    if (info.recommendedAction) {
      detailHost.appendChild(
        el("p", { className: "case-node-action" }, [
          el("strong", { textContent: "Ação recomendada neste vetor: " }),
          info.recommendedAction,
        ])
      );
    }
  }

  function renderizarGrafoCaso(caso, detailHost) {
    const targetDetailHost = detailHost || document.getElementById("case-nodes-detail");
    const mitreList = normalizeTagList(caso.mitre);
    const nistList = normalizeTagList(caso.nist);
    const cobitList = normalizeTagList(caso.cobit);

    const colSpecs = [
      { kind: "caso", x: 16, w: 208, header: "1. CASO", headerFill: cssVar("--primary", "#1d4ed8"), items: [caso.id || "caso"] },
      { kind: "mitre", x: 256, w: 208, header: "2. MITRE ATT&CK", headerFill: cssVar("--mitre-fg", "#334155"), items: mitreList },
      { kind: "nist", x: 496, w: 210, header: "3. NIST CSF 2.0", headerFill: cssVar("--nist-fg", "#075985"), items: nistList },
      { kind: "cobit", x: 738, w: 206, header: "4. COBIT 2019", headerFill: cssVar("--cobit-fg", "#166534"), items: cobitList },
    ];

    const maxRows = Math.max(1, mitreList.length, nistList.length, cobitList.length);
    const nodeH = 68;
    const casoH = 108;
    const rowGap = 16;
    const topY = 44;
    const bottomPad = 20;
    const contentH = Math.max(casoH, maxRows * nodeH + (maxRows - 1) * rowGap);
    const svgH = topY + contentH + bottomPad;

    const nodes = [];
    const colNodes = [[], [], [], []];

    colSpecs.forEach((col, colIdx) => {
      const h = col.kind === "caso" ? casoH : nodeH;
      const entries = col.items.length
        ? col.items.map((code) => ({ code, isUnmapped: false }))
        : [{ code: "Não mapeado", isUnmapped: true }];
      const count = entries.length;
      const totalH = count * h + (count - 1) * rowGap;
      const startY = topY + (contentH - totalH) / 2;
      entries.forEach((entry, idx) => {
        const y = startY + idx * (h + rowGap);
        const info = entry.isUnmapped
          ? describeUnmappedNode(col.kind)
          : describeCorrelationNode(col.kind, entry.code, caso);
        const nodeObj = {
          id: `${col.kind}:${entry.isUnmapped ? "__unmapped__" : entry.code}:${idx}`,
          colIdx,
          kind: col.kind,
          isUnmapped: entry.isUnmapped,
          x: col.x,
          y,
          w: col.w,
          h,
          info,
        };
        nodes.push(nodeObj);
        colNodes[colIdx].push(nodeObj);
      });
    });

    const edges = [];
    for (let i = 0; i < colNodes.length - 1; i += 1) {
      colNodes[i].forEach((fromNode) => {
        colNodes[i + 1].forEach((toNode) => {
          edges.push({ from: fromNode, to: toNode });
        });
      });
    }

    const caseTitle = caso.titulo || "Incidente sem título";
    const svg = svgEl("svg", {
      viewBox: `0 0 960 ${svgH}`,
      role: "img",
      "aria-label": `Diagrama de correlação em 4 colunas para ${caseTitle}`,
    });

    svg.appendChild(svgEl("rect", { x: 0, y: 0, width: 960, height: svgH, rx: 10, fill: cssVar("--bg-page", "#f8fafc") }));

    colSpecs.forEach((col) => {
      svg.appendChild(svgEl("text", {
        x: col.x + col.w / 2,
        y: 26,
        "text-anchor": "middle",
        "font-size": "11.5",
        "font-weight": "700",
        fill: col.headerFill,
      }, col.header));
    });

    const edgesLayer = svgEl("g");
    const edgeColorDefault = cssVar("--border", "#cbd5e1");
    const edgeColorActive = cssVar("--primary", "#1d4ed8");
    const edgeElements = edges.map((edge) => {
      const x1 = edge.from.x + edge.from.w;
      const y1 = edge.from.y + edge.from.h / 2;
      const x2 = edge.to.x;
      const y2 = edge.to.y + edge.to.h / 2;
      const cx = (x1 + x2) / 2;
      const edgeAttrs = {
        d: `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`,
        class: "case-edge-path",
        stroke: edgeColorDefault,
        "stroke-width": "1.8",
        opacity: edge.from.isUnmapped || edge.to.isUnmapped ? "0.55" : "0.85",
      };
      if (edge.from.isUnmapped || edge.to.isUnmapped) {
        edgeAttrs["stroke-dasharray"] = "4 3";
      }
      const path = svgEl("path", edgeAttrs);
      edgesLayer.appendChild(path);
      return { edge, path };
    });
    svg.appendChild(edgesLayer);

    const nodesLayer = svgEl("g");
    let selectedNodeId = null;
    const nodeElements = [];

    function getNodePalette(kind, isUnmapped) {
      if (isUnmapped) {
        return {
          fill: cssVar("--bg-page", "#f8fafc"),
          stroke: cssVar("--border", "#cbd5e1"),
          titleFill: cssVar("--text-muted", "#64748b"),
          subFill: cssVar("--text-muted", "#94a3b8"),
        };
      }
      if (kind === "caso") {
        return {
          fill: cssVar("--primary", "#1d4ed8"),
          stroke: cssVar("--primary-hover", "#1e40af"),
          titleFill: "#ffffff",
          subFill: "#dbeafe",
        };
      }
      if (kind === "nist") {
        return {
          fill: cssVar("--nist-bg", "#e0f2fe"),
          stroke: cssVar("--nist-border", "#7dd3fc"),
          titleFill: cssVar("--nist-fg", "#075985"),
          subFill: cssVar("--nist-accent", "#0369a1"),
        };
      }
      if (kind === "cobit") {
        return {
          fill: cssVar("--cobit-bg", "#dcfce7"),
          stroke: cssVar("--cobit-border", "#86efac"),
          titleFill: cssVar("--cobit-fg", "#166534"),
          subFill: cssVar("--cobit-accent", "#15803d"),
        };
      }
      return {
        fill: cssVar("--mitre-bg", "#f1f5f9"),
        stroke: cssVar("--mitre-border", "#cbd5e1"),
        titleFill: cssVar("--mitre-fg", "#1e293b"),
        subFill: cssVar("--mitre-accent", "#475569"),
      };
    }

    function applySelection() {
      const connectedIds = new Set();
      if (selectedNodeId) connectedIds.add(selectedNodeId);

      edgeElements.forEach(({ edge, path }) => {
        const isConnected = selectedNodeId && (edge.from.id === selectedNodeId || edge.to.id === selectedNodeId);
        const baseOpacity = edge.from.isUnmapped || edge.to.isUnmapped ? "0.55" : "0.85";
        if (isConnected) {
          connectedIds.add(edge.from.id);
          connectedIds.add(edge.to.id);
          path.setAttribute("stroke", edgeColorActive);
          path.setAttribute("stroke-width", "2.6");
          path.setAttribute("opacity", "1");
        } else if (selectedNodeId) {
          path.setAttribute("stroke", edgeColorDefault);
          path.setAttribute("stroke-width", "1.5");
          path.setAttribute("opacity", "0.14");
        } else {
          path.setAttribute("stroke", edgeColorDefault);
          path.setAttribute("stroke-width", "1.8");
          path.setAttribute("opacity", baseOpacity);
        }
      });

      const caseSelStroke = cssVar("--text-main", "#0f172a");
      nodeElements.forEach(({ node, g, rect, baseStroke }) => {
        if (!selectedNodeId) {
          g.setAttribute("opacity", "1");
          rect.setAttribute("stroke", baseStroke);
          rect.setAttribute("stroke-width", "1.5");
        } else if (node.id === selectedNodeId) {
          g.setAttribute("opacity", "1");
          rect.setAttribute("stroke", node.kind === "caso" ? caseSelStroke : edgeColorActive);
          rect.setAttribute("stroke-width", "2.6");
        } else if (connectedIds.has(node.id)) {
          g.setAttribute("opacity", "1");
          rect.setAttribute("stroke", baseStroke);
          rect.setAttribute("stroke-width", "1.8");
        } else {
          g.setAttribute("opacity", "0.3");
          rect.setAttribute("stroke", baseStroke);
          rect.setAttribute("stroke-width", "1.5");
        }
      });

      const activeNode = nodeElements.find((item) => item.node.id === selectedNodeId);
      if (targetDetailHost) {
        renderCaseNodesDetail(targetDetailHost, activeNode ? activeNode.node.info : null);
      }
    }

    nodes.forEach((n) => {
      const pal = getNodePalette(n.kind, n.isUnmapped);
      const gAttrs = {
        class: "case-node-g",
        "data-kind": n.kind,
        tabindex: "0",
        role: "button",
        "aria-label": `${n.info.framework}: ${n.info.title}`,
      };
      if (n.isUnmapped) {
        gAttrs["data-unmapped"] = "true";
      }
      const g = svgEl("g", gAttrs);
      const rect = svgEl("rect", {
        x: n.x,
        y: n.y,
        width: n.w,
        height: n.h,
        rx: 9,
        fill: pal.fill,
        stroke: pal.stroke,
        "stroke-width": "1.5",
      });
      g.appendChild(rect);
      g.appendChild(svgEl("title", {}, `${n.info.title}\n${n.info.shortLabel}`));

      if (n.kind === "caso") {
        g.appendChild(svgEl("text", {
          x: n.x + 12,
          y: n.y + 20,
          "font-size": "10.5",
          "font-weight": "700",
          fill: pal.subFill,
        }, truncateLabel(n.info.code, 26)));

        const titleLines = wrapSvgText(n.info.title, 26, 2);
        titleLines.forEach((line, li) => {
          g.appendChild(svgEl("text", {
            x: n.x + 12,
            y: n.y + 40 + li * 16,
            "font-size": "12",
            "font-weight": "700",
            fill: pal.titleFill,
          }, line));
        });

        g.appendChild(svgEl("text", {
          x: n.x + 12,
          y: n.y + 80,
          "font-size": "10.5",
          fill: pal.subFill,
        }, truncateLabel(n.info.shortLabel, 28)));
        g.appendChild(svgEl("text", {
          x: n.x + 12,
          y: n.y + 96,
          "font-size": "10.5",
          "font-weight": "600",
          fill: pal.titleFill,
        }, truncateLabel(n.info.subLabel, 28)));
      } else if (n.isUnmapped) {
        g.appendChild(svgEl("text", {
          x: n.x + n.w / 2,
          y: n.y + 30,
          "text-anchor": "middle",
          "font-size": "12",
          "font-weight": "700",
          fill: pal.titleFill,
        }, "Não mapeado"));
        g.appendChild(svgEl("text", {
          x: n.x + n.w / 2,
          y: n.y + 48,
          "text-anchor": "middle",
          "font-size": "10",
          fill: pal.subFill,
        }, n.info.shortLabel));
      } else if (n.kind === "mitre" && n.info.subLabel) {
        g.appendChild(svgEl("text", {
          x: n.x + 12,
          y: n.y + 20,
          "font-size": "12",
          "font-weight": "700",
          fill: pal.titleFill,
        }, truncateLabel(n.info.code, 22)));
        g.appendChild(svgEl("text", {
          x: n.x + 12,
          y: n.y + 37,
          "font-size": "10.5",
          "font-weight": "600",
          fill: pal.titleFill,
        }, truncateLabel(n.info.shortLabel, 26)));
        g.appendChild(svgEl("text", {
          x: n.x + 12,
          y: n.y + 52,
          "font-size": "9.8",
          fill: pal.subFill,
        }, truncateLabel(n.info.subLabel, 29)));
      } else {
        g.appendChild(svgEl("text", {
          x: n.x + 12,
          y: n.y + 21,
          "font-size": "12",
          "font-weight": "700",
          fill: pal.titleFill,
        }, truncateLabel(n.info.code, 22)));

        const descLines = wrapSvgText(n.info.shortLabel, 25, 2);
        descLines.forEach((line, li) => {
          g.appendChild(svgEl("text", {
            x: n.x + 12,
            y: n.y + 39 + li * 14,
            "font-size": "10.5",
            fill: pal.subFill,
          }, line));
        });
      }

      const toggleSelect = () => {
        selectedNodeId = selectedNodeId === n.id ? null : n.id;
        applySelection();
      };
      g.addEventListener("click", toggleSelect);
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggleSelect();
        }
      });

      nodesLayer.appendChild(g);
      nodeElements.push({ node: n, g, rect, baseStroke: pal.stroke });
    });

    svg.appendChild(nodesLayer);
    return svg;
  }

  function openCaseNodesModal(caso) {
    if (!caso) return;
    activeNodesModalCase = caso;

    const crit = CRITICIDADE_LABELS[caso.criticidade] || caso.severidade || "Não classificada";
    document.getElementById("case-nodes-title").textContent = `Explodir Nós — ${truncateLabel(caso.titulo || "Incidente sem título", 64)}`;
    document.getElementById("case-nodes-subtitle").textContent = `${caso.data || "—"} • ${VECTOR_LABELS[caso.vetor] || caso.vetor || "Incidente"} • Criticidade: ${crit}`;

    const graphHost = document.getElementById("case-nodes-graph-host");
    const detailHost = document.getElementById("case-nodes-detail");
    clearNode(graphHost);

    const svg = renderizarGrafoCaso(caso, detailHost);
    graphHost.appendChild(svg);
    renderCaseNodesDetail(detailHost, null);

    prepareOverlayOpen("case-nodes-modal");
    document.getElementById("case-nodes-close").focus();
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

  function getFeaturedIncident() {
    const list = state.casos || [];
    if (!list.length) return null;
    const sorted = list.slice().sort((a, b) => String(b.data || "").localeCompare(String(a.data || "")));
    return sorted.find((c) => {
      const k = normalizeCriticidade(c.criticidade || c.severidade);
      return k === "critica" || k === "alta";
    }) || sorted[0];
  }

  function renderFeaturedIncident() {
    const host = document.getElementById("featured-incident-card");
    if (!host) return;
    clearNode(host);
    if (state.loadStatus.casos.loading || state.loadStatus.casos.error) {
      host.classList.add("hidden");
      return;
    }
    const featured = getFeaturedIncident();
    if (!featured) {
      host.classList.add("hidden");
      return;
    }
    host.classList.remove("hidden");

    const critKey = normalizeCriticidade(featured.criticidade || featured.severidade);
    const critLabel = CRITICIDADE_LABELS[critKey] || "Não classificada";
    const metaRow = el("div", { className: "featured-incident-meta" }, [
      el("span", { className: "badge badge-gray", textContent: "Incidente em Foco" }),
      el("span", { className: `crit-chip crit-${critKey}`, textContent: critLabel }),
      el("span", { className: "muted-text", textContent: `${formatDateBR(featured.data)} • ${featured.regiao || "Global"} • ${VECTOR_LABELS[featured.vetor] || featured.vetor}` }),
    ]);

    const titleEl = el("h3", { className: "featured-incident-title" });
    const safeUrl = validateHttpsUrl(featured.url);
    if (safeUrl) {
      titleEl.appendChild(el("a", { href: safeUrl, target: "_blank", rel: "noopener noreferrer", textContent: featured.titulo }));
    } else {
      titleEl.textContent = featured.titulo;
    }

    const summaryEl = el("p", { className: "muted-text case-summary-clamp", textContent: featured.resumo || "" });

    const chipsWrap = el("div", { className: "controls-pillar-group" });
    (featured.mitre || []).slice(0, 2).forEach((m) => chipsWrap.appendChild(el("span", { className: "fw-chip fw-mitre", textContent: m })));
    (featured.nist || []).slice(0, 2).forEach((n) => chipsWrap.appendChild(el("span", { className: "fw-chip fw-nist", textContent: n })));
    (featured.cobit || []).slice(0, 2).forEach((cb) => chipsWrap.appendChild(el("span", { className: "fw-chip fw-cobit", textContent: cb })));

    const explodeBtn = el("button", {
      type: "button",
      className: "btn btn-secondary btn-sm",
      textContent: "Explodir Nós",
    });
    explodeBtn.addEventListener("click", () => openCaseNodesModal(featured));

    const simBtn = el("button", {
      type: "button",
      className: "btn btn-primary btn-sm",
      textContent: "Simular na Sala de Guerra",
    });
    simBtn.addEventListener("click", () => simulateCaseInWarroom(featured));

    const footerRow = el("div", { className: "featured-incident-footer" }, [
      chipsWrap,
      el("div", { className: "action-row" }, [explodeBtn, simBtn]),
    ]);

    host.appendChild(metaRow);
    host.appendChild(titleEl);
    host.appendChild(summaryEl);
    host.appendChild(footerRow);
  }

  function clearAllPainelFilters() {
    state.filters.search = "";
    state.filters.region = "todos";
    state.filters.vector = "todos";
    state.filters.country = null;
    state.filters.nist = null;
    state.filters.mitre = null;
    state.filters.cobit = null;
    const searchEl = document.getElementById("case-search");
    const regEl = document.getElementById("case-region");
    const vecEl = document.getElementById("case-vector");
    if (searchEl) searchEl.value = "";
    if (regEl) regEl.value = "todos";
    if (vecEl) vecEl.value = "todos";
    renderPainel();
  }

  function renderActiveFilters(filteredCount) {
    const host = document.getElementById("active-filters");
    clearNode(host);
    const chips = [];
    if (state.filters.country) chips.push({ key: "country", label: `País: ${state.filters.country}` });
    if (state.filters.nist) chips.push({ key: "nist", label: `NIST: ${state.filters.nist}` });
    if (state.filters.mitre) chips.push({ key: "mitre", label: `MITRE: ${state.filters.mitre}` });
    if (state.filters.cobit) chips.push({ key: "cobit", label: `COBIT: ${state.filters.cobit}` });
    if (state.filters.region !== "todos") chips.push({ key: "region", label: `Região: ${state.filters.region}` });
    if (state.filters.vector !== "todos") chips.push({ key: "vector", label: `Vetor: ${VECTOR_LABELS[state.filters.vector] || state.filters.vector}` });
    if (state.filters.search.trim()) chips.push({ key: "search", label: `Busca: "${state.filters.search.trim()}"` });

    host.classList.toggle("hidden", chips.length === 0);
    if (chips.length === 0) return;

    const left = el("div", { className: "active-filters-left" }, [
      el("span", { className: "active-filters-count", textContent: `${filteredCount} incidente(s) encontrado(s)` }),
    ]);

    chips.forEach((ch) => {
      const btn = el("button", { type: "button", className: "filter-chip", textContent: `${ch.label} ×`, "aria-label": `Remover filtro ${ch.label}` });
      btn.addEventListener("click", () => {
        if (ch.key === "region") {
          state.filters.region = "todos";
          document.getElementById("case-region").value = "todos";
        } else if (ch.key === "vector") {
          state.filters.vector = "todos";
          document.getElementById("case-vector").value = "todos";
        } else if (ch.key === "search") {
          state.filters.search = "";
          document.getElementById("case-search").value = "";
        } else {
          state.filters[ch.key] = null;
        }
        renderPainel();
      });
      left.appendChild(btn);
    });

    const clearBtn = el("button", { type: "button", className: "btn btn-secondary btn-sm", textContent: "Limpar filtros" });
    clearBtn.addEventListener("click", clearAllPainelFilters);

    const jumpBtn = el("button", { type: "button", className: "btn btn-primary btn-sm", textContent: "Ver incidentes ↓" });
    jumpBtn.addEventListener("click", () => {
      const target = document.getElementById("incidentes-curados");
      if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
    });

    host.appendChild(left);
    host.appendChild(el("div", { className: "active-filters-actions" }, [clearBtn, jumpBtn]));
  }

  function renderBarChart(hostId, items, activeKey, onSelect, pillarAccentVar) {
    const host = document.getElementById(hostId);
    clearNode(host);
    const maxVal = Math.max(1, ...items.map((i) => i.count));
    const rowH = 28;
    const height = items.length * rowH + 10;
    const svg = svgEl("svg", { viewBox: `0 0 340 ${height}`, role: "img", "aria-label": hostId });

    const textMain = cssVar("--text-main", "#0f172a");
    const textMuted = cssVar("--text-muted", "#334155");
    const baseFill = cssVar(pillarAccentVar || "--primary", "#3b82f6");
    const selectedFill = cssVar("--primary", "#1d4ed8");

    items.forEach((item, idx) => {
      const y = idx * rowH + 4;
      const barW = Math.max(6, Math.round((item.count / maxVal) * 210));
      const isSelected = activeKey === item.key;
      const g = svgEl("g", { class: "svg-clickable", tabindex: "0", role: "button", "aria-pressed": isSelected ? "true" : "false", "aria-label": `Filtrar por ${item.label}: ${item.count}` });
      g.appendChild(svgEl("title", {}, `${item.label}: ${item.count} incidente(s)`));
      g.appendChild(svgEl("text", { x: 4, y: y + 16, "font-size": "12", "font-weight": "700", fill: isSelected ? selectedFill : textMain }, item.label));
      g.appendChild(svgEl("rect", {
        x: 78,
        y: y + 2,
        width: barW,
        height: 18,
        rx: 4,
        fill: isSelected ? selectedFill : baseFill,
        stroke: isSelected ? textMain : "none",
        "stroke-width": isSelected ? "1.5" : "0",
      }));
      g.appendChild(svgEl("text", { x: 84 + barW, y: y + 16, "font-size": "12", "font-weight": "600", fill: textMuted }, String(item.count)));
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

    const dark = isDarkTheme();
    const selFill = cssVar("--primary", "#1d4ed8");
    const selStroke = cssVar("--text-main", "#0f172a");
    const borderStroke = cssVar("--border", "#cbd5e1");

    MITRE_TACTICS.forEach((tactic, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      const x = col * cellW + 4;
      const y = row * cellH + 4;
      const count = counts.get(tactic) || 0;
      const isSelected = state.filters.mitre === tactic;
      const intensity = count / maxVal;
      const fill = isSelected
        ? selFill
        : count === 0
          ? (dark ? "#1e293b" : "#f1f5f9")
          : intensity > 0.6
            ? (dark ? "#0369a1" : "#93c5fd")
            : (dark ? "#1e3a5f" : "#dbeafe");
      const textFill = isSelected
        ? "#ffffff"
        : count === 0
          ? cssVar("--text-muted", "#475569")
          : (dark ? "#f1f5f9" : "#0f172a");

      const g = svgEl("g", { class: "svg-clickable", tabindex: "0", role: "button", "aria-pressed": isSelected ? "true" : "false", "aria-label": `Tática ${tactic}: ${count}` });
      g.appendChild(svgEl("title", {}, `${tactic}: ${count} ocorrência(s)`));
      g.appendChild(svgEl("rect", {
        x,
        y,
        width: cellW - 6,
        height: cellH - 6,
        rx: 6,
        fill,
        stroke: isSelected ? selStroke : borderStroke,
        "stroke-width": isSelected ? "2" : "1",
      }));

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

      const resumoText = c.resumo || "";
      const summaryEl = el("div", { className: "muted-text case-summary-clamp", textContent: resumoText });
      const infoChildren = [titleNode, summaryEl];
      if (resumoText.length > 120) {
        const expandBtn = el("button", {
          type: "button",
          className: "btn-expand-summary",
          "aria-expanded": "false",
          textContent: "Ver mais",
        });
        expandBtn.addEventListener("click", () => {
          const isExp = summaryEl.classList.toggle("expanded");
          expandBtn.setAttribute("aria-expanded", isExp ? "true" : "false");
          expandBtn.textContent = isExp ? "Ver menos" : "Ver mais";
        });
        infoChildren.push(expandBtn);
      }
      infoChildren.push(el("div", {}, badges));

      const controlsNode = el("div", { className: "controls-pillar-stack" });
      const mitreTags = c.mitre || [];
      const nistTags = (c.nist || []).slice(0, 3);
      const cobitTags = (c.cobit || []).slice(0, 2);
      if (mitreTags.length) {
        const g = el("div", { className: "controls-pillar-group" });
        mitreTags.forEach((m) => g.appendChild(el("span", { className: "fw-chip fw-mitre", textContent: m })));
        controlsNode.appendChild(g);
      }
      if (nistTags.length) {
        const g = el("div", { className: "controls-pillar-group" });
        nistTags.forEach((n) => g.appendChild(el("span", { className: "fw-chip fw-nist", textContent: n })));
        controlsNode.appendChild(g);
      }
      if (cobitTags.length) {
        const g = el("div", { className: "controls-pillar-group" });
        cobitTags.forEach((cb) => g.appendChild(el("span", { className: "fw-chip fw-cobit", textContent: cb })));
        controlsNode.appendChild(g);
      }

      const simBtn = el("button", { type: "button", className: "btn btn-primary btn-sm", textContent: "Simular na Sala de Guerra" });
      simBtn.addEventListener("click", () => {
        simulateCaseInWarroom(c);
      });

      const explodeBtn = el("button", {
        type: "button",
        className: "btn btn-secondary btn-sm",
        textContent: "Explodir Nós",
        "aria-label": `Explodir nós de correlação de ${c.titulo}`,
      });
      explodeBtn.addEventListener("click", () => {
        openCaseNodesModal(c);
      });

      const actionsWrap = el("div", { className: "case-actions-col" }, [simBtn, explodeBtn]);

      const critKey = normalizeCriticidade(c.criticidade || c.severidade);
      const critLabel = CRITICIDADE_LABELS[critKey] || c.severidade || "Não classificada";
      tbody.appendChild(
        el("tr", {}, [
          el("td", { textContent: formatDateBR(c.data) }),
          el("td", {}, infoChildren),
          el("td", {}, [
            el("div", { textContent: c.regiao }),
            el("span", { className: "badge badge-blue", textContent: VECTOR_LABELS[c.vetor] || c.vetor }),
            el("div", {}, [el("span", { className: `crit-chip crit-${critKey}`, textContent: critLabel })]),
          ]),
          el("td", {}, [controlsNode]),
          el("td", {}, [actionsWrap]),
        ])
      );
    });
  }

  function renderPainel() {
    const filtered = getFilteredCases();
    renderKpis(filtered);
    renderActiveFilters(filtered.length);
    renderFeaturedIncident();

    const nistFuncs = ["GV", "ID", "PR", "DE", "RS", "RC"].map((fn) => ({
      key: fn,
      label: fn,
      count: filtered.filter((c) => (c.nist || []).some((n) => n.startsWith(fn))).length,
    }));
    renderBarChart("chart-nist", nistFuncs, state.filters.nist, (val) => {
      state.filters.nist = val;
      renderPainel();
    }, "--nist-accent");

    renderMitreHeatmap(filtered);

    const cobitDoms = ["EDM", "APO", "BAI", "DSS", "MEA"].map((dom) => ({
      key: dom,
      label: dom,
      count: filtered.filter((c) => (c.cobit || []).some((cb) => cb.startsWith(dom))).length,
    }));
    renderBarChart("chart-cobit", cobitDoms, state.filters.cobit, (val) => {
      state.filters.cobit = val;
      renderPainel();
    }, "--cobit-accent");

    renderCasesTable(filtered);
    if (state.activeTab === "painel") {
      syncUrlFromState();
    }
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

    const dark = isDarkTheme();
    // Fundo oceânico estilo atlas
    svg.appendChild(svgEl("rect", {
      x: base.x,
      y: base.y,
      width: base.w,
      height: base.h,
      fill: cssVar("--bg-ocean", "#f0f7ff"),
      rx: 8,
    }));

    // Graticule sutil + linha do Equador discreta
    const graticule = svgEl("g", { "pointer-events": "none", "aria-hidden": "true" });
    const gratStroke = dark ? "#283956" : "#dbe7f5";
    const eqStroke = dark ? "#3b5278" : "#bfd3ea";
    for (let i = 1; i < 12; i += 1) {
      const gx = base.x + (base.w / 12) * i;
      graticule.appendChild(svgEl("line", {
        x1: gx.toFixed(1),
        y1: base.y,
        x2: gx.toFixed(1),
        y2: base.y + base.h,
        stroke: gratStroke,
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
        stroke: gratStroke,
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
      stroke: eqStroke,
      "stroke-width": "0.9",
      "stroke-dasharray": "4 3",
      "vector-effect": "non-scaling-stroke",
    }));
    svg.appendChild(graticule);

    const countriesGroup = svgEl("g");
    const selectedOverlayGroup = svgEl("g", { "pointer-events": "none", "aria-hidden": "true" });
    const colorMode = state.mapa.colorMode;
    const emptyCountryFill = dark ? "#283548" : "#e5e7eb";
    const countryStroke = dark ? "#0f172a" : "#ffffff";
    const primaryStroke = cssVar("--primary", "#1d4ed8");
    const critMapFills = {
      critica: cssVar("--sev-crit-bg", "#fca5a5"),
      alta: cssVar("--sev-high-bg", "#fdba74"),
      media: cssVar("--sev-med-bg", "#fde68a"),
      baixa: cssVar("--sev-low-bg", "#bbf7d0"),
      nao_classificada: cssVar("--sev-unk-bg", "#cbd5e1"),
    };

    getMapaPaisesList().forEach((meta) => {
      const iso = meta.iso2;
      const stats = windowStats.byCountry.get(iso);
      const total = stats ? stats.total : 0;

      let fill = emptyCountryFill;
      if (total > 0) {
        if (colorMode === "criticidade") {
          fill = critMapFills[stats.maiorCriticidade] || critMapFills.nao_classificada;
        } else {
          fill = total >= 3
            ? primaryStroke
            : total === 2
              ? (dark ? "#0284c7" : "#7dd3fc")
              : (dark ? "#15803d" : "#bbf7d0");
        }
      }

      const isSelected = state.mapa.selectedCountry === iso;
      const tooltipText = `${meta.nome} (${iso}) — ${total} incidente(s)`;

      meta.paths.forEach((dStr, pIdx) => {
        const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
        path.setAttribute("d", dStr);
        path.setAttribute("fill", fill);
        path.setAttribute("stroke", isSelected ? primaryStroke : countryStroke);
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

    if (stats && Array.isArray(stats.itens) && stats.itens.length > 0) {
      const recentItems = stats.itens
        .slice()
        .sort((a, b) => String(b.data || "").localeCompare(String(a.data || "")))
        .slice(0, 3);
      const listEl = el("div", { className: "country-incidents-list" });
      recentItems.forEach((inc) => {
        const fullCase = (state.casos || []).find((c) => c.id === inc.id);
        const itemChildren = [
          el("div", { className: "country-incident-head" }, [
            el("span", { className: "muted-text", textContent: formatDateBR(inc.data) }),
            el("span", {
              className: `crit-chip crit-${inc.criticidade}`,
              textContent: CRITICIDADE_LABELS[inc.criticidade] || "Não classificada",
            }),
          ]),
          el("div", { className: "country-incident-name", textContent: truncateLabel(inc.titulo || inc.id, 86) }),
        ];
        if (fullCase) {
          const btn = el("button", {
            type: "button",
            className: "btn btn-secondary btn-sm",
            textContent: "Explodir Nós",
            "aria-label": `Explodir nós de ${fullCase.titulo}`,
          });
          btn.addEventListener("click", () => openCaseNodesModal(fullCase));
          itemChildren.push(btn);
        } else {
          itemChildren.push(el("span", {
            className: "muted-text",
            textContent: "Registro resumido do mapa (sem detalhamento em casos.json).",
          }));
        }
        listEl.appendChild(el("div", { className: "country-incident-item" }, itemChildren));
      });
      card.appendChild(el("div", { className: "country-incidents-section" }, [
        el("h4", { className: "country-incidents-title", textContent: "Incidentes recentes no período (até 3)" }),
        listEl,
      ]));
    }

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

    if (state.activeTab === "mapa-mitre") {
      syncUrlFromState();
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

  function computeMitreBaseViewBox(nodes) {
    if (!nodes || !nodes.length) return { x: 0, y: 0, w: 920, h: 460 };
    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    nodes.forEach((n) => {
      const nx = Number(n.x) || 0;
      const ny = Number(n.y) || 0;
      if (nx < minX) minX = nx;
      if (nx > maxX) maxX = nx;
      if (ny < minY) minY = ny;
      if (ny > maxY) maxY = ny;
    });
    const padX = 56;
    const padTop = 44;
    const padBottom = 64;
    return {
      x: Math.floor(minX - padX),
      y: Math.floor(minY - padTop),
      w: Math.ceil((maxX - minX) + padX * 2),
      h: Math.ceil((maxY - minY) + padTop + padBottom),
    };
  }

  function ensureMitreViewBox(nodes) {
    const base = computeMitreBaseViewBox(nodes);
    if (!state.mitreNet.vb) {
      state.mitreNet.vb = { ...base };
    }
    return state.mitreNet.vb;
  }

  function formatMitreViewBox(vb) {
    return `${vb.x.toFixed(1)} ${vb.y.toFixed(1)} ${vb.w.toFixed(1)} ${vb.h.toFixed(1)}`;
  }

  function syncMitreSvgViewBoxes() {
    if (!state.mitreNet.vb) return;
    const vbStr = formatMitreViewBox(state.mitreNet.vb);
    const inlineSvg = document.querySelector("#mitre-graph-host svg");
    if (inlineSvg) inlineSvg.setAttribute("viewBox", vbStr);
    const modalSvg = document.querySelector("#mitre-modal-host svg");
    if (modalSvg) modalSvg.setAttribute("viewBox", vbStr);
  }

  function applyMitreZoom(scaleFactor) {
    const nodes = state.mitreRede.nodes || [];
    if (!nodes.length) return;
    const base = computeMitreBaseViewBox(nodes);
    const vb = ensureMitreViewBox(nodes);
    const cx = vb.x + vb.w / 2;
    const cy = vb.y + vb.h / 2;
    const minW = base.w * 0.35;
    const maxW = base.w * 1.35;
    const newW = Math.max(minW, Math.min(maxW, vb.w * scaleFactor));
    const ratio = newW / vb.w;
    const newH = vb.h * ratio;
    state.mitreNet.vb = {
      x: cx - newW / 2,
      y: cy - newH / 2,
      w: newW,
      h: newH,
    };
    syncMitreSvgViewBoxes();
  }

  function resetMitreZoom() {
    const nodes = state.mitreRede.nodes || [];
    state.mitreNet.vb = computeMitreBaseViewBox(nodes);
    syncMitreSvgViewBoxes();
  }

  function populateMitreLegend(legendHost) {
    if (!legendHost) return;
    clearNode(legendHost);
    Object.entries(TACTIC_COLORS).forEach(([tatica, cor]) => {
      const dot = el("span", { className: "mitre-legend-dot" });
      dot.style.backgroundColor = cor;
      legendHost.appendChild(el("span", { className: "mitre-legend-item" }, [dot, tatica]));
    });
  }

  function showMitreTooltip(tooltipEl, wrapEl, node, clientX, clientY) {
    if (!tooltipEl || !wrapEl) return;
    clearNode(tooltipEl);
    tooltipEl.appendChild(el("strong", { textContent: `${node.id} — ${node.nome_pt}` }));
    tooltipEl.appendChild(el("span", { textContent: `Tática: ${node.tatica}` }));
    tooltipEl.appendChild(el("span", { textContent: `Complexidade: ${node.complexidade_score}/100 (${node.nivel}) • Ocorrências: ${node.ocorrencias}` }));
    tooltipEl.classList.remove("hidden");
    const rect = wrapEl.getBoundingClientRect();
    let x = clientX - rect.left + 12;
    let y = clientY - rect.top - 10;
    const maxX = Math.max(8, rect.width - tooltipEl.offsetWidth - 8);
    const maxY = Math.max(8, rect.height - tooltipEl.offsetHeight - 8);
    if (x > maxX) x = Math.max(8, clientX - rect.left - tooltipEl.offsetWidth - 12);
    if (y > maxY) y = maxY;
    if (y < 8) y = 8;
    tooltipEl.style.left = `${x}px`;
    tooltipEl.style.top = `${y}px`;
  }

  function hideMitreTooltip(tooltipEl) {
    if (tooltipEl) tooltipEl.classList.add("hidden");
  }

  function buildMitreGraphSvg(nodes, edges, filteredIds, selectedId, neighbors, isModal) {
    const vb = ensureMitreViewBox(nodes);
    const nodeMap = new Map(nodes.map((n) => [n.id, n]));
    const wrapEl = document.getElementById(isModal ? "mitre-modal-wrap" : "mitre-graph-wrap");
    const tooltipEl = document.getElementById(isModal ? "mitre-modal-tooltip" : "mitre-hover-tooltip");

    const svg = svgEl("svg", {
      viewBox: formatMitreViewBox(vb),
      width: "100%",
      preserveAspectRatio: "xMidYMid meet",
      role: "img",
      "aria-label": "Rede de Complexidade e Coocorrência MITRE ATT&CK",
    });

    const darkNet = isDarkTheme();
    const netTextMain = cssVar("--text-main", darkNet ? "#f1f5f9" : "#0f172a");
    const netTextDim = darkNet ? "#cbd5e1" : netTextMain;
    const netPrimary = cssVar("--primary", "#1d4ed8");
    const netEdgeDefault = darkNet ? "#64748b" : "#94a3b8";
    const netNodeStroke = darkNet ? "#0f172a" : "#ffffff";
    const labelStroke = cssVar("--bg", darkNet ? "#0f172a" : "#f8fafc");

    edges.forEach((edge) => {
      const a = nodeMap.get(edge.source);
      const b = nodeMap.get(edge.target);
      if (!a || !b) return;
      const inSearch = filteredIds.has(a.id) && filteredIds.has(b.id);
      const isConnected = !selectedId || (edge.source === selectedId || edge.target === selectedId);
      const opacity = !inSearch ? 0.14 : selectedId ? (isConnected ? 0.9 : 0.18) : 0.36;

      svg.appendChild(svgEl("line", {
        x1: a.x,
        y1: a.y,
        x2: b.x,
        y2: b.y,
        stroke: isConnected && selectedId ? netPrimary : netEdgeDefault,
        "stroke-width": String(Math.max(1.2, (edge.peso || 1) * (isConnected && selectedId ? 1.15 : 0.9))),
        "stroke-opacity": String(opacity),
      }));
    });

    nodes.forEach((n) => {
      const inSearch = filteredIds.has(n.id);
      const isFocus = !selectedId || neighbors.has(n.id);
      const isSelected = selectedId === n.id;
      const isDimmed = !inSearch || !isFocus;
      const opacity = !inSearch ? 0.48 : isFocus ? 1 : 0.55;
      const radius = Math.max(15, Math.min(28, 12 + Math.round((n.ocorrencias || 10) * 0.58)));
      const color = TACTIC_COLORS[n.tatica] || "#3b82f6";

      const g = svgEl("g", {
        class: "svg-clickable",
        opacity: String(opacity),
        tabindex: "0",
        role: "button",
        "aria-label": `${n.id} ${n.nome_pt} — Tática ${n.tatica} — Complexidade ${n.complexidade_score}`,
      });
      g.appendChild(svgEl("title", {}, `${n.id}: ${n.nome_pt}\nTática: ${n.tatica}\nComplexidade: ${n.complexidade_score}/100 (${n.nivel})\nOcorrências: ${n.ocorrencias}`));
      const circle = svgEl("circle", {
        cx: n.x,
        cy: n.y,
        r: radius,
        fill: color,
        stroke: isSelected ? netTextMain : netNodeStroke,
        "stroke-width": isSelected ? "3.5" : "2.2",
      });
      g.appendChild(circle);

      const label = svgEl("text", {
        x: n.x,
        y: n.y + radius + 17,
        "text-anchor": "middle",
        class: "mitre-svg-label",
        "paint-order": "stroke",
        stroke: labelStroke,
        "stroke-width": "4",
        "stroke-linejoin": "round",
        "font-size": isSelected ? "18" : "17",
        "font-weight": isSelected ? "700" : "600",
        fill: isDimmed ? netTextDim : netTextMain,
      }, n.id);
      g.appendChild(label);

      if (isSelected) {
        const shortName = String(n.nome_pt || "").length > 26
          ? `${String(n.nome_pt).slice(0, 24)}…`
          : String(n.nome_pt || "");
        g.appendChild(svgEl("text", {
          x: n.x,
          y: n.y + radius + 33,
          "text-anchor": "middle",
          class: "mitre-svg-sublabel",
          "paint-order": "stroke",
          stroke: labelStroke,
          "stroke-width": "4",
          "stroke-linejoin": "round",
          "font-size": "13.5",
          "font-weight": "700",
          fill: netTextMain,
        }, shortName));
      }

      const selectNode = () => {
        state.mitreNet.selectedId = isSelected ? null : n.id;
        renderMitreNetwork();
      };
      g.addEventListener("click", selectNode);
      g.addEventListener("mouseenter", (e) => {
        label.setAttribute("font-weight", "700");
        label.setAttribute("font-size", "18");
        showMitreTooltip(tooltipEl, wrapEl, n, e.clientX, e.clientY);
      });
      g.addEventListener("mousemove", (e) => {
        showMitreTooltip(tooltipEl, wrapEl, n, e.clientX, e.clientY);
      });
      g.addEventListener("mouseleave", () => {
        if (!isSelected) {
          label.setAttribute("font-weight", "600");
          label.setAttribute("font-size", "17");
        }
        hideMitreTooltip(tooltipEl);
      });
      g.addEventListener("focus", () => {
        label.setAttribute("font-weight", "700");
        label.setAttribute("font-size", "18");
        const rect = circle.getBoundingClientRect();
        showMitreTooltip(tooltipEl, wrapEl, n, rect.left + rect.width / 2, rect.top);
      });
      g.addEventListener("blur", () => {
        if (!isSelected) {
          label.setAttribute("font-weight", "600");
          label.setAttribute("font-size", "17");
        }
        hideMitreTooltip(tooltipEl);
      });
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          selectNode();
        }
      });
      svg.appendChild(g);
    });

    return svg;
  }

  function updateMitreModalSummary(nodeMap) {
    const box = document.getElementById("mitre-modal-selection");
    if (!box) return;
    const selId = state.mitreNet.selectedId;
    if (!selId || !nodeMap.has(selId)) {
      box.textContent = "Passe o mouse ou clique em uma técnica para ver detalhes, complexidade e conexões.";
      return;
    }
    const sel = nodeMap.get(selId);
    box.textContent = `Selecionada: ${sel.id} — ${sel.nome_pt} (${sel.tatica} • Complexidade ${sel.complexidade_score}/100)`;
  }

  function openMitreModal() {
    const nodes = state.mitreRede.nodes || [];
    const edges = state.mitreRede.edges || [];
    const nodeMap = new Map(nodes.map((n) => [n.id, n]));
    const filteredIds = new Set(getFilteredMitreNodes().map((n) => n.id));
    const selectedId = state.mitreNet.selectedId;
    const neighbors = new Set();
    if (selectedId) {
      neighbors.add(selectedId);
      edges.forEach((e) => {
        if (e.source === selectedId) neighbors.add(e.target);
        if (e.target === selectedId) neighbors.add(e.source);
      });
    }
    const modalHost = document.getElementById("mitre-modal-host");
    clearNode(modalHost);
    if (nodes.length) {
      modalHost.appendChild(buildMitreGraphSvg(nodes, edges, filteredIds, selectedId, neighbors, true));
    }
    populateMitreLegend(document.getElementById("mitre-modal-legend"));
    updateMitreModalSummary(nodeMap);
    prepareOverlayOpen("mitre-modal");
    document.getElementById("mitre-modal-close").focus();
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
    hideMitreTooltip(document.getElementById("mitre-hover-tooltip"));
    if (!nodes.length) {
      graphHost.appendChild(createInlineErrorBox(
        "Dados da rede MITRE indisponíveis (verifique ./data/mitre_rede.json).",
        () => retryDataset("mitreRede")
      ));
      return;
    }

    const darkNet = isDarkTheme();
    const netTextMain = cssVar("--text-main", darkNet ? "#f1f5f9" : "#0f172a");
    const netTextMuted = cssVar("--text-muted", darkNet ? "#cbd5e1" : "#334155");
    const netPrimary = cssVar("--primary", "#1d4ed8");

    graphHost.appendChild(buildMitreGraphSvg(nodes, edges, filteredIds, selectedId, neighbors, false));

    // Legenda de táticas
    populateMitreLegend(document.getElementById("mitre-tactic-legend"));

    // Atualiza modal se estiver aberto
    const mitreModal = document.getElementById("mitre-modal");
    if (mitreModal && !mitreModal.classList.contains("hidden")) {
      const modalHost = document.getElementById("mitre-modal-host");
      clearNode(modalHost);
      hideMitreTooltip(document.getElementById("mitre-modal-tooltip"));
      modalHost.appendChild(buildMitreGraphSvg(nodes, edges, filteredIds, selectedId, neighbors, true));
      populateMitreLegend(document.getElementById("mitre-modal-legend"));
      updateMitreModalSummary(nodeMap);
    }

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
      g.appendChild(svgEl("text", { x: 4, y: y + 15, "font-size": "10.5", "font-weight": "700", fill: netTextMain }, n.id));
      g.appendChild(svgEl("rect", {
        x: 62,
        y: y + 2,
        width: w,
        height: 16,
        rx: 4,
        fill: isSel ? netPrimary : (TACTIC_COLORS[n.tatica] || "#3b82f6"),
      }));
      g.appendChild(svgEl("text", { x: 68 + w, y: y + 14, "font-size": "10.5", "font-weight": "700", fill: netTextMuted }, String(val)));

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

    if (state.activeTab === "mapa-mitre") {
      syncUrlFromState();
    }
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
      const fwKey = String(t.framework || "").toLowerCase();
      const fwClass = fwKey === "mitre"
        ? "fw-tag fw-mitre"
        : fwKey === "nist"
          ? "fw-tag fw-nist"
          : fwKey === "cobit"
            ? "fw-tag fw-cobit"
            : fwKey === "lgpd"
              ? "fw-tag fw-lgpd"
              : "fw-tag";
      grid.appendChild(
        el("article", { className: "glossary-item" }, [
          el("div", { className: "glossary-top" }, [
            el("span", { className: "glossary-sigla", textContent: t.sigla }),
            el("span", { className: fwClass, textContent: t.framework }),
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
        const is5b = sit.ramo_tipico !== "5A";
        state.warroom.caseId = "livre";
        state.warroom.vector = sit.vetor_key;
        state.warroom.checkedItems = {};
        presetWarroomTriageForContext(sit.vetor_key, is5b);
        state.warroom.lgpdImpact = is5b ? "sim" : "nao";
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

  /* SEÇÃO 6: ABA 3 — SALA DE GUERRA & ENQUADRAMENTO LGPD (RES. CD/ANPD Nº 15/2024) */
  function presetWarroomTriageForContext(vector, lgpdRelevante) {
    if (lgpdRelevante) {
      state.warroom.triage = {
        envolveDados: true,
        volumeRelevante: vector !== "vuln",
        criptografiaEficaz: false,
        riscoDano: true,
        manualOverride: false,
      };
    } else {
      const hasEncryptedDataOnly = vector === "vazamento";
      state.warroom.triage = {
        envolveDados: hasEncryptedDataOnly,
        volumeRelevante: false,
        criptografiaEficaz: hasEncryptedDataOnly,
        riscoDano: false,
        manualOverride: false,
      };
    }
  }

  function computeWarroomTriageRecommendation(triage) {
    if (!triage.envolveDados) {
      return {
        ramo: "5A",
        impactVal: "nao",
        motivo: "Não há envolvimento identificado de dados pessoais; aplica-se o Ramo 5A com registro interno técnico-jurídico documentado (5 anos).",
      };
    }
    if (triage.criptografiaEficaz && !triage.riscoDano) {
      return {
        ramo: "5A",
        impactVal: "nao",
        motivo: "Dados comprovadamente protegidos por criptografia/anonimização eficaz sem exposição de chaves e sem risco de dano relevante (Art. 5º Res. 15/2024) → sugere-se Ramo 5A (mantendo registro interno obrigatório por 5 anos).",
      };
    }
    if (triage.criptografiaEficaz && triage.riscoDano) {
      return {
        ramo: "5B",
        impactVal: "sim",
        motivo: "Apesar de criptografia/anonimização, persiste risco de dano relevante aos titulares (ex.: indisponibilidade crítica ou perda de integridade — Art. 48 LGPD / Art. 5º Res. 15/2024) → sugere-se Ramo 5B.",
      };
    }
    if (triage.riscoDano || triage.volumeRelevante) {
      return {
        ramo: "5B",
        impactVal: "sim",
        motivo: "Envolve dados pessoais/sensíveis com volume/alcance significativo ou risco de dano relevante aos titulares (Art. 5º Res. 15/2024) → sugere-se Ramo 5B (Comunicar ANPD e Titulares).",
      };
    }
    return {
      ramo: "5A",
      impactVal: "nao",
      motivo: "Envolve dados pessoais em escopo restrito e sem indício de risco ou dano relevante aos titulares → sugere-se Ramo 5A, sem dispensa do registro interno obrigatório por 5 anos (Art. 10 Res. 15/2024).",
    };
  }

  function syncWarroomControls() {
    document.getElementById("wr-case-select").value = state.warroom.caseId;
    document.getElementById("wr-vector-select").value = state.warroom.vector;
    document.getElementById("wr-cobit-slider").value = String(state.warroom.cobitLevel);
    document.getElementById("wr-lgpd-impact").value = state.warroom.lgpdImpact;
    document.getElementById("wr-anpd-porte").value = String(state.warroom.anpdDias);

    const t = state.warroom.triage;
    const qDados = document.getElementById("wr-q-dados");
    const qVolume = document.getElementById("wr-q-volume");
    const qCripto = document.getElementById("wr-q-cripto");
    const qDano = document.getElementById("wr-q-dano");
    if (qDados) qDados.checked = Boolean(t.envolveDados);
    if (qVolume) qVolume.checked = Boolean(t.volumeRelevante);
    if (qCripto) qCripto.checked = Boolean(t.criptografiaEficaz);
    if (qDano) qDano.checked = Boolean(t.riscoDano);
  }

  function getActiveWarroomSequence() {
    const base = WARROOM_STEPS.slice(0, 5);
    base.push(state.warroom.lgpdImpact === "sim" ? WARROOM_STEPS[6] : WARROOM_STEPS[5]);
    return base;
  }

  function updateNormativeBaseLabels() {
    const rev = (state.cenarios && state.cenarios[0] && state.cenarios[0].revisao_normativa) || NORMATIVE_REVIEW_BASE;
    const text = `Data-base da última revisão normativa/educacional dos cenários: ${rev}`;
    const wrEl = document.getElementById("wr-normative-base");
    const ttEl = document.getElementById("tt-normative-base");
    if (wrEl) wrEl.textContent = text;
    if (ttEl) ttEl.textContent = text;
  }

  function renderWarroomRegulatoryNotes() {
    const host = document.getElementById("wr-lgpd-regulatory-notes");
    if (!host) return;
    clearNode(host);

    const is5B = state.warroom.lgpdImpact === "sim";
    const diasIniciais = state.warroom.anpdDias;
    const diasComplemento = diasIniciais === 6 ? 40 : 20;
    const porteTxt = diasIniciais === 6 ? "Agente de Pequeno Porte (EPP)" : "Regra geral";

    if (is5B) {
      host.appendChild(el("strong", { textContent: `Obrigações Regulatórias Ativas — Ramo 5B (${porteTxt} • Res. CD/ANPD nº 15/2024):` }));
      host.appendChild(
        el("ul", { className: "wr-reg-list" }, [
          el("li", {}, [
            el("strong", { textContent: "Comunicação inicial à ANPD (Art. 6º): " }),
            `protocolar em até ${diasIniciais} dias úteis contados da ciência do incidente.`,
          ]),
          el("li", {}, [
            el("strong", { textContent: "Complementação de informações preliminares (Art. 6º, § 3º): " }),
            `caso não seja possível apresentar todos os dados técnicos no ato inicial, enviar comunicação preliminar no prazo de ${diasIniciais} dias úteis e complementar de forma fundamentada em até ${diasComplemento} dias úteis contados da comunicação preliminar.`,
          ]),
          el("li", {}, [
            el("strong", { textContent: "Comunicação direta aos Titulares (Art. 9º): " }),
            `obrigatória em até ${diasIniciais} dias úteis, em linguagem simples e acessível, informando natureza dos dados afetados, riscos, medidas mitigadoras adotadas, recomendações práticas de autoproteção ao titular e contato do Encarregado (DPO).`,
          ]),
          el("li", {}, [
            el("strong", { textContent: "Registro interno cumulativo (Art. 10): " }),
            "manter documentação completa do incidente e das evidências pelo prazo mínimo de 5 (cinco) anos.",
          ]),
        ])
      );
    } else {
      host.appendChild(el("strong", { textContent: "Obrigações Regulatórias Ativas — Ramo 5A (Dispensa de Comunicação Externa • Art. 10 Res. CD/ANPD nº 15/2024):" }));
      host.appendChild(
        el("ul", { className: "wr-reg-list" }, [
          el("li", {}, [
            el("strong", { textContent: "Não dispensa de registro interno: " }),
            "a não comunicação do incidente à ANPD e aos titulares NÃO dispensa o controlador da obrigação legal de manter o registro interno do incidente pelo prazo regulatório mínimo de 5 (cinco) anos.",
          ]),
          el("li", {}, [
            el("strong", { textContent: "Conteúdo mínimo obrigatório do registro (Art. 10, § 1º): " }),
            "data de conhecimento, descrição das circunstâncias, categorias de dados avaliadas, medidas de segurança aplicadas e justificativa técnico-jurídica formal da ausência de risco ou dano relevante.",
          ]),
          el("li", {}, [
            el("strong", { textContent: "Reavaliação diante de fatos novos: " }),
            `se a perícia revelar posteriormente exposição legível ou risco relevante aos titulares, aplica-se a comunicação à ANPD e aos titulares (${diasIniciais} dias úteis da ciência do novo fato, com até ${diasComplemento} dias úteis para complementação preliminar se necessário).`,
          ]),
        ])
      );
    }
  }

  function renderWarroom() {
    const cobitInfo = COBIT_LEVELS[state.warroom.cobitLevel];
    document.getElementById("wr-cobit-val").textContent = `${cobitInfo.nivel} — ${cobitInfo.nome}`;
    document.getElementById("wr-cobit-desc").textContent = cobitInfo.desc;

    const rec = computeWarroomTriageRecommendation(state.warroom.triage);
    const recHost = document.getElementById("wr-triage-recommendation");
    const restoreBtn = document.getElementById("btn-wr-apply-auto");
    if (recHost) {
      clearNode(recHost);
      const activeRamo = state.warroom.lgpdImpact === "sim" ? "5B" : "5A";
      const isDivergent = activeRamo !== rec.ramo;
      recHost.appendChild(
        el("span", {
          className: `badge ${rec.ramo === "5B" ? "badge-red" : "badge-green"}`,
          textContent: `Recomendação automática: Ramo ${rec.ramo}`,
        })
      );
      if (state.warroom.triage.manualOverride || isDivergent) {
        recHost.appendChild(
          el("span", {
            className: "badge badge-amber",
            textContent: `Ajuste manual ativo (Decisão atual: Ramo ${activeRamo})`,
          })
        );
      }
      recHost.appendChild(el("span", { textContent: ` ${rec.motivo}` }));
      if (restoreBtn) {
        restoreBtn.classList.toggle("hidden", !(state.warroom.triage.manualOverride || isDivergent));
      }
    }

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
    const diasComp = state.warroom.anpdDias === 6 ? 40 : 20;
    thermo.appendChild(
      el("div", {
        className: "muted-text",
        textContent: state.warroom.lgpdImpact === "sim"
          ? `Ramo ativo: 5B — Comunicar ANPD e Titulares em até ${state.warroom.anpdDias} dias úteis (complementação de comunicação preliminar em até ${diasComp} dias úteis — Arts. 6º e 9º Res. 15/2024).`
          : "Ramo ativo: 5A — Não comunicar à ANPD não dispensa manter Registro Interno obrigatório do incidente por no mínimo 5 anos (Art. 10 Res. 15/2024).",
      })
    );

    renderWarroomRegulatoryNotes();

    renderWarroomStepper();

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
      const stateKey = `${currentStep.id}:${idx}`;
      const inputEl = el("input", { type: "checkbox", id: cbId });
      inputEl.checked = Boolean(state.warroom.checkedItems[stateKey]);
      inputEl.addEventListener("change", () => {
        state.warroom.checkedItems[stateKey] = inputEl.checked;
      });
      ul.appendChild(
        el("li", {}, [
          inputEl,
          el("label", { for: cbId, textContent: item }),
        ])
      );
    });
    chk.appendChild(ul);

    if (state.activeTab === "warroom") {
      syncUrlFromState();
    }
  }

  function renderWarroomStepper() {
    const host = document.getElementById("wr-stepper");
    if (!host) return;
    clearNode(host);

    const steps = [
      { id: "n1", stepIdx: 0, label: "1. Detecção" },
      { id: "n2", stepIdx: 1, label: "2. Contenção" },
      { id: "n3", stepIdx: 2, label: "3. Continuidade" },
      { id: "n4", stepIdx: 3, label: "4. Comitê de Crise" },
      { id: "dlgpd", stepIdx: 4, label: "5. Decisão LGPD" },
    ];
    const activeStepperIdx = Math.min(state.warroom.stepIndex, steps.length - 1);

    steps.forEach((st, idx) => {
      const isDone = idx < activeStepperIdx;
      const isCurrent = idx === activeStepperIdx;
      const cls = `wr-step-btn${isDone ? " is-done" : ""}${isCurrent ? " is-current" : ""}`;
      const numBadge = el("span", { className: "wr-step-num", "aria-hidden": "true" });
      if (isDone) {
        const checkSvg = svgEl("svg", { width: "14", height: "14", viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "3", "stroke-linecap": "round", "stroke-linejoin": "round" });
        checkSvg.appendChild(svgEl("polyline", { points: "20 6 9 17 4 12" }));
        numBadge.appendChild(checkSvg);
      } else {
        numBadge.textContent = String(idx + 1);
      }

      const btnAttrs = {
        type: "button",
        className: cls,
        "aria-label": `${st.label}${isDone ? " (concluída)" : isCurrent ? " (etapa atual)" : ""}`,
      };
      if (isCurrent) {
        btnAttrs["aria-current"] = "step";
      }

      const btn = el("button", btnAttrs, [
        numBadge,
        el("span", { className: "wr-step-label", textContent: st.label }),
      ]);
      btn.addEventListener("click", () => {
        state.warroom.stepIndex = st.stepIdx;
        renderWarroom();
      });
      host.appendChild(btn);
    });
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
      const textFill = isCurrent ? "#ffffff" : isInactiveBranch ? "#475569" : "#0f172a";

      const g = svgEl("g", {
        class: "svg-clickable",
        tabindex: "0",
        role: "button",
        "aria-label": `Ir para etapa ${n.label}`,
      });
      g.appendChild(svgEl("rect", { x: n.x, y: n.y, width: 130, height: 56, rx: 10, fill, stroke, "stroke-width": "2" }));
      g.appendChild(svgEl("text", { x: n.x + 65, y: n.y + 33, "text-anchor": "middle", "font-size": "12", "font-weight": "700", fill: textFill }, n.label));
      const jumpToNode = () => {
        const rec = computeWarroomTriageRecommendation(state.warroom.triage);
        if (n.id === "n5a") {
          state.warroom.lgpdImpact = "nao";
          state.warroom.triage.manualOverride = rec.impactVal !== "nao";
          state.warroom.stepIndex = 5;
        } else if (n.id === "n5b") {
          state.warroom.lgpdImpact = "sim";
          state.warroom.triage.manualOverride = rec.impactVal !== "sim";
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

  function buildWarroomAtaData() {
    const cobitInfo = COBIT_LEVELS[state.warroom.cobitLevel];
    const rec = computeWarroomTriageRecommendation(state.warroom.triage);
    const seq = getActiveWarroomSequence();
    const selectedCase = state.casos.find((c) => c.id === state.warroom.caseId) || null;
    const totalHoras = state.warroom.anpdDias * 24;
    const consumidas = Math.min(totalHoras, cobitInfo.atrasoHoras + state.warroom.stepIndex * 6);
    const diasComp = state.warroom.anpdDias === 6 ? 40 : 20;
    const is5B = state.warroom.lgpdImpact === "sim";
    const rev = (state.cenarios && state.cenarios[0] && state.cenarios[0].revisao_normativa) || NORMATIVE_REVIEW_BASE;

    const currentStep = seq[state.warroom.stepIndex] || seq[0];
    const checklistAtual = currentStep.checklist.map((item, idx) => ({
      item,
      concluido: Boolean(state.warroom.checkedItems[`${currentStep.id}:${idx}`]),
    }));

    return {
      tipo_documento: "Ata de Simulação — Sala de Guerra & Enquadramento LGPD/ANPD",
      gerado_em: new Date().toISOString(),
      revisao_normativa: rev,
      cenario: {
        modo: selectedCase ? "caso_curado" : "cenario_livre",
        caso_id: selectedCase ? selectedCase.id : "livre",
        titulo: selectedCase ? selectedCase.titulo : "Cenário livre (configuração manual)",
        vetor_key: state.warroom.vector,
        vetor_rotulo: VECTOR_LABELS[state.warroom.vector] || state.warroom.vector,
      },
      governanca_cobit: {
        nivel: cobitInfo.nivel,
        nome: cobitInfo.nome,
        descricao: cobitInfo.desc,
      },
      enquadramento_lgpd_anpd: {
        criterios_guiados: {
          envolve_dados_pessoais_ou_sensiveis: state.warroom.triage.envolveDados,
          volume_ou_alcance_relevante: state.warroom.triage.volumeRelevante,
          criptografia_ou_anonimizacao_eficaz: state.warroom.triage.criptografiaEficaz,
          risco_dano_relevante: state.warroom.triage.riscoDano,
        },
        recomendacao_automatica: `Ramo ${rec.ramo}`,
        fundamentacao_recomendacao: rec.motivo,
        ajuste_manual_ativo: Boolean(state.warroom.triage.manualOverride || (is5B ? "5B" : "5A") !== rec.ramo),
        ramo_decidido: is5B ? "5B — Comunicar ANPD e Titulares" : "5A — Registro Interno (mínimo 5 anos)",
        prazo_inicial_dias_uteis: state.warroom.anpdDias,
        prazo_complementacao_preliminar_dias_uteis: is5B ? diasComp : null,
        comunicacao_titulares_aplicavel: is5B,
        retencao_registro_interno_anos: 5,
        observacao_regulatoria: is5B
          ? `Comunicação à ANPD e aos titulares em até ${state.warroom.anpdDias} dias úteis da ciência, complementação de comunicação preliminar em até ${diasComp} dias úteis (Arts. 6º e 9º Res. CD/ANPD nº 15/2024) e registro interno por 5 anos.`
          : "A não comunicação à ANPD não dispensa manter o registro interno formal do incidente pelo prazo mínimo de 5 anos (Art. 10 Res. CD/ANPD nº 15/2024).",
      },
      termometro_prazo: {
        horas_totais_referencia: totalHoras,
        horas_estimadas_consumidas: consumidas,
        percentual_consumido: Math.round((consumidas / totalHoras) * 100),
      },
      etapa_em_foco: {
        indice: state.warroom.stepIndex + 1,
        titulo: currentStep.titulo,
        checklist_marcacoes: checklistAtual,
      },
      roteiro_completo: seq.map((st) => ({
        id: st.id,
        titulo: st.titulo,
        codigos: Array.from(new Set([...st.codigos, ...(VECTOR_CONTROLS[state.warroom.vector] || [])])),
        acoes: st.acoes,
        checklist: st.checklist,
        checklist_marcacoes: st.checklist.map((item, idx) => ({
          item,
          concluido: Boolean(state.warroom.checkedItems[`${st.id}:${idx}`]),
        })),
      })),
      aviso_legal: "Simulador técnico e educacional baseado na LGPD (Art. 48) e na Resolução CD/ANPD nº 15/2024. Não substitui parecer formal do Encarregado (DPO) ou assessoria jurídica.",
    };
  }

  function exportWarroomAta(format) {
    const ata = buildWarroomAtaData();
    const stamp = ata.gerado_em.slice(0, 10);
    if (format === "json") {
      downloadBlobFile(`ata-sala-de-guerra-${stamp}.json`, `${JSON.stringify(ata, null, 2)}\n`, "application/json;charset=utf-8");
      showToast("Ata da Sala de Guerra exportada em JSON (.json).");
      return;
    }

    const cg = ata.enquadramento_lgpd_anpd.criterios_guiados;
    const lines = [
      `# ${ata.tipo_documento}`,
      "",
      `- **Gerado em:** ${ata.gerado_em}`,
      `- **Revisão normativa/educacional:** ${ata.revisao_normativa}`,
      `- **Caso / Cenário:** ${ata.cenario.titulo} (\`${ata.cenario.caso_id}\`)`,
      `- **Vetor de ataque:** ${ata.cenario.vetor_rotulo}`,
      `- **Maturidade COBIT 2019:** Nível ${ata.governanca_cobit.nivel} — ${ata.governanca_cobit.nome} (${ata.governanca_cobit.descricao})`,
      "",
      "## Enquadramento Guiado LGPD / ANPD (Res. CD/ANPD nº 15/2024)",
      "",
      `- [${cg.envolve_dados_pessoais_ou_sensiveis ? "x" : " "}] Envolve dados pessoais ou sensíveis?`,
      `- [${cg.volume_ou_alcance_relevante ? "x" : " "}] Volume ou alcance relevante?`,
      `- [${cg.criptografia_ou_anonimizacao_eficaz ? "x" : " "}] Há criptografia ou anonimização eficaz?`,
      `- [${cg.risco_dano_relevante ? "x" : " "}] Risco de dano relevante aos titulares?`,
      `- **Recomendação automática:** ${ata.enquadramento_lgpd_anpd.recomendacao_automatica} (${ata.enquadramento_lgpd_anpd.fundamentacao_recomendacao})`,
      `- **Ramo decidido:** ${ata.enquadramento_lgpd_anpd.ramo_decidido}${ata.enquadramento_lgpd_anpd.ajuste_manual_ativo ? " *(ajuste manual ativo)*" : ""}`,
      `- **Termômetro ANPD (${ata.enquadramento_lgpd_anpd.prazo_inicial_dias_uteis} dias úteis):** ${ata.termometro_prazo.horas_estimadas_consumidas}h / ${ata.termometro_prazo.horas_totais_referencia}h (${ata.termometro_prazo.percentual_consumido}%)`,
      `- **Síntese regulatória:** ${ata.enquadramento_lgpd_anpd.observacao_regulatoria}`,
      "",
      "## Roteiro de Resposta & Checklists Operacionais",
      "",
    ];

    ata.roteiro_completo.forEach((st) => {
      lines.push(`### ${st.titulo}`);
      lines.push(`- **Referências:** ${st.codigos.join(", ")}`);
      lines.push(`- **Ações:** ${st.acoes}`);
      st.checklist_marcacoes.forEach((chkObj) => {
        lines.push(`  - [${chkObj.concluido ? "x" : " "}] ${chkObj.item}`);
      });
      lines.push("");
    });

    lines.push("---");
    lines.push(`> ${ata.aviso_legal}`);
    downloadBlobFile(`ata-sala-de-guerra-${stamp}.md`, `${lines.join("\n")}\n`, "text/markdown;charset=utf-8");
    showToast("Ata da Sala de Guerra exportada em Markdown (.md).");
  }

  /* SEÇÃO 7: ABA 4 — DESAFIO TABLETOP (CARDS) */
  const TT_PROGRESS_KEY = "observatorio_tabletop_progress_v1";
  const TT_CRISIS_SECONDS = 180;

  function loadTabletopProgress() {
    try {
      const raw = localStorage.getItem(TT_PROGRESS_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch (_) {
      return {};
    }
  }

  function saveTabletopProgress() {
    try {
      localStorage.setItem(TT_PROGRESS_KEY, JSON.stringify(state.tabletop.progress));
    } catch (_) {
      // localStorage indisponível
    }
  }

  function recordTabletopScore(scenarioId, score) {
    if (!scenarioId) return;
    const prev = state.tabletop.progress[scenarioId];
    const bestScore = prev && typeof prev.bestScore === "number" ? Math.max(prev.bestScore, score) : score;
    state.tabletop.progress[scenarioId] = {
      completed: true,
      bestScore,
      updatedAt: new Date().toISOString(),
    };
    saveTabletopProgress();
    updateTabletopProgressUi();
  }

  function clearTabletopProgress() {
    state.tabletop.progress = {};
    try {
      localStorage.removeItem(TT_PROGRESS_KEY);
    } catch (_) {
      // localStorage indisponível
    }
    updateTabletopProgressUi();
  }

  function updateTabletopProgressUi() {
    const total = state.cenarios.length;
    const completedCount = state.cenarios.filter((s) => state.tabletop.progress[s.id] && state.tabletop.progress[s.id].completed).length;
    const counterEl = document.getElementById("tt-progress-counter");
    if (counterEl) {
      counterEl.textContent = `Progresso local: ${completedCount} de ${total} cenário(s) concluído(s)`;
    }
    const sel = document.getElementById("tt-scenario-select");
    if (sel) {
      const currentVal = state.tabletop.scenarioId || sel.value;
      clearNode(sel);
      state.cenarios.forEach((s) => {
        const entry = state.tabletop.progress[s.id];
        const label = entry && entry.completed
          ? `✓ ${s.titulo} (Melhor: ${entry.bestScore}/100)`
          : s.titulo;
        sel.appendChild(el("option", { value: s.id, textContent: label }));
      });
      if (currentVal) sel.value = currentVal;
    }
  }

  function formatTimerMMSS(sec) {
    const clamped = Math.max(0, Math.floor(sec));
    const mins = Math.floor(clamped / 60);
    const secs = clamped % 60;
    return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
  }

  function renderCrisisTimer() {
    const display = document.getElementById("tt-timer-display");
    const startBtn = document.getElementById("tt-timer-start");
    const pauseBtn = document.getElementById("tt-timer-pause");
    const { remainingSec, running } = state.tabletop.crisis;

    if (display) {
      display.textContent = formatTimerMMSS(remainingSec);
      display.classList.remove("tt-timer-warn", "tt-timer-crit");
      if (remainingSec <= 10) {
        display.classList.add("tt-timer-crit");
      } else if (remainingSec <= 30) {
        display.classList.add("tt-timer-warn");
      }
    }
    if (startBtn && pauseBtn) {
      startBtn.classList.toggle("hidden", running);
      pauseBtn.classList.toggle("hidden", !running);
      startBtn.disabled = remainingSec <= 0;
    }
  }

  function pauseCrisisTimer() {
    if (state.tabletop.crisis.intervalId !== null) {
      clearInterval(state.tabletop.crisis.intervalId);
      state.tabletop.crisis.intervalId = null;
    }
    state.tabletop.crisis.running = false;
    renderCrisisTimer();
  }

  function resetCrisisTimer() {
    pauseCrisisTimer();
    state.tabletop.crisis.remainingSec = TT_CRISIS_SECONDS;
    state.tabletop.crisis.expiredAnnounced = false;
    const statusEl = document.getElementById("tt-timer-status");
    if (statusEl) statusEl.textContent = "";
    renderCrisisTimer();
  }

  function startCrisisTimer() {
    if (state.tabletop.crisis.running || state.tabletop.crisis.remainingSec <= 0) return;
    state.tabletop.crisis.running = true;
    renderCrisisTimer();
    state.tabletop.crisis.intervalId = setInterval(() => {
      if (state.tabletop.crisis.remainingSec > 0) {
        state.tabletop.crisis.remainingSec -= 1;
      }
      if (state.tabletop.crisis.remainingSec <= 0) {
        state.tabletop.crisis.remainingSec = 0;
        pauseCrisisTimer();
        if (!state.tabletop.crisis.expiredAnnounced) {
          state.tabletop.crisis.expiredAnnounced = true;
          const statusEl = document.getElementById("tt-timer-status");
          if (statusEl) {
            statusEl.textContent = "Tempo do Modo Crise esgotado (00:00). Você pode continuar e avaliar suas respostas normalmente.";
          }
          showToast("Tempo do Modo Crise esgotado (00:00). Você pode continuar jogando.");
        }
        return;
      }
      renderCrisisTimer();
    }, 1000);
  }

  function buildTabletopHints(scen) {
    if (!scen || !Array.isArray(scen.slots)) return [];
    const s0 = scen.slots[0];
    const s1 = scen.slots[1];
    const s2 = scen.slots[2];
    const s3 = scen.slots[3];
    const branchSlots = scen.slots.slice(5);
    const activeBranch = branchSlots.find((b) => b.card_correto_id !== null);
    const is5B = activeBranch && activeBranch.id === "n5b";

    const hint1 = `Pista 1 (Governança & Triagem): Comece validando ${s0 ? s0.titulo : "a detecção inicial"} (${(s0 && s0.referencia) || "NIST DE.AE / COBIT DSS02"}) antes de escalar para ${s3 ? s3.titulo : "o comitê de crise"} (${(s3 && s3.referencia) || "COBIT EDM03"}).`;
    const hint2 = `Pista 2 (Contenção & Continuidade): Em ${s1 ? s1.titulo : "contenção"} (${(s1 && s1.referencia) || "RS.MI / PR.AA"}), isole ativos preservando evidências antes de avançar para ${s2 ? s2.titulo : "continuidade"} (${(s2 && s2.referencia) || "RC.RP / DSS04"}).`;
    const hint3 = is5B
      ? `Pista 3 (Critério LGPD — Res. 15/2024): Avalie se há dados pessoais com risco ou dano relevante aos titulares (Art. 5º); se confirmado, o desfecho exige comunicação à ANPD e aos titulares em ${state.tabletop.anpdDias} dias úteis (sem dispensar o registro por 5 anos).`
      : "Pista 3 (Critério LGPD — Res. 15/2024): Verifique se há ausência de risco ou dano relevante aos titulares (ex.: sem dados pessoais ou com proteção eficaz); mesmo sem comunicar a ANPD, o Art. 10 exige registro interno por 5 anos.";
    return [hint1, hint2, hint3];
  }

  function renderTabletopHints() {
    const scen = getCurrentScenario();
    const hints = buildTabletopHints(scen);
    const used = Math.min(state.tabletop.hintsUsed, hints.length);
    const btn = document.getElementById("tt-hint-btn");
    const box = document.getElementById("tt-hints-box");

    if (btn) {
      const exhausted = used >= hints.length;
      btn.disabled = exhausted || state.tabletop.evaluated;
      btn.textContent = exhausted ? `Pistas esgotadas (${used}/${hints.length})` : `Pedir 1 pista GRC (${used}/${hints.length})`;
    }
    if (box) {
      clearNode(box);
      if (used === 0) {
        box.classList.add("hidden");
        return;
      }
      box.classList.remove("hidden");
      box.appendChild(el("strong", { textContent: `Pistas GRC liberadas (${used}/${hints.length}):` }));
      const ul = el("ul", { className: "tt-hints-list" });
      hints.slice(0, used).forEach((txt) => {
        ul.appendChild(el("li", { textContent: txt }));
      });
      box.appendChild(ul);
    }
  }

  function requestTabletopHint() {
    if (state.tabletop.evaluated) return;
    const scen = getCurrentScenario();
    const hints = buildTabletopHints(scen);
    if (state.tabletop.hintsUsed < hints.length) {
      state.tabletop.hintsUsed += 1;
      renderTabletopHints();
    }
  }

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
    const sel = document.getElementById("tt-scenario-select");
    if (sel) sel.value = scen.id;
    const ttBase = document.getElementById("tt-normative-base");
    if (ttBase) {
      ttBase.textContent = `Data-base da última revisão normativa/educacional dos cenários: ${scen.revisao_normativa || NORMATIVE_REVIEW_BASE}`;
    }
    state.tabletop.placements = {};
    scen.slots.forEach((sl) => { state.tabletop.placements[sl.id] = null; });
    state.tabletop.deckOrder = shuffleArray(scen.cards.map((c) => c.id));
    state.tabletop.selectedCardId = null;
    state.tabletop.evaluated = false;
    state.tabletop.hintsUsed = 0;
    resetCrisisTimer();
    document.getElementById("tt-results").classList.add("hidden");
    renderTabletopHints();
    renderTabletop();
    if (state.activeTab === "tabletop") {
      syncUrlFromState();
    }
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
      if (inSlotId && state.tabletop.selectedCardId && state.tabletop.selectedCardId !== card.id) {
        placeCardInSlot(state.tabletop.selectedCardId, inSlotId);
        return;
      }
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

  function buildTabletopEvaluationSummary(scen) {
    const cardMap = new Map(scen.cards.map((c) => [c.id, c]));
    const slotMap = new Map(scen.slots.map((s) => [s.id, s]));
    let acertos = 0;
    let errosCriticos = 0;
    const totalEsperado = scen.slots.filter((s) => s.card_correto_id !== null).length || 6;

    const slotEvaluations = scen.slots.map((slot) => {
      const chosenId = state.tabletop.placements[slot.id] || null;
      const expectedId = slot.card_correto_id;
      const chosenCard = chosenId ? cardMap.get(chosenId) : null;
      const expectedCard = expectedId ? cardMap.get(expectedId) : null;

      if (expectedId !== null && chosenId === expectedId) {
        acertos += 1;
        return {
          slot,
          status: "correto",
          heading: `${slot.titulo} — Correto`,
          chosenCard,
          expectedCard,
          justificativa: chosenCard.justificativa || "Opção correta para esta etapa do fluxo de resposta.",
          consequencia: null,
        };
      }

      if (expectedId === null && chosenId === null) {
        const emptyJust = slot.id === "n5a"
          ? "Ramo mantido vazio corretamente: diante de risco ou dano relevante aos titulares, o desfecho obrigatório é o Ramo 5B (sem prejuízo da guarda cumulativa do registro interno por 5 anos)."
          : "Ramo mantido vazio corretamente: sem envolvimento de dados pessoais ou risco relevante, aplica-se exclusivamente o Ramo 5A (registro interno obrigatório por 5 anos — Art. 10 Res. 15/2024).";
        return {
          slot,
          status: "correto_vazio",
          heading: `${slot.titulo} — Correto (ramo não acionado)`,
          chosenCard: null,
          expectedCard: null,
          justificativa: emptyJust,
          consequencia: null,
        };
      }

      errosCriticos += 1;
      let classification = "Divergência identificada";
      let justificativa = "";
      if (!chosenCard) {
        classification = "Etapa obrigatória não preenchida";
        justificativa = expectedCard && expectedCard.justificativa
          ? `Slot deixado em branco. ${expectedCard.justificativa}`
          : "Esta etapa não pode ficar vazia na cadeia de resposta a incidentes.";
      } else if (chosenCard.tipo === "distrator") {
        classification = "Opção incorreta (Distrator)";
        justificativa = chosenCard.justificativa || chosenCard.porque_nao_condiz;
      } else if (chosenCard.slot_alvo && chosenCard.slot_alvo !== slot.id) {
        const targetSlot = slotMap.get(chosenCard.slot_alvo);
        const targetTitle = targetSlot ? targetSlot.titulo : chosenCard.slot_alvo;
        classification = "Ação fora de ordem";
        justificativa = `Fora de ordem: esta ação é válida, mas pertence à etapa "${targetTitle}". ${chosenCard.porque_nao_condiz}`;
      } else {
        justificativa = chosenCard.justificativa || chosenCard.porque_nao_condiz;
      }

      const consequencia = chosenCard && chosenCard.consequencia
        ? chosenCard.consequencia
        : "Atraso na resposta técnica/jurídica e aumento do risco de descumprimento da LGPD e da Res. CD/ANPD nº 15/2024.";

      return {
        slot,
        status: "erro",
        heading: `${slot.titulo} — ${classification}`,
        chosenCard,
        expectedCard,
        justificativa,
        consequencia,
      };
    });

    const placedIds = new Set(Object.values(state.tabletop.placements).filter(Boolean));
    const discardedDistractors = scen.cards.filter((c) => c.tipo === "distrator" && !placedIds.has(c.id));

    const totalHoras = state.tabletop.anpdDias * 24;
    const atrasoSimulado = Math.min(totalHoras, 12 + errosCriticos * 14);
    const pct = Math.round((atrasoSimulado / totalHoras) * 100);

    const seqSlots = scen.slots.slice(0, 5);
    const branchSlots = scen.slots.slice(5);
    const seqCorrect = seqSlots.filter((sl) => (state.tabletop.placements[sl.id] || null) === sl.card_correto_id).length;
    const branchCorrect = branchSlots.length > 0 && branchSlots.every((sl) => {
      const chosen = state.tabletop.placements[sl.id] || null;
      return sl.card_correto_id !== null ? chosen === sl.card_correto_id : chosen === null;
    });
    const totalScorePoints = seqSlots.length + (branchSlots.length > 0 ? 1 : 0);
    const earnedPoints = seqCorrect + (branchCorrect ? 1 : 0);
    const score = totalScorePoints > 0 ? Math.round((earnedPoints / totalScorePoints) * 100) : 0;

    return {
      acertos,
      errosCriticos,
      totalEsperado,
      score,
      totalHoras,
      atrasoSimulado,
      pct,
      slotEvaluations,
      discardedDistractors,
    };
  }

  function getScoreBand(score) {
    if (score >= 80) return { label: "Resposta Auditável", cls: "band-high" };
    if (score >= 50) return { label: "Em Evolução", cls: "band-mid" };
    return { label: "Precisa Revisão", cls: "band-low" };
  }

  function evaluateTabletop() {
    const scen = getCurrentScenario();
    if (!scen) return;
    pauseCrisisTimer();
    state.tabletop.evaluated = true;
    state.tabletop.selectedCardId = null;
    renderTabletopHints();
    renderTabletop();

    const summary = buildTabletopEvaluationSummary(scen);
    recordTabletopScore(scen.id, summary.score);
    const band = getScoreBand(summary.score);

    const results = document.getElementById("tt-results");
    clearNode(results);
    results.classList.remove("hidden");

    const fillColor = summary.pct >= 75 ? "#dc2626" : summary.pct >= 45 ? "#d97706" : "#16a34a";

    results.appendChild(
      el("div", { className: `tt-score-banner ${band.cls}`, role: "status", "aria-live": "polite" }, [
        el("span", { className: "tt-score-value", textContent: `Pontuação: ${summary.score}/100 — ${band.label}` }),
        el("span", { className: "badge badge-gray", textContent: `${summary.acertos}/${summary.totalEsperado} corretas` }),
      ])
    );

    const thermo = el("div", { className: "thermometer-box" });
    thermo.appendChild(el("strong", { textContent: `Impacto simulado no Termômetro ANPD (${state.tabletop.anpdDias} dias úteis): ${summary.atrasoSimulado}h consumidas (${summary.pct}%)` }));
    const track = el("div", { className: "thermo-track" });
    const fill = el("div", { className: "thermo-fill" });
    fill.style.width = `${summary.pct}%`;
    fill.style.backgroundColor = fillColor;
    track.appendChild(fill);
    thermo.appendChild(track);
    results.appendChild(thermo);

    summary.slotEvaluations.forEach((ev) => {
      if (ev.status === "correto") {
        results.appendChild(
          el("div", { className: "eval-item ok" }, [
            el("strong", { textContent: ev.heading }),
            el("p", { textContent: ev.chosenCard.texto }),
            el("p", { className: "eval-justificativa" }, [
              el("strong", { textContent: "Justificativa: " }),
              ev.justificativa,
            ]),
            el("div", { className: "muted-text", textContent: `Referência: ${ev.slot.referencia}` }),
          ])
        );
      } else if (ev.status === "correto_vazio") {
        results.appendChild(
          el("div", { className: "eval-item ok" }, [
            el("strong", { textContent: ev.heading }),
            el("p", { className: "eval-justificativa" }, [
              el("strong", { textContent: "Justificativa: " }),
              ev.justificativa,
            ]),
            el("div", { className: "muted-text", textContent: `Referência: ${ev.slot.referencia}` }),
          ])
        );
      } else {
        const nodes = [
          el("strong", { textContent: ev.heading }),
          el("p", {}, [el("strong", { textContent: "Sua escolha: " }), ev.chosenCard ? ev.chosenCard.texto : "(Slot vazio)"]),
          el("p", {}, [el("strong", { textContent: "Gabarito correto: " }), ev.expectedCard ? ev.expectedCard.texto : "(Este ramo deveria ficar vazio)"]),
          el("p", { className: "eval-justificativa" }, [el("strong", { textContent: "Justificativa da avaliação: " }), ev.justificativa]),
        ];
        if (ev.expectedCard && ev.expectedCard.justificativa && ev.chosenCard) {
          nodes.push(el("p", { className: "eval-justificativa" }, [
            el("strong", { textContent: "Por que o gabarito é o correto: " }),
            ev.expectedCard.justificativa,
          ]));
        }
        nodes.push(el("p", {}, [el("strong", { textContent: "Consequências práticas (técnicas, operacionais e legais/LGPD): " }), ev.consequencia]));
        nodes.push(el("div", { className: "muted-text", textContent: `Referência: ${ev.slot.referencia}` }));
        results.appendChild(el("div", { className: "eval-item err" }, nodes));
      }
    });

    if (summary.discardedDistractors.length > 0) {
      const distBox = el("div", { className: "tt-distractors-box" }, [
        el("h4", { className: "mitre-detail-title", textContent: "Distratores descartados corretamente (mantidos fora do tabuleiro)" }),
      ]);
      summary.discardedDistractors.forEach((d) => {
        distBox.appendChild(
          el("div", { className: "eval-item neutral" }, [
            el("div", {}, [
              el("span", { className: "badge badge-green", textContent: "Distrator evitado" }),
              el("strong", { textContent: d.texto }),
            ]),
            el("p", { className: "eval-justificativa" }, [
              el("strong", { textContent: "Justificativa: " }),
              d.justificativa || d.porque_nao_condiz,
            ]),
          ])
        );
      });
      results.appendChild(distBox);
    }

    showToast(`Avaliação concluída: ${summary.acertos}/${summary.totalEsperado} corretas.`);
  }

  function buildTabletopAtaData() {
    const scen = getCurrentScenario();
    const rev = (scen && scen.revisao_normativa) || NORMATIVE_REVIEW_BASE;
    if (!scen) {
      return {
        tipo_documento: "Ata do Desafio Tabletop (Cards)",
        gerado_em: new Date().toISOString(),
        revisao_normativa: rev,
        erro: "Nenhum cenário carregado.",
      };
    }
    const summary = buildTabletopEvaluationSummary(scen);
    return {
      tipo_documento: "Ata do Desafio Tabletop — Resposta a Incidentes & LGPD",
      gerado_em: new Date().toISOString(),
      revisao_normativa: rev,
      cenario: {
        id: scen.id,
        titulo: scen.titulo,
        vetor: scen.vetor,
        ramo_lgpd_esperado: scen.lgpd_esperado.toUpperCase(),
      },
      configuracao: {
        prazo_anpd_dias_uteis: state.tabletop.anpdDias,
        avaliado_na_tela: state.tabletop.evaluated,
      },
      desempenho: {
        nota_0_100: summary.score,
        faixa_qualitativa: getScoreBand(summary.score).label,
        acertos: summary.acertos,
        total_esperado: summary.totalEsperado,
        divergencias: summary.errosCriticos,
        horas_simuladas_consumidas: summary.atrasoSimulado,
        horas_totais_prazo: summary.totalHoras,
        percentual_termometro: summary.pct,
      },
      respostas_por_etapa: summary.slotEvaluations.map((ev) => ({
        slot_id: ev.slot.id,
        etapa: ev.slot.titulo,
        status: ev.status,
        escolha_participante: ev.chosenCard ? ev.chosenCard.texto : null,
        gabarito_esperado: ev.expectedCard ? ev.expectedCard.texto : null,
        justificativa: ev.justificativa,
        consequencia: ev.consequencia,
        referencia: ev.slot.referencia,
      })),
      distratores_evitados: summary.discardedDistractors.map((d) => ({
        id: d.id,
        texto: d.texto,
        justificativa: d.justificativa || d.porque_nao_condiz,
      })),
      aviso_legal: "Simulador técnico e educacional baseado na LGPD (Art. 48) e na Resolução CD/ANPD nº 15/2024. Não substitui parecer formal do Encarregado (DPO) ou assessoria jurídica.",
    };
  }

  function exportTabletopAta(format) {
    const ata = buildTabletopAtaData();
    const stamp = ata.gerado_em.slice(0, 10);
    const scenSlug = (ata.cenario && ata.cenario.id) ? ata.cenario.id : "cenario";
    if (format === "json") {
      downloadBlobFile(`ata-tabletop-${scenSlug}-${stamp}.json`, `${JSON.stringify(ata, null, 2)}\n`, "application/json;charset=utf-8");
      showToast("Ata do Desafio Tabletop exportada em JSON (.json).");
      return;
    }

    const lines = [
      `# ${ata.tipo_documento}`,
      "",
      `- **Gerado em:** ${ata.gerado_em}`,
      `- **Revisão normativa/educacional:** ${ata.revisao_normativa}`,
      `- **Cenário:** ${ata.cenario ? ata.cenario.titulo : "N/A"} (\`${scenSlug}\`)`,
      `- **Ramo LGPD esperado:** ${ata.cenario ? ata.cenario.ramo_lgpd_esperado : "N/A"}`,
      `- **Status da sessão:** ${ata.configuracao && ata.configuracao.avaliado_na_tela ? "Avaliada" : "Rascunho / Em montagem"}`,
      `- **Pontuação:** ${ata.desempenho ? `${ata.desempenho.nota_0_100}/100 (${ata.desempenho.faixa_qualitativa}) — ${ata.desempenho.acertos}/${ata.desempenho.total_esperado} corretas` : "N/A"}`,
      `- **Termômetro ANPD (${ata.configuracao ? ata.configuracao.prazo_anpd_dias_uteis : 3} dias úteis):** ${ata.desempenho ? `${ata.desempenho.horas_simuladas_consumidas}h / ${ata.desempenho.horas_totais_prazo}h (${ata.desempenho.percentual_termometro}%)` : "N/A"}`,
      "",
      "## Avaliação Etapa por Etapa",
      "",
    ];

    (ata.respostas_por_etapa || []).forEach((r) => {
      lines.push(`### ${r.etapa} (${r.status.toUpperCase()})`);
      lines.push(`- **Escolha registrada:** ${r.escolha_participante || "(Vazio)"}`);
      lines.push(`- **Gabarito esperado:** ${r.gabarito_esperado || "(Manter vazio)"}`);
      lines.push(`- **Justificativa:** ${r.justificativa}`);
      if (r.consequencia) {
        lines.push(`- **Consequência prática:** ${r.consequencia}`);
      }
      lines.push(`- **Referência:** ${r.referencia}`);
      lines.push("");
    });

    if (ata.distratores_evitados && ata.distratores_evitados.length) {
      lines.push("## Distratores Descartados Corretamente");
      lines.push("");
      ata.distratores_evitados.forEach((d) => {
        lines.push(`- **${d.texto}** — *${d.justificativa}*`);
      });
      lines.push("");
    }

    lines.push("---");
    lines.push(`> ${ata.aviso_legal || ""}`);
    downloadBlobFile(`ata-tabletop-${scenSlug}-${stamp}.md`, `${lines.join("\n")}\n`, "text/markdown;charset=utf-8");
    showToast("Ata do Desafio Tabletop exportada em Markdown (.md).");
  }

  /* SEÇÃO 8: ABA 5 — AUDITORIA SHA-256 & FEEDS */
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
    document.getElementById("map-modal-close").addEventListener("click", () => closeOverlays(true));
    document.getElementById("btn-mitre-zoom-in").addEventListener("click", () => applyMitreZoom(1 / 1.25));
    document.getElementById("btn-mitre-zoom-out").addEventListener("click", () => applyMitreZoom(1.25));
    document.getElementById("btn-mitre-zoom-reset").addEventListener("click", resetMitreZoom);
    document.getElementById("btn-expand-mitre").addEventListener("click", openMitreModal);
    document.getElementById("mitre-modal-close").addEventListener("click", () => closeOverlays(true));
    document.getElementById("btn-mitre-modal-zoom-in").addEventListener("click", () => applyMitreZoom(1 / 1.25));
    document.getElementById("btn-mitre-modal-zoom-out").addEventListener("click", () => applyMitreZoom(1.25));
    document.getElementById("btn-mitre-modal-zoom-reset").addEventListener("click", resetMitreZoom);
    document.getElementById("case-nodes-close").addEventListener("click", () => closeOverlays(true));
    document.getElementById("case-nodes-btn-close").addEventListener("click", () => closeOverlays(true));
    document.getElementById("case-nodes-btn-sim").addEventListener("click", () => {
      const targetCase = activeNodesModalCase;
      closeOverlays(false);
      simulateCaseInWarroom(targetCase);
      const warroomTab = document.getElementById("tab-btn-warroom");
      if (warroomTab) warroomTab.focus();
    });
    document.getElementById("popover-close").addEventListener("click", () => closeOverlays(true));
    document.getElementById("popover-backdrop").addEventListener("click", () => closeOverlays(true));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Tab" && isAnyOverlayOpen()) {
        trapFocusInDialog(e);
        return;
      }
      if (e.key === "Escape") {
        if (isAnyOverlayOpen()) {
          closeOverlays();
        } else if (state.mapa.selectedCountry) {
          state.mapa.selectedCountry = null;
          renderMapaOnly();
          syncUrlFromState();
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

    const themeBtn = document.getElementById("btn-theme-toggle");
    if (themeBtn) {
      themeBtn.addEventListener("click", toggleTheme);
    }

    const qsStrip = document.getElementById("quick-start-strip");
    if (qsStrip) {
      try {
        if (localStorage.getItem(ONBOARDING_DISMISSED_KEY) === "1") {
          qsStrip.classList.add("hidden");
        }
      } catch {
        // localStorage indisponível
      }
      const qsRecent = document.getElementById("qs-btn-recent");
      const qsLgpd = document.getElementById("qs-btn-lgpd");
      const qsTabletop = document.getElementById("qs-btn-tabletop");
      const qsDismiss = document.getElementById("qs-btn-dismiss");
      if (qsRecent) {
        qsRecent.addEventListener("click", () => {
          const target = document.getElementById("incidentes-curados");
          if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
          const searchInput = document.getElementById("case-search");
          if (searchInput) searchInput.focus({ preventScroll: true });
        });
      }
      if (qsLgpd) {
        qsLgpd.addEventListener("click", () => {
          const featured = getFeaturedIncident();
          if (featured) {
            simulateCaseInWarroom(featured);
          } else {
            switchTab("warroom");
          }
        });
      }
      if (qsTabletop) {
        qsTabletop.addEventListener("click", () => switchTab("tabletop"));
      }
      if (qsDismiss) {
        qsDismiss.addEventListener("click", () => {
          qsStrip.classList.add("hidden");
          try {
            localStorage.setItem(ONBOARDING_DISMISSED_KEY, "1");
          } catch {
            // localStorage indisponível
          }
        });
      }
    }

    const guiaDetails = document.getElementById("guia-didatico");
    if (guiaDetails) {
      const guiaSummary = guiaDetails.querySelector("summary");
      const syncGuiaAria = () => {
        if (guiaSummary) guiaSummary.setAttribute("aria-expanded", guiaDetails.open ? "true" : "false");
      };
      syncGuiaAria();
      guiaDetails.addEventListener("toggle", syncGuiaAria);
    }

    document.getElementById("glossary-search").addEventListener("input", (e) => {
      state.glossarySearch = e.target.value;
      const guia = document.getElementById("guia-didatico");
      if (guia && !guia.open && e.target.value.trim()) {
        guia.open = true;
      }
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
      state.warroom.checkedItems = {};
      const found = state.casos.find((c) => c.id === val);
      if (found) {
        state.warroom.vector = found.vetor;
        presetWarroomTriageForContext(found.vetor, Boolean(found.lgpd_relevante));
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
      const newVal = e.target.value;
      const rec = computeWarroomTriageRecommendation(state.warroom.triage);
      state.warroom.lgpdImpact = newVal;
      state.warroom.triage.manualOverride = newVal !== rec.impactVal;
      renderWarroom();
    });

    const handleGuidedTriageChange = () => {
      state.warroom.triage.envolveDados = document.getElementById("wr-q-dados").checked;
      state.warroom.triage.volumeRelevante = document.getElementById("wr-q-volume").checked;
      state.warroom.triage.criptografiaEficaz = document.getElementById("wr-q-cripto").checked;
      state.warroom.triage.riscoDano = document.getElementById("wr-q-dano").checked;
      const rec = computeWarroomTriageRecommendation(state.warroom.triage);
      if (!state.warroom.triage.manualOverride) {
        state.warroom.lgpdImpact = rec.impactVal;
        document.getElementById("wr-lgpd-impact").value = rec.impactVal;
      }
      renderWarroom();
    };
    ["wr-q-dados", "wr-q-volume", "wr-q-cripto", "wr-q-dano"].forEach((id) => {
      const cb = document.getElementById(id);
      if (cb) cb.addEventListener("change", handleGuidedTriageChange);
    });
    const applyAutoBtn = document.getElementById("btn-wr-apply-auto");
    if (applyAutoBtn) {
      applyAutoBtn.addEventListener("click", () => {
        const rec = computeWarroomTriageRecommendation(state.warroom.triage);
        state.warroom.triage.manualOverride = false;
        state.warroom.lgpdImpact = rec.impactVal;
        document.getElementById("wr-lgpd-impact").value = rec.impactVal;
        renderWarroom();
        showToast(`Recomendação automática aplicada: Ramo ${rec.ramo}.`);
      });
    }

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
    document.getElementById("btn-export-wr-md").addEventListener("click", () => exportWarroomAta("md"));
    document.getElementById("btn-export-wr-json").addEventListener("click", () => exportWarroomAta("json"));
    document.getElementById("btn-go-tabletop").addEventListener("click", () => switchTab("tabletop"));

    document.getElementById("tt-scenario-select").addEventListener("change", (e) => initTabletopScenario(e.target.value));
    document.getElementById("tt-anpd-porte").addEventListener("change", (e) => {
      state.tabletop.anpdDias = Number(e.target.value);
      renderTabletopHints();
      if (state.tabletop.evaluated) evaluateTabletop();
      syncUrlFromState();
    });
    document.getElementById("tt-eval-btn").addEventListener("click", evaluateTabletop);
    document.getElementById("tt-reset-btn").addEventListener("click", () => {
      initTabletopScenario(state.tabletop.scenarioId);
      showToast("Tabuleiro limpo e baralho reembaralhado.");
    });
    document.getElementById("tt-hint-btn").addEventListener("click", requestTabletopHint);
    document.getElementById("tt-timer-start").addEventListener("click", startCrisisTimer);
    document.getElementById("tt-timer-pause").addEventListener("click", pauseCrisisTimer);
    document.getElementById("tt-timer-reset").addEventListener("click", resetCrisisTimer);

    const clearProgressBtn = document.getElementById("tt-clear-progress-btn");
    if (clearProgressBtn) {
      clearProgressBtn.addEventListener("click", () => {
        if (!state.tabletop.confirmResetPending) {
          state.tabletop.confirmResetPending = true;
          clearProgressBtn.textContent = "Confirmar: Zerar?";
          clearProgressBtn.setAttribute("aria-label", "Clique novamente para confirmar zerar progresso local");
          if (state.tabletop.confirmResetTimer) clearTimeout(state.tabletop.confirmResetTimer);
          state.tabletop.confirmResetTimer = setTimeout(() => {
            state.tabletop.confirmResetPending = false;
            clearProgressBtn.textContent = "Zerar progresso";
            clearProgressBtn.removeAttribute("aria-label");
          }, 5000);
          return;
        }
        if (state.tabletop.confirmResetTimer) clearTimeout(state.tabletop.confirmResetTimer);
        state.tabletop.confirmResetPending = false;
        clearProgressBtn.textContent = "Zerar progresso";
        clearProgressBtn.removeAttribute("aria-label");
        clearTabletopProgress();
        showToast("Progresso local zerado.");
      });
    }
    document.getElementById("btn-print-tabletop").addEventListener("click", () => window.print());
    document.getElementById("btn-export-tt-md").addEventListener("click", () => exportTabletopAta("md"));
    document.getElementById("btn-export-tt-json").addEventListener("click", () => exportTabletopAta("json"));

    const ttDeckEl = document.getElementById("tt-deck");
    ttDeckEl.addEventListener("dragover", (e) => {
      if (state.tabletop.evaluated) return;
      e.preventDefault();
      ttDeckEl.classList.add("drag-over");
    });
    ttDeckEl.addEventListener("dragleave", () => ttDeckEl.classList.remove("drag-over"));
    ttDeckEl.addEventListener("drop", (e) => {
      if (state.tabletop.evaluated) return;
      e.preventDefault();
      ttDeckEl.classList.remove("drag-over");
      const cid = e.dataTransfer.getData("text/plain");
      if (cid) placeCardInSlot(cid, null);
    });

    window.addEventListener("hashchange", () => {
      applyStateFromUrl(true);
    });
  }

  /* SEÇÃO 9: CARREGAMENTO ISOLADO DE DADOS & BOOTSTRAP */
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
        if (state.warroom.caseId !== "livre") {
          const found = state.casos.find((c) => c.id === state.warroom.caseId);
          if (!found) {
            state.warroom.caseId = "livre";
          } else {
            if (!state.warroom.urlExplicitVector) {
              state.warroom.vector = found.vetor;
            }
            if (!state.warroom.urlExplicitRamo) {
              presetWarroomTriageForContext(state.warroom.vector, Boolean(found.lgpd_relevante));
              state.warroom.lgpdImpact = found.lgpd_relevante ? "sim" : "nao";
            }
          }
        }
        syncWarroomControls();
      },
      render() {
        renderPainel();
        renderMapaOnly();
        renderWarroom();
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
        updateTabletopProgressUi();
        updateNormativeBaseLabels();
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
        const tacSel = document.getElementById("mitre-tactic-select");
        if (tacSel && state.mitreNet.tactic) {
          tacSel.value = state.mitreNet.tactic;
        }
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
    syncThemeToggleUi();
    state.tabletop.progress = loadTabletopProgress();
    bindEvents();
    populateMitreTacticSelect();
    const wrCaseSelect = document.getElementById("wr-case-select");
    clearNode(wrCaseSelect);
    wrCaseSelect.appendChild(el("option", { value: "livre", textContent: "Cenário livre (manual)" }));
    applyStateFromUrl(false);
    syncWarroomControls();
    updateNormativeBaseLabels();
    renderWarroom();
    renderFreshnessAndFooter();

    // Carregamento isolado por JSON: falha em um arquivo não trava as demais abas
    Object.keys(DATASETS).forEach((key) => {
      fetchDataset(key);
    });
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
