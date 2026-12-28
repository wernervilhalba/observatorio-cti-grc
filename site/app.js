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
    supply: "Cadeia de Suprimentos / DDoS",
  };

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
    termMap: new Map(),
    filters: {
      search: "",
      region: "todos",
      vector: "todos",
      nist: null,
      mitre: null,
      cobit: null,
    },
    glossarySearch: "",
    glossaryFw: "Todos",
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

  function openPopover(termKey) {
    const term = findTerm(termKey);
    if (!term) return;
    const title = document.getElementById("popover-title");
    const body = document.getElementById("popover-body");
    title.textContent = `${term.sigla} — ${term.nome_pt}`;
    clearNode(body);
    body.appendChild(el("p", { className: "muted-text", textContent: `${term.framework} • ${term.nome_en}` }));
    body.appendChild(el("p", { textContent: term.explicacao_didatica }));
    body.appendChild(el("p", { className: "glossary-meta" }, [el("strong", { textContent: "Onde aparece: " }), term.onde_aparece]));
    body.appendChild(el("p", { className: "glossary-meta" }, [el("strong", { textContent: "Exemplo prático: " }), term.exemplo_pratico]));

    document.getElementById("popover-backdrop").classList.remove("hidden");
    const pop = document.getElementById("term-popover");
    pop.classList.remove("hidden");
    document.getElementById("popover-close").focus();
  }

  function closePopover() {
    document.getElementById("popover-backdrop").classList.add("hidden");
    document.getElementById("term-popover").classList.add("hidden");
  }

  function getFilteredCases() {
    const f = state.filters;
    const q = f.search.trim().toLowerCase();
    return state.casos.filter((c) => {
      if (f.region !== "todos" && c.regiao !== f.region) return false;
      if (f.vector !== "todos" && c.vetor !== f.vector) return false;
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
    const total = cases.length;
    const brasil = cases.filter((c) => c.regiao === "Brasil").length;
    const kev = cases.filter((c) => c.fonte === "CISA KEV").length;
    const lgpd = cases.filter((c) => c.lgpd_relevante).length;
    const items = [
      { label: "Incidentes Filtrados", value: String(total) },
      { label: "Foco Brasil", value: String(brasil) },
      { label: "Alertas CISA KEV", value: String(kev) },
      { label: "Relevância LGPD", value: String(lgpd) },
    ];
    items.forEach((it) => {
      host.appendChild(
        el("div", { className: "kpi-card" }, [
          el("div", { className: "kpi-label", textContent: it.label }),
          el("div", { className: "kpi-value", textContent: it.value }),
        ])
      );
    });
  }

  function renderActiveFilters() {
    const host = document.getElementById("active-filters");
    clearNode(host);
    const chips = [];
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
    const cellW = 108;
    const cellH = 40;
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
      const shortName = tactic.length > 14 ? `${tactic.slice(0, 13)}…` : tactic;
      g.appendChild(svgEl("text", { x: x + 6, y: y + 15, "font-size": "10", "font-weight": "700", fill: textFill }, shortName));
      g.appendChild(svgEl("text", { x: x + 6, y: y + 29, "font-size": "10", fill: textFill }, `${count} caso(s)`));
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
    if (!cases.length) {
      tbody.appendChild(el("tr", {}, [el("td", { colspan: "5", className: "muted-text", textContent: "Nenhum incidente encontrado com os filtros atuais." })]));
      return;
    }

    cases.forEach((c) => {
      const badges = [];
      if (c.fonte === "CISA KEV") badges.push(el("span", { className: "badge badge-red", textContent: "CISA KEV" }));
      if (c.fonte === "Ransomware.live") badges.push(el("span", { className: "badge badge-amber", textContent: "Ransomware.live" }));
      if (c.regiao === "Brasil") badges.push(el("span", { className: "badge badge-green", textContent: "Brasil" }));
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

      tbody.appendChild(
        el("tr", {}, [
          el("td", { textContent: c.data }),
          el("td", {}, [titleNode, el("div", { className: "muted-text", textContent: c.resumo }), el("div", {}, badges)]),
          el("td", {}, [
            el("div", { textContent: c.regiao }),
            el("span", { className: "badge badge-blue", textContent: VECTOR_LABELS[c.vetor] || c.vetor }),
            el("div", { className: "muted-text", textContent: c.severidade }),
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
      count: state.casos.filter((c) => (c.nist || []).some((n) => n.startsWith(fn))).length,
    }));
    renderBarChart("chart-nist", nistFuncs, state.filters.nist, (val) => {
      state.filters.nist = val;
      renderPainel();
    });

    renderMitreHeatmap(state.casos);

    const cobitDoms = ["EDM", "APO", "BAI", "DSS", "MEA"].map((dom) => ({
      key: dom,
      label: dom,
      count: state.casos.filter((c) => (c.cobit || []).some((cb) => cb.startsWith(dom))).length,
    }));
    renderBarChart("chart-cobit", cobitDoms, state.filters.cobit, (val) => {
      state.filters.cobit = val;
      renderPainel();
    });

    renderCasesTable(filtered);
  }

  function renderGlossary() {
    const fwHost = document.getElementById("glossary-fw-filters");
    clearNode(fwHost);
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
    const list = state.glossario.termos.filter((t) => {
      if (state.glossaryFw !== "Todos" && t.framework !== state.glossaryFw) return false;
      if (!q) return true;
      return `${t.sigla} ${t.nome_pt} ${t.nome_en} ${t.explicacao_didatica}`.toLowerCase().includes(q);
    });

    document.getElementById("glossary-count").textContent = `Exibindo ${list.length} de ${state.glossario.termos.length} termos didáticos.`;
    const grid = document.getElementById("glossary-grid");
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
    detail.appendChild(el("h3", { textContent: currentStep.titulo }));
    detail.appendChild(el("p", { textContent: currentStep.acoes }));
    detail.appendChild(el("strong", { textContent: "Códigos e referências desta etapa (clique para ver explicação):" }));
    const codeRow = el("div", { style: "margin-top:8px;display:flex;flex-wrap:wrap;gap:6px;" });
    currentStep.codigos.forEach((code) => {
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

      const g = svgEl("g", { class: "svg-clickable" });
      g.appendChild(svgEl("rect", { x: n.x, y: n.y, width: 130, height: 56, rx: 10, fill, stroke, "stroke-width": "2" }));
      g.appendChild(svgEl("text", { x: n.x + 65, y: n.y + 33, "text-anchor": "middle", "font-size": "12", "font-weight": "700", fill: textFill }, n.label));
      svg.appendChild(g);
    });

    host.appendChild(svg);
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
    const scen = getCurrentScenario();
    if (!scen) return;
    const cardMap = new Map(scen.cards.map((c) => [c.id, c]));
    const board = document.getElementById("tt-board");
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
    const branches = el("div", { className: "tt-branches" }, [
      buildSlot(scen.slots[5]),
      buildSlot(scen.slots[6]),
    ]);
    board.appendChild(branches);

    const placedSet = new Set(Object.values(state.tabletop.placements).filter(Boolean));
    const deck = document.getElementById("tt-deck");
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
    const totalEsperado = 6;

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

  async function sha256Hex(text) {
    const data = new TextEncoder().encode(text);
    const digest = await crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  async function renderAuditoria() {
    const banner = document.getElementById("audit-integrity-banner");
    const tbody = document.getElementById("audit-tbody");
    clearNode(tbody);

    const blocos = state.auditLog.blocos || [];
    let intact = true;
    let erroDetalhe = "";
    let prev = GENESIS_HASH;

    for (let i = 0; i < blocos.length; i += 1) {
      const b = blocos[i];
      const payload = `${b.indice}|${b.timestamp}|${b.caso_id}|${b.titulo}|${b.fonte}|${b.hash_anterior}`;
      const calc = await sha256Hex(payload);
      if (b.indice !== i || b.hash_anterior !== prev || b.hash_bloco !== calc) {
        intact = false;
        erroDetalhe = `Falha no bloco #${i} (${b.caso_id}).`;
        break;
      }
      prev = calc;
    }

    banner.className = `audit-banner ${intact ? "ok" : "err"}`;
    banner.textContent = intact
      ? `Cadeia íntegra verificada via Web Crypto API: ${blocos.length} bloco(s) SHA-256 válidos.`
      : `Alerta de integridade: ${erroDetalhe}`;

    blocos.slice().reverse().forEach((b) => {
      tbody.appendChild(
        el("tr", {}, [
          el("td", { textContent: String(b.indice) }),
          el("td", { className: "mono", textContent: b.caso_id }),
          el("td", { textContent: b.fonte }),
          el("td", { textContent: b.titulo }),
          el("td", { className: "mono", textContent: `${b.hash_anterior.slice(0, 14)}…` }),
          el("td", { className: "mono", textContent: `${b.hash_bloco.slice(0, 14)}…` }),
        ])
      );
    });

    document.getElementById("feeds-updated").textContent = `Última execução registrada: ${state.saudeFeeds.ultima_execucao || "N/A"}`;
    const feedsTbody = document.getElementById("feeds-tbody");
    clearNode(feedsTbody);
    (state.saudeFeeds.feeds || []).forEach((f) => {
      const cls = f.status === "ok" ? "badge-green" : f.status === "ignorado" ? "badge-amber" : "badge-red";
      feedsTbody.appendChild(
        el("tr", {}, [
          el("td", { textContent: f.fonte }),
          el("td", {}, [el("span", { className: `badge ${cls}`, textContent: f.status })]),
          el("td", { textContent: String(f.itens ?? 0) }),
          el("td", { textContent: f.atualizado_em || "-" }),
          el("td", { textContent: f.detalhe || "Operacional" }),
        ])
      );
    });
  }

  function bindEvents() {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
    });

    document.querySelectorAll(".help-btn").forEach((btn) => {
      btn.addEventListener("click", () => openPopover(btn.getAttribute("data-term")));
    });

    document.getElementById("popover-close").addEventListener("click", closePopover);
    document.getElementById("popover-backdrop").addEventListener("click", closePopover);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closePopover();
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

  async function loadJson(path) {
    const resp = await fetch(path, { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status} ao carregar ${path}`);
    return resp.json();
  }

  async function bootstrap() {
    bindEvents();
    const status = document.getElementById("global-status");
    try {
      const [casos, saude, audit, cenarios, glossario] = await Promise.all([
        loadJson("./data/casos.json"),
        loadJson("./data/saude_feeds.json"),
        loadJson("./data/audit_log.json"),
        loadJson("./data/warroom_cenarios.json"),
        loadJson("./data/glossario.json"),
      ]);

      state.casos = casos;
      state.saudeFeeds = saude;
      state.auditLog = audit;
      state.cenarios = cenarios;
      state.glossario = glossario;
      state.termMap = new Map(glossario.termos.map((t) => [t.id, t]));

      const wrCaseSelect = document.getElementById("wr-case-select");
      clearNode(wrCaseSelect);
      wrCaseSelect.appendChild(el("option", { value: "livre", textContent: "Cenário livre (manual)" }));
      casos.forEach((c) => {
        wrCaseSelect.appendChild(el("option", { value: c.id, textContent: `[${c.regiao}] ${c.titulo.slice(0, 72)}` }));
      });

      const ttSelect = document.getElementById("tt-scenario-select");
      clearNode(ttSelect);
      cenarios.forEach((s) => {
        ttSelect.appendChild(el("option", { value: s.id, textContent: s.titulo }));
      });

      renderPainel();
      renderGlossary();
      renderSituationMatrix();
      syncWarroomControls();
      renderWarroom();
      if (cenarios.length) initTabletopScenario(cenarios[0].id);
      await renderAuditoria();

      status.classList.add("hidden");
    } catch (err) {
      status.classList.add("error");
      status.textContent = `Não foi possível carregar os dados locais do observatório (${err.message}). Sirva a pasta publicada via servidor HTTP local.`;
    }
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
