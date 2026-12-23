/* ==========================================================================
   NEXUS — Beyond Blockchain | Bilingual Content & Interactive Modules
   All technical content derived directly from Whitepaper v1.0 (IT & EN).
   ========================================================================== */

const CODE_SNIPPETS = {
  event: {
    code: `Event = {
  protocol_version,
  event_id,
  object_id,
  actor_public_key,
  operation,
  expected_state_version,
  previous_state_commitment,
  causal_references[],
  payload_commitment,
  policy_id,
  nonce,
  signature
}`,
    caption: {
      it: "Modello canonico dell'evento firmato (Whitepaper IT, Sez. 2.1). I timestamp del mittente sono metadati non autorevoli.",
      en: "Canonical signed event envelope (Whitepaper IT/EN, Sec. 2.1 / 12). Sender timestamps are non-authoritative hints."
    }
  },
  transition: {
    code: `fn validate_transition(
  state: &ObjectState,
  event: &SignedEvent,
  policy: &Policy
) -> Result<ObjectState, ValidationError> {
  verify_canonical_encoding(event)?;
  verify_signature(event)?;
  verify_policy_authorization(event, policy)?;
  verify_expected_version(state, event)?;
  verify_previous_commitment(state, event)?;
  verify_preconditions(state, event, policy)?;
  apply_deterministic_transition(state, event, policy)
}`,
    caption: {
      it: "Pseudocodice illustrativo della transizione deterministica (Whitepaper IT, Sez. 12.4).",
      en: "Illustrative deterministic transition validation flow (Whitepaper IT Sec. 12.4 / EN Sec. 13.2)."
    }
  },
  sdk: {
    code: `const receipt = await nexus.objects.transfer({
  objectId: "wallet:agent-A",
  recipient: "agent-B",
  asset: "TEST-USD",
  amount: "5.00",
  policy: "policy:v1"
});

if (receipt.status === "committed") {
  await nexus.verifyCertificate(receipt.certificate);
}`,
    caption: {
      it: "API TypeScript proposta: distingue submitted, pending, committed, rejected, conflicted e unavailable.",
      en: "Proposed TypeScript API: explicitly separates submitted, pending, committed, rejected, conflicted, and unavailable."
    }
  },
  policy: {
    code: `AgentPolicy = {
  daily_limit: 100 USDC,
  per_transaction_limit: 20 USDC,
  allowed_categories: ["data", "compute", "api"],
  allow_unknown_recipients: false,
  human_approval_above: 10 USDC,
  expires_at: "2027-01-31T23:59:59Z"
}`,
    caption: {
      it: "Esempio di policy deterministica esterna al modello AI (Whitepaper IT, Sez. 8.2).",
      en: "Example deterministic spending policy enforced outside the AI model (Whitepaper IT Sec. 8.2 / EN Sec. 9)."
    }
  }
};

const CONTENT = {
  it: {
    page_title: "NEXUS — Beyond Blockchain | Whitepaper v1.0",
    skip_link: "Vai al contenuto principale",
    banner_text: "Documento di ricerca preliminare · Versione 1.0 · Dicembre 2026 — Proposta architetturale non auditata. Nessun token nativo o rete in produzione.",
    banner_cta: "Scarica PDF",
    nav_thesis: "Tesi",
    nav_architecture: "Architettura",
    nav_consensus: "Consenso",
    nav_agents: "Agenti AI",
    nav_security: "Sicurezza",
    nav_roadmap: "Roadmap",
    nav_prototype: "Prototipo",
    nav_whitepaper: "Whitepaper",
    nav_download: "PDF IT",
    nav_download_href: "./NEXUS_Beyond_Blockchain_Whitepaper_v1.0_IT.pdf",

    hero_eyebrow: "Protocollo decentralizzato · Dicembre 2026",
    hero_title: 'Oltre la blockchain.<br /><span class="accent-text">Eventi verificabili,</span><br />consenso locale.',
    hero_lead: "NEXUS propone un'infrastruttura distribuita event-centric e object-centric: le operazioni indipendenti procedono in parallelo, mentre il consenso BFT interviene solo dove esistono conflitti reali sullo stesso stato.",
    hero_principle: "“Verificare localmente ciò che è locale; coordinare in modo forte ciò che è conteso; non confondere la validità crittografica di un messaggio con la verità del suo contenuto.”",
    hero_cta_primary: "Scarica Whitepaper (IT · 15 pag.)",
    hero_cta_primary_href: "./NEXUS_Beyond_Blockchain_Whitepaper_v1.0_IT.pdf",
    hero_cta_secondary: "English Edition (EN · 9 pag.)",
    hero_cta_secondary_href: "./NEXUS_Beyond_Blockchain_Whitepaper_v1.0_EN.pdf",
    meta_version_label: "Versione",
    meta_model_label: "Paradigma",
    meta_model_value: "Event & Object-Centric",
    meta_consensus_label: "Consenso",
    meta_status_label: "Stato",
    meta_status_value: "Proposta non auditata",

    viz_title: "Modello di esecuzione",
    viz_mode_parallel: "Oggetti indipendenti",
    viz_mode_conflict: "Conflitto conteso",
    viz_badge_parallel: "NESSUN LOCK GLOBALE · PARALLELO",
    viz_badge_conflict: "SAFETY FIRST · QUORUM CERT",
    viz_caption_parallel: "Oggetti indipendenti (wallet-A, cred-09, iot-42) evolvono in parallelo senza attendere un ordinamento globale unico.",
    viz_caption_conflict: "Due transizioni concorrenti (tx₁, tx₂) sullo stesso oggetto attivano il comitato BFT locale (es. quorum 7/10): una sola viene finalizzata.",

    thesis_kicker: "TESI CENTRALE",
    thesis_title: "Separare ciò che le blockchain tradizionali fondono insieme",
    thesis_desc: "Un registro globale ordina anche operazioni che non condividono alcuno stato. NEXUS riduce il coordinamento globale separando esplicitamente tre proprietà fondamentali.",
    triad_1_title: "Validità",
    triad_1_body: "L'evento rispetta serializzazione canonica, firme crittografiche, policy autorizzative e precondizioni della macchina a stati deterministica?",
    triad_1_tag: "Verifica locale",
    triad_2_title: "Consenso",
    triad_2_body: "Quale transizione prevale quando due o più eventi competono sullo stesso oggetto o risorsa condivisa? Risolto tramite comitato BFT locale.",
    triad_2_tag: "Solo sui conflitti",
    triad_3_title: "Disponibilità",
    triad_3_body: "I payload e le prove necessarie alla verifica restano effettivamente recuperabili? Un hash o un certificato non garantiscono da soli che il dato esista.",
    triad_3_tag: "Replica esplicita",

    goals_title: "Obiettivi di progetto",
    goals: [
      "<strong>Decentralizzazione:</strong> nessun operatore centrale può autorizzare unilateralmente gli eventi o censurare l'intera rete.",
      "<strong>Verificabilità:</strong> ogni nodo controlla firme, transizioni di stato e certificati con regole pubbliche.",
      "<strong>Parallelismo:</strong> operazioni su oggetti indipendenti non attendono un ordinamento globale.",
      "<strong>Interoperabilità:</strong> identità, credenziali e prove verificabili da implementazioni diverse.",
      "<strong>Privacy selettiva:</strong> divulgare solo i dati necessari con commitment crittografici e prove selettive.",
      "<strong>Usabilità per agenti:</strong> API e policy esplicite per interazioni machine-to-machine sicure."
    ],
    nongoals_title: "Non-obiettivi espliciti",
    nongoals: [
      "Non promettere throughput illimitato, finalità istantanea o disponibilità durante qualsiasi partizione.",
      "Non sostituire automaticamente banche, sistemi di pagamento regolamentati o valute esistenti.",
      "Non garantire che un dato esterno sia vero solo perché firmato o registrato.",
      "Non usare un punteggio di reputazione unico come misura universale di affidabilità.",
      "Non introdurre un token nativo prima di dimostrare una necessità tecnica ed economica."
    ],

    arch_kicker: "ARCHITETTURA A LIVELLI",
    arch_title: "Otto livelli modulari e un modello dati deterministico",
    arch_desc: "Ogni livello espone responsabilità e artefatti chiari, permettendo implementazioni interoperabili e una migrazione sicura delle primitive crittografiche.",
    io_resp_label: "Responsabilità",
    io_data_label: "Dati / Output",
    layers: [
      { id: "identity", name: "Identity", code: "L1", resp: "Chiavi, identificatori, credenziali e deleghe (con rotazione, revoca e recupero senza autorità centrale obbligatoria).", data: "Chiavi pubbliche, attestazioni, revoche" },
      { id: "policy", name: "Policy", code: "L2", resp: "Permessi, limiti di spesa, condizioni e ruoli valutati deterministicamente fuori dal modello AI.", data: "Policy versionate e prove di autorizzazione" },
      { id: "event", name: "Event & Object", code: "L3", resp: "Eventi firmati in codifica canonica, grafo causale parziale e transizioni deterministiche per oggetto.", data: "Eventi, stato corrente, commitment" },
      { id: "proof", name: "Proof", code: "L4", resp: "Integrità, prove di inclusione Merkle, divulgazione selettiva e prove Zero-Knowledge opzionali.", data: "Hash, Merkle proof, proof object" },
      { id: "consensus", name: "Conflict / Consensus", code: "L5", resp: "Risoluzione dei conflitti concorrenti sullo stesso oggetto tramite comitato BFT locale.", data: "Quorum certificate, decisioni BFT" },
      { id: "settlement", name: "Settlement", code: "L6", resp: "Regolamento atomico, gestione delle risorse, escrow e adattatori verso asset o reti esterne.", data: "Commit, abort, escrow, ricevute" },
      { id: "network", name: "Networking & Storage", code: "L7", resp: "Scoperta peer, propagazione, replica, disponibilità dei dati e politiche di retention off-chain.", data: "Messaggi P2P, snapshot, dati archiviati" },
      { id: "api", name: "Agent API", code: "L8", resp: "Interfacce esplicite per utenti, sviluppatori e agenti software con stati tipizzati.", data: "SDK, API HTTP/JSON, errori tipizzati" }
    ],

    tab_event: "Event Envelope",
    tab_transition: "Transizione (Rust)",
    tab_sdk: "Agent API (TS)",
    tab_policy: "AgentPolicy",
    copy_btn: "Copia",
    copied_btn: "Copiato",

    cons_kicker: "CONSENSO BFT LOCALE",
    cons_title: "Safety prioritaria durante conflitti e partizioni",
    cons_desc: "Ogni comitato locale segue il modello classico Byzantine Fault Tolerant (n = 3f + 1, quorum 2f + 1). Se una partizione impedisce il quorum, la progressione si ferma invece di finalizzare storie incompatibili.",
    bft_calc_title: "Calcolatore Comitato BFT",
    bft_faults_label: "Validatori bizantini tollerati (f)",
    bft_n: "Totale nodi (n)",
    bft_q: "Quorum (2f + 1)",
    bft_f: "Tolleranza (f)",
    bft_note: "Nota dal whitepaper: il numero di validatori non basta da solo; la sicurezza richiede chiavi indipendenti, rotazione non manipolabile e resistenza Sybil.",
    flow_title: "Fasi del protocollo di commit",
    consensus_steps: [
      { title: "Proposal", desc: "Un leader o proponente invia l'evento e il commitment dello stato atteso." },
      { title: "Validation", desc: "I validatori verificano firma, policy, versione, disponibilità dei dati e transizione deterministica." },
      { title: "Vote", desc: "I validatori inviano voti autenticati per la proposta nel round corrente." },
      { title: "Certificate", desc: "Al raggiungimento del quorum 2f+1 viene prodotto un Quorum Certificate verificabile." },
      { title: "Apply", desc: "I nodi applicano la transizione e aggiornano la versione dell'oggetto." }
    ],
    formula_label: "Equazioni di transizione e firma con domain separation",

    agents_kicker: "AGENTI AUTONOMI & STACK",
    agents_title: "Progettato per l'interazione sicura machine-to-machine",
    agents_desc: "NEXUS separa la capacità di un modello AI di proporre un'azione dall'autorità crittografica di eseguirla. Il policy engine è deterministico ed esterno al modello.",
    agents_rules_title: "Principi di sicurezza per agenti AI",
    agent_rules: [
      "Chiavi di firma isolate, idealmente protette da hardware, con credenziali a scopo limitato.",
      "Limiti di spesa giornalieri e per transazione, rate limit e categorie di servizio ammesse.",
      "Approvazione umana esplicita per operazioni ad alto impatto o irreversibili.",
      "Scadenza delle deleghe, revoca rapida, rotazione delle chiavi e policy auditabili.",
      "Prompt, documenti e output di tool trattati sempre come input non attendibili.",
      "Reputazione contestuale per dominio, mai ridotta a un singolo punteggio globale opaco."
    ],
    stack_title: "Stack candidato — NEXUS Core v0.1",
    th_component: "Componente",
    th_choice: "Scelta iniziale",
    th_note: "Nota",
    stack: [
      ["Core", "Rust", "Tipi espliciti, controllo memoria e determinismo"],
      ["Transport", "QUIC / libp2p", "P2P e connessioni cifrate"],
      ["Encoding", "CBOR deterministico", "Codifica canonica e versionata"],
      ["Hash", "BLAKE3 o SHA-256", "Selezione finale tramite analisi crittografica"],
      ["Signature", "Ed25519", "Suite iniziale con piano di migrazione"],
      ["Storage", "RocksDB o SQLite", "Scelta dipendente da workload MVP"],
      ["Consensus", "BFT revisionato (es. HotStuff)", "Non inventare un nuovo BFT nel primo sprint"],
      ["API & SDK", "HTTP/JSON + TypeScript", "Integrazione semplice per agenti"]
    ],

    sec_kicker: "MODELLO DI MINACCIA",
    sec_title: "Limiti reali, rischi aperti e criteri di falsificazione",
    sec_desc: "Nessuna singola primitiva — firma, hash, VRF, BFT o ZK proof — risolve l'intero modello di minaccia. Ecco le superfici d'attacco riconosciute nel whitepaper.",
    th_threat: "Minaccia",
    th_goal: "Obiettivo dell'attaccante",
    th_mitigation: "Mitigazioni e limiti",
    threats: [
      ["Sybil", "Ottenere più peso creando molte identità", "Admission, bond/resource/personhood; nessuna soluzione gratuita universale"],
      ["Byzantine validators", "Certificare transizioni incompatibili", "Quorum BFT; safety entro soglia f con assunzioni esplicite"],
      ["Equivocation", "Firmare proposte incompatibili nello stesso round", "Evidence, slashing se applicabile, regole di non-voto"],
      ["Network partition", "Separare i validatori", "Safety preservata; la liveness può fermarsi"],
      ["Data withholding", "Nascondere i dati necessari alla verifica", "Replica e sampling; i commitment da soli non bastano"],
      ["Key compromise", "Usare una chiave rubata", "Revoca, soglie, isolamento hardware e recovery"],
      ["Oracle manipulation", "Fornire input esterni falsi", "Fonti multiple, attestazioni e processi di contestazione"],
      ["Agent prompt injection", "Indurre spese o azioni non autorizzate", "Policy enforcement esterno al modello e approval gate"],
      ["DoS / spam", "Saturare rete e validatori", "Rate limit, fee o bond anti-spam, priorità e isolamento"]
    ],
    fals_badge: "RIGORE SCIENTIFICO",
    fals_title: "Quando la tesi di NEXUS va considerata falsificata",
    falsifications: [
      ["(a)", "Il costo di gestione dei comitati supera i benefici del parallelismo."],
      ["(b)", "La selezione dei validatori crea concentrazione non mitigabile."],
      ["(c)", "Le operazioni multi-oggetto richiedono comunque coordinamento globale frequente."],
      ["(d)", "Il recupero e la disponibilità dei dati risultano fragili."],
      ["(e)", "La sicurezza dipende da assunzioni non verificabili."],
      ["(f)", "L'esperienza per sviluppatori non è sostanzialmente più semplice."]
    ],

    road_kicker: "ROADMAP DI RICERCA",
    road_title: "Avanzamento guidato da prove, non da date di calendario",
    road_desc: "L'orizzonte di 12 mesi è un'ipotesi organizzativa: ogni fase richiede un gate tecnico verificabile prima di procedere.",
    roadmap: [
      { phase: "FASE 0 · SPECIFICA", title: "Modello formale", desc: "Semantica degli eventi, threat model e invarianti di safety/liveness.", gate: "Gate: Revisione indipendente" },
      { phase: "FASE 1 · SINGLE-NODE", title: "Core locale", desc: "Eventi, oggetti, firme Ed25519, codifica canonica e policy engine.", gate: "Gate: Test vettoriali e determinismo" },
      { phase: "FASE 2 · MULTI-NODE", title: "Rete P2P & replica", desc: "Propagazione eventi, replica e recupero dei dati su nodi indipendenti.", gate: "Gate: Convergenza dei nodi" },
      { phase: "FASE 3 · BFT", title: "Consenso locale", desc: "Comitati, round, quorum certificate e gestione partizioni.", gate: "Gate: Test Byzantine e partizioni" },
      { phase: "FASE 4 · SANDBOX", title: "Escrow & economia", desc: "Trasferimenti simulati e operazioni multi-oggetto con test token.", gate: "Gate: Nessuna doppia finalizzazione" },
      { phase: "FASE 5–6 · SDK & TESTNET", title: "Agenti & operatori", desc: "Wallet delegati, API TypeScript, operatori esterni e benchmark pubblici.", gate: "Gate: Audit e report pubblici" }
    ],

    proto_kicker: "PROTOTIPO CORE v0.33-protocol",
    proto_title: "Dalla teoria al codice: Rust, QUIC mTLS 1.3, BLS12-381 e TLA+/TLC",
    proto_desc: "Prototipo di ricerca pure-Rust verificato in locale fino a v0.33-protocol (zero token, chiavi di test): consenso BFT multi-processo, beacon threshold BLS12-381 con barriera atomica di erasure (da controesempio TLC EC=12) e kit di audit esterno. Stato deployment multi-host: PENDING_EXTERNAL_INFRASTRUCTURE.",
    proto_c1_title: "DKG, Beacon & Erasure Barrier",
    proto_c1_body: "Feldman DKG senza dealer, firme threshold BLS12-381 (3-su-4), resharing proattivo e barriera atomica a 6 stati (ShareErasureCertificate + AnchorStatus anti-rollback).",
    proto_c1_tag: "threshold-bls · 32/32 test · 0 warning",
    proto_c2_title: "Trasporto & Policy TLS 1.3",
    proto_c2_body: "Quattro processi OS indipendenti su QUIC mTLS 1.3 (TLS 1.3 only, feature tls12 disabilitata, ticket disabilitati, policy suite verificata anche sulla negoziazione reale).",
    proto_c2_tag: "networking & bls_node · 0 warning",
    proto_c3_title: "TLC & Protocollo v0.33",
    proto_c3_body: "Modelli NexusMobileAdversary e NexusErasureBarrier verificati esaustivamente con TLC (controesempio EC=12 conservato come regressione) e protocollo di audit AUD-01..AUD-16.",
    proto_c3_tag: "v0.33-protocol · pending 4 host reali",
    proto_sim_title: "Simulatore Fault & Safety First",
    proto_sim_hint: "Clicca sui validatori per spegnerli o riaccenderli e osservare il comportamento del quorum BFT (n = 4, f = 1, quorum = 3).",
    proto_sim_ok_4: "COMMITTED · QC 4/4",
    proto_sim_ok_4_desc: "Tutti i nodi sono online: il certificato di quorum raccoglie 4 voti su 4 e finalizza la transizione.",
    proto_sim_ok_3: "COMMITTED · QC 3/4 (f = 1 tollerato)",
    proto_sim_ok_3_desc: "Un validatore è offline, ma il quorum 2f+1 = 3 viene raggiunto: la rete continua a finalizzare in sicurezza.",
    proto_sim_halt: "UNAVAILABLE · Safety First",
    proto_sim_halt_desc: "Con meno di 3 nodi online il quorum non può formarsi. Lo stato resta congelato: nessuna finalizzazione incompatibile.",
    proto_res_title: "Evidenze & benchmark reali (--release, locale)",
    proto_th_scenario: "Componente / Scenario",
    proto_th_votes: "Misura",
    proto_th_result: "Esito",
    proto_cli_label: "Esegui dalla root del repository",
    proto_results: [
      ["Ed25519 sign / verify", "p50 21 µs / 37 µs", "~47.000 / ~26.700 ops/s"],
      ["Threshold BLS12-381 (3/4)", "avg 32,2 ms", "Beacon/epoca (non per tx)"],
      ["SQLite WAL+FULL (batch=1 → 200)", "216 → 48.054 tx/s", "batch=1000: ~156.971 tx/s"],
      ["TLC NexusErasureBarrier.tla", "32.089 stati", "No error (Safe) · EC=12 (Neg)"]
    ],

    dl_kicker: "DOCUMENTAZIONE UFFICIALE",
    dl_title: "Scarica il Whitepaper NEXUS v1.0",
    dl_desc: "Entrambe le edizioni sono disponibili per il download diretto in PDF. L'edizione italiana include la specifica estesa con repository layout, pseudocodice, API TypeScript e glossario completo; l'edizione inglese offre la sintesi tecnica preliminare.",
    dl_it_desc: "Edizione italiana completa: visione, modello concettuale, architettura 8 livelli, fondamenti crittografici, BFT, agenti AI, threat model e prototipo Core v0.1.",
    dl_it_btn: "Scarica PDF Italiano",
    dl_en_desc: "English Edition: sintesi tecnica preliminare su reti di prove event-centric, consenso locale, resistenza Sybil, sicurezza degli agenti AI e domande aperte di ricerca.",
    dl_en_btn: "Download English PDF",
    dl_preview: "Apri nel browser →",
    dl_preview_en: "Open in browser →",
    footer_disclaimer: "Proposta concettuale e specifica preliminare v1.0 (Dicembre 2026). Non costituisce consulenza finanziaria, legale o di sicurezza, né una rete in produzione.",
    footer_top: "Torna su ↑"
  },

  en: {
    page_title: "NEXUS — Beyond Blockchain | Whitepaper v1.0",
    skip_link: "Skip to main content",
    banner_text: "Preliminary research specification · Version 1.0 · December 2026 — Unaudited architectural proposal. No native token or live production network.",
    banner_cta: "Download PDF",
    nav_thesis: "Thesis",
    nav_architecture: "Architecture",
    nav_consensus: "Consensus",
    nav_agents: "AI Agents",
    nav_security: "Security",
    nav_roadmap: "Roadmap",
    nav_prototype: "Prototype",
    nav_whitepaper: "Whitepaper",
    nav_download: "PDF EN",
    nav_download_href: "./NEXUS_Beyond_Blockchain_Whitepaper_v1.0_EN.pdf",

    hero_eyebrow: "Decentralized protocol · December 2026",
    hero_title: 'Beyond blockchain.<br /><span class="accent-text">Verifiable events,</span><br />local consensus.',
    hero_lead: "NEXUS proposes an event-centric and object-centric decentralized infrastructure: unrelated operations progress in parallel, while BFT consensus is scoped strictly to objects facing conflicting updates.",
    hero_principle: "“Verify locally what is local; strongly coordinate what is contested; never confuse the cryptographic validity of a message with the truth of its content.”",
    hero_cta_primary: "Download Whitepaper (EN · 9 pages)",
    hero_cta_primary_href: "./NEXUS_Beyond_Blockchain_Whitepaper_v1.0_EN.pdf",
    hero_cta_secondary: "Edizione Italiana (IT · 15 pag.)",
    hero_cta_secondary_href: "./NEXUS_Beyond_Blockchain_Whitepaper_v1.0_IT.pdf",
    meta_version_label: "Version",
    meta_model_label: "Paradigm",
    meta_model_value: "Event & Object-Centric",
    meta_consensus_label: "Consensus",
    meta_status_label: "Status",
    meta_status_value: "Unaudited proposal",

    viz_title: "Execution model",
    viz_mode_parallel: "Independent objects",
    viz_mode_conflict: "Contested conflict",
    viz_badge_parallel: "NO GLOBAL LOCK · PARALLEL",
    viz_badge_conflict: "SAFETY FIRST · QUORUM CERT",
    viz_caption_parallel: "Independent objects (wallet-A, cred-09, iot-42) evolve concurrently without waiting for a single network-wide global sequence.",
    viz_caption_conflict: "Two competing updates (tx₁, tx₂) on the same object invoke the local BFT committee (e.g. 7/10 quorum): only one transition is finalized.",

    thesis_kicker: "CORE THESIS",
    thesis_title: "Decoupling what traditional blockchains bundle together",
    thesis_desc: "A globally ordered ledger serializes even completely unrelated actions. NEXUS minimizes global coordination by explicitly separating three foundational properties.",
    triad_1_title: "Validity",
    triad_1_body: "Does the event satisfy canonical encoding, cryptographic signatures, authorization policies, and deterministic state-machine preconditions?",
    triad_1_tag: "Local verification",
    triad_2_title: "Consensus",
    triad_2_body: "Which transition wins when two or more events compete over the same object or shared resource? Resolved by a scoped BFT committee.",
    triad_2_tag: "Conflicts only",
    triad_3_title: "Availability",
    triad_3_body: "Do the payloads and proofs needed for verification remain retrievable? A hash or certificate alone does not guarantee the underlying data exists.",
    triad_3_tag: "Explicit replication",

    goals_title: "Design goals",
    goals: [
      "<strong>Decentralization:</strong> avoid dependence on a single operator, sequencer, or privileged infrastructure provider.",
      "<strong>Concurrency:</strong> allow unrelated objects and operations to progress in parallel.",
      "<strong>Verifiability:</strong> make event authenticity, causal dependencies, and transitions independently checkable.",
      "<strong>Fault tolerance:</strong> tolerate a bounded number of Byzantine validators inside each properly formed committee.",
      "<strong>Extensibility:</strong> support multiple domains via shared event, identity, policy, and settlement primitives.",
      "<strong>Agent safety:</strong> let AI agents propose actions while independent policy enforcement constrains what keys can authorize."
    ],
    nongoals_title: "Explicit non-goals",
    nongoals: [
      "Guaranteeing availability and finality during every possible network partition.",
      "Proving off-network facts are true merely because an event is signed.",
      "Replacing every existing blockchain, database, payment rail, or legal institution.",
      "Launching a native speculative token as a prerequisite for the initial prototype.",
      "Claiming production-grade throughput or security before adversarial testing and independent audits."
    ],

    arch_kicker: "LAYERED ARCHITECTURE",
    arch_title: "Eight modular layers and a deterministic data model",
    arch_desc: "Each layer defines explicit responsibilities and outputs, enabling interoperable implementations and safe migration paths for cryptographic primitives.",
    io_resp_label: "Responsibility",
    io_data_label: "Data / Output",
    layers: [
      { id: "identity", name: "Identity & Auth", code: "L1", resp: "Public-key identities, credentials, delegation, rotation, and revocation without mandatory central authority.", data: "Public keys, attestations, revocations" },
      { id: "policy", name: "Policy Engine", code: "L2", resp: "Permissions, spending limits, roles, and conditions evaluated deterministically outside the AI model.", data: "Versioned policies & auth proofs" },
      { id: "event", name: "Event & Object", code: "L3", resp: "Canonically encoded signed events, acyclic causal references, and deterministic object state transitions.", data: "Events, current state, commitments" },
      { id: "proof", name: "Commitment & Proof", code: "L4", resp: "Integrity hashes, Merkle inclusion proofs, selective disclosure, and optional zero-knowledge proofs.", data: "Hashes, Merkle proofs, proof objects" },
      { id: "consensus", name: "Consensus", code: "L5", resp: "Localized BFT committees resolving conflicting transitions for the same object or partition.", data: "Quorum certificates, BFT decisions" },
      { id: "settlement", name: "Settlement", code: "L6", resp: "Atomic commit options, escrow workflows, external asset adapters, and cross-system receipts.", data: "Commit, abort, escrow, receipts" },
      { id: "network", name: "Data & Networking", code: "L7", resp: "Peer discovery, authenticated P2P transport, replication, retention, and data-withholding rules.", data: "P2P messages, snapshots, archived data" },
      { id: "api", name: "Agent API & SDK", code: "L8", resp: "Explicit developer and software-agent interfaces with typed receipt states and error semantics.", data: "SDK, HTTP/JSON APIs, typed errors" }
    ],

    tab_event: "Event Envelope",
    tab_transition: "Transition (Rust)",
    tab_sdk: "Agent API (TS)",
    tab_policy: "AgentPolicy",
    copy_btn: "Copy",
    copied_btn: "Copied",

    cons_kicker: "LOCALIZED BFT CONSENSUS",
    cons_title: "Prioritizing safety across conflicts and partitions",
    cons_desc: "Each local committee follows the classical Byzantine Fault Tolerant model (n = 3f + 1, quorum 2f + 1). If a partition prevents quorum formation, progress halts rather than finalizing incompatible histories.",
    bft_calc_title: "BFT Committee Calculator",
    bft_faults_label: "Tolerated Byzantine validators (f)",
    bft_n: "Total nodes (n)",
    bft_q: "Quorum (2f + 1)",
    bft_f: "Tolerance (f)",
    bft_note: "Whitepaper note: validator count alone is insufficient; security requires independent keys, unbiasable rotation, and Sybil resistance.",
    flow_title: "Commit protocol phases",
    consensus_steps: [
      { title: "Proposal", desc: "A leader or proposer submits the event and expected state commitment." },
      { title: "Validation", desc: "Validators check signature, policy, version, data availability, and deterministic transition." },
      { title: "Vote", desc: "Validators issue authenticated votes for the proposal in the current round." },
      { title: "Certificate", desc: "Once 2f+1 votes are collected, a verifiable Quorum Certificate is produced." },
      { title: "Apply", desc: "Nodes apply the transition and advance the object's state version." }
    ],
    formula_label: "Deterministic transition and domain-separated signature equations",

    agents_kicker: "AUTONOMOUS AGENTS & STACK",
    agents_title: "Built for safe machine-to-machine coordination",
    agents_desc: "NEXUS separates an AI model's ability to propose an action from the cryptographic authority to execute it. The policy engine is deterministic and external to the model.",
    agents_rules_title: "AI-agent safety principles",
    agent_rules: [
      "Isolated signing keys, hardware-backed where practical, with scoped credentials.",
      "Daily and per-transaction spending limits, rate limits, and allowed action classes.",
      "Explicit human approval for high-impact or irreversible operations.",
      "Delegation expiry, rapid revocation, key rotation, and auditable policy changes.",
      "Treat prompts, retrieved documents, and tool outputs as untrusted inputs.",
      "Context-specific reputation attestations rather than a single opaque global score."
    ],
    stack_title: "Candidate stack — NEXUS Core v0.1",
    th_component: "Component",
    th_choice: "Initial choice",
    th_note: "Note",
    stack: [
      ["Core", "Rust", "Explicit types, memory safety, deterministic execution"],
      ["Transport", "QUIC / libp2p", "Authenticated P2P connections"],
      ["Encoding", "Deterministic CBOR", "Canonical, versioned wire format"],
      ["Hash", "BLAKE3 or SHA-256", "Finalized via cryptographic review"],
      ["Signature", "Ed25519", "Initial suite with migration path"],
      ["Storage", "SQLite or RocksDB", "Selected by MVP workload"],
      ["Consensus", "Reviewed BFT (e.g. HotStuff)", "Integrate proven baseline before inventing"],
      ["API & SDK", "HTTP/JSON + TypeScript", "Straightforward agent integration"]
    ],

    sec_kicker: "THREAT MODEL",
    sec_title: "Real limitations, open risks, and falsification criteria",
    sec_desc: "No single primitive — signature, VRF, hash, BFT quorum, or zero-knowledge proof — solves the complete threat model. Below are the attack surfaces recognized in the whitepaper.",
    th_threat: "Threat",
    th_goal: "Attacker objective",
    th_mitigation: "Mitigations and limits",
    threats: [
      ["Sybil", "Gain disproportionate weight via many identities", "Admission, bond/resource/personhood; no free universal solution"],
      ["Byzantine validators", "Certify incompatible state transitions", "BFT quorum; safety within threshold f under stated assumptions"],
      ["Equivocation", "Sign conflicting proposals in the same round", "Evidence, slashing where applicable, non-voting rules"],
      ["Network partition", "Split validator communication", "Safety preserved; liveness may temporarily halt"],
      ["Data withholding", "Commit without making required data retrievable", "Replication and sampling; commitments alone are insufficient"],
      ["Key compromise", "Abuse a stolen signing key", "Revocation, thresholds, hardware isolation, recovery"],
      ["Oracle manipulation", "Supply falsified external inputs", "Multiple sources, attestations, dispute paths"],
      ["Agent prompt injection", "Induce unauthorized spending or actions", "External deterministic policy engine and approval gates"],
      ["DoS / spam", "Saturate network and validators", "Rate limits, anti-spam fees/bonds, priority and isolation"]
    ],
    fals_badge: "SCIENTIFIC RIGOR",
    fals_title: "When the NEXUS thesis should be considered falsified",
    falsifications: [
      ["(a)", "Committee management overhead outweighs the gains from parallelism."],
      ["(b)", "Validator selection produces unmitigable concentration."],
      ["(c)", "Cross-object operations still require frequent global coordination."],
      ["(d)", "Data availability and recovery prove fragile in practice."],
      ["(e)", "Security relies on unverifiable assumptions."],
      ["(f)", "Developer experience is not meaningfully simpler than alternatives."]
    ],

    road_kicker: "RESEARCH ROADMAP",
    road_title: "Evidence-gated milestones, not calendar promises",
    road_desc: "A twelve-month schedule is only a planning hypothesis: each phase requires verifiable engineering evidence before advancing.",
    roadmap: [
      { phase: "PHASE 0 · SPEC", title: "Formalize the model", desc: "Event semantics, object state machines, threat model, and safety/liveness assumptions.", gate: "Gate: Independent spec review" },
      { phase: "PHASE 1 · SINGLE-NODE", title: "Local Core", desc: "Deterministic events, objects, Ed25519 signatures, canonical encoding, and policy engine.", gate: "Gate: Test vectors & determinism" },
      { phase: "PHASE 2 · MULTI-NODE", title: "P2P & replication", desc: "Event propagation, replication, and state recovery across independent peers.", gate: "Gate: Node convergence" },
      { phase: "PHASE 3 · BFT", title: "Local consensus", desc: "Committees, rounds, quorum certificates, and partition handling.", gate: "Gate: Byzantine & partition tests" },
      { phase: "PHASE 4 · SANDBOX", title: "Escrow & settlement", desc: "Simulated transfers, multi-object workflows, and external asset adapters.", gate: "Gate: Zero double finalization" },
      { phase: "PHASE 5–6 · SDK & TESTNET", title: "Agents & review", desc: "Delegated wallets, TypeScript SDK, external operators, and reproducible benchmarks.", gate: "Gate: Public audit & reports" }
    ],

    proto_kicker: "CORE v0.33-protocol PROTOTYPE",
    proto_title: "From spec to code: Rust, QUIC mTLS 1.3, BLS12-381, and TLA+/TLC",
    proto_desc: "Pure-Rust research prototype verified locally through v0.33-protocol (no token, test keys only): multi-process BFT consensus, threshold BLS12-381 beacon with an atomic erasure barrier (from TLC counterexample EC=12), and an external audit kit. Multi-host rollout status: PENDING_EXTERNAL_INFRASTRUCTURE.",
    proto_c1_title: "DKG, Beacon & Erasure Barrier",
    proto_c1_body: "Dealerless Feldman DKG, threshold BLS12-381 (3-of-4), proactive resharing, and a 6-state atomic erasure barrier (ShareErasureCertificate + AnchorStatus rollback protection).",
    proto_c1_tag: "threshold-bls · 32/32 tests · 0 warnings",
    proto_c2_title: "Transport & TLS 1.3 Policy",
    proto_c2_body: "Four independent OS processes over QUIC mTLS 1.3 (TLS 1.3 only, tls12 feature disabled, tickets disabled, explicit cipher-suite policy tested on real negotiation).",
    proto_c2_tag: "networking & bls_node · 0 warnings",
    proto_c3_title: "TLC & v0.33 Audit Protocol",
    proto_c3_body: "NexusMobileAdversary and NexusErasureBarrier exhaustively checked with TLC (EC=12 kept as permanent regression) plus AUD-01..AUD-16 external audit protocol.",
    proto_c3_tag: "v0.33-protocol · pending 4 real hosts",
    proto_sim_title: "Fault & Safety First Simulator",
    proto_sim_hint: "Click any validator to take it offline or bring it back and watch the BFT quorum rule (n = 4, f = 1, quorum = 3).",
    proto_sim_ok_4: "COMMITTED · QC 4/4",
    proto_sim_ok_4_desc: "All nodes are online: the quorum certificate collects 4/4 votes and finalizes the transition.",
    proto_sim_ok_3: "COMMITTED · QC 3/4 (f = 1 tolerated)",
    proto_sim_ok_3_desc: "One validator is offline, yet quorum 2f+1 = 3 is still reached: the network safely continues finalizing.",
    proto_sim_halt: "UNAVAILABLE · Safety First",
    proto_sim_halt_desc: "With fewer than 3 nodes online, quorum cannot form. State remains frozen with zero incompatible finalization.",
    proto_res_title: "Verified evidence & local benchmark (--release)",
    proto_th_scenario: "Component / Scenario",
    proto_th_votes: "Metric",
    proto_th_result: "Outcome",
    proto_cli_label: "Run from repository root",
    proto_results: [
      ["Ed25519 sign / verify", "p50 21 µs / 37 µs", "~47,000 / ~26,700 ops/s"],
      ["Threshold BLS12-381 (3/4)", "avg 32.2 ms", "Beacon/epoch (not per tx)"],
      ["SQLite WAL+FULL (batch=1 → 200)", "216 → 48,054 tx/s", "batch=1000: ~156,971 tx/s"],
      ["TLC NexusErasureBarrier.tla", "32,089 states", "No error (Safe) · EC=12 (Neg)"]
    ],

    dl_kicker: "OFFICIAL DOCUMENTATION",
    dl_title: "Download the NEXUS v1.0 Whitepaper",
    dl_desc: "Both editions are available for direct PDF download. The English edition provides a streamlined preliminary technical specification, while the Italian edition includes the extended repository layout, pseudocode, TypeScript API, and glossary.",
    dl_it_desc: "Full Italian edition (15 pages): vision, conceptual model, 8-layer architecture, cryptographic foundations, BFT, AI agents, threat model, and Core v0.1 prototype.",
    dl_it_btn: "Scarica PDF Italiano",
    dl_en_desc: "English Edition (9 pages): streamlined preliminary technical whitepaper covering event-centric proof networks, localized consensus, Sybil resistance, AI-agent safety, and open research questions.",
    dl_en_btn: "Download English PDF",
    dl_preview: "Open in browser →",
    dl_preview_en: "Open in browser →",
    footer_disclaimer: "Preliminary conceptual proposal and technical specification v1.0 (December 2026). Not financial, legal, or security advice, nor a live production network.",
    footer_top: "Back to top ↑"
  }
};

let currentLang = localStorage.getItem("nexus_lang") === "en" ? "en" : "it";
let activeLayerId = "identity";
let activeCodeTab = "event";
let currentVizMode = "parallel";
const simNodeState = { V1: true, V2: true, V3: true, V4: true };

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderLists(data) {
  const goalsEl = document.getElementById("goals-list");
  goalsEl.innerHTML = data.goals.map((item) => `<li>${item}</li>`).join("");

  const nonGoalsEl = document.getElementById("nongoals-list");
  nonGoalsEl.innerHTML = data.nongoals.map((item) => `<li>${item}</li>`).join("");

  const agentRulesEl = document.getElementById("agent-rules-list");
  agentRulesEl.innerHTML = data.agent_rules.map((item) => `<li>${item}</li>`).join("");

  const stackBody = document.getElementById("stack-tbody");
  stackBody.innerHTML = data.stack
    .map(
      ([comp, choice, note]) =>
        `<tr><td>${escapeHtml(comp)}</td><td class="mono">${escapeHtml(choice)}</td><td>${escapeHtml(note)}</td></tr>`
    )
    .join("");

  const threatBody = document.getElementById("threat-tbody");
  threatBody.innerHTML = data.threats
    .map(
      ([threat, goal, mit]) =>
        `<tr><td>${escapeHtml(threat)}</td><td>${escapeHtml(goal)}</td><td>${escapeHtml(mit)}</td></tr>`
    )
    .join("");

  const falsGrid = document.getElementById("falsification-grid");
  falsGrid.innerHTML = data.falsifications
    .map(([key, text]) => `<div class="fals-item"><strong>${escapeHtml(key)}</strong>${escapeHtml(text)}</div>`)
    .join("");

  const roadGrid = document.getElementById("roadmap-grid");
  roadGrid.innerHTML = data.roadmap
    .map(
      (r) => `
      <article class="road-card">
        <span class="road-phase">${escapeHtml(r.phase)}</span>
        <h3>${escapeHtml(r.title)}</h3>
        <p>${escapeHtml(r.desc)}</p>
        <div class="road-gate">${escapeHtml(r.gate)}</div>
      </article>`
    )
    .join("");

  const stepsEl = document.getElementById("consensus-steps");
  stepsEl.innerHTML = data.consensus_steps
    .map(
      (s, i) => `
      <li>
        <span class="phase-num">0${i + 1}</span>
        <div><strong>${escapeHtml(s.title)}</strong><span>${escapeHtml(s.desc)}</span></div>
      </li>`
    )
    .join("");

  const protoTbody = document.getElementById("proto-results-tbody");
  if (protoTbody) {
    protoTbody.innerHTML = data.proto_results
      .map(
        ([scenario, votes, outcome]) =>
          `<tr><td>${escapeHtml(scenario)}</td><td class="mono">${escapeHtml(votes)}</td><td class="mono">${escapeHtml(outcome)}</td></tr>`
      )
      .join("");
  }
}

function updateFaultSimulator() {
  const onlineCount = Object.values(simNodeState).filter(Boolean).length;
  const badge = document.getElementById("proto-sim-badge");
  const outcome = document.getElementById("sim-outcome");
  const title = document.getElementById("sim-outcome-title");
  const desc = document.getElementById("sim-outcome-desc");
  const data = CONTENT[currentLang];
  if (!badge || !outcome) return;

  badge.textContent = `${onlineCount} / 4 ONLINE`;

  document.querySelectorAll(".sim-node").forEach((btn) => {
    const id = btn.dataset.node;
    const isOn = Boolean(simNodeState[id]);
    btn.classList.toggle("is-online", isOn);
    btn.classList.toggle("is-offline", !isOn);
    btn.setAttribute("aria-pressed", String(isOn));
  });

  if (onlineCount >= 4) {
    outcome.className = "sim-outcome is-ok";
    title.textContent = data.proto_sim_ok_4;
    desc.textContent = data.proto_sim_ok_4_desc;
  } else if (onlineCount === 3) {
    outcome.className = "sim-outcome is-ok";
    title.textContent = data.proto_sim_ok_3;
    desc.textContent = data.proto_sim_ok_3_desc;
  } else {
    outcome.className = "sim-outcome is-halted";
    title.textContent = data.proto_sim_halt;
    desc.textContent = data.proto_sim_halt_desc;
  }
}

function renderArchitecture(data) {
  const stackEl = document.getElementById("layer-stack");
  stackEl.innerHTML = data.layers
    .map(
      (layer) => `
      <button type="button" role="tab" class="layer-btn ${layer.id === activeLayerId ? "is-active" : ""}"
        data-layer="${layer.id}" aria-selected="${layer.id === activeLayerId}">
        <span>${escapeHtml(layer.name)}</span>
        <span class="mono">${escapeHtml(layer.code)}</span>
      </button>`
    )
    .join("");

  const active = data.layers.find((l) => l.id === activeLayerId) || data.layers[0];
  const detailEl = document.getElementById("layer-detail");
  detailEl.innerHTML = `
    <span class="layer-detail__kicker mono">${escapeHtml(active.code)} · NEXUS STACK</span>
    <h3>${escapeHtml(active.name)}</h3>
    <p class="layer-detail__desc">${escapeHtml(active.resp)}</p>
    <div class="layer-io">
      <div>
        <div class="layer-io-label mono">${escapeHtml(data.io_resp_label)}</div>
        <div class="layer-io-val">${escapeHtml(active.name)}</div>
      </div>
      <div>
        <div class="layer-io-label mono">${escapeHtml(data.io_data_label)}</div>
        <div class="layer-io-val">${escapeHtml(active.data)}</div>
      </div>
    </div>
  `;

  stackEl.querySelectorAll(".layer-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeLayerId = btn.dataset.layer;
      renderArchitecture(CONTENT[currentLang]);
    });
  });
}

function renderCodeWorkbench() {
  const snippet = CODE_SNIPPETS[activeCodeTab];
  document.getElementById("code-display").textContent = snippet.code;
  document.getElementById("code-caption").textContent = snippet.caption[currentLang];
  document.querySelectorAll(".code-tab").forEach((tab) => {
    const isAct = tab.dataset.tab === activeCodeTab;
    tab.classList.toggle("is-active", isAct);
    tab.setAttribute("aria-selected", String(isAct));
  });
}

function updateVizMode(mode) {
  currentVizMode = mode;
  const parallel = document.getElementById("viz-parallel");
  const conflict = document.getElementById("viz-conflict");
  const caption = document.getElementById("viz-caption");
  const data = CONTENT[currentLang];

  parallel.style.display = mode === "parallel" ? "inline" : "none";
  conflict.style.display = mode === "conflict" ? "inline" : "none";
  caption.textContent = mode === "parallel" ? data.viz_caption_parallel : data.viz_caption_conflict;

  document.querySelectorAll(".viz-btn").forEach((btn) => {
    btn.classList.toggle("is-active", btn.dataset.mode === mode);
  });
}

function updateBftCalculator(f) {
  const faults = Math.max(1, Math.min(10, Number(f) || 3));
  const n = 3 * faults + 1;
  const q = 2 * faults + 1;

  document.getElementById("f-value").textContent = faults;
  document.getElementById("n-value").textContent = n;
  document.getElementById("q-value").textContent = q;
  document.getElementById("f-metric").textContent = faults;
  document.getElementById("f-slider").value = faults;

  const grid = document.getElementById("node-grid");
  const chips = [];
  for (let i = 1; i <= n; i++) {
    const isQuorum = i <= q;
    chips.push(
      `<span class="node-chip ${isQuorum ? "node-chip--quorum" : "node-chip--byz"}" title="V${i} — ${
        isQuorum ? "Quorum (2f+1)" : "Fault tolerance (f)"
      }">${i}</span>`
    );
  }
  grid.innerHTML = chips.join("");

  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.classList.toggle("is-active", Number(btn.dataset.f) === faults);
  });
}

function applyLanguage(lang) {
  currentLang = lang === "en" ? "en" : "it";
  localStorage.setItem("nexus_lang", currentLang);
  const data = CONTENT[currentLang];

  document.documentElement.lang = currentLang;
  document.title = data.page_title;

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key === "hero_title") {
      el.innerHTML = data[key];
    } else if (data[key] !== undefined) {
      el.textContent = data[key];
    }
  });

  // Update dynamic PDF links so primary CTA matches selected language
  const headerDl = document.getElementById("header-download-btn");
  headerDl.href = data.nav_download_href;

  const heroPrimary = document.getElementById("hero-download-primary");
  heroPrimary.href = data.hero_cta_primary_href;

  const heroSecondary = document.getElementById("hero-download-secondary");
  heroSecondary.href = data.hero_cta_secondary_href;

  // Update SVG badges
  document.getElementById("svg-badge-parallel").textContent = data.viz_badge_parallel;
  document.getElementById("svg-badge-conflict").textContent = data.viz_badge_conflict;

  // Update language button states
  document.querySelectorAll(".lang-btn").forEach((btn) => {
    const active = btn.dataset.lang === currentLang;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-pressed", String(active));
  });

  renderLists(data);
  renderArchitecture(data);
  renderCodeWorkbench();
  updateVizMode(currentVizMode);
  updateFaultSimulator();
}

// Event Listeners
document.addEventListener("DOMContentLoaded", () => {
  // Language switchers
  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => applyLanguage(btn.dataset.lang));
  });

  // Visualizer mode toggle
  document.querySelectorAll(".viz-btn").forEach((btn) => {
    btn.addEventListener("click", () => updateVizMode(btn.dataset.mode));
  });

  // Code tabs
  document.querySelectorAll(".code-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      activeCodeTab = tab.dataset.tab;
      renderCodeWorkbench();
    });
  });

  // Copy button
  const copyBtn = document.getElementById("copy-code-btn");
  copyBtn.addEventListener("click", async () => {
    const text = CODE_SNIPPETS[activeCodeTab].code;
    try {
      await navigator.clipboard.writeText(text);
      copyBtn.textContent = CONTENT[currentLang].copied_btn;
      setTimeout(() => {
        copyBtn.textContent = CONTENT[currentLang].copy_btn;
      }, 1500);
    } catch {
      copyBtn.textContent = "—";
    }
  });

  // BFT calculator
  const fSlider = document.getElementById("f-slider");
  fSlider.addEventListener("input", (e) => updateBftCalculator(e.target.value));
  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => updateBftCalculator(btn.dataset.f));
  });

  // BFT 4-node fault simulator
  document.querySelectorAll(".sim-node").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.dataset.node;
      simNodeState[id] = !simNodeState[id];
      updateFaultSimulator();
    });
  });

  // CLI copy button
  const copyCliBtn = document.getElementById("copy-cli-btn");
  if (copyCliBtn) {
    copyCliBtn.addEventListener("click", async () => {
      const text = document.getElementById("proto-cli-code").textContent;
      try {
        await navigator.clipboard.writeText(text);
        copyCliBtn.textContent = CONTENT[currentLang].copied_btn;
        setTimeout(() => {
          copyCliBtn.textContent = CONTENT[currentLang].copy_btn;
        }, 1500);
      } catch {
        copyCliBtn.textContent = "—";
      }
    });
  }

  // Mobile menu
  const menuToggle = document.getElementById("menu-toggle");
  const mobileNav = document.getElementById("mobile-nav");
  menuToggle.addEventListener("click", () => {
    const isOpen = !mobileNav.hidden;
    mobileNav.hidden = isOpen;
    menuToggle.setAttribute("aria-expanded", String(!isOpen));
  });
  mobileNav.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      mobileNav.hidden = true;
      menuToggle.setAttribute("aria-expanded", "false");
    });
  });

  // Initial render
  updateBftCalculator(3);
  applyLanguage(currentLang);
});
