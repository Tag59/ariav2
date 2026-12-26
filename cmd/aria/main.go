// Command aria est le point d'entrée CLI/TUI d'ARIA.
//
// ARIA est un COPILOTE de pentest méthodologique : il assiste un opérateur humain,
// il ne le remplace pas. La CLI applique le premier garde-fou non négociable —
// ARIA refuse de démarrer sans un engagement valide et signé — puis permet :
//   - de vérifier si une cible est dans le périmètre (-check) ;
//   - de lancer une boucle de reconnaissance assistée par le LLM (-recon).
//
// USAGE UNIQUEMENT sur des systèmes que l'on possède ou que l'on est autorisé PAR
// ÉCRIT à tester.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Tag59/aria/internal/agent"
	"github.com/Tag59/aria/internal/audit"
	"github.com/Tag59/aria/internal/cvedb"
	"github.com/Tag59/aria/internal/engagement"
	"github.com/Tag59/aria/internal/graph"
	"github.com/Tag59/aria/internal/llm"
	"github.com/Tag59/aria/internal/playbook"
	"github.com/Tag59/aria/internal/profiler"
	"github.com/Tag59/aria/internal/report"
	"github.com/Tag59/aria/internal/sandbox"
	"github.com/Tag59/aria/internal/tools"
	"github.com/Tag59/aria/internal/tui"
)

func main() {
	engPath := flag.String("engagement", "", "chemin vers engagement.yaml (obligatoire)")
	check := flag.String("check", "", "vérifie si une cible est dans le scope, puis quitte")
	recon := flag.Bool("recon", false, "lance la boucle de reconnaissance assistée par le LLM")
	tuiMode := flag.Bool("tui", false, "lance la mission dans l'interface terminal (TUI)")
	model := flag.String("model", "qwen3:8b", "modèle Ollama à utiliser pour le LLM")
	network := flag.String("network", "", "réseau Docker isolé pour le scan (ex. aria-lab) ; vide = aucun réseau")
	image := flag.String("image", "aria/nmap:latest", "image conteneur pour port_scan / smb_enum")
	nucleiImage := flag.String("nuclei-image", "aria/nuclei:latest", "image conteneur pour nuclei_scan")
	sqlmapImage := flag.String("sqlmap-image", "aria/sqlmap:latest", "image conteneur pour sqli_probe")
	maxSteps := flag.Int("max-steps", 8, "nombre maximum d'actions de reconnaissance")
	playbooksDir := flag.String("playbooks", "playbooks", "dossier des playbooks")
	reportDir := flag.String("report", "", "dossier où écrire le rapport (md/json/html) ; vide = pas de rapport")
	auditPath := flag.String("audit", "", "fichier JSONL du journal d'audit (défaut : <report>/audit.jsonl si -report)")
	verifyAudit := flag.String("verify-audit", "", "vérifie l'intégrité (chaînage par hachage) d'un journal d'audit JSONL, puis quitte")
	root := flag.String("root", "", "hash racine attendu pour -verify-audit (ancre hors-bande, optionnel)")
	egressProxy := flag.String("egress-proxy", "", "URL de la passerelle d'egress scopée (ex. http://aria-egw:8888) ; les outils HTTP (nuclei, sqlmap) sortent par elle")
	egressNetwork := flag.String("egress-network", "aria-internal", "réseau Docker interne où tournent les outils HTTP quand -egress-proxy est fourni ; nmap reste sur -network")
	cveDB := flag.String("cve-db", "", "base CVE hors ligne construite par ariacve ; corrobore les hypothèses par la version exacte des services")
	flag.Parse()

	// Mode hors ligne : vérifier l'intégrité d'un journal d'audit (ne nécessite pas
	// d'engagement). Code de sortie 0 = intègre, 1 = altéré ou ancre non concordante.
	if *verifyAudit != "" {
		msg, code := verifierAudit(*verifyAudit, *root)
		fmt.Println(msg)
		os.Exit(code)
	}

	if *engPath == "" {
		fmt.Fprintln(os.Stderr, "aria : --engagement <engagement.yaml> est obligatoire ; ARIA ne démarre pas sans autorisation valide")
		os.Exit(2)
	}

	// Garde-fou n°1 : pas d'engagement valide => ARIA ne démarre pas.
	eng, err := engagement.Load(*engPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aria : refus de démarrer : %v\n", err)
		os.Exit(1)
	}
	if !eng.Authorization.IsActive(time.Now()) {
		fmt.Fprintln(os.Stderr, "aria : refus de démarrer : la fenêtre d'autorisation n'est pas active actuellement")
		os.Exit(1)
	}

	var db *cvedb.DB
	if *cveDB != "" {
		if db, err = cvedb.Open(*cveDB); err != nil {
			fmt.Fprintf(os.Stderr, "aria : %v\n", err)
			os.Exit(1)
		}
	}

	// Mode TUI : interface terminal (ne pas polluer l'écran avant l'altscreen).
	if *tuiMode {
		if err := lancerTUI(eng, *model, *network, *image, *nucleiImage, *sqlmapImage, *egressProxy, *egressNetwork, *maxSteps, *playbooksDir, *reportDir, *auditPath, db); err != nil {
			fmt.Fprintf(os.Stderr, "aria : %v\n", err)
			os.Exit(1)
		}
		return
	}

	afficherEngagement(eng)

	// Mode 1 : simple vérification de scope.
	if *check != "" {
		verifierCible(eng, *check)
		return
	}

	// Mode 2 : boucle de reconnaissance.
	if *recon {
		if err := lancerRecon(eng, *model, *network, *image, *nucleiImage, *sqlmapImage, *egressProxy, *egressNetwork, *maxSteps, *playbooksDir, *reportDir, *auditPath, db); err != nil {
			fmt.Fprintf(os.Stderr, "aria : %v\n", err)
			os.Exit(1)
		}
		return
	}

	fmt.Println("\nRien à faire de plus. Utilise -check <cible> ou -recon.")
}

// afficherEngagement résume l'engagement chargé.
func afficherEngagement(eng *engagement.Engagement) {
	in, out := eng.ScopeStrings()
	fmt.Printf("ARIA — engagement %q chargé et validé.\n", eng.Name)
	fmt.Printf("  autorisé par  : %s (réf %s)\n", eng.Authorization.AuthorizedBy, eng.Authorization.Reference)
	fmt.Printf("  dans le scope : %v\n", in)
	fmt.Printf("  hors scope    : %v\n", out)
	fmt.Printf("  catégories RoE: %v\n", eng.RoE.AllowedCategories)
}

// verifierAudit relit un journal d'audit JSONL et vérifie son chaînage par hachage.
// Renvoie un message à afficher et un code de sortie (0 = intègre, 1 sinon). Si ancre
// est non vide, le hash racine recalculé doit lui être égal (ancrage hors-bande).
func verifierAudit(path, ancre string) (string, int) {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Sprintf("aria : ouverture du journal %q : %v", path, err), 1
	}
	defer f.Close()
	events, err := audit.Load(f)
	if err != nil {
		return fmt.Sprintf("aria : journal illisible : %v", err), 1
	}
	root, err := audit.Verify(events)
	if err != nil {
		return fmt.Sprintf("journal ALTÉRÉ : %v", err), 1
	}
	if ancre != "" && ancre != root {
		return fmt.Sprintf("chaîne cohérente mais hash racine ≠ ancre fournie\n  racine : %s\n  ancre  : %s", root, ancre), 1
	}
	suffixe := ""
	if ancre != "" {
		suffixe = " et conforme à l'ancre"
	}
	return fmt.Sprintf("journal intègre%s (%d événements), hash racine : %s", suffixe, len(events), root), 0
}

// verifierCible affiche si une cible est dans le périmètre.
func verifierCible(eng *engagement.Engagement, cible string) {
	ok, err := eng.InScope(cible)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aria : impossible d'évaluer la cible %q : %v\n", cible, err)
		os.Exit(1)
	}
	if ok {
		fmt.Printf("DANS LE SCOPE : %s\n", cible)
	} else {
		fmt.Printf("HORS SCOPE (refusé) : %s\n", cible)
	}
}

// politiquesReseau choisit le réseau de chaque famille d'outils. nmap doit joindre
// la cible en direct (-network). Les outils HTTP font de même sans passerelle ; avec
// une passerelle, ils tournent sur egressNetwork, d'où elle est la seule issue. Hors de
// ce réseau interne, le gardien du bac à sable limite chaque outil à sa cible.
func politiquesReseau(network, egressProxy, egressNetwork string) (scan, web sandbox.NetworkPolicy, err error) {
	scan = sandbox.NetworkPolicy{Mode: sandbox.NetNone}
	if network != "" {
		scan = sandbox.NetworkPolicy{Mode: sandbox.NetIsolated, NetworkName: network}
	}
	if egressProxy == "" {
		return scan, scan, nil
	}
	egressNetwork = strings.TrimSpace(egressNetwork)
	if egressNetwork == "" || egressNetwork == network {
		return scan, scan, fmt.Errorf("-egress-proxy exige un -egress-network interne, distinct de -network (reçu %q)", egressNetwork)
	}
	return scan, sandbox.NetworkPolicy{Mode: sandbox.NetIsolated, NetworkName: egressNetwork, Internal: true}, nil
}

// construireExecution bâtit le runner (bac à sable Docker) et le registre d'outils
// à partir des options. Partagé par le mode CLI et le mode TUI.
func construireExecution(ctx context.Context, network, image, nucleiImage, sqlmapImage, egressProxy, egressNetwork string) (sandbox.Runner, *tools.Registry, error) {
	netScan, netHTTP, err := politiquesReseau(network, egressProxy, egressNetwork)
	if err != nil {
		return nil, nil, err
	}
	runner, err := sandbox.NewDockerRunner(sandbox.DockerConfig{DefaultNetwork: netScan})
	if err != nil {
		return nil, nil, err
	}
	if err := runner.Available(ctx); err != nil {
		return nil, nil, fmt.Errorf("Docker requis : %w", err)
	}
	if netScan.Mode == sandbox.NetIsolated {
		if err := runner.RequireGuard(ctx); err != nil {
			return nil, nil, err
		}
	}
	if egressProxy != "" {
		if err := runner.RequireInternalNetwork(ctx, netHTTP.NetworkName); err != nil {
			return nil, nil, err
		}
	}

	// Outils HTTP (nuclei, sqlmap) : s'ils sont forcés par une passerelle d'egress
	// scopée, ils ne peuvent sortir que vers le périmètre autorisé.
	nuclei := tools.NewNucleiScan(nucleiImage, netHTTP)
	sqli := tools.NewSQLiProbe(sqlmapImage, netHTTP)
	if egressProxy != "" {
		nuclei.SetEgressProxy(egressProxy)
		sqli.SetEgressProxy(egressProxy)
	}

	reg := tools.NewRegistry()
	for _, t := range []tools.Tool{
		tools.NewPortScan(image, netScan),
		nuclei,
		tools.NewSMBEnum(image, netScan),
		sqli,
	} {
		if err := reg.Register(t); err != nil {
			return nil, nil, err
		}
	}
	return runner, reg, nil
}

// lancerTUI lance la mission dans l'interface terminal.
func lancerTUI(eng *engagement.Engagement, model, network, image, nucleiImage, sqlmapImage, egressProxy, egressNetwork string, maxSteps int, playbooksDir, reportDir, auditPath string, db *cvedb.DB) error {
	runner, reg, err := construireExecution(context.Background(), network, image, nucleiImage, sqlmapImage, egressProxy, egressNetwork)
	if err != nil {
		return err
	}
	j, closeJ := ouvrirJournal(auditPath, reportDir)
	defer closeJ()
	return tui.Run(tui.Config{
		Eng:          eng,
		Registry:     reg,
		Runner:       runner,
		Client:       llm.NewOllamaClient(model),
		PlaybooksDir: playbooksDir,
		MaxSteps:     maxSteps,
		ReportDir:    reportDir,
		Journal:      j,
		CVEDB:        db,
	})
}

// lancerRecon assemble tous les composants et exécute la boucle recon + analyse.
func lancerRecon(eng *engagement.Engagement, model, network, image, nucleiImage, sqlmapImage, egressProxy, egressNetwork string, maxSteps int, playbooksDir, reportDir, auditPath string, db *cvedb.DB) error {
	ctx := context.Background()

	if network == "" {
		fmt.Println("\n⚠ Aucun -network fourni : le scan n'aura pas d'accès réseau et ne trouvera rien.")
	} else if egressProxy == "" {
		fmt.Println("\n→ Confinement réseau actif : chaque outil ne peut joindre que sa cible.")
	} else {
		fmt.Println("\n→ Confinement réseau actif : nmap ne peut joindre que sa cible, les outils HTTP que le périmètre (passerelle).")
	}
	runner, reg, err := construireExecution(ctx, network, image, nucleiImage, sqlmapImage, egressProxy, egressNetwork)
	if err != nil {
		return err
	}

	// Journal d'audit (garde-fou n°6) : horodate toute la mission.
	j, closeJ := ouvrirJournal(auditPath, reportDir)
	defer closeJ()
	scopeIn, _ := eng.ScopeStrings()
	j.MissionStart(eng.Name, scopeIn)

	store := graph.NewStore()
	client := llm.NewOllamaClient(model)

	fmt.Printf("\n→ Reconnaissance (modèle %s, max %d étapes)...\n", model, maxSteps)
	j.Phase("Reconnaissance")
	planner := agent.NewPlanner(client, reg, eng)
	planner.OnStep = j.Step
	steps, err := planner.RunRecon(ctx, store, runner, maxSteps)
	if err != nil {
		j.Errorf("reconnaissance : %v", err)
		return fmt.Errorf("reconnaissance : %w", err)
	}
	for _, s := range steps {
		fmt.Printf("  • %s %v (exit %d, %d hôte(s)) — %s\n", s.Action, s.Targets, s.ExitCode, s.HostsFound, s.Rationale)
	}

	fmt.Println("\n→ Profilage, plan et exécution autonome...")
	j.Phase("Profilage & exécution du plan")
	executor := agent.NewExecutor(reg, eng, runner, audit.WrapApprover(&approbateurCLI{in: bufio.NewReader(os.Stdin)}, j))
	executor.OnStep = j.Step
	execSteps := profilerPlanifierExecuter(ctx, store, eng, executor, playbooksDir)

	fmt.Println("\n→ Analyse des services découverts...")
	j.Phase("Analyse")
	analyst := agent.NewAnalyst(client)
	if err := analyst.AnalyzeStore(ctx, store); err != nil {
		j.Errorf("analyse : %v", err)
		return fmt.Errorf("analyse : %w", err)
	}
	// Réconciliation déterministe : étiquette la provenance et promeut les
	// hypothèses corroborées par un outil (hors LLM).
	if err := agent.ReconcileAvecBase(store, db); err != nil {
		j.Errorf("%v", err)
		fmt.Printf("  ⚠ %v\n", err)
	}

	for _, f := range store.Findings() {
		j.Finding(f)
	}
	j.MissionEnd("mission terminée")

	afficherGraph(store)

	if reportDir != "" {
		if err := ecrireRapport(eng, store, append(steps, execSteps...), reportDir); err != nil {
			return fmt.Errorf("rapport : %w", err)
		}
	}
	if p := journalPath(auditPath, reportDir); p != "" {
		fmt.Printf("\n→ Journal d'audit : %s (%d événements)\n", p, len(j.Events()))
		fmt.Printf("  hash racine : %s\n", j.RootHash())
		fmt.Println("  Notez ce hash hors du fichier pour vérifier l'intégrité plus tard :")
		fmt.Printf("    aria -verify-audit %s -root %s\n", p, j.RootHash())
	}
	return nil
}

// journalPath calcule le chemin effectif du journal d'audit.
func journalPath(auditPath, reportDir string) string {
	if auditPath != "" {
		return auditPath
	}
	if reportDir != "" {
		return filepath.Join(reportDir, "audit.jsonl")
	}
	return ""
}

// ouvrirJournal crée le journal d'audit, en écrivant en JSONL au fil de l'eau si
// un chemin est déterminé (via -audit ou, à défaut, <report>/audit.jsonl). En cas
// d'échec d'ouverture du fichier, on retombe sur un journal en mémoire (l'audit ne
// doit jamais bloquer la mission).
func ouvrirJournal(auditPath, reportDir string) (*audit.Journal, func()) {
	p := journalPath(auditPath, reportDir)
	if p == "" {
		return audit.New(nil), func() {}
	}
	if dir := filepath.Dir(p); dir != "" {
		os.MkdirAll(dir, 0o755)
	}
	f, err := os.Create(p)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aria : journal d'audit indisponible (%v) — journal en mémoire\n", err)
		return audit.New(nil), func() {}
	}
	return audit.New(f), func() { f.Close() }
}

// ecrireRapport construit le modèle de rapport et l'écrit (md/json/html).
func ecrireRapport(eng *engagement.Engagement, store *graph.Store, steps []agent.Step, dir string) error {
	actions := make([]report.Action, 0, len(steps))
	for _, s := range steps {
		statut := s.Status
		if statut == "" {
			statut = "exécuté"
		}
		actions = append(actions, report.Action{Name: s.Action, Targets: s.Targets, Status: statut})
	}
	ecrits, err := report.WriteAll(dir, report.BuildModel(eng, store, actions))
	if err != nil {
		return err
	}
	fmt.Printf("\n→ Rapport écrit :\n")
	for _, p := range ecrits {
		fmt.Printf("   %s\n", p)
	}
	return nil
}

// profilerPlanifierExecuter classe chaque hôte, affiche le plan méthodologique
// applicable (via le playbook recommandé), puis EXÉCUTE automatiquement les steps
// applicables et outillés (sauf ceux exigeant une approbation).
func profilerPlanifierExecuter(ctx context.Context, store *graph.Store, eng *engagement.Engagement, executor *agent.Executor, playbooksDir string) []agent.Step {
	cache := map[string]*playbook.Playbook{}
	var tous []agent.Step
	for _, prof := range profiler.ClassifyStore(store) {
		fmt.Printf("  • %s\n", prof)
		for _, r := range prof.Reasons {
			fmt.Printf("      - %s\n", r)
		}
		if prof.Playbook == "" {
			continue
		}
		pb := cache[prof.Playbook]
		if pb == nil {
			loaded, err := playbook.Load(filepath.Join(playbooksDir, prof.Playbook))
			if err != nil {
				fmt.Printf("      (playbook %s non chargé : %v)\n", prof.Playbook, err)
				continue
			}
			pb = loaded
			cache[prof.Playbook] = pb
		}
		host, ok := store.Host(prof.Host)
		if !ok {
			continue
		}

		// Plan (ce que le playbook suggère, adapté aux découvertes et aux RoE).
		plan := playbook.NewEngine(pb, eng.RoE).PlanForHost(host)
		for _, ph := range plan {
			fmt.Printf("      Phase « %s » :\n", ph.Name)
			for _, st := range ph.Steps {
				marque := ""
				if st.RequiresApproval {
					marque = " [approbation requise — ignoré en auto]"
				}
				fmt.Printf("        - %s%s\n", st.Action, marque)
			}
		}

		// Exécution autonome des steps applicables et outillés.
		steps, err := executor.ExecutePlaybook(ctx, store, host, pb)
		if err != nil {
			fmt.Printf("      exécution interrompue : %v\n", err)
			continue
		}
		if len(steps) == 0 {
			fmt.Println("      (aucun step exécutable automatiquement pour l'instant)")
			continue
		}
		fmt.Println("      Résultat :")
		for _, s := range steps {
			if s.Status == "refusé" {
				fmt.Printf("        ✗ %s %v — refusé (non approuvé)\n", s.Action, s.Targets)
			} else if s.Echec() {
				fmt.Printf("        ⚠ %s %v — %s\n", s.Action, s.Targets, s.Status)
			} else {
				fmt.Printf("        ✓ %s %v (exit %d)\n", s.Action, s.Targets, s.ExitCode)
			}
		}
		tous = append(tous, steps...)
	}
	return tous
}

// approbateurCLI demande à l'opérateur de valider une action intrusive, en
// affichant un dry-run complet (garde-fou n°4). En entrée non interactive (pas de
// terminal), la lecture échoue et l'action est REFUSÉE (fail-closed).
type approbateurCLI struct {
	in *bufio.Reader
}

func (a *approbateurCLI) Approve(dr agent.DryRun) (bool, error) {
	fmt.Println("\n  ┌─ VALIDATION REQUISE — action intrusive ─────────────────────")
	fmt.Printf("  │ action   : %s (%s)\n", dr.Action, dr.Category)
	fmt.Printf("  │ cible(s) : %v\n", dr.Targets)
	fmt.Printf("  │ pourquoi : %s\n", dr.Rationale)
	fmt.Printf("  │ commande : %s\n", strings.Join(dr.Command, " "))
	fmt.Print("  └ Exécuter cette action ? [y/N] ")

	line, err := a.in.ReadString('\n')
	if err != nil {
		fmt.Println("(pas d'entrée interactive → refus par défaut)")
		return false, nil
	}
	rep := strings.TrimSpace(strings.ToLower(line))
	return rep == "y" || rep == "yes" || rep == "o" || rep == "oui", nil
}

// afficherGraph imprime les hôtes/services et les findings accumulés.
func afficherGraph(store *graph.Store) {
	sum := store.Summary()
	fmt.Printf("\n=== Résultats : %d hôte(s), %d service(s), %d finding(s) ===\n", sum.Hosts, sum.Services, sum.Findings)

	for _, h := range store.Hosts() {
		fmt.Printf("\nHôte %s", h.Address)
		if len(h.Hostnames) > 0 {
			fmt.Printf(" (%v)", h.Hostnames)
		}
		fmt.Println()
		for _, s := range h.Services {
			fmt.Printf("  %d/%s %s %s %s\n", s.Port, s.Protocol, s.Name, s.Product, s.Version)
		}
	}

	findings := store.Findings()
	if len(findings) > 0 {
		fmt.Println("\n--- Vulnérabilités candidates (à valider par l'opérateur) ---")
		for _, f := range findings {
			fmt.Printf("  [%s] %s (%s:%d)\n", f.Severity, f.Title, f.Host, f.Port)
			if f.Remediation != "" {
				fmt.Printf("      remédiation : %s\n", f.Remediation)
			}
		}
	}
}
