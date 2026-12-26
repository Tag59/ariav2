// Package tools définit le catalogue d'actions typées que l'agent peut exécuter.
//
// Principe central d'ARIA : le LLM ne fabrique jamais une commande shell. Il
// choisit un outil par son nom et fournit des paramètres, que l'adapter valide et
// borne avant de construire la commande réelle. Chaque outil sait aussi quels
// hôtes il va toucher (pour la vérification de scope) et comment transformer sa
// sortie brute en objets structurés.
package tools

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"

	"github.com/Tag59/aria/internal/engagement"
	"github.com/Tag59/aria/internal/graph"
	"github.com/Tag59/aria/internal/sandbox"
)

// Invocation est une action prête à être vérifiée puis exécutée. C'est le
// résultat de Tool.Prepare : les paramètres bruts ont été validés, la cible est
// connue, et la commande à lancer dans le bac à sable est fixée.
type Invocation struct {
	// Targets liste les hôtes/domaines que l'action va contacter. L'orchestrateur
	// vérifie CHAQUE cible avec engagement.InScope avant de lancer quoi que ce soit.
	Targets []string
	// Spec est la commande sandboxée à exécuter (image + argv bornés).
	Spec sandbox.Spec
}

// Output regroupe la sortie structurée d'un outil après parsing : des hôtes/
// services (ex. port_scan) et/ou des findings (ex. nuclei_scan).
type Output struct {
	Hosts    []graph.Host
	Findings []graph.Finding
}

// Tool est l'interface que tout adapter d'outil implémente.
type Tool interface {
	// Name est l'identifiant stable utilisé par le Planner et les playbooks.
	Name() string
	// Description explique en une phrase ce que fait l'outil et quels paramètres
	// il attend. Elle est présentée au LLM pour l'aider à choisir.
	Description() string
	// ParamsSchema renvoie le schéma JSON des paramètres de l'outil. Le Planner
	// s'en sert pour CONTRAINDRE la sortie du LLM : le modèle ne peut produire que
	// des paramètres conformes (les valeurs restent ensuite validées par Prepare).
	ParamsSchema() json.RawMessage
	// Category sert au filtrage par les règles d'engagement (RoE).
	Category() engagement.Category
	// RequiresApproval indique si l'action est intrusive et exige une validation
	// humaine (avec dry-run) avant exécution.
	RequiresApproval() bool
	// Prepare valide/borne les paramètres et renvoie l'action à exécuter.
	Prepare(params map[string]any) (Invocation, error)
	// Parse transforme la sortie brute du bac à sable en objets structurés.
	Parse(res sandbox.Result) (Output, error)
}

// Resolver traduit un nom d'hôte en adresses.
type Resolver func(host string) ([]net.IP, error)

// ConfineTargets fixe les seules adresses que l'action pourra joindre : ses cibles, déjà
// validées par EnforceScope. Un nom est résolu ici, une fois, et toutes ses adresses
// doivent être dans le périmètre, comme pour la passerelle. Si resolve est nil,
// net.LookupIP est utilisé.
func ConfineTargets(eng *engagement.Engagement, inv *Invocation, resolve Resolver) error {
	inv.Spec.Allow = nil
	if inv.Spec.Network.Mode != sandbox.NetIsolated || inv.Spec.Network.Internal {
		return nil // pas de réseau, ou passerelle qui fait elle-même ce contrôle
	}
	if resolve == nil {
		resolve = net.LookupIP
	}
	for _, t := range inv.Targets {
		if ip, err := netip.ParseAddr(t); err == nil {
			inv.Spec.Allow = append(inv.Spec.Allow, sandbox.Destination{IP: ip})
			continue
		}
		ips, err := resolve(t)
		if err != nil {
			return fmt.Errorf("tools: cible %q non résolue : %w", t, err)
		}
		if len(ips) == 0 {
			return fmt.Errorf("tools: cible %q sans adresse", t)
		}
		for _, ip := range ips {
			if ok, err := eng.InScope(ip.String()); err != nil || !ok {
				return fmt.Errorf("tools: cible %q résolue en %s, HORS SCOPE : ajoute cette adresse à scope.in si elle est autorisée", t, ip)
			}
			a, ok := netip.AddrFromSlice(ip)
			if !ok {
				return fmt.Errorf("tools: cible %q : adresse illisible", t)
			}
			inv.Spec.Allow = append(inv.Spec.Allow, sandbox.Destination{IP: a.Unmap(), Name: t})
		}
	}
	return nil
}

// controleAchevement est implémenté par les outils qui peuvent sortir en code 0 sans
// être allés au bout.
type controleAchevement interface {
	// incomplet renvoie la raison de l'interruption, ou "" si l'outil a terminé.
	incomplet(inv Invocation, res sandbox.Result) string
}

// Incomplet indique pourquoi l'exécution d'un outil n'est pas allée au bout malgré un
// code de sortie nul, ou "" si rien ne le laisse penser.
func Incomplet(t Tool, inv Invocation, res sandbox.Result) string {
	if c, ok := t.(controleAchevement); ok {
		return c.incomplet(inv, res)
	}
	return ""
}

// Registry est le catalogue des outils disponibles.
type Registry struct {
	tools map[string]Tool
}

// NewRegistry crée un registre vide.
func NewRegistry() *Registry {
	return &Registry{tools: make(map[string]Tool)}
}

// Register ajoute un outil. Un nom vide ou déjà pris est une erreur : on veut un
// catalogue sans ambiguïté.
func (r *Registry) Register(t Tool) error {
	name := t.Name()
	if name == "" {
		return fmt.Errorf("tools: nom d'outil vide")
	}
	if _, exists := r.tools[name]; exists {
		return fmt.Errorf("tools: outil %q déjà enregistré", name)
	}
	r.tools[name] = t
	return nil
}

// Get renvoie un outil par son nom.
func (r *Registry) Get(name string) (Tool, bool) {
	t, ok := r.tools[name]
	return t, ok
}

// List renvoie les outils triés par nom (ordre stable pour l'affichage et les tests).
func (r *Registry) List() []Tool {
	names := make([]string, 0, len(r.tools))
	for n := range r.tools {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]Tool, 0, len(names))
	for _, n := range names {
		out = append(out, r.tools[n])
	}
	return out
}

// EnforceScope vérifie que toutes les cibles d'une invocation sont dans le
// périmètre autorisé. C'est le point de contrôle que l'orchestrateur appelle
// avant d'exécuter une action ; hors scope = refus net.
func EnforceScope(eng *engagement.Engagement, inv Invocation) error {
	if len(inv.Targets) == 0 {
		return fmt.Errorf("tools: invocation sans cible, refus par précaution")
	}
	for _, t := range inv.Targets {
		ok, err := eng.InScope(t)
		if err != nil {
			return fmt.Errorf("tools: cible %q invalide : %w", t, err)
		}
		if !ok {
			return fmt.Errorf("tools: cible %q HORS SCOPE, action refusée", t)
		}
	}
	return nil
}
