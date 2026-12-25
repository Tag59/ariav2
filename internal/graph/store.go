package graph

import (
	"fmt"
	"sort"
	"sync"
)

// Store accumule les hôtes et services découverts au fil de la mission.
//
// Son rôle principal est le DÉDOUBLONNAGE : réinjecter le résultat d'un scan met à
// jour les informations existantes (nouveaux ports, versions plus précises, noms
// d'hôte supplémentaires) au lieu de créer des doublons. Le store sert de contexte
// au raisonnement du Planner et de source au rapport.
//
// Il est sûr pour un usage concurrent : l'agent peut y écrire depuis plusieurs
// goroutines.
type Store struct {
	mu    sync.RWMutex
	hosts map[string]*Host // clé : adresse de l'hôte

	findings     []Finding
	seenFindings map[string]bool // clé de dédoublonnage : hôte|port|titre
}

// NewStore crée un store vide.
func NewStore() *Store {
	return &Store{
		hosts:        make(map[string]*Host),
		seenFindings: make(map[string]bool),
	}
}

// Merge intègre une liste d'hôtes (typiquement la sortie d'un outil) dans le store.
func (s *Store) Merge(hosts []Host) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range hosts {
		s.mergeHost(h)
	}
}

// mergeHost fusionne un hôte. Un hôte sans adresse est ignoré : on ne saurait pas
// le dédoublonner.
func (s *Store) mergeHost(h Host) {
	if h.Address == "" {
		return
	}
	existing, ok := s.hosts[h.Address]
	if !ok {
		// Première fois qu'on voit cet hôte : on en stocke une copie défensive
		// (pour que le store ne partage pas les slices de l'appelant).
		cp := Host{
			Address:   h.Address,
			Hostnames: append([]string(nil), h.Hostnames...),
			Services:  append([]Service(nil), h.Services...),
		}
		s.hosts[h.Address] = &cp
		return
	}
	// Hôte déjà connu : on enrichit.
	existing.Hostnames = unionStrings(existing.Hostnames, h.Hostnames)
	for _, svc := range h.Services {
		mergeService(existing, svc)
	}
}

// mergeService ajoute un service à un hôte, ou enrichit celui déjà présent sur le
// même port/protocole. Règle simple : la dernière information non vide l'emporte.
func mergeService(h *Host, svc Service) {
	for i := range h.Services {
		cur := &h.Services[i]
		if cur.Protocol == svc.Protocol && cur.Port == svc.Port {
			if svc.State != "" {
				cur.State = svc.State
			}
			if svc.Name != "" {
				cur.Name = svc.Name
			}
			if svc.Product != "" {
				cur.Product = svc.Product
			}
			if svc.Version != "" {
				cur.Version = svc.Version
			}
			if svc.Extra != "" {
				cur.Extra = svc.Extra
			}
			if len(svc.CPEs) > 0 {
				cur.CPEs = svc.CPEs
			}
			return
		}
	}
	h.Services = append(h.Services, svc)
}

// Hosts renvoie une copie triée (par adresse) de tous les hôtes. Les copies
// évitent que l'appelant modifie l'état interne du store par mégarde.
func (s *Store) Hosts() []Host {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Host, 0, len(s.hosts))
	for _, h := range s.hosts {
		out = append(out, copieTriee(h))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

// Host renvoie une copie d'un hôte par son adresse.
func (s *Store) Host(addr string) (Host, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h, ok := s.hosts[addr]
	if !ok {
		return Host{}, false
	}
	return copieTriee(h), true
}

// MergeFindings ajoute des findings en évitant les doublons (même hôte, port et
// titre). Les nouveaux sont conservés dans l'ordre d'arrivée.
func (s *Store) MergeFindings(fs []Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range fs {
		key := fmt.Sprintf("%s|%d|%s", f.Host, f.Port, f.Title)
		if s.seenFindings[key] {
			continue
		}
		s.seenFindings[key] = true
		cp := f
		cp.Refs = append([]string(nil), f.Refs...)
		s.findings = append(s.findings, cp)
	}
}

// ReplaceAllFindings remplace l'ensemble des findings par fs (copie défensive) et
// reconstruit l'index de dédoublonnage. Utilisé par le réconciliateur, qui recalcule
// provenance et fusions à partir des findings accumulés.
func (s *Store) ReplaceAllFindings(fs []Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings = make([]Finding, 0, len(fs))
	s.seenFindings = make(map[string]bool, len(fs))
	for _, f := range fs {
		key := fmt.Sprintf("%s|%d|%s", f.Host, f.Port, f.Title)
		if s.seenFindings[key] {
			continue
		}
		s.seenFindings[key] = true
		cp := f
		cp.Refs = append([]string(nil), f.Refs...)
		s.findings = append(s.findings, cp)
	}
}

// Findings renvoie une copie des findings, triés par hôte puis port puis titre.
func (s *Store) Findings() []Finding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Finding, len(s.findings))
	copy(out, s.findings)
	for i := range out {
		out[i].Refs = append([]string(nil), s.findings[i].Refs...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Title < out[j].Title
	})
	return out
}

// Summary est un décompte rapide du contenu du graph, pratique pour l'affichage.
type Summary struct {
	Hosts    int
	Services int
	Findings int
}

// Summary compte les hôtes, services et findings accumulés.
func (s *Store) Summary() Summary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sum := Summary{Hosts: len(s.hosts), Findings: len(s.findings)}
	for _, h := range s.hosts {
		sum.Services += len(h.Services)
	}
	return sum
}

// copieTriee renvoie une copie de l'hôte avec ses services triés (protocole puis
// port), pour un affichage stable.
func copieTriee(h *Host) Host {
	cp := Host{
		Address:   h.Address,
		Hostnames: append([]string(nil), h.Hostnames...),
		Services:  append([]Service(nil), h.Services...),
	}
	sort.Slice(cp.Services, func(i, j int) bool {
		if cp.Services[i].Protocol != cp.Services[j].Protocol {
			return cp.Services[i].Protocol < cp.Services[j].Protocol
		}
		return cp.Services[i].Port < cp.Services[j].Port
	})
	return cp
}

// unionStrings concatène deux listes en supprimant les doublons et les vides, tout
// en gardant l'ordre d'apparition.
func unionStrings(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, x := range a {
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	for _, x := range b {
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
