package egress

import (
	"errors"
	"sync"
	"time"
)

// Une machine disparue fait attendre 3 à 10 s chaque connexion. À ce rythme, nuclei remet
// son compteur de pannes à zéro avant d'abandonner, et scanne dans le vide jusqu'au délai.
// Après seuilPanne échecs sans aucun succès, la passerelle refuse donc immédiatement
// l'adresse pendant pausePanne, puis essaie de nouveau.
const (
	seuilPanne = 30 // le seuil de nuclei : la passerelle n'est pas plus sévère que lui
	pausePanne = 10 * time.Second
)

var errEnPanne = errors.New("cible en panne, nouvel essai différé")

type panne struct {
	echecs int
	fin    time.Time // jusqu'à quand refuser sans essayer
}

// pannes compte les échecs de connexion consécutifs, par adresse et port.
type pannes struct {
	pause time.Duration
	mu    sync.Mutex
	m     map[string]panne
}

func (p *pannes) enPanne(addr string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Now().Before(p.m[addr].fin)
}

func (p *pannes) echec(addr string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]panne{}
	}
	e := p.m[addr]
	if e.echecs++; e.echecs >= seuilPanne {
		e.fin = time.Now().Add(p.pause)
	}
	p.m[addr] = e
}

func (p *pannes) succes(addr string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.m, addr)
}
