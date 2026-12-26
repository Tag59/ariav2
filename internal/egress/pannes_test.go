package egress

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type toutPermis struct{}

func (toutPermis) InScope(string) (bool, error) { return true, nil }

func TestDial_RefuseViteUneCibleEnPanne(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close() // port connu, désormais fermé
	p := NewProxy(toutPermis{}, nil).(*proxy)
	p.pannes.pause = 300 * time.Millisecond
	essai := func(ctx context.Context, a string) error {
		c, err := p.dial(ctx, "tcp", a)
		if err == nil {
			c.Close()
		}
		return err
	}
	bg := context.Background()

	// Un client qui renonce ne compte pas comme une panne de la cible.
	parti, annuler := context.WithCancel(bg)
	annuler()
	for range seuilPanne {
		_ = essai(parti, addr)
	}
	for i := range seuilPanne {
		if err := essai(bg, addr); err == nil || errors.Is(err, errEnPanne) {
			t.Fatalf("essai %d : %v, connexion réellement tentée attendue", i, err)
		}
	}
	if err := essai(bg, addr); !errors.Is(err, errEnPanne) {
		t.Fatalf("refus immédiat attendu, obtenu %v", err)
	}

	// Les autres ports ne sont pas concernés.
	autre, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer autre.Close()
	if err := essai(bg, autre.Addr().String()); err != nil {
		t.Errorf("autre port : %v", err)
	}

	// La cible revient : après la pause elle est de nouveau jointe, compteur à zéro.
	l, err = net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("port repris entre-temps : %v", err)
	}
	time.Sleep(p.pannes.pause + 50*time.Millisecond)
	if err := essai(bg, addr); err != nil {
		t.Fatalf("cible revenue mais refusée : %v", err)
	}
	l.Close()
	if err := essai(bg, addr); err == nil || errors.Is(err, errEnPanne) {
		t.Errorf("compteur non remis à zéro : %v", err)
	}
}
