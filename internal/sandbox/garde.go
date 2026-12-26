package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

// Confinement réseau des outils.
//
// Un outil attaché à un réseau ordinaire partage la pile réseau d'un conteneur
// « gardien », où des règles nftables n'autorisent que ses destinations vérifiées :
//
//  1. le gardien démarre sur le réseau demandé, sans aucun privilège ;
//  2. un conteneur éphémère, seul à détenir NET_ADMIN, y charge les règles ; un échec
//     arrête tout ;
//  3. l'outil rejoint cette pile réseau. Sans NET_ADMIN, il ne peut rien y changer.
//
// Rien n'est modifié sur l'hôte. Si le gardien disparaît, l'outil perd le réseau.

// ImageGardeParDefaut contient nftables (docker/garde.Dockerfile).
const ImageGardeParDefaut = "aria/garde:latest"

// Destination est une adresse qu'une exécution a le droit de joindre.
type Destination struct {
	IP netip.Addr
	// Name, si renseigné, est le nom que l'outil utilisera. Le DNS étant bloqué, il est
	// inscrit dans /etc/hosts avec l'IP vérifiée.
	Name string
}

// RequireGuard vérifie que l'image du gardien est présente.
func (r *DockerRunner) RequireGuard(ctx context.Context) error {
	if err := exec.CommandContext(ctx, r.cfg.Binary, "image", "inspect", r.cfg.GuardImage).Run(); err != nil {
		return fmt.Errorf("sandbox : image %s absente : elle confine les outils à leur cible.\n  docker build -t aria/garde -f docker/garde.Dockerfile docker", r.cfg.GuardImage)
	}
	return nil
}

// reglesGarde produit les règles nftables. Elles ne contiennent que des adresses déjà
// analysées : aucun texte venu d'une cible ou du LLM n'y entre.
func reglesGarde(dest []Destination) (string, error) {
	if len(dest) == 0 {
		return "", errors.New("sandbox : aucune destination autorisée, exécution refusée")
	}
	var b strings.Builder
	b.WriteString("table inet aria_garde {\n chain sortie {\n  type filter hook output priority 0; policy drop;\n")
	// DNS de Docker : il relaie vers l'extérieur, donc hors périmètre.
	b.WriteString("  ip daddr 127.0.0.11 reject\n  oif lo accept\n")
	v6 := false
	for _, d := range dest {
		ip := d.IP.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
			return "", fmt.Errorf("sandbox : destination %q refusée", d.IP)
		}
		famille := "ip"
		if ip.Is6() {
			famille, v6 = "ip6", true
		}
		fmt.Fprintf(&b, "  %s daddr %s accept\n", famille, ip)
	}
	if v6 {
		b.WriteString("  icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	}
	// « admin-prohibited » : nmap rapporte le port « filtré », et non « fermé ».
	b.WriteString("  counter reject with icmpx type admin-prohibited\n }\n}\n")
	return b.String(), nil
}

// demarrerGarde lance le gardien et charge ses règles. Il s'éteint seul après duree, au
// cas où ARIA serait tué avant de le supprimer.
func (r *DockerRunner) demarrerGarde(ctx context.Context, reseau string, dest []Destination, duree time.Duration) (string, error) {
	regles, err := reglesGarde(dest)
	if err != nil {
		return "", err
	}
	nom, err := nomConteneur("aria-garde-")
	if err != nil {
		return "", err
	}
	durci := []string{
		"--rm", "--pull", "never", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--read-only", "--memory", "64m", "--pids-limit", "16",
	}
	args := append([]string{"run", "-d", "--name", nom, "--network", reseau, "--user", "65534:65534"}, durci...)
	for _, d := range dest {
		if d.Name != "" {
			args = append(args, "--add-host", d.Name+":"+d.IP.Unmap().String())
		}
	}
	args = append(args, r.cfg.GuardImage, "sleep", fmt.Sprintf("%d", int(duree.Seconds())))
	if err := r.docker(ctx, "", args...); err != nil {
		_ = r.supprimer(nom)
		return "", fmt.Errorf("sandbox : gardien réseau non démarré, exécution refusée : %w", err)
	}
	args = append([]string{"run", "-i", "--network", "container:" + nom, "--cap-add", "NET_ADMIN"}, durci...)
	if err := r.docker(ctx, regles, append(args, r.cfg.GuardImage, "nft", "-f", "-")...); err != nil {
		_ = r.supprimer(nom)
		return "", fmt.Errorf("sandbox : filtrage réseau non appliqué, exécution refusée : %w", err)
	}
	return nom, nil
}

func (r *DockerRunner) docker(ctx context.Context, stdin string, args ...string) error {
	cmd := exec.CommandContext(ctx, r.cfg.Binary, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%v : %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
