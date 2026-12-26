package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// DefaultTimeout borne toute exécution dont le Spec n'en fixe pas.
const DefaultTimeout = 5 * time.Minute

// allowedCaps est la liste blanche des capabilities Linux qu'un adapter peut
// ajouter par-dessus un --cap-drop=ALL complet. Tout ce qui n'y figure pas est
// refusé : l'intérêt du bac à sable est qu'aucune exécution ne s'octroie
// discrètement des pouvoirs dangereux.
var allowedCaps = map[string]bool{
	"NET_RAW":          true, // sockets bruts, ex. nmap -sS
	"NET_BIND_SERVICE": true, // écouter sur des ports < 1024 (rarement utile)
}

// DockerConfig configure un DockerRunner durci.
type DockerConfig struct {
	// Binary est le CLI conteneur à invoquer. "docker" par défaut ; "podman"
	// fonctionne aussi (compatible pour les options utilisées ici).
	Binary string
	// DefaultNetwork s'applique aux exécutions dont le Spec laisse Network.Mode
	// vide. Par défaut NetNone (aucun réseau) — choix sûr.
	DefaultNetwork NetworkPolicy
	// GuardImage est l'image du gardien réseau. Vide = ImageGardeParDefaut.
	GuardImage string
	// SeccompProfile est un chemin vers un profil seccomp JSON. Vide = profil
	// Docker par défaut (déjà restrictif). "unconfined" est refusé.
	SeccompProfile string
	// Limites de ressources. Les valeurs vides/nulles retombent sur des défauts
	// conservateurs.
	CPUs      string // ex. "1.0"
	Memory    string // ex. "512m"
	PidsLimit int    // ex. 256
	// RunAsUser fixe --user (ex. "1000:1000") pour ne pas tourner en root dans le
	// conteneur. Vide = utilisateur par défaut de l'image.
	RunAsUser string
	// DefaultTimeout remplace DefaultTimeout pour ce runner quand > 0.
	DefaultTimeout time.Duration
}

// DockerRunner est un Runner adossé à un `docker run` durci.
//
// Chaque exécution est : --rm (jetable), --cap-drop=ALL, --security-opt
// no-new-privileges, rootfs --read-only avec un tmpfs noexec pour /tmp, ressources
// limitées, et jamais --privileged ni --network host.
type DockerRunner struct {
	cfg DockerConfig
}

// NewDockerRunner construit un DockerRunner en appliquant des défauts sûrs et en
// rejetant d'emblée une configuration dangereuse.
func NewDockerRunner(cfg DockerConfig) (*DockerRunner, error) {
	if cfg.Binary == "" {
		cfg.Binary = "docker"
	}
	if cfg.GuardImage == "" {
		cfg.GuardImage = ImageGardeParDefaut
	}
	if cfg.DefaultNetwork.Mode == "" {
		cfg.DefaultNetwork.Mode = NetNone
	}
	if cfg.CPUs == "" {
		cfg.CPUs = "1.0"
	}
	if cfg.Memory == "" {
		cfg.Memory = "512m"
	}
	if cfg.PidsLimit == 0 {
		cfg.PidsLimit = 256
	}
	if cfg.DefaultTimeout == 0 {
		cfg.DefaultTimeout = DefaultTimeout
	}
	if strings.EqualFold(cfg.SeccompProfile, "unconfined") {
		return nil, errors.New("sandbox : seccomp=unconfined est interdit")
	}
	if err := validateNetwork(cfg.DefaultNetwork); err != nil {
		return nil, err
	}
	return &DockerRunner{cfg: cfg}, nil
}

// Available indique si le démon Docker est joignable.
func (r *DockerRunner) Available(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, r.cfg.Binary, "version", "--format", "{{.Server.Version}}")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("sandbox : %s indisponible : %v : %s", r.cfg.Binary, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// RequireInternalNetwork vérifie que le réseau Docker name existe et qu'il est
// « internal » (aucune route vers l'extérieur). C'est ce qui rend la passerelle
// d'egress obligatoire : sur un réseau ordinaire, un outil pourrait l'ignorer.
func (r *DockerRunner) RequireInternalNetwork(ctx context.Context, name string) error {
	cmd := exec.CommandContext(ctx, r.cfg.Binary, "network", "inspect", "--format", "{{.Internal}}", name)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("sandbox : réseau %q introuvable : %v : %s", name, err, strings.TrimSpace(stderr.String()))
	}
	if strings.TrimSpace(stdout.String()) != "true" {
		return fmt.Errorf("sandbox : le réseau %q n'est pas interne (docker network create --internal), il ne confine pas les outils", name)
	}
	return nil
}

// Run exécute spec dans un conteneur durci.
func (r *DockerRunner) Run(ctx context.Context, spec Spec) (Result, error) {
	args, err := r.buildArgs(spec)
	if err != nil {
		return Result{}, err
	}
	name, err := nomConteneur("aria-run-")
	if err != nil {
		return Result{}, err
	}
	args = append([]string{args[0], "--name", name}, args[1:]...)

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = r.cfg.DefaultTimeout
	}

	net := spec.Network
	if net.Mode == "" {
		net = r.cfg.DefaultNetwork
	}
	if net.Mode == NetIsolated {
		if net.Internal {
			if err := r.RequireInternalNetwork(ctx, net.NetworkName); err != nil {
				return Result{}, err
			}
		} else {
			garde, err := r.demarrerGarde(ctx, net.NetworkName, spec.Allow, timeout+time.Minute)
			if err != nil {
				return Result{}, err
			}
			// Échec sans conséquence : l'outil est terminé et le gardien expire seul.
			defer func() { _ = r.supprimer(garde) }()
			args[slices.Index(args, "--network")+1] = "container:" + garde
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, r.cfg.Binary, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	runErr := cmd.Run()
	dur := time.Since(start)
	if runCtx.Err() != nil {
		// Délai ou annulation : seul le client docker est tué, le conteneur continuerait
		// à solliciter la cible. On le supprime, avec un contexte encore valide.
		if err := r.supprimer(name); err != nil {
			return Result{}, err
		}
	}

	res := Result{
		Stdout:   stdout.Bytes(),
		Stderr:   stderr.Bytes(),
		Duration: dur,
	}

	if runCtx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = -1
		return res, nil
	}

	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			// Un code de sortie non nul du conteneur est un résultat normal, pas une
			// erreur du runner.
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		// La commande n'a pas pu être lancée/exécutée du tout.
		return res, fmt.Errorf("sandbox : échec d'exécution : %w : %s", runErr, strings.TrimSpace(stderr.String()))
	}
	res.ExitCode = 0
	return res, nil
}

// nomConteneur génère un nom unique, qui permet de supprimer le conteneur au délai.
func nomConteneur(prefixe string) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("sandbox : nom de conteneur : %w", err)
	}
	return prefixe + hex.EncodeToString(b), nil
}

// supprimer arrête et retire un conteneur ; il est normal qu'il ait déjà disparu.
func (r *DockerRunner) supprimer(name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, r.cfg.Binary, "rm", "-f", name).CombinedOutput()
	if err != nil && !strings.Contains(strings.ToLower(string(out)), "no such container") {
		return fmt.Errorf("sandbox : le conteneur %s tourne peut-être encore : %v : %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// buildArgs construit le vecteur d'arguments `docker run ...` durci pour spec, en
// validant tout ce qui touche à la sécurité avant de le renvoyer.
func (r *DockerRunner) buildArgs(spec Spec) ([]string, error) {
	if strings.TrimSpace(spec.Image) == "" {
		return nil, errors.New("sandbox : spec.Image est obligatoire")
	}
	if len(spec.Argv) == 0 {
		return nil, errors.New("sandbox : spec.Argv est obligatoire (pas d'entrypoint shell)")
	}

	net := spec.Network
	if net.Mode == "" {
		net = r.cfg.DefaultNetwork
	}
	if err := validateNetwork(net); err != nil {
		return nil, err
	}

	args := []string{
		"run", "--rm",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
	}

	// Jamais --privileged. (Invariant documenté : --privileged n'est jamais émis.)
	if r.cfg.SeccompProfile != "" {
		args = append(args, "--security-opt", "seccomp="+r.cfg.SeccompProfile)
	}

	// Système de fichiers racine en lecture seule, avec un /tmp inscriptible verrouillé.
	args = append(args,
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
	)

	// Limites de ressources.
	memory := r.cfg.Memory
	if spec.Memory != "" {
		memory = spec.Memory
	}
	args = append(args,
		"--memory", memory,
		"--cpus", r.cfg.CPUs,
		"--pids-limit", fmt.Sprintf("%d", r.cfg.PidsLimit),
	)

	if r.cfg.RunAsUser != "" {
		args = append(args, "--user", r.cfg.RunAsUser)
	}

	// Réseau.
	switch net.Mode {
	case NetNone:
		args = append(args, "--network", "none")
	case NetIsolated:
		args = append(args, "--network", net.NetworkName)
	}

	// Uniquement des ajouts de capabilities de la liste blanche.
	for _, c := range spec.ExtraCapAdd {
		norm := strings.ToUpper(strings.TrimSpace(c))
		norm = strings.TrimPrefix(norm, "CAP_")
		if !allowedCaps[norm] {
			return nil, fmt.Errorf("sandbox : la capability %q n'est pas dans la liste blanche", c)
		}
		if norm == "NET_RAW" && net.Mode == NetIsolated {
			// Un socket AF_PACKET émet sous nftables : il contournerait le gardien.
			return nil, errors.New("sandbox : NET_RAW est refusé sur un réseau, il contournerait le filtrage")
		}
		args = append(args, "--cap-add", norm)
	}

	// Montage de l'espace de travail dédié.
	if spec.WorkdirMount != "" {
		if !isAbs(spec.WorkdirMount) {
			return nil, fmt.Errorf("sandbox : WorkdirMount doit être un chemin absolu, reçu %q", spec.WorkdirMount)
		}
		args = append(args, "-v", spec.WorkdirMount+":/work:rw", "-w", "/work")
	}

	// Variables d'environnement.
	for _, e := range spec.Env {
		args = append(args, "--env", e)
	}

	// L'image, puis l'argv. Docker arrête d'analyser les options au nom de l'image :
	// tout ce qui suit est passé tel quel au conteneur (pas de shell, pas de
	// réinterprétation des arguments comme des options docker).
	args = append(args, spec.Image)
	args = append(args, spec.Argv...)
	return args, nil
}

func validateNetwork(n NetworkPolicy) error {
	switch n.Mode {
	case NetNone:
		return nil
	case NetIsolated:
		name := strings.TrimSpace(n.NetworkName)
		if name == "" {
			return errors.New("sandbox : NetIsolated exige un NetworkName")
		}
		if strings.EqualFold(name, "host") || strings.EqualFold(name, "bridge") {
			return fmt.Errorf("sandbox : le réseau %q n'est pas un réseau isolé", name)
		}
		return nil
	case "":
		return errors.New("sandbox : mode réseau vide")
	default:
		return fmt.Errorf("sandbox : mode réseau inconnu %q", n.Mode)
	}
}

// isAbs indique si p est un chemin absolu, sous Unix comme sous Windows, pour
// gérer à la fois un poste de dev Windows et une machine de lab Linux.
func isAbs(p string) bool {
	if strings.HasPrefix(p, "/") {
		return true
	}
	// Chemin avec lettre de lecteur Windows, ex. C:\ ou C:/
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	// Chemin UNC
	if strings.HasPrefix(p, `\\`) {
		return true
	}
	return false
}
