package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// fauxDocker crée un binaire factice qui répond à « network inspect ».
func fauxDocker(t *testing.T, script string) *DockerRunner {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("script shell requis")
	}
	bin := filepath.Join(t.TempDir(), "docker")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := NewDockerRunner(DockerConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRequireInternalNetwork(t *testing.T) {
	cas := []struct {
		nom, script string
		ok          bool
	}{
		{"interne", "echo true", true},
		{"route vers l'extérieur", "echo false", false},
		{"réseau absent", "echo 'not found' >&2; exit 1", false},
	}
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			err := fauxDocker(t, c.script).RequireInternalNetwork(context.Background(), "aria-internal")
			if (err == nil) != c.ok {
				t.Fatalf("err=%v, ok attendu=%v", err, c.ok)
			}
		})
	}
}

// Chaque outil peut relever sa limite mémoire ; à défaut, celle du runner s'applique.
func TestBuildArgs_MemoireParSpec(t *testing.T) {
	r, err := NewDockerRunner(DockerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for mem, attendu := range map[string]string{"": "512m", "2g": "2g"} {
		args, err := r.buildArgs(Spec{Image: "x", Argv: []string{"x"}, Memory: mem})
		if err != nil {
			t.Fatal(err)
		}
		if i := slices.Index(args, "--memory"); i < 0 || args[i+1] != attendu {
			t.Errorf("Memory=%q : %v", mem, args)
		}
	}
}

// Au délai, le client docker est tué mais le conteneur lui survivrait et continuerait
// à solliciter la cible : le runner doit le supprimer explicitement.
func TestRun_SupprimeLeConteneurAuDelai(t *testing.T) {
	trace := filepath.Join(t.TempDir(), "trace")
	r := fauxDocker(t, `echo "$@" >> `+trace+`; [ "$1" = run ] && exec sleep 5; exit 0`)
	res, err := r.Run(context.Background(), Spec{Image: "x", Argv: []string{"x"}, Timeout: 200 * time.Millisecond})
	if err != nil || !res.TimedOut {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	b, _ := os.ReadFile(trace)
	lignes := strings.Split(strings.TrimSpace(string(b)), "\n")
	m := regexp.MustCompile(`--name (aria-run-[0-9a-f]+)`).FindStringSubmatch(lignes[0])
	if m == nil {
		t.Fatalf("conteneur sans nom : %q", lignes[0])
	}
	if len(lignes) != 2 || lignes[1] != "rm -f "+m[1] {
		t.Fatalf("conteneur non supprimé : %q", lignes)
	}
}
